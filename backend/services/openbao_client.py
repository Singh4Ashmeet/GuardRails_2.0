"""
Tenant-isolated OpenBao Transit client adapter for GuardAxis (Q2.1.3).

Security boundaries:
- Tenant identity must come from an authenticated server-side RoleContext,
  never from unvalidated caller input or arbitrary Transit key paths.
- Environment is supplied from server configuration, not API callers.
- TLS certificate verification is enabled by default with explicit timeouts.
- Runtime tokens use single-use AppRole Secret IDs, short TTLs, and
  token_no_default_policy=true (no renew-self/revoke-self broadening).
- Fail closed on all transport, TLS, auth, identity-binding, or response errors;
  never fall back to plaintext or legacy ciphers.
- Note on Python memory: immutable Python `str` objects cannot be reliably
  zeroized in place; references are dropped promptly when tokens expire or
  are evicted from the bounded cache.
"""
from __future__ import annotations

import base64
import binascii
import logging
import re
import ssl
import threading
import time
from collections import OrderedDict
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Protocol

import httpx

from backend.core.logging_utils import log_event
from backend.middleware.rbac import RoleContext

logger = logging.getLogger(__name__)

_TENANT_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$")
_ENVIRONMENT_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,62}$")


class OpenBaoError(RuntimeError):
    """Base fail-closed error for OpenBao client operations."""


class OpenBaoConfigError(OpenBaoError):
    """Raised when OpenBao client configuration is invalid or insecure."""


class OpenBaoValidationError(OpenBaoError):
    """Raised when tenant context, key derivation, or payload inputs are invalid."""


class OpenBaoTransportError(OpenBaoError):
    """Raised on TLS verification failures, timeouts, or OpenBao unavailability."""


class OpenBaoAuthenticationError(OpenBaoError):
    """Raised when AppRole authentication or credential provisioning fails."""


class OpenBaoIdentityVerificationError(OpenBaoError):
    """Raised when OpenBao Entity/AppRole/policy binding fails verification."""


class OpenBaoAuthorizationError(OpenBaoError):
    """Raised when OpenBao denies access (HTTP 403) to a Transit operation."""


class OpenBaoResponseError(OpenBaoError):
    """Raised when OpenBao returns a malformed or unexpected response."""


@dataclass(frozen=True)
class AuthenticatedTenantContext:
    """Validated server-side tenant and environment binding."""

    tenant_id: str
    environment: str

    def __post_init__(self) -> None:
        if not isinstance(self.tenant_id, str) or not _TENANT_ID_RE.match(self.tenant_id):
            raise OpenBaoValidationError("Invalid tenant_id for OpenBao context.")
        if not isinstance(self.environment, str) or not _ENVIRONMENT_RE.match(self.environment):
            raise OpenBaoValidationError("Invalid environment for OpenBao context.")


def tenant_context_from_role(
    identity: RoleContext,
    *,
    environment: str,
) -> AuthenticatedTenantContext:
    """Build an AuthenticatedTenantContext solely from a validated RoleContext."""
    if not isinstance(identity, RoleContext):
        raise OpenBaoValidationError("Authenticated RoleContext is required.")
    return AuthenticatedTenantContext(
        tenant_id=identity.tenant_id,
        environment=environment,
    )


def build_transit_key_name(context: AuthenticatedTenantContext) -> str:
    """Derive the tenant-scoped OpenBao Transit KEK name."""
    if not isinstance(context, AuthenticatedTenantContext):
        raise OpenBaoValidationError("AuthenticatedTenantContext is required.")
    return f"{context.environment}--{context.tenant_id}--kek"


@dataclass(frozen=True)
class AppRoleCredential:
    """Single-use AppRole credentials + authoritative expected Entity ID."""

    role_id: str
    secret_id: str
    expected_entity_id: str

    def __post_init__(self) -> None:
        if not isinstance(self.role_id, str) or not self.role_id.strip():
            raise OpenBaoAuthenticationError("AppRole role_id must be non-empty.")
        if not isinstance(self.secret_id, str) or not self.secret_id.strip():
            raise OpenBaoAuthenticationError("AppRole secret_id must be non-empty.")
        if not isinstance(self.expected_entity_id, str) or not self.expected_entity_id.strip():
            raise OpenBaoIdentityVerificationError("expected_entity_id must be non-empty.")

    def __repr__(self) -> str:
        return "AppRoleCredential(role_id='<redacted>', secret_id='<redacted>', expected_entity_id='<redacted>')"


class TenantCredentialProvider(Protocol):
    """Control-plane boundary supplying fresh single-use AppRole credentials."""

    def get_credentials(self, context: AuthenticatedTenantContext) -> AppRoleCredential:
        """Return a fresh single-use AppRoleCredential for the validated tenant."""


@dataclass(frozen=True)
class OpenBaoConfig:
    """Configuration for OpenBaoTransitClient."""

    base_url: str
    environment: str
    ca_cert_path: str | Path | None = None
    connect_timeout_seconds: float = 3.0
    read_timeout_seconds: float = 5.0
    max_cached_tokens: int = 128
    token_expiry_skew_seconds: float = 15.0
    expected_token_policy: str = "tenant-runtime-minimal"
    expected_entity_policy: str = "tenant-transit-self"
    max_plaintext_bytes: int = 1024 * 1024

    def __post_init__(self) -> None:
        if not isinstance(self.base_url, str) or not self.base_url.strip():
            raise OpenBaoConfigError("OpenBao base_url is required.")
        if not self.base_url.strip().lower().startswith("https://"):
            raise OpenBaoConfigError("OpenBao base_url must use https://.")
        if not isinstance(self.environment, str) or not _ENVIRONMENT_RE.match(self.environment):
            raise OpenBaoConfigError("OpenBao environment is invalid.")
        if self.connect_timeout_seconds <= 0 or self.read_timeout_seconds <= 0:
            raise OpenBaoConfigError("OpenBao timeouts must be positive.")
        if self.max_cached_tokens <= 0:
            raise OpenBaoConfigError("max_cached_tokens must be positive.")
        if self.token_expiry_skew_seconds < 0:
            raise OpenBaoConfigError("token_expiry_skew_seconds must be non-negative.")
        if self.max_plaintext_bytes <= 0:
            raise OpenBaoConfigError("max_plaintext_bytes must be positive.")
        if self.ca_cert_path is not None:
            ca_path = Path(self.ca_cert_path)
            if not ca_path.is_file():
                raise OpenBaoConfigError("Configured ca_cert_path does not exist.")


@dataclass
class _CachedToken:
    token: str
    entity_id: str
    accessor: str
    expires_at: float

    def __repr__(self) -> str:
        return f"_CachedToken(entity_id={self.entity_id!r}, expires_at={self.expires_at!r})"


class OpenBaoTransitClient:
    """Thread-safe, fail-closed OpenBao Transit client for authenticated tenants."""

    def __init__(
        self,
        config: OpenBaoConfig,
        credential_provider: TenantCredentialProvider,
        *,
        transport: httpx.BaseTransport | None = None,
    ) -> None:
        self._config = config
        self._credential_provider = credential_provider
        self._cache: OrderedDict[tuple[str, str], _CachedToken] = OrderedDict()
        self._cache_lock = threading.RLock()
        self._tenant_locks: dict[tuple[str, str], threading.Lock] = {}

        timeout = httpx.Timeout(
            connect=config.connect_timeout_seconds,
            read=config.read_timeout_seconds,
            write=config.read_timeout_seconds,
            pool=config.connect_timeout_seconds,
        )
        verify_ctx: ssl.SSLContext | bool = True
        if config.ca_cert_path is not None:
            verify_ctx = ssl.create_default_context(cafile=str(config.ca_cert_path))

        client_kwargs: dict[str, Any] = {
            "base_url": config.base_url.rstrip("/"),
            "timeout": timeout,
            "verify": verify_ctx,
            "follow_redirects": False,
        }
        if transport is not None:
            client_kwargs["transport"] = transport

        self._http = httpx.Client(**client_kwargs)

    def close(self) -> None:
        """Clear cached token references and close underlying HTTP connections."""
        with self._cache_lock:
            self._cache.clear()
        self._http.close()

    def __enter__(self) -> "OpenBaoTransitClient":
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.close()

    def _validate_context(self, context: AuthenticatedTenantContext) -> None:
        if not isinstance(context, AuthenticatedTenantContext):
            raise OpenBaoValidationError("AuthenticatedTenantContext is required.")
        if context.environment != self._config.environment:
            raise OpenBaoValidationError("Tenant context environment does not match client configuration.")

    def _get_tenant_lock(self, cache_key: tuple[str, str]) -> threading.Lock:
        with self._cache_lock:
            lock = self._tenant_locks.get(cache_key)
            if lock is None:
                lock = threading.Lock()
                self._tenant_locks[cache_key] = lock
            return lock

    def invalidate_token(self, context: AuthenticatedTenantContext) -> None:
        """Drop any cached runtime token reference for the given tenant context."""
        self._validate_context(context)
        cache_key = (context.environment, context.tenant_id)
        with self._cache_lock:
            self._cache.pop(cache_key, None)

    def _get_cached_token(self, cache_key: tuple[str, str], now: float) -> _CachedToken | None:
        with self._cache_lock:
            entry = self._cache.get(cache_key)
            if entry is None:
                return None
            if now >= (entry.expires_at - self._config.token_expiry_skew_seconds):
                self._cache.pop(cache_key, None)
                return None
            self._cache.move_to_end(cache_key)
            return entry

    def _store_cached_token(self, cache_key: tuple[str, str], entry: _CachedToken) -> None:
        with self._cache_lock:
            self._cache[cache_key] = entry
            self._cache.move_to_end(cache_key)
            while len(self._cache) > self._config.max_cached_tokens:
                self._cache.popitem(last=False)

    def _request(
        self,
        method: str,
        path: str,
        *,
        json_body: dict[str, Any] | None = None,
        token: str | None = None,
    ) -> httpx.Response:
        headers: dict[str, str] = {}
        if token is not None:
            headers["X-Vault-Token"] = token
        try:
            return self._http.request(method, path, json=json_body, headers=headers)
        except httpx.TimeoutException as exc:
            raise OpenBaoTransportError("OpenBao request timed out.") from exc
        except httpx.TransportError as exc:
            raise OpenBaoTransportError("OpenBao transport or TLS verification failed.") from exc

    def _verify_runtime_identity(
        self,
        context: AuthenticatedTenantContext,
        *,
        token: str,
        auth_entity_id: str,
        expected_entity_id: str,
    ) -> int:
        resp = self._request("GET", "/v1/auth/token/lookup-self", token=token)
        if resp.status_code != 200:
            raise OpenBaoIdentityVerificationError("OpenBao token lookup-self verification failed.")

        try:
            body = resp.json()
        except ValueError as exc:
            raise OpenBaoResponseError("Malformed JSON from OpenBao lookup-self.") from exc

        data = body.get("data")
        if not isinstance(data, dict):
            raise OpenBaoResponseError("Missing lookup-self data object.")

        entity_id = data.get("entity_id")
        if not isinstance(entity_id, str) or not entity_id:
            raise OpenBaoIdentityVerificationError("OpenBao token has no bound Entity ID.")
        if entity_id != auth_entity_id or entity_id != expected_entity_id:
            raise OpenBaoIdentityVerificationError("OpenBao Entity ID mismatch for authenticated tenant.")

        token_policies = data.get("policies")
        if not isinstance(token_policies, list) or self._config.expected_token_policy not in token_policies:
            raise OpenBaoIdentityVerificationError("Expected runtime token policy is missing.")
        if "default" in token_policies:
            raise OpenBaoIdentityVerificationError("Unexpected default policy present on runtime token.")

        identity_policies = data.get("identity_policies")
        if not isinstance(identity_policies, list) or self._config.expected_entity_policy not in identity_policies:
            raise OpenBaoIdentityVerificationError("Expected Entity templated policy is missing.")

        meta = data.get("meta")
        if isinstance(meta, dict) and "role_name" in meta and meta["role_name"] != context.tenant_id:
            raise OpenBaoIdentityVerificationError("OpenBao AppRole role_name does not match tenant.")

        ttl = data.get("ttl")
        if not isinstance(ttl, int) or ttl <= 0:
            raise OpenBaoIdentityVerificationError("OpenBao runtime token TTL is invalid or expired.")
        return ttl

    def _authenticate(self, context: AuthenticatedTenantContext) -> _CachedToken:
        cache_key = (context.environment, context.tenant_id)
        tenant_lock = self._get_tenant_lock(cache_key)
        with tenant_lock:
            existing = self._get_cached_token(cache_key, time.monotonic())
            if existing is not None:
                return existing

            try:
                cred = self._credential_provider.get_credentials(context)
            except OpenBaoError:
                raise
            except Exception as exc:
                raise OpenBaoAuthenticationError("Failed to obtain single-use AppRole credentials.") from exc

            if not isinstance(cred, AppRoleCredential):
                raise OpenBaoAuthenticationError("Credential provider returned invalid credential type.")

            resp = self._request(
                "POST",
                "/v1/auth/approle/login",
                json_body={"role_id": cred.role_id, "secret_id": cred.secret_id},
            )
            if resp.status_code != 200:
                log_event(
                    logger,
                    logging.WARNING,
                    "openbao_approle_login_failed",
                    tenant_id=context.tenant_id,
                    environment=context.environment,
                    status_code=resp.status_code,
                )
                raise OpenBaoAuthenticationError("OpenBao AppRole authentication failed.")

            try:
                body = resp.json()
            except ValueError as exc:
                raise OpenBaoResponseError("Malformed JSON from OpenBao AppRole login.") from exc

            auth = body.get("auth")
            if not isinstance(auth, dict):
                raise OpenBaoResponseError("Missing auth block in OpenBao login response.")

            client_token = auth.get("client_token")
            auth_entity_id = auth.get("entity_id")
            accessor = auth.get("accessor")
            lease_duration = auth.get("lease_duration")
            if (
                not isinstance(client_token, str)
                or not client_token
                or not isinstance(auth_entity_id, str)
                or not auth_entity_id
                or not isinstance(accessor, str)
                or not accessor
                or not isinstance(lease_duration, int)
                or lease_duration <= 0
            ):
                raise OpenBaoResponseError("Incomplete auth metadata in OpenBao login response.")

            verified_ttl = self._verify_runtime_identity(
                context,
                token=client_token,
                auth_entity_id=auth_entity_id,
                expected_entity_id=cred.expected_entity_id,
            )
            effective_ttl = min(lease_duration, verified_ttl)
            entry = _CachedToken(
                token=client_token,
                entity_id=auth_entity_id,
                accessor=accessor,
                expires_at=time.monotonic() + effective_ttl,
            )
            self._store_cached_token(cache_key, entry)
            log_event(
                logger,
                logging.INFO,
                "openbao_approle_login_succeeded",
                tenant_id=context.tenant_id,
                environment=context.environment,
                ttl_seconds=effective_ttl,
            )
            return entry

    def _get_runtime_token(self, context: AuthenticatedTenantContext) -> _CachedToken:
        self._validate_context(context)
        cache_key = (context.environment, context.tenant_id)
        cached = self._get_cached_token(cache_key, time.monotonic())
        if cached is not None:
            return cached
        return self._authenticate(context)

    def verify_runtime_identity(self, context: AuthenticatedTenantContext) -> None:
        """Authenticate and verify remote OpenBao Entity ID, policies, and role binding."""
        self._get_runtime_token(context)

    def encrypt_bytes(self, context: AuthenticatedTenantContext, plaintext: bytes) -> str:
        """Encrypt plaintext bytes under the authenticated tenant's OpenBao Transit KEK."""
        self._validate_context(context)
        if not isinstance(plaintext, (bytes, bytearray)):
            raise OpenBaoValidationError("Plaintext must be bytes.")
        if len(plaintext) > self._config.max_plaintext_bytes:
            raise OpenBaoValidationError("Plaintext exceeds maximum allowed size.")

        key_name = build_transit_key_name(context)
        entry = self._get_runtime_token(context)
        encoded_pt = base64.b64encode(bytes(plaintext)).decode("ascii")

        resp = self._request(
            "POST",
            f"/v1/transit/encrypt/{key_name}",
            json_body={"plaintext": encoded_pt},
            token=entry.token,
        )
        if resp.status_code == 403:
            log_event(
                logger,
                logging.WARNING,
                "openbao_transit_encrypt_denied",
                tenant_id=context.tenant_id,
                environment=context.environment,
                status_code=resp.status_code,
            )
            raise OpenBaoAuthorizationError("OpenBao denied Transit encrypt operation.")
        if resp.status_code != 200:
            raise OpenBaoResponseError(f"Unexpected OpenBao Transit encrypt status: {resp.status_code}.")

        try:
            body = resp.json()
        except ValueError as exc:
            raise OpenBaoResponseError("Malformed JSON from OpenBao Transit encrypt.") from exc

        ciphertext = body.get("data", {}).get("ciphertext") if isinstance(body.get("data"), dict) else None
        if not isinstance(ciphertext, str) or not ciphertext.startswith("vault:v"):
            raise OpenBaoResponseError("Malformed ciphertext in OpenBao Transit encrypt response.")
        return ciphertext

    def decrypt_bytes(self, context: AuthenticatedTenantContext, ciphertext: str) -> bytes:
        """Decrypt an OpenBao Transit ciphertext under the authenticated tenant's KEK."""
        self._validate_context(context)
        if not isinstance(ciphertext, str) or not ciphertext.startswith("vault:v"):
            raise OpenBaoValidationError("Ciphertext must be a valid OpenBao Transit ciphertext string.")

        key_name = build_transit_key_name(context)
        entry = self._get_runtime_token(context)

        resp = self._request(
            "POST",
            f"/v1/transit/decrypt/{key_name}",
            json_body={"ciphertext": ciphertext},
            token=entry.token,
        )
        if resp.status_code == 403:
            log_event(
                logger,
                logging.WARNING,
                "openbao_transit_decrypt_denied",
                tenant_id=context.tenant_id,
                environment=context.environment,
                status_code=resp.status_code,
            )
            raise OpenBaoAuthorizationError("OpenBao denied Transit decrypt operation.")
        if resp.status_code != 200:
            raise OpenBaoResponseError(f"Unexpected OpenBao Transit decrypt status: {resp.status_code}.")

        try:
            body = resp.json()
        except ValueError as exc:
            raise OpenBaoResponseError("Malformed JSON from OpenBao Transit decrypt.") from exc

        encoded_pt = body.get("data", {}).get("plaintext") if isinstance(body.get("data"), dict) else None
        if not isinstance(encoded_pt, str):
            raise OpenBaoResponseError("Malformed plaintext in OpenBao Transit decrypt response.")
        try:
            return base64.b64decode(encoded_pt, validate=True)
        except (binascii.Error, ValueError) as exc:
            raise OpenBaoResponseError("Invalid base64 plaintext returned by OpenBao Transit decrypt.") from exc
