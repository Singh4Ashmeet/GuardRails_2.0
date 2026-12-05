"""Unit tests for backend.services.openbao_client (Q2.1.3)."""
from __future__ import annotations

import base64
import json
import logging
import threading
import time
from concurrent.futures import ThreadPoolExecutor

import httpx
import pytest

from backend.middleware.rbac import build_role_context
from backend.services.openbao_client import (
    AppRoleCredential,
    AuthenticatedTenantContext,
    OpenBaoAuthenticationError,
    OpenBaoAuthorizationError,
    OpenBaoConfig,
    OpenBaoConfigError,
    OpenBaoError,
    OpenBaoIdentityVerificationError,
    OpenBaoResponseError,
    OpenBaoTransitClient,
    OpenBaoTransportError,
    OpenBaoValidationError,
    build_transit_key_name,
    tenant_context_from_role,
)


def _role(tenant_id: str) -> object:
    return build_role_context(
        analyst_id=f"analyst-{tenant_id}",
        email=f"{tenant_id}@guardaxis.local",
        roles=["analyst"],
        auth_type="session",
        principal_type="human",
        tenant_id=tenant_id,
    )


class _StaticProvider:
    def __init__(self, creds_by_tenant: dict[str, AppRoleCredential]) -> None:
        self._creds = creds_by_tenant
        self.calls: list[str] = []
        self._lock = threading.Lock()

    def get_credentials(self, context: AuthenticatedTenantContext) -> AppRoleCredential:
        with self._lock:
            self.calls.append(context.tenant_id)
        if context.tenant_id not in self._creds:
            raise OpenBaoAuthenticationError("No credentials for tenant.")
        return self._creds[context.tenant_id]


def _make_mock_transport(
    *,
    token_ttl: int = 300,
    entity_overrides: dict[str, str] | None = None,
    meta_role_overrides: dict[str, str] | None = None,
    login_status: int = 200,
    encrypt_status: int = 200,
    malformed_encrypt: bool = False,
) -> httpx.MockTransport:
    entity_overrides = entity_overrides or {}
    meta_role_overrides = meta_role_overrides or {}
    counter = {"n": 0}
    lock = threading.Lock()

    def handler(request: httpx.Request) -> httpx.Response:
        path = request.url.path
        if request.method == "POST" and path == "/v1/auth/approle/login":
            if login_status != 200:
                return httpx.Response(login_status, json={"errors": ["invalid secret id"]})
            payload = json.loads(request.content.decode())
            role_id = payload["role_id"]
            tenant = "tenant-alpha" if "alpha" in role_id else "tenant-beta"
            with lock:
                counter["n"] += 1
                idx = counter["n"]
            eid = entity_overrides.get(tenant, f"ent-{tenant}")
            return httpx.Response(
                200,
                json={
                    "auth": {
                        "client_token": f"tok-{tenant}-{idx}",
                        "accessor": f"acc-{tenant}-{idx}",
                        "entity_id": eid,
                        "lease_duration": token_ttl,
                    }
                },
            )

        if request.method == "GET" and path == "/v1/auth/token/lookup-self":
            tok = request.headers.get("X-Vault-Token", "")
            tenant = "tenant-alpha" if "alpha" in tok else "tenant-beta"
            eid = entity_overrides.get(tenant, f"ent-{tenant}")
            role_name = meta_role_overrides.get(tenant, tenant)
            return httpx.Response(
                200,
                json={
                    "data": {
                        "entity_id": eid,
                        "policies": ["tenant-runtime-minimal"],
                        "identity_policies": ["tenant-transit-self"],
                        "meta": {"role_name": role_name},
                        "ttl": token_ttl,
                    }
                },
            )

        if request.method == "POST" and path.startswith("/v1/transit/encrypt/"):
            if encrypt_status != 200:
                return httpx.Response(encrypt_status, json={"errors": ["permission denied"]})
            if malformed_encrypt:
                return httpx.Response(200, content=b"not-json")
            key_name = path.rsplit("/", 1)[-1]
            tok = request.headers.get("X-Vault-Token", "")
            expected_tenant = "tenant-alpha" if "alpha" in tok else "tenant-beta"
            if expected_tenant not in key_name:
                return httpx.Response(403, json={"errors": ["permission denied"]})
            body = json.loads(request.content.decode())
            ct = f"vault:v1:{key_name}:{body['plaintext']}"
            return httpx.Response(200, json={"data": {"ciphertext": ct}})

        if request.method == "POST" and path.startswith("/v1/transit/decrypt/"):
            key_name = path.rsplit("/", 1)[-1]
            tok = request.headers.get("X-Vault-Token", "")
            expected_tenant = "tenant-alpha" if "alpha" in tok else "tenant-beta"
            if expected_tenant not in key_name:
                return httpx.Response(403, json={"errors": ["permission denied"]})
            body = json.loads(request.content.decode())
            _, _, ct_key, encoded_pt = body["ciphertext"].split(":", 3)
            if ct_key != key_name:
                return httpx.Response(400, json={"errors": ["wrong key"]})
            return httpx.Response(200, json={"data": {"plaintext": encoded_pt}})

        return httpx.Response(404, json={"errors": ["not found"]})

    return httpx.MockTransport(handler)


def _default_provider() -> _StaticProvider:
    return _StaticProvider(
        {
            "tenant-alpha": AppRoleCredential("role-alpha", "secret-alpha-1", "ent-tenant-alpha"),
            "tenant-beta": AppRoleCredential("role-beta", "secret-beta-1", "ent-tenant-beta"),
        }
    )


def test_1_correct_tenant_path_construction() -> None:
    ctx = AuthenticatedTenantContext(tenant_id="tenant-alpha", environment="local-dev")
    assert build_transit_key_name(ctx) == "local-dev--tenant-alpha--kek"


@pytest.mark.parametrize("bad_tenant", ["", "../beta", "alpha/beta", "*", "a" * 65, "tenant alpha"])
def test_2_invalid_tenant_id_rejected(bad_tenant: str) -> None:
    with pytest.raises(OpenBaoValidationError):
        AuthenticatedTenantContext(tenant_id=bad_tenant, environment="local-dev")


@pytest.mark.parametrize("bad_env", ["", "LOCAL", "prod/1", "*", "a" * 64])
def test_3_invalid_environment_rejected(bad_env: str) -> None:
    with pytest.raises(OpenBaoValidationError):
        AuthenticatedTenantContext(tenant_id="tenant-alpha", environment=bad_env)


def test_4_caller_supplied_tenant_cannot_override_role_context() -> None:
    role = _role("tenant-alpha")
    ctx = tenant_context_from_role(role, environment="local-dev")
    assert ctx.tenant_id == "tenant-alpha"
    with pytest.raises(OpenBaoValidationError):
        tenant_context_from_role("tenant-beta", environment="local-dev")  # type: ignore[arg-type]


def test_5_no_arbitrary_transit_key_path_accepted() -> None:
    cfg = OpenBaoConfig(base_url="https://127.0.0.1:8200", environment="local-dev")
    with OpenBaoTransitClient(cfg, _default_provider(), transport=_make_mock_transport()) as client:
        with pytest.raises(TypeError):
            client.encrypt_bytes(AuthenticatedTenantContext("tenant-alpha", "local-dev"), b"hi", key_name="other")  # type: ignore[call-arg]
        with pytest.raises(OpenBaoValidationError):
            client.encrypt_bytes("local-dev--tenant-alpha--kek", b"hi")  # type: ignore[arg-type]


def test_6_authentication_failure_fails_closed() -> None:
    cfg = OpenBaoConfig(base_url="https://127.0.0.1:8200", environment="local-dev")
    with OpenBaoTransitClient(cfg, _default_provider(), transport=_make_mock_transport(login_status=400)) as client:
        with pytest.raises(OpenBaoAuthenticationError):
            client.encrypt_bytes(AuthenticatedTenantContext("tenant-alpha", "local-dev"), b"secret")


def test_7_tls_failure_and_http_rejection() -> None:
    with pytest.raises(OpenBaoConfigError):
        OpenBaoConfig(base_url="http://127.0.0.1:8200", environment="local-dev")

    def fail_tls(_: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("[SSL: CERTIFICATE_VERIFY_FAILED] certificate verify failed")

    cfg = OpenBaoConfig(base_url="https://127.0.0.1:8200", environment="local-dev")
    with OpenBaoTransitClient(cfg, _default_provider(), transport=httpx.MockTransport(fail_tls)) as client:
        with pytest.raises(OpenBaoTransportError):
            client.encrypt_bytes(AuthenticatedTenantContext("tenant-alpha", "local-dev"), b"secret")


def test_8_connection_timeout() -> None:
    def fail_timeout(_: httpx.Request) -> httpx.Response:
        raise httpx.ReadTimeout("timed out")

    cfg = OpenBaoConfig(base_url="https://127.0.0.1:8200", environment="local-dev")
    with OpenBaoTransitClient(cfg, _default_provider(), transport=httpx.MockTransport(fail_timeout)) as client:
        with pytest.raises(OpenBaoTransportError):
            client.encrypt_bytes(AuthenticatedTenantContext("tenant-alpha", "local-dev"), b"secret")


def test_9_malformed_openbao_response() -> None:
    cfg = OpenBaoConfig(base_url="https://127.0.0.1:8200", environment="local-dev")
    with OpenBaoTransitClient(cfg, _default_provider(), transport=_make_mock_transport(malformed_encrypt=True)) as client:
        with pytest.raises(OpenBaoResponseError):
            client.encrypt_bytes(AuthenticatedTenantContext("tenant-alpha", "local-dev"), b"secret")


def test_10_token_expiry_triggers_reauth_or_fails_closed() -> None:
    cfg = OpenBaoConfig(
        base_url="https://127.0.0.1:8200",
        environment="local-dev",
        token_expiry_skew_seconds=2.0,
    )
    provider = _default_provider()
    with OpenBaoTransitClient(cfg, provider, transport=_make_mock_transport(token_ttl=1)) as client:
        ctx = AuthenticatedTenantContext("tenant-alpha", "local-dev")
        ct1 = client.encrypt_bytes(ctx, b"one")
        ct2 = client.encrypt_bytes(ctx, b"two")
        assert ct1.startswith("vault:v1:")
        assert ct2.startswith("vault:v1:")
        assert len(provider.calls) == 2


def test_11_tenant_identity_mismatch_rejected() -> None:
    cfg = OpenBaoConfig(base_url="https://127.0.0.1:8200", environment="local-dev")
    bad_transport = _make_mock_transport(entity_overrides={"tenant-alpha": "ent-wrong"})
    with OpenBaoTransitClient(cfg, _default_provider(), transport=bad_transport) as client:
        with pytest.raises(OpenBaoIdentityVerificationError):
            client.encrypt_bytes(AuthenticatedTenantContext("tenant-alpha", "local-dev"), b"secret")

    bad_role_transport = _make_mock_transport(meta_role_overrides={"tenant-alpha": "tenant-beta"})
    with OpenBaoTransitClient(cfg, _default_provider(), transport=bad_role_transport) as client:
        with pytest.raises(OpenBaoIdentityVerificationError):
            client.encrypt_bytes(AuthenticatedTenantContext("tenant-alpha", "local-dev"), b"secret")


def test_12_environment_mismatch_rejected() -> None:
    cfg = OpenBaoConfig(base_url="https://127.0.0.1:8200", environment="local-dev")
    with OpenBaoTransitClient(cfg, _default_provider(), transport=_make_mock_transport()) as client:
        with pytest.raises(OpenBaoValidationError):
            client.encrypt_bytes(AuthenticatedTenantContext("tenant-alpha", "production"), b"secret")


def test_13_concurrent_authentication_single_use_safe() -> None:
    cfg = OpenBaoConfig(base_url="https://127.0.0.1:8200", environment="local-dev")
    provider = _default_provider()
    ctx = AuthenticatedTenantContext("tenant-alpha", "local-dev")
    with OpenBaoTransitClient(cfg, provider, transport=_make_mock_transport()) as client:
        with ThreadPoolExecutor(max_workers=8) as pool:
            results = list(pool.map(lambda i: client.encrypt_bytes(ctx, f"msg-{i}".encode()), range(16)))
        assert all(r.startswith("vault:v1:local-dev--tenant-alpha--kek:") for r in results)
        assert provider.calls.count("tenant-alpha") == 1


def test_14_concurrent_tenant_isolation_and_bounded_cache() -> None:
    cfg = OpenBaoConfig(
        base_url="https://127.0.0.1:8200",
        environment="local-dev",
        max_cached_tokens=1,
    )
    provider = _default_provider()
    alpha = AuthenticatedTenantContext("tenant-alpha", "local-dev")
    beta = AuthenticatedTenantContext("tenant-beta", "local-dev")
    with OpenBaoTransitClient(cfg, provider, transport=_make_mock_transport()) as client:
        def work(idx: int) -> tuple[str, bytes]:
            c = alpha if idx % 2 == 0 else beta
            pt = f"payload-{idx}".encode()
            ct = client.encrypt_bytes(c, pt)
            return ct, client.decrypt_bytes(c, ct)

        with ThreadPoolExecutor(max_workers=6) as pool:
            out = list(pool.map(work, range(12)))
        for idx, (ct, dec) in enumerate(out):
            expected_key = "tenant-alpha" if idx % 2 == 0 else "tenant-beta"
            assert expected_key in ct
            assert dec == f"payload-{idx}".encode()
        assert len(client._cache) <= 1


def test_15_no_sensitive_credential_logging(caplog: pytest.LogCaptureFixture) -> None:
    caplog.set_level(logging.DEBUG)
    cred = AppRoleCredential("role-alpha-secret", "secret-id-do-not-log", "ent-tenant-alpha")
    assert "role-alpha-secret" not in repr(cred)
    assert "secret-id-do-not-log" not in repr(cred)

    cfg = OpenBaoConfig(base_url="https://127.0.0.1:8200", environment="local-dev")
    with OpenBaoTransitClient(cfg, _default_provider(), transport=_make_mock_transport()) as client:
        ctx = AuthenticatedTenantContext("tenant-alpha", "local-dev")
        ct = client.encrypt_bytes(ctx, b"super-sensitive-plaintext")
        _ = client.decrypt_bytes(ctx, ct)

    log_blob = "\n".join(rec.getMessage() for rec in caplog.records)
    for forbidden in ("role-alpha", "secret-alpha-1", "tok-tenant-alpha", "super-sensitive-plaintext", "vault:v1:"):
        assert forbidden not in log_blob


def test_16_no_plaintext_fallback() -> None:
    cfg = OpenBaoConfig(base_url="https://127.0.0.1:8200", environment="local-dev")
    with OpenBaoTransitClient(cfg, _default_provider(), transport=_make_mock_transport(encrypt_status=503)) as client:
        with pytest.raises(OpenBaoError):
            client.encrypt_bytes(AuthenticatedTenantContext("tenant-alpha", "local-dev"), b"no-fallback")
