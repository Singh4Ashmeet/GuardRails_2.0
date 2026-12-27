"""Fail-closed signed Failure Policy Registry and durable distribution boundary."""
from __future__ import annotations

import asyncio
import base64
import binascii
import hashlib
import json
import logging
import re
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from threading import RLock
from types import MappingProxyType
from typing import Any, Callable, Mapping

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError, SQLAlchemyError

from backend.db.audit_events import append_platform_audit_event
from backend.db.models import FailurePolicyBundle, FailurePolicyState


logger = logging.getLogger(__name__)


class FailurePolicyError(ValueError):
    """Raised internally for a malformed or untrusted policy bundle."""


_SUPPORTED_SCHEMA = "1.0"
_SUPPORTED_SIGNATURE_ALGORITHM = "Ed25519"
_KEY_ID_RE = re.compile(r"^[A-Za-z0-9_.:-]{1,128}$")
_BASE64URL_RE = re.compile(r"^[A-Za-z0-9_-]+={0,2}$")
_SUPPORTED_BUNDLE_FIELDS = frozenset(
    {
        "bundle_id",
        "tenant_id",
        "application_id",
        "issued_at",
        "schema_version",
        "failure_policy_version",
        "expires_at",
        "rules",
        "key_id",
        "signature_alg",
        "canonical_sha256",
        "signature_b64",
    }
)
_SUPPORTED_MODES = frozenset(
    {
        "FAIL_CLOSED",
        "FAIL_CLOSED_ON_FULL",
        "CIRCUIT_BREAK_FALLBACK",
        "BUFFER_AND_RETRY",
        "REQUIRE_REVIEW",
    }
)


@dataclass(frozen=True, slots=True)
class TrustedPolicyKey:
    """Public trust metadata for one Ed25519 policy signing key.

    The existing ``key_id=base64url`` environment format remains supported.
    Callers that need a bounded trust window may provide this typed value from
    a secret/configuration adapter; private key material is never accepted.
    """

    public_key: bytes | str
    not_before: datetime | None = None
    expires_at: datetime | None = None
    algorithm: str = _SUPPORTED_SIGNATURE_ALGORITHM


def _freeze(value: Any) -> Any:
    if isinstance(value, Mapping):
        return MappingProxyType({str(key): _freeze(item) for key, item in value.items()})
    if isinstance(value, list):
        return tuple(_freeze(item) for item in value)
    return value


BASELINE_RULES = _freeze(
    {
        "redis_session_store": {"mode": "FAIL_CLOSED", "http_status": 503},
        "redis_rate_limiter": {"mode": "FAIL_CLOSED", "http_status": 503},
        "policy_signature_invalid": {"mode": "FAIL_CLOSED", "keep_last_known_good": True},
        "llm_classifier": {
            "mode": "CIRCUIT_BREAK_FALLBACK",
            "fallback": "deterministic_rules_and_signals",
        },
        "siem_forwarder": {
            "mode": "BUFFER_AND_RETRY",
            "max_buffer": 10000,
            "drop_policy": "drop_oldest_noncritical",
        },
        "critical_evidence_wal": {"mode": "FAIL_CLOSED_ON_FULL"},
    }
)


def _canonical_payload(bundle: Mapping[str, Any]) -> bytes:
    """Canonical bytes covered by the Ed25519 signature.

    Phase 2 currently signs the restricted JSON profile used by the TRD.  The
    payload excludes only ``signature_b64``; key identity and algorithm remain
    covered so a signature cannot be transplanted between trust records.
    """
    fields = {
        key: bundle[key]
        for key in (
            "bundle_id",
            "tenant_id",
            "application_id",
            "issued_at",
            "schema_version",
            "failure_policy_version",
            "expires_at",
            "rules",
            "key_id",
            "signature_alg",
        )
        if key in bundle
    }
    return json.dumps(
        fields,
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")


def canonical_failure_policy_payload(bundle: Mapping[str, Any]) -> bytes:
    """Return the exact signed bytes for test/tooling-side signing."""
    return _canonical_payload(bundle)


def _serialize_bundle(bundle: Mapping[str, Any]) -> bytes:
    """Serialize the received signed artifact deterministically for storage."""
    if not isinstance(bundle, Mapping):
        raise FailurePolicyError("malformed_bundle")
    try:
        return json.dumps(
            dict(bundle),
            ensure_ascii=False,
            sort_keys=True,
            separators=(",", ":"),
            allow_nan=False,
        ).encode("utf-8")
    except (TypeError, ValueError, UnicodeError) as exc:
        raise FailurePolicyError("malformed_bundle") from exc


def _parse_bundle_bytes(raw: bytes) -> dict[str, Any]:
    """Parse a stored/received artifact without permitting duplicate JSON keys."""
    if not isinstance(raw, bytes) or not raw or len(raw) > 1024 * 1024:
        raise FailurePolicyError("corrupt_bundle")

    def _pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        result: dict[str, Any] = {}
        for key, value in pairs:
            if key in result:
                raise FailurePolicyError("duplicate_bundle_key")
            result[key] = value
        return result

    try:
        parsed = json.loads(
            raw.decode("utf-8"),
            object_pairs_hook=_pairs,
            parse_constant=lambda value: (_ for _ in ()).throw(ValueError(value)),
        )
    except FailurePolicyError:
        raise
    except (UnicodeError, ValueError, json.JSONDecodeError) as exc:
        raise FailurePolicyError("corrupt_bundle") from exc
    if not isinstance(parsed, dict):
        raise FailurePolicyError("malformed_bundle")
    return parsed


def _bundle_id(bundle: Mapping[str, Any], raw: bytes) -> str:
    value = bundle.get("bundle_id")
    if value is None:
        return f"derived_{hashlib.sha256(raw).hexdigest()[:32]}"
    if not isinstance(value, str) or not re.fullmatch(r"[A-Za-z0-9_.:-]{1,128}", value):
        raise FailurePolicyError("invalid_bundle_id")
    return value


def _parse_expiry(raw: Any, now: datetime) -> datetime:
    if not isinstance(raw, str):
        raise FailurePolicyError("invalid_expiry")
    try:
        expiry = datetime.fromisoformat(raw.replace("Z", "+00:00"))
    except ValueError as exc:
        raise FailurePolicyError("invalid_expiry") from exc
    if expiry.tzinfo is None:
        raise FailurePolicyError("invalid_expiry")
    expiry = expiry.astimezone(timezone.utc)
    if expiry <= now:
        raise FailurePolicyError("expired")
    return expiry


def _parse_issued_at(raw: Any, now: datetime, expiry: datetime) -> datetime:
    if not isinstance(raw, str):
        raise FailurePolicyError("invalid_issued_at")
    try:
        issued = datetime.fromisoformat(raw.replace("Z", "+00:00"))
    except ValueError as exc:
        raise FailurePolicyError("invalid_issued_at") from exc
    if issued.tzinfo is None:
        raise FailurePolicyError("invalid_issued_at")
    issued = issued.astimezone(timezone.utc)
    if issued >= expiry or issued > now + timedelta(minutes=5):
        raise FailurePolicyError("invalid_issued_at")
    return issued


def _decode_base64url(value: str, *, expected_len: int, error_code: str) -> bytes:
    if not isinstance(value, str) or not value or not _BASE64URL_RE.fullmatch(value):
        raise FailurePolicyError(error_code)
    try:
        decoded = base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))
    except (ValueError, binascii.Error) as exc:
        raise FailurePolicyError(error_code) from exc
    if len(decoded) != expected_len:
        raise FailurePolicyError(error_code)
    return decoded


def _decode_public_key(value: bytes | str) -> bytes:
    if isinstance(value, bytes):
        decoded = value
        if len(decoded) != 32:
            raise FailurePolicyError("invalid_trust_key")
        return decoded
    if isinstance(value, str):
        return _decode_base64url(value, expected_len=32, error_code="invalid_trust_key")
    raise FailurePolicyError("invalid_trust_key")


@dataclass(frozen=True, slots=True)
class FailurePolicySnapshot:
    """Validated immutable policy state exposed to callers."""

    version: int
    expires_at: datetime
    rules: Mapping[str, Mapping[str, Any]]
    key_id: str


@dataclass(frozen=True, slots=True)
class ActivationResult:
    """Outcome of a bundle activation attempt without exposing bundle contents."""

    activated: bool
    used_fallback: bool
    active_version: int
    reason: str | None = None
    durable: bool = False


@dataclass(frozen=True, slots=True)
class RecoveryResult:
    """Durable startup recovery outcome."""

    recovered: bool
    used_fallback: bool
    active_version: int
    reason: str | None = None


@dataclass(frozen=True, slots=True)
class StoredPolicyBundle:
    """Safe metadata returned by the repository; signed bytes remain explicit."""

    bundle_id: str
    bundle_bytes: bytes
    digest: str
    version: int | None
    key_id: str | None
    status: str
    reason: str | None


class FailurePolicyRegistry:
    """Atomically activate only newer, valid, trusted policy bundles."""

    def __init__(
        self,
        trusted_keys: Mapping[str, bytes | str | TrustedPolicyKey],
        *,
        revoked_keys: set[str] | frozenset[str] = frozenset(),
        on_fallback: Callable[[str], None] | None = None,
    ) -> None:
        self._trusted_keys: dict[str, bytes] = {}
        self._trusted_key_metadata: dict[str, TrustedPolicyKey] = {}
        for key, value in trusted_keys.items():
            if not isinstance(key, str) or not _KEY_ID_RE.fullmatch(key):
                raise FailurePolicyError("invalid_key_id")
            metadata = value if isinstance(value, TrustedPolicyKey) else TrustedPolicyKey(value)
            if metadata.algorithm != _SUPPORTED_SIGNATURE_ALGORITHM:
                raise FailurePolicyError("unsupported_signature_algorithm")
            for boundary in (metadata.not_before, metadata.expires_at):
                if boundary is not None and boundary.tzinfo is None:
                    raise FailurePolicyError("invalid_trust_key_window")
            if metadata.not_before and metadata.expires_at and metadata.not_before >= metadata.expires_at:
                raise FailurePolicyError("invalid_trust_key_window")
            self._trusted_keys[key] = _decode_public_key(metadata.public_key)
            self._trusted_key_metadata[key] = metadata
        self._revoked_keys = frozenset(revoked_keys)
        self._on_fallback = on_fallback
        self._lock = RLock()
        self._active: FailurePolicySnapshot | None = None

    @property
    def baseline_rules(self) -> Mapping[str, Mapping[str, Any]]:
        return BASELINE_RULES

    def _fallback_snapshot(self, now: datetime) -> FailurePolicySnapshot:
        active = self._active
        if active is not None and active.expires_at > now and self._key_is_valid(active.key_id, now):
            return active
        return FailurePolicySnapshot(
            version=0,
            expires_at=datetime.max.replace(tzinfo=timezone.utc),
            rules=BASELINE_RULES,
            key_id="compiled-in-baseline",
        )

    def _key_is_valid(self, key_id: str, now: datetime) -> bool:
        """Revalidate the active bundle's trust state on every snapshot read."""
        if key_id in self._revoked_keys or key_id not in self._trusted_keys:
            return False
        metadata = self._trusted_key_metadata[key_id]
        if metadata.not_before and now < metadata.not_before.astimezone(timezone.utc):
            return False
        if metadata.expires_at and now >= metadata.expires_at.astimezone(timezone.utc):
            return False
        return True

    def revoke_key(self, key_id: str) -> None:
        """Atomically apply local revocation to future operational snapshots."""
        with self._lock:
            self._revoked_keys = frozenset((*self._revoked_keys, str(key_id)))

    def _emit_fallback(self, reason: str) -> None:
        if self._on_fallback is not None:
            self._on_fallback(reason)

    def _validate_bundle(
        self,
        bundle: Mapping[str, Any],
        now: datetime,
        *,
        expected_tenant_id: str | None = None,
        expected_application_id: str | None = None,
    ) -> FailurePolicySnapshot:
        if not isinstance(bundle, Mapping) or bundle.get("schema_version") != _SUPPORTED_SCHEMA:
            raise FailurePolicyError("unknown_schema")
        unknown_fields = set(bundle.keys()) - _SUPPORTED_BUNDLE_FIELDS
        if unknown_fields:
            raise FailurePolicyError("unsupported_bundle_field")
        if bundle.get("signature_alg") != _SUPPORTED_SIGNATURE_ALGORITHM:
            raise FailurePolicyError("unsupported_signature_algorithm")
        key_id = bundle.get("key_id")
        if not isinstance(key_id, str) or not _KEY_ID_RE.fullmatch(key_id):
            raise FailurePolicyError("missing_key_id")
        if key_id in self._revoked_keys or key_id not in self._trusted_keys:
            raise FailurePolicyError("untrusted_key")
        key_metadata = self._trusted_key_metadata[key_id]
        if key_metadata.not_before and now < key_metadata.not_before.astimezone(timezone.utc):
            raise FailurePolicyError("trust_key_not_yet_valid")
        if key_metadata.expires_at and now >= key_metadata.expires_at.astimezone(timezone.utc):
            raise FailurePolicyError("trust_key_expired")
        scope_values = (bundle.get("tenant_id"), bundle.get("application_id"))
        if any(value is not None for value in scope_values):
            if not all(isinstance(value, str) and 1 <= len(value) <= 128 for value in scope_values):
                raise FailurePolicyError("invalid_scope")
            if expected_tenant_id is not None and bundle["tenant_id"] != expected_tenant_id:
                raise FailurePolicyError("tenant_scope_mismatch")
            if expected_application_id is not None and bundle["application_id"] != expected_application_id:
                raise FailurePolicyError("application_scope_mismatch")
        # A scoped request can accept an explicitly platform-wide legacy policy,
        # but it can never accept a policy scoped to another principal.
        version = bundle.get("failure_policy_version")
        if isinstance(version, bool) or not isinstance(version, int) or version < 1:
            raise FailurePolicyError("invalid_version")
        expiry = _parse_expiry(bundle.get("expires_at"), now)
        if "issued_at" in bundle and bundle["issued_at"] is not None:
            _parse_issued_at(bundle["issued_at"], now, expiry)
        rules = bundle.get("rules")
        if not isinstance(rules, Mapping) or not rules:
            raise FailurePolicyError("invalid_rules")
        normalized: dict[str, Mapping[str, Any]] = {}
        for dependency, rule in rules.items():
            if not isinstance(dependency, str) or not dependency or not isinstance(rule, Mapping):
                raise FailurePolicyError("invalid_rules")
            mode = rule.get("mode")
            if mode not in _SUPPORTED_MODES:
                raise FailurePolicyError("unsupported_mode")
            normalized[dependency] = _freeze(dict(rule))

        signature_b64 = bundle.get("signature_b64")
        if not isinstance(signature_b64, str):
            raise FailurePolicyError("missing_signature")
        try:
            signature = _decode_base64url(
                signature_b64,
                expected_len=64,
                error_code="invalid_signature",
            )
            Ed25519PublicKey.from_public_bytes(self._trusted_keys[key_id]).verify(
                signature,
                _canonical_payload(bundle),
            )
        except (ValueError, binascii.Error, InvalidSignature, FailurePolicyError) as exc:
            raise FailurePolicyError("invalid_signature") from exc

        declared_digest = bundle.get("canonical_sha256")
        if declared_digest is not None:
            if not isinstance(declared_digest, str) or not re.fullmatch(r"[0-9a-f]{64}", declared_digest):
                raise FailurePolicyError("invalid_canonical_digest")
            if not hashlib.sha256(_canonical_payload(bundle)).hexdigest() == declared_digest:
                raise FailurePolicyError("canonical_digest_mismatch")

        return FailurePolicySnapshot(
            version=version,
            expires_at=expiry,
            rules=MappingProxyType(normalized),
            key_id=key_id,
        )

    def _install_snapshot(self, snapshot: FailurePolicySnapshot) -> None:
        """Install a snapshot only after a caller has completed durable checks."""
        with self._lock:
            self._active = snapshot

    def activate(self, bundle: Mapping[str, Any], *, now: datetime | None = None) -> ActivationResult:
        current_time = (now or datetime.now(timezone.utc)).astimezone(timezone.utc)
        with self._lock:
            try:
                candidate = self._validate_bundle(bundle, current_time)
                current_version = self._active.version if self._active is not None else 0
                if candidate.version <= current_version:
                    raise FailurePolicyError("rollback")
                self._active = candidate
                return ActivationResult(True, False, candidate.version)
            except FailurePolicyError as exc:
                fallback = self._fallback_snapshot(current_time)
                self._active = fallback if fallback.version != 0 else None
                self._emit_fallback(str(exc))
                return ActivationResult(False, True, fallback.version, str(exc))

    def snapshot(self, *, now: datetime | None = None) -> FailurePolicySnapshot:
        current_time = (now or datetime.now(timezone.utc)).astimezone(timezone.utc)
        with self._lock:
            return self._fallback_snapshot(current_time)

    def rule(self, dependency: str, *, now: datetime | None = None) -> Mapping[str, Any]:
        snapshot = self.snapshot(now=now)
        rule = snapshot.rules.get(dependency)
        if rule is not None:
            return rule
        return MappingProxyType({"mode": "FAIL_CLOSED"})


class DurableFailurePolicyRegistry:
    """PostgreSQL-backed signed bundle distribution and LKG recovery.

    The state row is locked with ``SELECT ... FOR UPDATE``.  Consequently the
    monotonic version check and active/LKG pointer update serialize across
    processes, unlike the process-local Increment 1 lock.
    """

    STATE_KEY = "failure_policy"

    def __init__(
        self,
        session_factory,
        trusted_keys: Mapping[str, bytes | str],
        *,
        revoked_keys: set[str] | frozenset[str] = frozenset(),
        on_fallback: Callable[[str], None] | None = None,
        read_only: bool = False,
        audit_events: bool = True,
    ) -> None:
        self._session_factory = session_factory
        self._registry = FailurePolicyRegistry(
            trusted_keys,
            revoked_keys=revoked_keys,
            on_fallback=on_fallback,
        )
        self._on_fallback = on_fallback
        # Runtime workers must be able to recover with the read-only app role.
        # Control-plane receivers retain the locking and audit-write behavior.
        self._read_only = read_only
        self._audit_events = audit_events
        self._write_lock = asyncio.Lock()

    @property
    def baseline_rules(self):
        return self._registry.baseline_rules

    def snapshot(self, *, now: datetime | None = None) -> FailurePolicySnapshot:
        return self._registry.snapshot(now=now)

    def rule(self, dependency: str, *, now: datetime | None = None):
        return self._registry.rule(dependency, now=now)

    async def _audit(self, session, event_type: str, **details: Any) -> None:
        if not self._audit_events:
            return
        await append_platform_audit_event(session, event_type=event_type, details=details)

    async def _ensure_state(self, session) -> FailurePolicyState:
        state = (
            await session.execute(
                select(FailurePolicyState)
                .where(FailurePolicyState.state_key == self.STATE_KEY)
                .with_for_update()
            )
        ).scalar_one_or_none()
        if state is not None:
            return state
        state = FailurePolicyState(
            state_key=self.STATE_KEY,
            active_version=0,
            lkg_version=0,
            highest_accepted_version=0,
            updated_at=datetime.now(timezone.utc),
        )
        try:
            async with session.begin_nested():
                session.add(state)
                await session.flush()
        except IntegrityError:
            state = (
                await session.execute(
                    select(FailurePolicyState)
                    .where(FailurePolicyState.state_key == self.STATE_KEY)
                    .with_for_update()
                )
            ).scalar_one()
        return state

    async def _record_rejection(
        self,
        raw: bytes,
        *,
        bundle: Mapping[str, Any] | None,
        reason: str,
        source: str,
    ) -> None:
        """Persist only safe rejection metadata; failure to record is not acceptance."""
        try:
            async with self._session_factory() as session:
                async with session.begin():
                    try:
                        bundle_id = _bundle_id(bundle or {}, raw)
                    except FailurePolicyError:
                        bundle_id = f"rejected_{hashlib.sha256(raw).hexdigest()[:32]}"
                    existing = await session.get(FailurePolicyBundle, bundle_id)
                    if existing is None:
                        session.add(
                            FailurePolicyBundle(
                                bundle_id=bundle_id,
                                bundle_bytes=raw,
                                bundle_digest=hashlib.sha256(raw).hexdigest(),
                                failure_policy_version=(bundle or {}).get("failure_policy_version")
                                if isinstance((bundle or {}).get("failure_policy_version"), int)
                                else None,
                                key_id=(bundle or {}).get("key_id")
                                if isinstance((bundle or {}).get("key_id"), str)
                                else None,
                                expires_at=(bundle or {}).get("expires_at")
                                if isinstance((bundle or {}).get("expires_at"), str)
                                else None,
                                verification_status="rejected",
                                verification_reason=reason,
                                received_at=datetime.now(timezone.utc),
                            )
                        )
                    await self._audit(
                        session,
                        "failure_policy_rejected",
                        bundle_id=bundle_id,
                        reason=reason,
                        source=source,
                    )
        except SQLAlchemyError:
            logger.warning("failure_policy_rejection_record_failed", exc_info=False)

    @staticmethod
    def _metadata_matches(record: FailurePolicyBundle, bundle: Mapping[str, Any], raw: bytes) -> bool:
        try:
            raw_exp = bundle.get("expires_at")
            if not isinstance(raw_exp, str):
                return False
            parsed_exp = datetime.fromisoformat(raw_exp.replace("Z", "+00:00"))
            if parsed_exp.tzinfo is None:
                return False
            return (
                record.bundle_digest == hashlib.sha256(raw).hexdigest()
                and record.bundle_id == _bundle_id(bundle, raw)
                and record.failure_policy_version == bundle.get("failure_policy_version")
                and record.key_id == bundle.get("key_id")
                and record.expires_at == parsed_exp.astimezone(timezone.utc).isoformat()
            )
        except (FailurePolicyError, ValueError):
            return False

    async def receive(
        self,
        payload: bytes | Mapping[str, Any],
        *,
        source: str = "distribution",
        now: datetime | None = None,
        expected_tenant_id: str | None = None,
        expected_application_id: str | None = None,
        _storage_retry: bool = False,
    ) -> ActivationResult:
        """Receive a signed artifact; network/database success never implies acceptance."""
        raw = payload if isinstance(payload, bytes) else _serialize_bundle(payload)
        try:
            bundle = _parse_bundle_bytes(raw) if isinstance(payload, bytes) else dict(payload)
            if not isinstance(payload, bytes):
                raw = _serialize_bundle(bundle)
            current_time = (now or datetime.now(timezone.utc)).astimezone(timezone.utc)
            candidate = self._registry._validate_bundle(
                bundle,
                current_time,
                expected_tenant_id=expected_tenant_id,
                expected_application_id=expected_application_id,
            )
            bundle_id = _bundle_id(bundle, raw)
        except FailurePolicyError as exc:
            await self._record_rejection(
                raw,
                bundle=locals().get("bundle"),
                reason=str(exc),
                source=source,
            )
            fallback = self.snapshot(now=now)
            return ActivationResult(False, True, fallback.version, str(exc), False)

        try:
            async with self._write_lock, self._session_factory() as session:
                async with session.begin():
                    state = await self._ensure_state(session)
                    existing = await session.get(FailurePolicyBundle, bundle_id, with_for_update=True)
                    if existing is not None:
                        if existing.bundle_digest != hashlib.sha256(raw).hexdigest():
                            await self._audit(
                                session,
                                "failure_policy_rejected",
                                bundle_id=bundle_id,
                                reason="bundle_digest_conflict",
                                source=source,
                            )
                            return ActivationResult(False, True, state.active_version, "bundle_digest_conflict", False)
                        if existing.verification_status in {"verified", "activated", "superseded"} and candidate.version <= state.highest_accepted_version:
                            if existing.bundle_id == state.active_bundle_id:
                                # Idempotent delivery must also hydrate a fresh
                                # worker's in-memory enforcement state.
                                self._registry._install_snapshot(candidate)
                            return ActivationResult(True, False, state.active_version, "duplicate", True)
                    if candidate.version <= state.highest_accepted_version:
                        await self._audit(
                            session,
                            "failure_policy_rejected",
                            bundle_id=bundle_id,
                            version=candidate.version,
                            reason="rollback",
                            source=source,
                        )
                        return ActivationResult(False, True, state.active_version, "rollback", False)

                    if existing is None:
                        existing = FailurePolicyBundle(
                            bundle_id=bundle_id,
                            bundle_bytes=raw,
                            bundle_digest=hashlib.sha256(raw).hexdigest(),
                            failure_policy_version=candidate.version,
                            key_id=candidate.key_id,
                            expires_at=candidate.expires_at.isoformat(),
                            verification_status="verified",
                            verification_reason=None,
                            received_at=datetime.now(timezone.utc),
                            verified_at=datetime.now(timezone.utc),
                        )
                        session.add(existing)
                    elif existing.verification_status in {"verified", "activated", "superseded"}:
                        await self._audit(
                            session,
                            "failure_policy_rejected",
                            bundle_id=bundle_id,
                            reason="immutable_bundle_conflict",
                            source=source,
                        )
                        return ActivationResult(False, True, state.active_version, "immutable_bundle_conflict", False)
                    else:
                        existing.bundle_bytes = raw
                        existing.bundle_digest = hashlib.sha256(raw).hexdigest()
                        existing.failure_policy_version = candidate.version
                        existing.key_id = candidate.key_id
                        existing.expires_at = candidate.expires_at.isoformat()
                        existing.verification_status = "verified"
                        existing.verification_reason = None
                        existing.verified_at = datetime.now(timezone.utc)
                    await session.flush()
                    previous_active_id = state.active_bundle_id
                    previous_active_version = state.active_version
                    if previous_active_id and previous_active_id != bundle_id:
                        previous = await session.get(
                            FailurePolicyBundle,
                            previous_active_id,
                            with_for_update=True,
                        )
                        if previous is not None and previous.verification_status == "activated":
                            previous.verification_status = "superseded"
                        state.lkg_bundle_id = previous_active_id
                        state.lkg_version = previous_active_version
                    elif previous_active_id is None:
                        state.lkg_bundle_id = bundle_id
                        state.lkg_version = candidate.version
                    existing.verification_status = "activated"
                    existing.activated_at = datetime.now(timezone.utc)
                    state.active_bundle_id = bundle_id
                    state.active_version = candidate.version
                    state.highest_accepted_version = max(state.highest_accepted_version, candidate.version)
                    state.updated_at = datetime.now(timezone.utc)
                    await self._audit(
                        session,
                        "failure_policy_activated",
                        bundle_id=bundle_id,
                        version=candidate.version,
                        key_id=candidate.key_id,
                        digest=hashlib.sha256(raw).hexdigest(),
                        source=source,
                    )
            self._registry._install_snapshot(candidate)
            return ActivationResult(True, False, candidate.version, None, True)
        except SQLAlchemyError:
            if not _storage_retry:
                # Concurrent writers can transiently collide on the audit
                # chain or another serializable constraint.  The transaction
                # context has rolled back at this point; retry once so the
                # caller re-evaluates the monotonic version under the row
                # lock.  Persistent failures remain fail-closed below.
                await asyncio.sleep(0)
                return await self.receive(
                    payload,
                    source=source,
                    now=now,
                    _storage_retry=True,
                )
            logger.warning("failure_policy_activation_storage_failure", exc_info=False)
            fallback = self.snapshot(now=now)
            self._registry._emit_fallback("storage_unavailable")
            return ActivationResult(False, True, fallback.version, "storage_unavailable", False)

    async def activate(self, bundle: Mapping[str, Any], **kwargs: Any) -> ActivationResult:
        """Compatibility alias for callers that use the Increment 1 verb."""
        return await self.receive(bundle, **kwargs)

    async def get_bundle(self, bundle_id: str) -> StoredPolicyBundle | None:
        async with self._session_factory() as session:
            record = await session.get(FailurePolicyBundle, bundle_id)
            if record is None:
                return None
            return StoredPolicyBundle(
                bundle_id=record.bundle_id,
                bundle_bytes=bytes(record.bundle_bytes),
                digest=record.bundle_digest,
                version=record.failure_policy_version,
                key_id=record.key_id,
                status=record.verification_status,
                reason=record.verification_reason,
            )

    async def recover(self, *, now: datetime | None = None) -> RecoveryResult:
        """Recover active then LKG, re-verifying the original signed artifact."""
        current_time = (now or datetime.now(timezone.utc)).astimezone(timezone.utc)
        try:
            async with self._session_factory() as session:
                async with session.begin():
                    if self._read_only:
                        state = (
                            await session.execute(
                                select(FailurePolicyState).where(
                                    FailurePolicyState.state_key == self.STATE_KEY
                                )
                            )
                        ).scalar_one_or_none()
                        if state is None:
                            self._registry._active = None
                            self._registry._emit_fallback("baseline")
                            return RecoveryResult(False, True, 0, "baseline")
                    else:
                        state = await self._ensure_state(session)
                    candidates: list[FailurePolicyBundle] = []
                    for bundle_id in (state.active_bundle_id, state.lkg_bundle_id):
                        if bundle_id and all(row.bundle_id != bundle_id for row in candidates):
                            record = await session.get(
                                FailurePolicyBundle,
                                bundle_id,
                                with_for_update=not self._read_only,
                            )
                            if record is not None:
                                candidates.append(record)
                    for record in candidates:
                        try:
                            if record.verification_status not in {"verified", "activated", "superseded"}:
                                raise FailurePolicyError("persisted_status_invalid")
                            raw = bytes(record.bundle_bytes)
                            bundle = _parse_bundle_bytes(raw)
                            candidate = self._registry._validate_bundle(bundle, current_time)
                            if not self._metadata_matches(record, bundle, raw):
                                raise FailurePolicyError("persisted_metadata_mismatch")
                            if candidate.version > state.highest_accepted_version:
                                raise FailurePolicyError("persisted_version_ahead_of_state")
                            expected_version = (
                                state.active_version
                                if record.bundle_id == state.active_bundle_id
                                else state.lkg_version
                            )
                            if candidate.version != expected_version:
                                raise FailurePolicyError("persisted_state_mismatch")
                        except FailurePolicyError as exc:
                            if not self._read_only:
                                record.verification_status = "rejected"
                                record.verification_reason = str(exc)
                            continue
                        if record.bundle_id == state.active_bundle_id:
                            self._registry._install_snapshot(candidate)
                            await self._audit(
                                session,
                                "failure_policy_recovery_succeeded",
                                bundle_id=record.bundle_id,
                                version=candidate.version,
                                source="startup",
                            )
                            return RecoveryResult(True, False, candidate.version)
                        if not self._read_only:
                            state.active_bundle_id = record.bundle_id
                            state.active_version = candidate.version
                            state.updated_at = datetime.now(timezone.utc)
                        await self._audit(
                            session,
                            "failure_policy_recovery_fallback",
                            bundle_id=record.bundle_id,
                            version=candidate.version,
                            reason="active_invalid_or_missing",
                            source="startup",
                        )
                        self._registry._install_snapshot(candidate)
                        return RecoveryResult(True, True, candidate.version, "lkg_recovered")

                    if not self._read_only:
                        state.active_bundle_id = None
                        state.active_version = 0
                        state.updated_at = datetime.now(timezone.utc)
                    await self._audit(
                        session,
                        "failure_policy_recovery_fallback",
                        reason="baseline",
                        source="startup",
                    )
                    self._registry._active = None
                    self._registry._emit_fallback("baseline")
                    return RecoveryResult(False, True, 0, "baseline")
        except SQLAlchemyError:
            logger.warning("failure_policy_recovery_storage_failure", exc_info=False)
            self._registry._emit_fallback("storage_unavailable")
            return RecoveryResult(False, True, self.snapshot(now=current_time).version, "storage_unavailable")

    async def state(self) -> dict[str, Any]:
        async with self._session_factory() as session:
            row = await session.get(FailurePolicyState, self.STATE_KEY)
            if row is None:
                return {}
            return {
                "active_bundle_id": row.active_bundle_id,
                "lkg_bundle_id": row.lkg_bundle_id,
                "active_version": row.active_version,
                "lkg_version": row.lkg_version,
                "highest_accepted_version": row.highest_accepted_version,
            }


class PolicyBundleDistributor:
    """Minimal push/pull boundary; transport remains outside this repository."""

    def __init__(self, registry: DurableFailurePolicyRegistry) -> None:
        self._registry = registry

    async def deliver(self, signed_bundle: bytes, *, source: str = "distribution") -> ActivationResult:
        return await self._registry.receive(signed_bundle, source=source)


__all__ = [
    "ActivationResult",
    "BASELINE_RULES",
    "FailurePolicyError",
    "FailurePolicyRegistry",
    "FailurePolicySnapshot",
    "DurableFailurePolicyRegistry",
    "PolicyBundleDistributor",
    "RecoveryResult",
    "StoredPolicyBundle",
    "TrustedPolicyKey",
    "canonical_failure_policy_payload",
]
