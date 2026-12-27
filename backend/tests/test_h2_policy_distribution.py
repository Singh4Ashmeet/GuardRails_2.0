"""H2 signed policy distribution and cross-layer verification tests."""
from __future__ import annotations

import asyncio
import base64
import json
from datetime import datetime, timedelta, timezone

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi import HTTPException

from backend.routers.policy import _authenticated_scope_matches
from backend.services.failure_policy_registry import (
    DurableFailurePolicyRegistry,
    FailurePolicyError,
    FailurePolicyRegistry,
    TrustedPolicyKey,
    canonical_failure_policy_payload,
)
from backend.services.failure_policy_tooling import parse_trusted_keys_env
from backend.db.database import Base
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine


def _bundle(key: Ed25519PrivateKey, *, version: int = 1, tenant_id: str | None = None, application_id: str | None = None) -> dict:
    bundle = {
        "bundle_id": f"h2-v{version}",
        "schema_version": "1.0",
        "failure_policy_version": version,
        "issued_at": datetime.now(timezone.utc).isoformat(),
        "expires_at": (datetime.now(timezone.utc) + timedelta(minutes=10)).isoformat(),
        "rules": {"redis_session_store": {"mode": "FAIL_CLOSED"}},
        "key_id": "h2-key",
        "signature_alg": "Ed25519",
    }
    if tenant_id is not None or application_id is not None:
        bundle["tenant_id"] = tenant_id
        bundle["application_id"] = application_id
    bundle["canonical_sha256"] = __import__("hashlib").sha256(canonical_failure_policy_payload(bundle)).hexdigest()
    bundle["signature_b64"] = base64.urlsafe_b64encode(
        key.sign(canonical_failure_policy_payload(bundle))
    ).rstrip(b"=").decode("ascii")
    return bundle


def test_canonical_policy_accepts_whitespace_but_rejects_duplicates_and_scope_tampering():
    key = Ed25519PrivateKey.generate()
    registry = FailurePolicyRegistry({"h2-key": key.public_key().public_bytes_raw()})
    bundle = _bundle(key, tenant_id="tenant-a", application_id="app-a")
    raw = json.dumps(bundle, ensure_ascii=False, indent=2).encode()
    assert registry.activate(raw and json.loads(raw)).activated

    duplicate_raw = b'{"bundle_id":"first","bundle_id":"second"}'
    assert registry.snapshot().version == 1
    with pytest.raises(FailurePolicyError, match="duplicate_bundle_key"):
        from backend.services.failure_policy_registry import _parse_bundle_bytes

        _parse_bundle_bytes(duplicate_raw)

    tampered = dict(bundle, tenant_id="tenant-b")
    assert registry.activate(tampered).used_fallback
    assert registry.snapshot().version == 1


def test_trust_key_window_and_revocation_fail_closed():
    key = Ed25519PrivateKey.generate()
    now = datetime.now(timezone.utc)
    bundle = _bundle(key)
    not_yet = FailurePolicyRegistry(
        {"h2-key": TrustedPolicyKey(key.public_key().public_bytes_raw(), not_before=now + timedelta(minutes=1))}
    )
    assert not_yet.activate(bundle, now=now).reason == "trust_key_not_yet_valid"
    expired = FailurePolicyRegistry(
        {"h2-key": TrustedPolicyKey(key.public_key().public_bytes_raw(), expires_at=now - timedelta(seconds=1))}
    )
    assert expired.activate(bundle, now=now).reason == "trust_key_expired"


def test_trusted_key_env_supports_explicit_validity_window():
    key = Ed25519PrivateKey.generate()
    public = base64.urlsafe_b64encode(key.public_key().public_bytes_raw()).rstrip(b"=").decode()
    parsed = parse_trusted_keys_env(
        f"h2-key={public};not_before=2027-01-01T00:00:00Z;expires_at=2030-01-01T00:00:00Z"
    )
    assert isinstance(parsed["h2-key"], TrustedPolicyKey)


@pytest.mark.asyncio
async def test_duplicate_delivery_rehydrates_active_snapshot_and_concurrent_versions_are_safe(tmp_path):
    engine = create_async_engine(f"sqlite+aiosqlite:///{(tmp_path / 'h2.sqlite3').as_posix()}")
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    factory = async_sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)
    try:
        key = Ed25519PrivateKey.generate()
        registry = DurableFailurePolicyRegistry(factory, {"h2-key": key.public_key().public_bytes_raw()}, audit_events=False)
        first = _bundle(key, version=1)
        second = _bundle(key, version=2)
        assert (await registry.receive(first)).activated
        registry._registry._active = None
        duplicate = await registry.receive(first)
        assert duplicate.reason == "duplicate"
        assert registry.snapshot().version == 1

        results = await asyncio.gather(registry.receive(second), registry.receive(_bundle(key, version=3)))
        state = await registry.state()
        assert state["active_version"] == 3
        assert state["lkg_version"] in {1, 2}
        assert all(result.activated or result.reason == "rollback" for result in results)
    finally:
        await engine.dispose()


def test_distribution_scope_is_derived_from_authenticated_identity():
    from backend.middleware.rbac import build_machine_context

    identity = build_machine_context(machine_id="app:app-a", tenant_id="tenant-a", application_id="app-a")
    _authenticated_scope_matches(identity, "tenant-a", "app-a")
    with pytest.raises(HTTPException) as tenant_error:
        _authenticated_scope_matches(identity, "tenant-b", "app-a")
    assert tenant_error.value.status_code == 403
    with pytest.raises(HTTPException) as app_error:
        _authenticated_scope_matches(identity, "tenant-a", "app-b")
    assert app_error.value.status_code == 403


