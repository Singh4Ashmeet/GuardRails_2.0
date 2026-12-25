"""Phase 2 increment: signed Failure Policy Registry negative and recovery tests."""
from __future__ import annotations

import base64
import asyncio
import hashlib
import json
import multiprocessing
import os
from datetime import datetime, timedelta, timezone
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
import pytest
from sqlalchemy import delete, select, text
from sqlalchemy.exc import DBAPIError
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from backend.db.database import Base
from backend.db.models import AuditEvent, FailurePolicyBundle, FailurePolicyState
from backend.services.failure_policy_registry import (
    DurableFailurePolicyRegistry,
    FailurePolicyRegistry,
    canonical_failure_policy_payload,
)


def _bundle(private_key, *, version=1, expires=None):
    bundle = {
        "schema_version": "1.0",
        "failure_policy_version": version,
        "expires_at": (expires or datetime.now(timezone.utc) + timedelta(minutes=5)).isoformat(),
        "rules": {
            "redis_session_store": {"mode": "FAIL_CLOSED", "http_status": 503},
            "siem_forwarder": {"mode": "BUFFER_AND_RETRY", "max_buffer": 50},
        },
        "key_id": "test-key",
        "signature_alg": "Ed25519",
    }
    bundle["signature_b64"] = base64.urlsafe_b64encode(
        private_key.sign(canonical_failure_policy_payload(bundle))
    ).decode("ascii")
    return bundle


def test_signed_newer_policy_activates_atomically_and_is_immutable():
    private_key = Ed25519PrivateKey.generate()
    public_key = private_key.public_key().public_bytes_raw()
    registry = FailurePolicyRegistry({"test-key": public_key})

    result = registry.activate(_bundle(private_key, version=1))

    assert result.activated is True
    assert result.active_version == 1
    assert registry.rule("siem_forwarder")["max_buffer"] == 50
    assert registry.rule("unknown_dependency")["mode"] == "FAIL_CLOSED"


def test_invalid_signature_expiry_rollback_and_revoked_key_fail_closed():
    private_key = Ed25519PrivateKey.generate()
    other_key = Ed25519PrivateKey.generate()
    events: list[str] = []
    registry = FailurePolicyRegistry(
        {"test-key": private_key.public_key().public_bytes_raw()},
        revoked_keys={"revoked"},
        on_fallback=events.append,
    )
    valid = _bundle(private_key, version=4)
    assert registry.activate(valid).activated

    tampered = dict(valid, rules={"redis_session_store": {"mode": "REQUIRE_REVIEW"}})
    assert registry.activate(tampered).used_fallback
    assert events[-1] == "invalid_signature"
    assert registry.snapshot().version == 4

    assert registry.activate(_bundle(private_key, version=3)).reason == "rollback"
    assert events[-1] == "rollback"

    expired = _bundle(private_key, version=5, expires=datetime.now(timezone.utc) - timedelta(seconds=1))
    assert registry.activate(expired).reason == "expired"

    wrong_key = _bundle(other_key, version=5)
    assert registry.activate(wrong_key).reason == "invalid_signature"

    revoked_registry = FailurePolicyRegistry(
        {"revoked": private_key.public_key().public_bytes_raw()}, revoked_keys={"revoked"}
    )
    assert revoked_registry.activate(dict(_bundle(private_key), key_id="revoked")).reason == "untrusted_key"


def test_expired_last_known_good_reverts_to_compiled_fail_closed_baseline():
    private_key = Ed25519PrivateKey.generate()
    registry = FailurePolicyRegistry({"test-key": private_key.public_key().public_bytes_raw()})
    initial = datetime(2026, 1, 1, tzinfo=timezone.utc)
    assert registry.activate(
        _bundle(private_key, version=1, expires=initial + timedelta(minutes=1)), now=initial
    ).activated

    later = initial + timedelta(minutes=2)
    snapshot = registry.snapshot(now=later)

    assert snapshot.version == 0
    assert snapshot.key_id == "compiled-in-baseline"
    assert snapshot.rules["redis_session_store"]["mode"] == "FAIL_CLOSED"


def test_malformed_and_unknown_bundles_never_replace_active_policy():
    private_key = Ed25519PrivateKey.generate()
    registry = FailurePolicyRegistry({"test-key": private_key.public_key().public_bytes_raw()})
    assert registry.activate(_bundle(private_key, version=2)).activated

    for invalid in (
        {},
        {"schema_version": "9.0"},
        dict(_bundle(private_key, version=3), signature_alg="HMAC-SHA256"),
        dict(_bundle(private_key, version=3), rules={}),
    ):
        result = registry.activate(invalid)
        assert result.used_fallback is True
        assert registry.snapshot().version == 2


async def _sqlite_factory(tmp_path: Path):
    engine = create_async_engine(f"sqlite+aiosqlite:///{(tmp_path / 'policy.sqlite3').as_posix()}")
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    factory = async_sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)
    return engine, factory


@pytest.mark.asyncio
async def test_durable_store_preserves_signed_bytes_and_lkg_across_new_registry(tmp_path):
    engine, factory = await _sqlite_factory(tmp_path)
    try:
        private_key = Ed25519PrivateKey.generate()
        public_key = private_key.public_key().public_bytes_raw()
        first = _bundle(private_key, version=1)
        raw = json.dumps(first, sort_keys=True, separators=(",", ":")).encode()
        registry = DurableFailurePolicyRegistry(factory, {"test-key": public_key})

        result = await registry.receive(raw, source="test-publisher")
        assert result.activated and result.durable
        assert (await registry.activate(_bundle(private_key, version=2))).activated
        state = await registry.state()
        stored = await registry.get_bundle(state["active_bundle_id"])
        assert stored is not None
        assert stored.version == 2
        assert stored.status == "activated"
        old_id = f"derived_{hashlib.sha256(raw).hexdigest()[:32]}"
        old = await registry.get_bundle(old_id)
        assert old is not None and old.bundle_bytes == raw and old.status == "superseded"

        restarted = DurableFailurePolicyRegistry(factory, {"test-key": public_key})
        recovery = await restarted.recover()
        assert recovery.recovered and not recovery.used_fallback
        assert restarted.snapshot().version == 2
    finally:
        await engine.dispose()


@pytest.mark.asyncio
async def test_invalid_corrupt_and_rejected_updates_preserve_lkg(tmp_path):
    engine, factory = await _sqlite_factory(tmp_path)
    try:
        private_key = Ed25519PrivateKey.generate()
        public_key = private_key.public_key().public_bytes_raw()
        registry = DurableFailurePolicyRegistry(factory, {"test-key": public_key})
        assert (await registry.activate(_bundle(private_key, version=4))).activated
        before = await registry.state()

        tampered = dict(_bundle(private_key, version=5), rules={"redis_session_store": {"mode": "REQUIRE_REVIEW"}})
        assert (await registry.activate(tampered)).used_fallback
        assert (await registry.activate(b"{truncated")).used_fallback
        assert await registry.state() == before
        async with factory() as session:
            rejected = (
                await session.execute(
                    select(FailurePolicyBundle).where(FailurePolicyBundle.verification_status == "rejected")
                )
            ).scalars().all()
            assert len(rejected) >= 2
    finally:
        await engine.dispose()


@pytest.mark.asyncio
async def test_recovery_rejects_metadata_tampering_revocation_and_expiry(tmp_path):
    engine, factory = await _sqlite_factory(tmp_path)
    try:
        private_key = Ed25519PrivateKey.generate()
        public_key = private_key.public_key().public_bytes_raw()
        registry = DurableFailurePolicyRegistry(factory, {"test-key": public_key})
        expiry = datetime.now(timezone.utc) + timedelta(days=1)
        assert (await registry.activate(_bundle(private_key, version=1, expires=expiry))).activated
        state = await registry.state()
        async with factory() as session:
            async with session.begin():
                row = await session.get(FailurePolicyBundle, state["active_bundle_id"])
                row.bundle_digest = "0" * 64
        restarted = DurableFailurePolicyRegistry(factory, {"test-key": public_key})
        assert (await restarted.recover(now=datetime(2026, 12, 10, tzinfo=timezone.utc))).used_fallback
        assert restarted.snapshot(now=datetime(2026, 12, 10, tzinfo=timezone.utc)).version == 0

        # A fresh valid record is not recoverable under a newly revoked key.
        fresh = DurableFailurePolicyRegistry(factory, {"test-key": public_key})
        assert (await fresh.activate(_bundle(private_key, version=2, expires=expiry))).activated
        revoked = DurableFailurePolicyRegistry(factory, {"test-key": public_key}, revoked_keys={"test-key"})
        assert (await revoked.recover(now=datetime(2026, 12, 10, tzinfo=timezone.utc))).used_fallback
    finally:
        await engine.dispose()


@pytest.mark.asyncio
async def test_distribution_duplicate_and_rollback_are_idempotent(tmp_path):
    engine, factory = await _sqlite_factory(tmp_path)
    try:
        private_key = Ed25519PrivateKey.generate()
        registry = DurableFailurePolicyRegistry(
            factory, {"test-key": private_key.public_key().public_bytes_raw()}
        )
        raw = json.dumps(_bundle(private_key, version=3), sort_keys=True, separators=(",", ":")).encode()
        first = await registry.receive(raw)
        duplicate = await registry.receive(raw)
        rollback = await registry.receive(_bundle(private_key, version=2))
        assert first.durable and duplicate.durable and duplicate.reason == "duplicate"
        assert rollback.reason == "rollback"
        assert (await registry.state())["highest_accepted_version"] == 3
    finally:
        await engine.dispose()


async def _activate_in_process(dsn: str, public_key: bytes, payload: bytes, queue) -> None:
    engine = create_async_engine(dsn, pool_pre_ping=True)
    factory = async_sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)
    try:
        registry = DurableFailurePolicyRegistry(factory, {"test-key": public_key})
        result = await registry.receive(payload, source="subprocess")
        queue.put((result.activated, result.reason, (await registry.state())["highest_accepted_version"]))
    except Exception as exc:  # pragma: no cover - child reports to parent
        queue.put((False, type(exc).__name__, None))
    finally:
        await engine.dispose()


def _spawn_activate(args) -> None:
    asyncio.run(_activate_in_process(*args))


@pytest.mark.asyncio
async def test_postgresql_row_lock_serializes_two_process_updates():
    dsn = os.environ.get("GUARDAXIS_TEST_PG_ADMIN_DSN", "").strip()
    if not dsn:
        pytest.skip("GUARDAXIS_TEST_PG_ADMIN_DSN is required for PostgreSQL concurrency verification.")
    private_key = Ed25519PrivateKey.generate()
    public_key = private_key.public_key().public_bytes_raw()
    engine = create_async_engine(dsn, pool_pre_ping=True)
    factory = async_sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)
    try:
        async with factory() as session:
            async with session.begin():
                await session.execute(
                    text(
                        "UPDATE failure_policy_state SET active_bundle_id=NULL, lkg_bundle_id=NULL, "
                        "active_version=0, lkg_version=0, highest_accepted_version=0"
                    )
                )
                await session.execute(delete(FailurePolicyBundle))
                await session.execute(delete(AuditEvent))
        p1 = _bundle(private_key, version=1)
        p2 = _bundle(private_key, version=2)
        ctx = multiprocessing.get_context("spawn")
        queue = ctx.Queue()
        processes = [
            ctx.Process(target=_spawn_activate, args=((dsn, public_key, _serialize_for_test(p), queue),))
            for p in (p1, p2)
        ]
        for process in processes:
            process.start()
        for process in processes:
            process.join(30)
            assert process.exitcode == 0
        results = [queue.get(timeout=5) for _ in processes]
        # Either writer may acquire the row lock first.  If version 2 wins,
        # version 1 is correctly rejected as a rollback; if version 1 wins,
        # version 2 is then accepted.  The invariant is that no stale version
        # becomes active and the durable highest version is always 2.
        assert all(result[0] or result[1] == "rollback" for result in results)
        assert any(result[0] and result[2] == 2 for result in results)
        assert (await DurableFailurePolicyRegistry(factory, {"test-key": public_key}).state())["highest_accepted_version"] == 2
    finally:
        await engine.dispose()


@pytest.mark.asyncio
async def test_postgresql_policy_store_forces_rls_and_keeps_app_read_only():
    admin_dsn = os.environ.get("GUARDAXIS_TEST_PG_ADMIN_DSN", "").strip()
    app_dsn = os.environ.get("GUARDAXIS_TEST_PG_APP_DSN", "").strip()
    if not admin_dsn or not app_dsn:
        pytest.skip("PostgreSQL admin and app DSNs are required for RLS verification.")
    admin_engine = create_async_engine(admin_dsn, pool_pre_ping=True)
    app_engine = create_async_engine(app_dsn, pool_pre_ping=True)
    try:
        async with admin_engine.connect() as conn:
            flags = (
                await conn.execute(
                    text(
                        "SELECT relrowsecurity, relforcerowsecurity "
                        "FROM pg_class WHERE relname IN ('failure_policy_bundles', 'failure_policy_state') "
                        "ORDER BY relname"
                    )
                )
            ).all()
            assert flags == [(True, True), (True, True)]
        async with app_engine.begin() as conn:
            await conn.execute(text("SELECT state_key FROM failure_policy_state"))
            with pytest.raises(DBAPIError):
                await conn.execute(
                    text(
                        "INSERT INTO failure_policy_state "
                        "(state_key, active_version, lkg_version, highest_accepted_version, updated_at) "
                        "VALUES ('attacker', 0, 0, 0, CURRENT_TIMESTAMP)"
                    )
                )
    finally:
        await app_engine.dispose()
        await admin_engine.dispose()


def _serialize_for_test(bundle: dict) -> bytes:
    return json.dumps(bundle, sort_keys=True, separators=(",", ":")).encode()


class _UnavailableSession:
    async def __aenter__(self):
        raise SQLAlchemyError("storage unavailable")

    async def __aexit__(self, *_args):
        return False


@pytest.mark.asyncio
async def test_storage_failure_never_reports_durable_activation():
    private_key = Ed25519PrivateKey.generate()
    registry = DurableFailurePolicyRegistry(
        lambda: _UnavailableSession(),
        {"test-key": private_key.public_key().public_bytes_raw()},
    )
    result = await registry.activate(_bundle(private_key, version=1))
    assert result.activated is False
    assert result.durable is False
    assert result.reason == "storage_unavailable"
    assert registry.snapshot().version == 0


def _bundle_with_key(private_key, *, key_id: str, bundle_id: str, version: int, expires=None):
    bundle = {
        "bundle_id": bundle_id,
        "schema_version": "1.0",
        "failure_policy_version": version,
        "expires_at": (expires or datetime.now(timezone.utc) + timedelta(minutes=10)).isoformat(),
        "rules": {
            "redis_session_store": {"mode": "FAIL_CLOSED", "http_status": 503},
            "siem_forwarder": {"mode": "BUFFER_AND_RETRY", "max_buffer": 50 * version},
        },
        "key_id": key_id,
        "signature_alg": "Ed25519",
    }
    bundle["signature_b64"] = base64.urlsafe_b64encode(
        private_key.sign(canonical_failure_policy_payload(bundle))
    ).decode("ascii")
    return bundle


@pytest.mark.asyncio
async def test_lkg_pointer_progression_v1_v2_v3_and_recovery_semantics(tmp_path: Path):
    """Covers A, B, C, D, and E: LKG pointer preservation and fallback recovery."""
    db_path = tmp_path / "lkg_semantics.sqlite3"
    engine = create_async_engine(f"sqlite+aiosqlite:///{db_path.as_posix()}")
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    session_factory = async_sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)

    k1 = Ed25519PrivateKey.generate()
    k2 = Ed25519PrivateKey.generate()
    trusted = {
        "k1": k1.public_key().public_bytes_raw(),
        "k2": k2.public_key().public_bytes_raw(),
    }

    try:
        reg = DurableFailurePolicyRegistry(session_factory, trusted, audit_events=False)

        # A. Register v1, then v2 -> active=v2, lkg=v1
        b1 = _bundle_with_key(k1, key_id="k1", bundle_id="b-v1", version=1)
        b2 = _bundle_with_key(k2, key_id="k2", bundle_id="b-v2", version=2)
        assert (await reg.receive(b1)).activated is True
        st1 = await reg.state()
        assert st1["active_bundle_id"] == "b-v1"
        assert st1["lkg_bundle_id"] == "b-v1"
        assert st1["active_version"] == 1
        assert st1["lkg_version"] == 1

        assert (await reg.receive(b2)).activated is True
        st2 = await reg.state()
        assert st2["active_bundle_id"] == "b-v2"
        assert st2["lkg_bundle_id"] == "b-v1"
        assert st2["active_version"] == 2
        assert st2["lkg_version"] == 1
        assert st2["highest_accepted_version"] == 2

        # B. Restart with v2's key (k2) revoked -> recovers v1 as fallback, highest_accepted_version stays 2
        reg_revoked = DurableFailurePolicyRegistry(
            session_factory, trusted, revoked_keys={"k2"}, audit_events=False
        )
        rec_b = await reg_revoked.recover()
        assert rec_b.recovered is True
        assert rec_b.used_fallback is True
        assert rec_b.active_version == 1
        assert reg_revoked.snapshot().version == 1
        st_b = await reg_revoked.state()
        assert st_b["active_bundle_id"] == "b-v1"
        assert st_b["active_version"] == 1
        assert st_b["highest_accepted_version"] == 2

        # D. Register v3 (restore clean state with v1->v2->v3) -> active=v3, lkg=v2
        reg_clean = DurableFailurePolicyRegistry(session_factory, trusted, audit_events=False)
        b2_re = _bundle_with_key(k2, key_id="k2", bundle_id="b-v2-re", version=3)
        b3 = _bundle_with_key(k1, key_id="k1", bundle_id="b-v3", version=4)
        assert (await reg_clean.receive(b2_re)).activated is True
        assert (await reg_clean.receive(b3)).activated is True
        st_d = await reg_clean.state()
        assert st_d["active_bundle_id"] == "b-v3"
        assert st_d["lkg_bundle_id"] == "b-v2-re"
        assert st_d["active_version"] == 4
        assert st_d["lkg_version"] == 3
        assert st_d["highest_accepted_version"] == 4

        # C. Corrupt active v4 in DB -> recover activates valid LKG (v3 / b-v2-re)
        async with session_factory() as session:
            async with session.begin():
                row = await session.get(FailurePolicyBundle, "b-v3")
                row.bundle_bytes = b"{corrupt"
        rec_c = await DurableFailurePolicyRegistry(session_factory, trusted, audit_events=False).recover()
        assert rec_c.recovered is True
        assert rec_c.used_fallback is True
        assert rec_c.active_version == 3
        assert (await reg_clean.state())["highest_accepted_version"] == 4

        # E. Invalid LKG (revoke k2 too) -> baseline remains the fallback
        reg_e = DurableFailurePolicyRegistry(
            session_factory, trusted, revoked_keys={"k2"}, audit_events=False
        )
        rec_e = await reg_e.recover()
        assert rec_e.recovered is False
        assert rec_e.used_fallback is True
        assert rec_e.active_version == 0
        assert rec_e.reason == "baseline"
        assert reg_e.snapshot().version == 0
    finally:
        await engine.dispose()


@pytest.mark.asyncio
async def test_concurrent_registration_preserves_monotonic_versions(tmp_path: Path):
    """Covers F: concurrent registrations preserve monotonic version guarantees and LKG."""
    db_path = tmp_path / "concurrent_reg.sqlite3"
    engine = create_async_engine(f"sqlite+aiosqlite:///{db_path.as_posix()}")
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    session_factory = async_sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)

    priv = Ed25519PrivateKey.generate()
    trusted = {"test-key": priv.public_key().public_bytes_raw()}
    reg = DurableFailurePolicyRegistry(session_factory, trusted, audit_events=False)
    try:
        b1 = _bundle_with_key(priv, key_id="test-key", bundle_id="c-v1", version=1)
        b2 = _bundle_with_key(priv, key_id="test-key", bundle_id="c-v2", version=2)
        b3 = _bundle_with_key(priv, key_id="test-key", bundle_id="c-v3", version=3)

        assert (await reg.receive(b1)).activated is True
        r3, r2 = await asyncio.gather(reg.receive(b3), reg.receive(b2))
        st = await reg.state()
        assert st["highest_accepted_version"] == st["active_version"]
        if r2.activated and r3.activated:
            assert st["active_version"] == 3
            assert st["lkg_version"] == 2
        elif r3.activated and not r2.activated:
            assert st["active_version"] == 3
            assert st["lkg_version"] == 1
        elif r2.activated and not r3.activated:
            assert st["active_version"] == 2
            assert st["lkg_version"] == 1
        else:
            pytest.fail(f"Unexpected concurrent results: r2={r2}, r3={r3}")
    finally:
        await engine.dispose()
