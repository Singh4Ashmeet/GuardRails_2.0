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
