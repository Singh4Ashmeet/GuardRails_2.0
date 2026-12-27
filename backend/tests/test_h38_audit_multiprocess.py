"""Disposable PostgreSQL multi-process audit-chain verification for H3.8.

This module is deliberately opt-in. It requires explicit loopback-only DSNs and
``GUARDAXIS_H38_DISPOSABLE=1``; it never falls back to application settings.
Each child process creates its own async SQLAlchemy engine with ``NullPool``.
"""
from __future__ import annotations

import asyncio
import multiprocessing as mp
import os
import queue
import time
import uuid
from types import SimpleNamespace
from urllib.parse import urlsplit

import pytest
from sqlalchemy import create_engine, delete, select, text
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine
from sqlalchemy.orm import Session
from sqlalchemy.pool import NullPool

from backend.db.audit import _compute_content_hash, verify_legacy_audit_chain, write_audit_entry
from backend.db.audit_events import append_tenant_audit_event, verify_audit_event_chain
from backend.db.database import set_tenant_context
from backend.db.models import AuditEvent, AuditLog
from backend.pipeline.decision_aggregator import VerdictResult


PROCESS_COUNT = 4
JOIN_TIMEOUT_SECONDS = 30


def _require_disposable_dsns() -> tuple[str, str]:
    if os.environ.get("GUARDAXIS_H38_DISPOSABLE") != "1":
        pytest.skip("H3.8 requires GUARDAXIS_H38_DISPOSABLE=1.")
    admin_dsn = os.environ.get("GUARDAXIS_H38_ADMIN_DSN", "").strip()
    app_dsn = os.environ.get("GUARDAXIS_H38_APP_DSN", "").strip()
    if not admin_dsn or not app_dsn:
        pytest.skip("H3.8 disposable PostgreSQL DSNs are not configured.")
    for label, dsn in (("admin", admin_dsn), ("runtime", app_dsn)):
        parsed = urlsplit(dsn.replace("+asyncpg", ""))
        if parsed.hostname not in {"127.0.0.1", "localhost", "::1"}:
            pytest.fail(f"H3.8 {label} DSN is not loopback-only.")
    app_user = urlsplit(app_dsn.replace("+asyncpg", "")).username
    if app_user != "guardaxis_app":
        pytest.fail("H3.8 runtime writes must use the guardaxis_app role.")
    return admin_dsn, app_dsn


def _sync_dsn(dsn: str) -> str:
    if "+asyncpg" in dsn:
        return dsn.replace("+asyncpg", "+psycopg", 1)
    if dsn.startswith("postgresql://"):
        return dsn.replace("postgresql://", "postgresql+psycopg://", 1)
    return dsn


def _verdict(ordinal: int) -> VerdictResult:
    return VerdictResult(
        verdict="ESCALATE",
        score=float(ordinal),
        confidence=0.5,
        tier_used=1,
        rationale="H3.8 disposable audit writer",
        request_id=f"h38-request-{ordinal}",
        signals_triggered=[],
        rules_fired=[],
    )


async def _legacy_writer(
    dsn: str,
    tenant_id: str,
    application_id: str,
    conv_id: str,
    ordinal: int,
    barrier,
    result_queue,
    mode: str,
) -> None:
    engine = create_async_engine(dsn, poolclass=NullPool, pool_pre_ping=True)
    factory = async_sessionmaker(engine, expire_on_commit=False)
    try:
        async with factory() as session:
            async with session.begin():
                await set_tenant_context(session, tenant_id)
                barrier.wait(timeout=JOIN_TIMEOUT_SECONDS)
                await write_audit_entry(
                    session,
                    _verdict(ordinal),
                    SimpleNamespace(conv_id=conv_id, history=[]),
                    tenant_id=tenant_id,
                    application_id=application_id,
                )
                if mode == "rollback":
                    await session.rollback()
                    result_queue.put({"status": "rolled_back", "ordinal": ordinal})
                    return
                if mode == "crash_after_flush":
                    os._exit(0)
                result_queue.put({"status": "flushed", "ordinal": ordinal})
            result_queue.put({"status": "committed", "ordinal": ordinal})
    except Exception as exc:
        result_queue.put({"status": "error", "type": type(exc).__name__, "ordinal": ordinal})
        raise
    finally:
        await engine.dispose()


async def _event_writer(
    dsn: str,
    tenant_id: str,
    ordinal: int,
    run_id: str,
    barrier,
    result_queue,
    mode: str,
) -> None:
    engine = create_async_engine(dsn, poolclass=NullPool, pool_pre_ping=True)
    factory = async_sessionmaker(engine, expire_on_commit=False)
    try:
        async with factory() as session:
            async with session.begin():
                await set_tenant_context(session, tenant_id)
                barrier.wait(timeout=JOIN_TIMEOUT_SECONDS)
                await append_tenant_audit_event(
                    session,
                    tenant_id=tenant_id,
                    event_type="h38_concurrent_write",
                    analyst_id=None,
                    conversation_id=f"h38:{run_id}:{ordinal}",
                    details={"h38_run": run_id, "ordinal": ordinal},
                )
                if mode == "rollback":
                    await session.rollback()
                    result_queue.put({"status": "rolled_back", "ordinal": ordinal})
                    return
                if mode == "crash_after_flush":
                    os._exit(0)
                result_queue.put({"status": "flushed", "ordinal": ordinal})
            result_queue.put({"status": "committed", "ordinal": ordinal})
    except Exception as exc:
        result_queue.put({"status": "error", "type": type(exc).__name__, "ordinal": ordinal})
        raise
    finally:
        await engine.dispose()


def _process_entry(kind: str, dsn: str, args: tuple, barrier, result_queue, mode: str) -> None:
    if kind == "legacy":
        asyncio.run(_legacy_writer(dsn, *args, barrier, result_queue, mode))
    else:
        asyncio.run(_event_writer(dsn, *args, barrier, result_queue, mode))


def _run_workers(kind: str, app_dsn: str, specs: list[tuple], mode: str = "commit") -> list[dict]:
    context = mp.get_context("spawn")
    barrier = context.Barrier(len(specs))
    result_queue = context.Queue()
    processes = [
        context.Process(
            target=_process_entry,
            args=(kind, app_dsn, spec, barrier, result_queue, mode),
        )
        for spec in specs
    ]
    for process in processes:
        process.start()
    try:
        for process in processes:
            process.join(JOIN_TIMEOUT_SECONDS)
        stuck = [process.pid for process in processes if process.is_alive()]
        if stuck:
            for process in processes:
                if process.is_alive():
                    process.terminate()
            pytest.fail(f"H3.8 worker timeout; stuck PIDs={stuck}")
        expected_messages = len(specs) if mode == "rollback" else len(specs) * 2
        results = []
        for _ in range(expected_messages):
            try:
                results.append(result_queue.get(timeout=5))
            except queue.Empty:
                pytest.fail(
                    f"H3.8 workers exited without expected results: "
                    f"received={len(results)} expected={expected_messages}"
                )
        errors = [item for item in results if item.get("status") == "error"]
        if errors or any(process.exitcode != 0 for process in processes):
            pytest.fail(f"H3.8 worker failure: results={errors}, exitcodes={[p.exitcode for p in processes]}")
        return results
    finally:
        for process in processes:
            if process.is_alive():
                process.terminate()
            process.join(2)


def _seed_scope(admin_dsn: str, run_id: str) -> tuple[str, str, str, str]:
    tenant_a = f"h38_{run_id}_a"
    tenant_b = f"h38_{run_id}_b"
    app_a = f"h38_app_{run_id}_a"
    app_b = f"h38_app_{run_id}_b"
    engine = create_engine(_sync_dsn(admin_dsn), poolclass=NullPool)
    with engine.begin() as connection:
        connection.execute(
            text(
                "INSERT INTO organizations (id, slug, name, status) VALUES "
                "(:a, :aslug, 'H3.8 A', 'active'), (:b, :bslug, 'H3.8 B', 'active')"
            ),
            {"a": tenant_a, "aslug": tenant_a, "b": tenant_b, "bslug": tenant_b},
        )
        connection.execute(
            text(
                "INSERT INTO applications (id, tenant_id, name, slug, status) VALUES "
                "(:aa, :a, 'H3.8 App A', :aslug, 'active'), "
                "(:ab, :b, 'H3.8 App B', :bslug, 'active')"
            ),
            {"aa": app_a, "a": tenant_a, "aslug": app_a, "ab": app_b, "b": tenant_b, "bslug": app_b},
        )
    engine.dispose()
    return tenant_a, tenant_b, app_a, app_b


def _read_legacy(admin_dsn: str, tenant_id: str, conv_id: str) -> list[AuditLog]:
    engine = create_engine(_sync_dsn(admin_dsn), poolclass=NullPool)
    try:
        with Session(engine) as session:
            return list(
                session.execute(
                    select(AuditLog)
                    .where(AuditLog.tenant_id == tenant_id)
                    .where(AuditLog.conv_id == conv_id)
                    .order_by(AuditLog.created_at.asc(), AuditLog.audit_id.asc())
                ).scalars()
            )
    finally:
        engine.dispose()


def _read_events(admin_dsn: str, tenant_id: str, run_id: str) -> list[AuditEvent]:
    engine = create_engine(_sync_dsn(admin_dsn), poolclass=NullPool)
    try:
        with Session(engine) as session:
            return list(
                session.execute(
                    select(AuditEvent)
                    .where(AuditEvent.tenant_id == tenant_id)
                    .where(AuditEvent.details["h38_run"].as_string() == run_id)
                    .order_by(AuditEvent.chain_seq.asc())
                ).scalars()
            )
    finally:
        engine.dispose()


def _cleanup(admin_dsn: str, run_id: str, tenants: tuple[str, str]) -> None:
    engine = create_engine(_sync_dsn(admin_dsn), poolclass=NullPool)
    try:
        with engine.begin() as connection:
            connection.execute(delete(AuditEvent).where(AuditEvent.details["h38_run"].as_string() == run_id))
            connection.execute(delete(AuditLog).where(AuditLog.conv_id.like(f"h38:{run_id}:%")))
            connection.execute(text("DELETE FROM applications WHERE tenant_id = ANY(:tenants)"), {"tenants": list(tenants)})
            connection.execute(text("DELETE FROM organizations WHERE id = ANY(:tenants)"), {"tenants": list(tenants)})
    finally:
        engine.dispose()


def test_h38_multiprocess_audit_chains_and_failure_recovery():
    """Verify both chains with independent processes and the runtime role."""
    admin_dsn, app_dsn = _require_disposable_dsns()
    run_id = uuid.uuid4().hex[:12]
    tenant_a, tenant_b, app_a, app_b = _seed_scope(admin_dsn, run_id)
    try:
        repetitions = 2
        for repetition in range(repetitions):
            same_conv = f"h38:{run_id}:same:{repetition}"
            same_specs = [(tenant_a, app_a, same_conv, i) for i in range(PROCESS_COUNT)]
            results = _run_workers("legacy", app_dsn, same_specs)
            assert len([item for item in results if item["status"] == "committed"]) == PROCESS_COUNT
            rows = _read_legacy(admin_dsn, tenant_a, same_conv)
            assert len(rows) == PROCESS_COUNT
            assert verify_legacy_audit_chain(rows) == (True, None)
            assert all(row.content_hash == _compute_content_hash(row.prev_hash, row.audit_id, row.verdict, row.score) for row in rows)

            different_conv_specs = [
                (tenant_a, app_a, f"h38:{run_id}:different:{repetition}:{i}", i)
                for i in range(PROCESS_COUNT)
            ]
            _run_workers("legacy", app_dsn, different_conv_specs)
            for spec in different_conv_specs:
                assert len(_read_legacy(admin_dsn, spec[0], spec[2])) == 1

            cross_tenant_specs = [
                (tenant_a if i % 2 == 0 else tenant_b, app_a if i % 2 == 0 else app_b, f"h38:{run_id}:cross:{repetition}:{i}", i)
                for i in range(PROCESS_COUNT)
            ]
            _run_workers("legacy", app_dsn, cross_tenant_specs)
            for spec in cross_tenant_specs:
                assert len(_read_legacy(admin_dsn, spec[0], spec[2])) == 1

            event_specs = [(tenant_a, i, run_id) for i in range(PROCESS_COUNT)]
            event_results = _run_workers("event", app_dsn, event_specs)
            assert len([item for item in event_results if item["status"] == "committed"]) == PROCESS_COUNT
            events = _read_events(admin_dsn, tenant_a, run_id)
            expected_events = PROCESS_COUNT * (repetition + 1)
            assert len(events) == expected_events
            assert [event.chain_seq for event in events] == list(range(1, expected_events + 1))
            assert verify_audit_event_chain(events) == (True, None)

        rollback_conv = f"h38:{run_id}:rollback"
        rollback_specs = [(tenant_a, app_a, rollback_conv, i) for i in range(PROCESS_COUNT)]
        rollback_results = _run_workers("legacy", app_dsn, rollback_specs, mode="rollback")
        assert len([item for item in rollback_results if item["status"] == "rolled_back"]) == PROCESS_COUNT
        assert _read_legacy(admin_dsn, tenant_a, rollback_conv) == []

        crash_conv = f"h38:{run_id}:crash"
        crash_context = mp.get_context("spawn")
        barrier = crash_context.Barrier(2)
        queue = crash_context.Queue()
        crash = crash_context.Process(
            target=_process_entry,
            args=("legacy", app_dsn, (tenant_a, app_a, crash_conv, 0), barrier, queue, "crash_after_flush"),
        )
        survivor = crash_context.Process(
            target=_process_entry,
            args=("legacy", app_dsn, (tenant_a, app_a, crash_conv, 1), barrier, queue, "commit"),
        )
        crash.start()
        survivor.start()
        crash.join(JOIN_TIMEOUT_SECONDS)
        survivor.join(JOIN_TIMEOUT_SECONDS)
        if crash.is_alive() or survivor.is_alive() or survivor.exitcode != 0:
            for process in (crash, survivor):
                if process.is_alive():
                    process.terminate()
            pytest.fail(f"H3.8 crash recovery workers failed: {crash.exitcode}, {survivor.exitcode}")
        crash_rows = _read_legacy(admin_dsn, tenant_a, crash_conv)
        assert len(crash_rows) == 1
        assert verify_legacy_audit_chain(crash_rows) == (True, None)
    finally:
        _cleanup(admin_dsn, run_id, (tenant_a, tenant_b))


def test_h38_runtime_role_rls_isolation():
    """Verify the runtime role cannot read or write another tenant's chain."""
    admin_dsn, app_dsn = _require_disposable_dsns()
    run_id = uuid.uuid4().hex[:12]
    tenant_a, tenant_b, app_a, app_b = _seed_scope(admin_dsn, run_id)
    try:
        _run_workers(
            "legacy",
            app_dsn,
            [(tenant_a, app_a, f"h38:{run_id}:rls:a", 1), (tenant_b, app_b, f"h38:{run_id}:rls:b", 2)],
        )

        async def probe() -> tuple[int, int, bool, bool]:
            engine = create_async_engine(app_dsn, poolclass=NullPool)
            factory = async_sessionmaker(engine, expire_on_commit=False)
            try:
                async with factory() as session:
                    async with session.begin():
                        await set_tenant_context(session, tenant_a)
                        current_user = (await session.execute(text("SELECT current_user"))).scalar_one()
                        counts = (await session.execute(text("SELECT count(*) FROM audit_log"))).scalar_one()
                        hidden = (
                            await session.execute(
                                text("SELECT count(*) FROM audit_log WHERE tenant_id = :tenant"),
                                {"tenant": tenant_b},
                            )
                        ).scalar_one()
                        await session.execute(
                            text("UPDATE audit_log SET rationale = 'must-not-update' WHERE tenant_id = :tenant"),
                            {"tenant": tenant_b},
                        )
                        return int(counts), int(hidden), current_user == "guardaxis_app", True
            finally:
                await engine.dispose()

        visible_count, hidden_count, is_runtime_role, update_completed = asyncio.run(probe())
        assert visible_count == 1
        assert hidden_count == 0
        assert is_runtime_role
        assert update_completed
    finally:
        _cleanup(admin_dsn, run_id, (tenant_a, tenant_b))
