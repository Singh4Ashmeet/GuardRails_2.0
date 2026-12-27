"""
Phase 1.3.5.6: SIEM crash recovery, destination integration, and worker lifecycle tests.
"""
from __future__ import annotations

import asyncio
import json
import os
import signal
import socket
import subprocess
import sys
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace

import httpx
import pytest
from alembic import command
from alembic.config import Config
from sqlalchemy import create_engine, select, text
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine
from sqlalchemy.pool import NullPool

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", ".."))

from backend.db.database import tenant_session
from backend.db.models import SIEMOutbox
from backend.services.siem_forwarder import SIEMEvent, SIEMForwarder
from backend.workers.siem_outbox_worker import run_worker
from config.settings import settings


def _require_pg_dsns() -> tuple[str, str]:
    mig_dsn = os.environ.get("GUARDAXIS_TEST_PG_MIGRATOR_DSN", "").strip()
    app_dsn = os.environ.get("GUARDAXIS_TEST_PG_APP_DSN", "").strip()
    if not mig_dsn or not app_dsn:
        pytest.skip(
            "GUARDAXIS_TEST_PG_MIGRATOR_DSN / GUARDAXIS_TEST_PG_APP_DSN not set; "
            "live PostgreSQL 18 Phase 1.3.5.6 suite skipped."
        )
    return mig_dsn, app_dsn


def _reset_pg_1356(mig_dsn: str, app_dsn: str) -> None:
    admin_dsn = os.environ.get("GUARDAXIS_TEST_PG_ADMIN_DSN", "").strip() or mig_dsn
    sync_mig_dsn = admin_dsn.replace("postgresql+asyncpg://", "postgresql://", 1)
    sync_app_dsn = app_dsn.replace("postgresql+asyncpg://", "postgresql://", 1)
    cfg = Config(str(Path(__file__).resolve().parents[2] / "alembic.ini"))
    cfg.set_main_option("sqlalchemy.url", sync_mig_dsn)
    command.upgrade(cfg, "head")

    mig_engine = create_engine(sync_mig_dsn)
    app_engine = create_engine(sync_app_dsn)
    try:
        with mig_engine.begin() as conn:
            conn.execute(
                text(
                    "TRUNCATE TABLE "
                    "siem_outbox, analyst_actions, audit_events, conversation_assignments, "
                    "audit_log, messages, conversations, analyst_sessions, "
                    "user_roles, organization_memberships, application_api_keys, "
                    "applications, analysts, organizations CASCADE"
                )
            )
        with app_engine.begin() as conn:
            conn.execute(
                text(
                    "INSERT INTO organizations (id, slug, name, status) "
                    "VALUES ('org_1356', 'org-1356', 'Org 1356', 'active')"
                )
            )
            conn.execute(text("SELECT pg_catalog.set_config('app.current_tenant_id', 'org_1356', true)"))
            conn.execute(
                text(
                    "INSERT INTO applications (id, tenant_id, name, slug) "
                    "VALUES ('app_1356', 'org_1356', 'App 1356', 'app-1356')"
                )
            )
    finally:
        mig_engine.dispose()
        app_engine.dispose()


def test_siem_crash_recovery_attempt_accounting_and_races(monkeypatch):
    mig_dsn, app_dsn = _require_pg_dsns()
    monkeypatch.setattr(settings, "DATABASE_URL", app_dsn)
    monkeypatch.setattr(settings, "MIGRATION_DATABASE_URL", mig_dsn)
    _reset_pg_1356(mig_dsn, app_dsn)

    async_engine = create_async_engine(app_dsn, echo=False, future=True, poolclass=NullPool)
    session_factory = async_sessionmaker(async_engine, class_=AsyncSession, expire_on_commit=False)
    forwarder = SIEMForwarder()

    async def _run() -> None:
        # 1. Ordinary first claim does NOT increment attempt_count
        async with tenant_session("org_1356", session_factory=session_factory) as s:
            await forwarder.enqueue_outbox_event(
                s,
                SIEMEvent(
                    event_type="alert_escalated",
                    conversation_id="conv_crash",
                    risk_score=88,
                    tenant_id="org_1356",
                    application_id="app_1356",
                    event_id="evt_crash_1",
                ),
                max_attempts=3,
            )

        c_a = await forwarder.claim_outbox_batch(
            "org_1356",
            worker_id="worker_a",
            batch_size=5,
            lease_seconds=30,
            session_factory=session_factory,
        )
        assert len(c_a) == 1
        assert c_a[0]["attempt_count"] == 0
        outbox_id = c_a[0]["id"]

        # 2. Worker A crashes before ack; lease expires; two workers race to recover
        expired_at = datetime.now(timezone.utc) - timedelta(seconds=5)
        async with tenant_session("org_1356", session_factory=session_factory) as s:
            row = (await s.execute(select(SIEMOutbox).where(SIEMOutbox.id == outbox_id))).scalar_one()
            row.lease_expires_at = expired_at

        r_b, r_c = await asyncio.gather(
            forwarder.claim_outbox_batch(
                "org_1356",
                worker_id="worker_b",
                batch_size=5,
                lease_seconds=30,
                base_backoff_seconds=0.0,
                max_backoff_seconds=0.0,
                session_factory=session_factory,
            ),
            forwarder.claim_outbox_batch(
                "org_1356",
                worker_id="worker_c",
                batch_size=5,
                lease_seconds=30,
                base_backoff_seconds=0.0,
                max_backoff_seconds=0.0,
                session_factory=session_factory,
            ),
        )
        assert len(r_b) + len(r_c) == 1
        winner = "worker_b" if r_b else "worker_c"
        claimed_item = (r_b or r_c)[0]
        assert claimed_item["attempt_count"] == 1

        async with tenant_session("org_1356", session_factory=session_factory) as s:
            row = (await s.execute(select(SIEMOutbox).where(SIEMOutbox.id == outbox_id))).scalar_one()
            assert row.attempt_count == 1
            assert "LeaseExpiredError" in (row.last_error or "")
            assert "worker_a" in (row.last_error or "")
            assert row.delivery_metadata.get("lease_recoveries") == 1

        # 3. Stale worker_a cannot ack or fail the reclaimed row
        assert (
            await forwarder.mark_delivered(
                "org_1356",
                outbox_id=outbox_id,
                worker_id="worker_a",
                delivery_metadata={"stale": True},
                session_factory=session_factory,
            )
            is False
        )
        assert (
            await forwarder.mark_failed(
                "org_1356",
                outbox_id=outbox_id,
                worker_id="worker_a",
                error=RuntimeError("stale"),
                session_factory=session_factory,
            )
            is None
        )

        # 4. Second crash -> attempt_count == 2; third crash -> attempt_count == 3 -> dead_letter
        async with tenant_session("org_1356", session_factory=session_factory) as s:
            row = (await s.execute(select(SIEMOutbox).where(SIEMOutbox.id == outbox_id))).scalar_one()
            assert row.lease_owner == winner
            row.lease_expires_at = datetime.now(timezone.utc) - timedelta(seconds=5)

        r_2 = await forwarder.claim_outbox_batch(
            "org_1356",
            worker_id="worker_d",
            batch_size=5,
            lease_seconds=30,
            base_backoff_seconds=0.0,
            max_backoff_seconds=0.0,
            session_factory=session_factory,
        )
        assert len(r_2) == 1
        assert r_2[0]["attempt_count"] == 2

        async with tenant_session("org_1356", session_factory=session_factory) as s:
            row = (await s.execute(select(SIEMOutbox).where(SIEMOutbox.id == outbox_id))).scalar_one()
            row.lease_expires_at = datetime.now(timezone.utc) - timedelta(seconds=5)

        r_3 = await forwarder.claim_outbox_batch(
            "org_1356",
            worker_id="worker_e",
            batch_size=5,
            lease_seconds=30,
            base_backoff_seconds=0.0,
            max_backoff_seconds=0.0,
            session_factory=session_factory,
        )
        assert r_3 == []

        async with tenant_session("org_1356", session_factory=session_factory) as s:
            row = (await s.execute(select(SIEMOutbox).where(SIEMOutbox.id == outbox_id))).scalar_one()
            assert row.attempt_count == 3
            assert row.status == "dead_letter"
            assert row.delivery_metadata.get("lease_recoveries") == 3

        # 5. Non-zero backoff on lease recovery defers reclaim until next_attempt_at
        async with tenant_session("org_1356", session_factory=session_factory) as s:
            await forwarder.enqueue_outbox_event(
                s,
                SIEMEvent(
                    event_type="alert_escalated",
                    conversation_id="conv_backoff",
                    risk_score=70,
                    tenant_id="org_1356",
                    application_id="app_1356",
                    event_id="evt_backoff_1",
                ),
                max_attempts=3,
            )
        c_bk = await forwarder.claim_outbox_batch(
            "org_1356",
            worker_id="worker_bk1",
            batch_size=5,
            lease_seconds=30,
            session_factory=session_factory,
        )
        assert len(c_bk) == 1
        async with tenant_session("org_1356", session_factory=session_factory) as s:
            row = (await s.execute(select(SIEMOutbox).where(SIEMOutbox.id == c_bk[0]["id"]))).scalar_one()
            row.lease_expires_at = datetime.now(timezone.utc) - timedelta(seconds=5)

        c_bk_next = await forwarder.claim_outbox_batch(
            "org_1356",
            worker_id="worker_bk2",
            batch_size=5,
            lease_seconds=30,
            base_backoff_seconds=10.0,
            max_backoff_seconds=10.0,
            session_factory=session_factory,
        )
        assert c_bk_next == []
        async with tenant_session("org_1356", session_factory=session_factory) as s:
            row = (await s.execute(select(SIEMOutbox).where(SIEMOutbox.id == c_bk[0]["id"]))).scalar_one()
            assert row.status == "pending"
            assert row.attempt_count == 1
            assert row.next_attempt_at > datetime.now(timezone.utc)

    try:
        asyncio.run(_run())
    finally:
        asyncio.run(async_engine.dispose())


def test_siem_http_hec_and_udp_syslog_destinations(monkeypatch):
    received_http: list[dict] = []
    server_mode = {"status": 200, "delay": 0.0}

    def _public_resolver(host, port, *, type, proto):
        family = socket.AF_INET6 if host == "siem-v6.example" else socket.AF_INET
        address = "2001:4860:4860::8888" if family == socket.AF_INET6 else "93.184.216.34"
        sockaddr = (address, port, 0, 0) if family == socket.AF_INET6 else (address, port)
        return [(family, type, proto, "", sockaddr)]

    async def _mock_hec(request: httpx.Request) -> httpx.Response:
        if server_mode["delay"] > 0:
            raise httpx.ReadTimeout("test timeout")
        received_http.append(
            {
                "path": request.url.path,
                "auth": request.headers.get("Authorization"),
                "idempotency_key": request.headers.get("X-Idempotency-Key"),
                "body": json.loads((await request.aread()).decode("utf-8")),
            }
        )
        return httpx.Response(server_mode["status"], json={"text": "Success"}, request=request)

    def _mock_transport_factory(_pinned_address: str) -> httpx.AsyncBaseTransport:
        return httpx.MockTransport(_mock_hec)

    secret_token = "hec-super-secret-value"
    monkeypatch.setattr(settings, "SIEM_SPLUNK_HEC_TOKEN", secret_token)

    forwarder = SIEMForwarder(
        resolver=_public_resolver,
        http_transport_factory=_mock_transport_factory,
    )
    forwarder.enabled = True
    forwarder.splunk_hec_endpoint = "https://siem.example/services/collector"
    forwarder.api_token = secret_token
    forwarder.syslog_host = None

    # 1. HTTP 200 success + headers + body
    meta = asyncio.run(
        forwarder.deliver_payload(
            event_id="evt_http_200",
            payload={"event_type": "alert_escalated", "risk_score": 85},
        )
    )
    assert meta["destinations"] == ["splunk_hec"]
    assert received_http[-1]["auth"] == f"Splunk {secret_token}"
    assert received_http[-1]["idempotency_key"] == "evt_http_200"
    assert received_http[-1]["body"]["event_id"] == "evt_http_200"

    # 2. HTTP 4xx and 5xx fail and never leak secret token
    for code in (400, 500):
        server_mode["status"] = code
        with pytest.raises(RuntimeError) as exc_info:
            asyncio.run(
                forwarder.deliver_payload(
                    event_id=f"evt_http_{code}",
                    payload={"event_type": "alert_escalated"},
                )
            )
        assert secret_token not in str(exc_info.value)

    # 3. HTTP timeout
    server_mode["status"] = 200
    server_mode["delay"] = 2.4
    with pytest.raises(RuntimeError):
        asyncio.run(
            forwarder.deliver_payload(
                event_id="evt_http_timeout",
                payload={"event_type": "alert_escalated"},
            )
        )
    server_mode["delay"] = 0.0

    # 4. HTTP connection error
    forwarder._http_transport_factory = lambda _address: httpx.MockTransport(
        lambda request: (_ for _ in ()).throw(httpx.ConnectError("connection failed", request=request))
    )
    with pytest.raises(RuntimeError):
        asyncio.run(
            forwarder.deliver_payload(
                event_id="evt_http_conn_err",
                payload={"event_type": "alert_escalated"},
            )
        )

    # 5. UDP syslog transmission uses the validated concrete address.
    forwarder.splunk_hec_endpoint = None
    forwarder.syslog_host = "siem-v6.example"
    forwarder.syslog_port = 514
    sent_datagrams: list[tuple[bytes, tuple]] = []
    real_socket = socket.socket

    class _RecordingSock:
        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def sendto(self, data, destination):
            sent_datagrams.append((data, destination))

    def _recording_dgram_socket(*args, **kwargs):
        sock_type = kwargs.get("type", args[1] if len(args) > 1 else socket.SOCK_STREAM)
        if sock_type == socket.SOCK_DGRAM:
            return _RecordingSock()
        return real_socket(*args, **kwargs)

    import backend.services.siem_forwarder as siem_forwarder_module

    socket_facade = SimpleNamespace(
        AF_INET=socket.AF_INET,
        AF_INET6=socket.AF_INET6,
        SOCK_DGRAM=socket.SOCK_DGRAM,
        SOCK_STREAM=socket.SOCK_STREAM,
        IPPROTO_TCP=socket.IPPROTO_TCP,
        IPPROTO_UDP=socket.IPPROTO_UDP,
        socket=_recording_dgram_socket,
    )
    monkeypatch.setattr(siem_forwarder_module, "socket", socket_facade)
    udp_meta = asyncio.run(
        forwarder.deliver_payload(
            event_id="evt_udp_1",
            payload={"event_type": "conversation_blocked", "risk_score": 95},
        )
    )
    assert udp_meta["destinations"] == ["syslog_udp"]
    assert json.loads(sent_datagrams[-1][0].decode("utf-8"))["event_id"] == "evt_udp_1"
    assert sent_datagrams[-1][1] == ("2001:4860:4860::8888", 514, 0, 0)

    # 6. UDP local socket error triggers RuntimeError.

    class _BrokenSock:
        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def sendto(self, *args):
            raise OSError("local udp send failed")

    def _fake_dgram_socket(*args, **kwargs):
        sock_type = kwargs.get("type", args[1] if len(args) > 1 else socket.SOCK_STREAM)
        if sock_type == socket.SOCK_DGRAM and "fileno" not in kwargs:
            return _BrokenSock()
        return real_socket(*args, **kwargs)

    socket_facade.socket = _fake_dgram_socket
    with pytest.raises(RuntimeError, match="local udp send failed"):
        asyncio.run(
            forwarder.deliver_payload(
                event_id="evt_udp_err",
                payload={"event_type": "conversation_blocked"},
            )
        )


def test_siem_worker_subprocess_lifecycle_and_db_recovery(tmp_path, monkeypatch):
    mig_dsn, app_dsn = _require_pg_dsns()
    monkeypatch.setattr(settings, "DATABASE_URL", app_dsn)
    monkeypatch.setattr(settings, "MIGRATION_DATABASE_URL", mig_dsn)
    _reset_pg_1356(mig_dsn, app_dsn)

    udp_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    udp_sock.bind(("127.0.0.1", 0))
    udp_sock.settimeout(10.0)
    udp_port = udp_sock.getsockname()[1]

    async_engine = create_async_engine(app_dsn, echo=False, future=True, poolclass=NullPool)
    session_factory = async_sessionmaker(async_engine, class_=AsyncSession, expire_on_commit=False)

    env = os.environ.copy()
    env["DATABASE_URL"] = app_dsn
    env["MIGRATION_DATABASE_URL"] = mig_dsn
    env["SIEM_ENABLED"] = "true"
    env["GUARDAXIS_TEST_SIEM_UDP_PORT"] = str(udp_port)
    env["SIEM_SYSLOG_HOST"] = ""
    env["SIEM_POLL_INTERVAL_SECONDS"] = "0.2"
    env["REDIS_DSN"] = ""
    # The test settings object creates an ephemeral encryption secret when
    # none is supplied. A subprocess must receive the same secret as the
    # parent so it can open the durable outbox payload.
    env["SIEM_OUTBOX_ENCRYPTION_SECRET"] = settings.SIEM_OUTBOX_ENCRYPTION_SECRET

    worker_log_path = tmp_path / "siem_worker.log"
    worker_log_handle = worker_log_path.open("w+", encoding="utf-8")

    controlled_worker = """
import asyncio
import os
import socket

from backend.services.siem_forwarder import SIEMForwarder
from backend.workers.siem_outbox_worker import run_worker


class ControlledForwarder(SIEMForwarder):
    async def deliver_payload(self, *, event_id, payload):
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.sendto(
                (event_id + ":" + str(payload.get("event_type", ""))).encode("utf-8"),
                ("127.0.0.1", int(os.environ["GUARDAXIS_TEST_SIEM_UDP_PORT"])),
            )
        return {"destinations": ["controlled_test_transport"], "event_id": event_id}


asyncio.run(run_worker(poll_interval_seconds=0.2, batch_size=10, forwarder=ControlledForwarder()))
"""

    proc = subprocess.Popen(
        [
            sys.executable,
            "-c",
            controlled_worker,
        ],
        cwd=str(Path(__file__).resolve().parents[2]),
        env=env,
        stdout=worker_log_handle,
        stderr=subprocess.STDOUT,
    )

    try:
        async def _insert_and_wait() -> None:
            forwarder = SIEMForwarder()
            async with tenant_session("org_1356", session_factory=session_factory) as s:
                await forwarder.enqueue_outbox_event(
                    s,
                    SIEMEvent(
                        event_type="conversation_blocked",
                        conversation_id="conv_subproc",
                        risk_score=99,
                        tenant_id="org_1356",
                        application_id="app_1356",
                        event_id="evt_subproc_1",
                    ),
                )

            datagram, _ = udp_sock.recvfrom(4096)
            assert datagram.decode("utf-8") == "evt_subproc_1:conversation_blocked"

            deadline = time.monotonic() + 10.0
            last_status = None
            last_error = None
            while time.monotonic() < deadline:
                async with tenant_session("org_1356", session_factory=session_factory) as s:
                    row = (
                        await s.execute(select(SIEMOutbox).where(SIEMOutbox.event_id == "evt_subproc_1"))
                    ).scalar_one()
                    last_status = row.status
                    last_error = row.last_error
                    if row.status == "delivered":
                        return
                await asyncio.sleep(0.1)
            proc.terminate()
            proc.wait(timeout=5)
            worker_log_handle.flush()
            raise AssertionError(
                f"Subprocess worker did not mark event delivered (status={last_status}, last_error={last_error}, log={worker_log_path.read_text(encoding='utf-8')[-1000:]})."
            )

        asyncio.run(_insert_and_wait())

        # Graceful termination & verify zero stranded processing rows
        proc.terminate()
        proc.wait(timeout=10)

        async def _verify_no_stranded() -> None:
            async with tenant_session("org_1356", session_factory=session_factory) as s:
                processing = (
                    await s.execute(select(SIEMOutbox).where(SIEMOutbox.status == "processing"))
                ).scalars().all()
                assert processing == []

        asyncio.run(_verify_no_stranded())

        # Also verify run_worker(once=False) recovers when DB is initially unavailable, then shuts down on stop_event
        attempts = {"count": 0}

        class _FlakyCtx:
            async def __aenter__(self):
                attempts["count"] += 1
                if attempts["count"] == 1:
                    raise ConnectionRefusedError("db starting")
                self._ctx = session_factory()
                return await self._ctx.__aenter__()

            async def __aexit__(self, exc_type, exc, tb):
                return await self._ctx.__aexit__(exc_type, exc, tb)

        async def _verify_db_recovery_and_stop() -> None:
            stop = asyncio.Event()
            task = asyncio.create_task(
                run_worker(
                    poll_interval_seconds=0.1,
                    once=False,
                    stop_event=stop,
                    session_factory=lambda: _FlakyCtx(),
                )
            )
            await asyncio.sleep(0.45)
            stop.set()
            stats = await asyncio.wait_for(task, timeout=5.0)
            assert stats["cycles"] >= 1

        asyncio.run(_verify_db_recovery_and_stop())
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait(timeout=5)
        worker_log_handle.close()
        udp_sock.close()
        asyncio.run(async_engine.dispose())
