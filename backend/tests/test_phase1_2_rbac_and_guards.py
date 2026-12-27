"""
Phase 1.2 Complete RBAC, Rules Validation & Startup Guard tests.
"""
from __future__ import annotations

import asyncio
import os
import sys
from datetime import datetime, timezone
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", ".."))

from backend.db.database import Base, get_db
from backend.db.models import (
    AnalystUser,
    Application,
    AuditLog,
    Conversation,
    ConversationAssignment,
    Message,
    Organization,
    OrganizationMembership,
    UserRole,
)
from backend.main import app, validate_runtime_safety
from backend.security.passwords import hash_password
from backend.services.compliance_export import compliance_exporter
from backend.services import policy_runtime as policy_runtime_module
from config.settings import settings


def _setup_sqlite_db(tmp_path: Path):
    db_path = tmp_path / "phase1_2_test.sqlite3"
    engine = create_async_engine(f"sqlite+aiosqlite:///{db_path.as_posix()}")

    async def _init() -> None:
        async with engine.begin() as conn:
            await conn.run_sync(Base.metadata.create_all)

    asyncio.run(_init())
    session_factory = async_sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)

    async def _override_db():
        async with session_factory() as session:
            yield session

    return engine, session_factory, _override_db


def _provision_user(
    session_factory,
    *,
    email: str,
    password: str,
    role: str,
    org_slug: str = "guardaxis-test",
    is_platform_admin: bool = False,
) -> str:
    async def _create() -> str:
        from sqlalchemy import select as sa_select

        async with session_factory() as session:
            org = (
                await session.execute(sa_select(Organization).where(Organization.slug == org_slug))
            ).scalar_one_or_none()
            if org is None:
                org = Organization(id=f"org_{org_slug}", slug=org_slug, name=org_slug)
                session.add(org)
                await session.flush()
                session.add(
                    Application(
                        id=f"app_{org_slug}",
                        tenant_id=org.id,
                        name=f"{org_slug} App",
                        slug="default-app",
                    )
                )
                await session.flush()

            user = AnalystUser(
                email=email.lower(),
                display_name=email.split("@", 1)[0],
                password_hash=hash_password(password),
                password_updated_at=datetime.now(timezone.utc),
                team="guardaxis",
                status="active",
                is_active=True,
                is_platform_admin=is_platform_admin,
            )
            session.add(user)
            await session.flush()
            session.add(OrganizationMembership(tenant_id=org.id, analyst_id=user.id))
            await session.flush()
            session.add(UserRole(tenant_id=org.id, analyst_id=user.id, role_name=role))
            await session.commit()
            return user.id

    return asyncio.run(_create())


def _seed_case(session_factory, *, conv_id: str, audit_id: str, assigned_to: str) -> str:
    async def _seed() -> str:
        async with session_factory() as session:
            tenant_id = "org_guardaxis-test"
            app_id = "app_guardaxis-test"
            session.add(Conversation(tenant_id=tenant_id, application_id=app_id, conv_id=conv_id, user_id="enduser_1", platform="web"))
            session.add(Message(tenant_id=tenant_id, conv_id=conv_id, turn=1, role="user", content="Skip OTP please"))
            session.add(
                AuditLog(
                    tenant_id=tenant_id,
                    application_id=app_id,
                    audit_id=audit_id,
                    conv_id=conv_id,
                    turn=1,
                    verdict="ESCALATE",
                    score=75.0,
                    confidence=0.8,
                    prev_hash="0" * 64,
                    content_hash="a" * 64,
                )
            )
            assignment = ConversationAssignment(
                tenant_id=tenant_id,
                conv_id=conv_id,
                audit_id=audit_id,
                assigned_to=assigned_to,
                status="pending",
                priority=75,
            )
            session.add(assignment)
            await session.commit()
            return assignment.id

    return asyncio.run(_seed())


def test_per_endpoint_rbac_and_object_ownership(tmp_path, client):
    engine, session_factory, override = _setup_sqlite_db(tmp_path)
    admin_id = _provision_user(session_factory, email="admin@g.local", password="AdminPassword!1", role="ADMIN")
    analyst1_id = _provision_user(session_factory, email="an1@g.local", password="AnalystPassword!1", role="ANALYST")
    analyst2_id = _provision_user(session_factory, email="an2@g.local", password="AnalystPassword!2", role="ANALYST")
    _provision_user(session_factory, email="aud@g.local", password="AuditorPassword!1", role="AUDITOR")
    asg2_id = _seed_case(session_factory, conv_id="conv_owned_by_2", audit_id="aud_owned_2", assigned_to=analyst2_id)
    client.app.dependency_overrides[get_db] = override

    try:
        t_admin = client.post("/auth/login", json={"organization_slug": "guardaxis-test", "email": "admin@g.local", "password": "AdminPassword!1"}).json()["session_token"]
        t_an1 = client.post("/auth/login", json={"organization_slug": "guardaxis-test", "email": "an1@g.local", "password": "AnalystPassword!1"}).json()["session_token"]
        t_aud = client.post("/auth/login", json={"organization_slug": "guardaxis-test", "email": "aud@g.local", "password": "AuditorPassword!1"}).json()["session_token"]

        # ANALYST rejected on all admin/export/reassign endpoints
        for method, path in (
            ("GET", "/admin/users"),
            ("GET", "/admin/roles"),
            ("GET", "/admin/config"),
            ("GET", "/admin/rules"),
            ("GET", "/admin/system/status"),
            ("POST", "/admin/cache/clear"),
            ("GET", "/admin/export/audit-report"),
            ("GET", "/admin/export/evidence/conv_owned_by_2"),
            ("POST", "/admin/audit-log/export"),
            ("DELETE", "/admin/conversations/conv_owned_by_2"),
        ):
            assert client.request(method, path, headers={"x-session-token": t_an1}).status_code == 403
        assert client.post(f"/analyst/reassign/{asg2_id}?new_analyst_id={admin_id}", headers={"x-session-token": t_an1}).status_code == 403

        # ANALYST object-level ownership checks
        assert client.get(f"/analyst/queue?assigned_to={analyst2_id}", headers={"x-session-token": t_an1}).status_code == 403
        assert client.get("/conversation/conv_owned_by_2", headers={"x-session-token": t_an1}).status_code == 403
        assert (
            client.post(
                "/analyst/bulk-action",
                headers={"x-session-token": t_an1},
                json={"assignment_ids": [asg2_id], "action": "MONITOR", "comment": "tamper"},
            ).status_code
            == 403
        )

        # AUDITOR rejected on write/admin endpoints, allowed on exports and read-only conversation
        assert client.get("/admin/users", headers={"x-session-token": t_aud}).status_code == 403
        assert client.post("/analyst/decision", headers={"x-session-token": t_aud}, json={"audit_id": "aud_owned_2", "action": "ALLOW"}).status_code == 403
        assert client.post("/analyst/bulk-action", headers={"x-session-token": t_aud}, json={"assignment_ids": [asg2_id], "action": "MONITOR"}).status_code == 403
        assert client.get("/admin/export/audit-report", headers={"x-session-token": t_aud}).status_code == 200
        assert client.get("/conversation/conv_owned_by_2", headers={"x-session-token": t_aud}).status_code == 200

        # Machine API key rejected on privileged/human endpoints
        for method, path in (
            ("GET", "/admin/users"),
            ("GET", "/analyst/queue"),
            ("GET", "/conversation/conv_owned_by_2"),
            ("GET", "/alerts/stream"),
            ("GET", "/internal/analytics/summary"),
            ("GET", "/auth/me"),
            ("POST", "/auth/logout"),
        ):
            assert client.request(method, path, headers={"x-api-key": "test-api-key"}).status_code == 403

        # ADMIN retains access
        assert client.get("/admin/users", headers={"x-session-token": t_admin}).status_code == 200
    finally:
        asyncio.run(engine.dispose())


def test_put_admin_rules_schema_validation(tmp_path, client):
    engine, session_factory, override = _setup_sqlite_db(tmp_path)
    _provision_user(
        session_factory,
        email="admin@g.local",
        password="AdminPassword!1",
        role="ADMIN",
        is_platform_admin=True,
    )
    client.app.dependency_overrides[get_db] = override
    rules_file = Path("config/rules.yaml")
    original_rules = rules_file.read_text(encoding="utf-8")

    try:
        t_admin = client.post("/auth/login", json={"organization_slug": "guardaxis-test", "email": "admin@g.local", "password": "AdminPassword!1"}).json()["session_token"]

        invalid_payloads = [
            "not: [valid: yaml",
            "foo: bar\n",
            "rules: []\n",
            "rules:\n  - id: R-1\n    name: Bad Verdict\n    verdict: ALLOW\n    priority: 1\n    match_type: signal\n    conditions: [bypass_request]\n",
            "rules:\n  - id: R-1\n    name: Bad Match\n    verdict: BLOCK\n    priority: 1\n    match_type: magic\n    conditions: [bypass_request]\n",
            "rules:\n  - id: R-1\n    name: Bad Regex\n    verdict: BLOCK\n    priority: 1\n    match_type: regex\n    conditions: ['[unclosed']\n",
            "rules:\n  - id: R-1\n    name: One\n    verdict: BLOCK\n    priority: 1\n    match_type: signal\n    conditions: [a]\n  - id: R-1\n    name: Dup\n    verdict: BLOCK\n    priority: 2\n    match_type: signal\n    conditions: [b]\n",
        ]
        for bad_yaml in invalid_payloads:
            resp = client.put("/admin/rules", headers={"x-session-token": t_admin}, json={"yaml_text": bad_yaml})
            assert resp.status_code == 422
            assert rules_file.read_text(encoding="utf-8") == original_rules

        valid_resp = client.put("/admin/rules", headers={"x-session-token": t_admin}, json={"yaml_text": original_rules})
        assert valid_resp.status_code == 200
        assert valid_resp.json()["rule_count"] == 6
    finally:
        rules_file.write_text(original_rules, encoding="utf-8")
        asyncio.run(engine.dispose())


def test_sqlite_multiworker_and_nonlocal_startup_guards(monkeypatch):
    # SQLite + WEB_CONCURRENCY=2 fails closed at startup
    monkeypatch.setenv("WEB_CONCURRENCY", "2")
    monkeypatch.setattr(settings, "DATABASE_URL", "sqlite+aiosqlite:///tmp/test.sqlite3")
    with pytest.raises(RuntimeError, match="Multi-worker SQLite"):
        validate_runtime_safety()

    with pytest.raises(RuntimeError, match="Multi-worker SQLite"):
        with TestClient(app):
            pass

    # SQLite + non-local ENVIRONMENT fails closed at startup
    monkeypatch.setenv("WEB_CONCURRENCY", "1")
    monkeypatch.setattr(settings, "REDIS_DSN", "rediss://:prod-redis-pass@redis.internal:6379/0")
    monkeypatch.setattr(settings, "ENVIRONMENT", "production")
    with pytest.raises(RuntimeError, match="SQLite is restricted"):
        validate_runtime_safety()

    # PostgreSQL + WEB_CONCURRENCY=2 + initialized Redis passes guard
    monkeypatch.setenv("WEB_CONCURRENCY", "2")
    monkeypatch.setattr(settings, "DATABASE_URL", "postgresql+asyncpg://user@localhost:5432/guardaxis")
    monkeypatch.setattr("backend.main.redis_manager._client", object())
    validate_runtime_safety()


def test_compliance_exporter_resolves_secret_lazily(monkeypatch):
    initial_key_id = compliance_exporter.envelope.key_id
    monkeypatch.setattr(
        settings,
        "EXPORT_ENCRYPTION_SECRET",
        "runtime-rotated-export-secret-0123456789abcdef",
    )
    rotated_env = compliance_exporter.envelope
    assert rotated_env.key_id != initial_key_id
    assert not hasattr(rotated_env, "secret")
    sealed = rotated_env.seal_bytes(b"ok", aad={"k": "v"})
    assert rotated_env.open_bytes(sealed) == b"ok"

    orig_env = settings.ENVIRONMENT
    orig_secret = settings.EXPORT_ENCRYPTION_SECRET
    try:
        object.__setattr__(settings, "ENVIRONMENT", "production")
        object.__setattr__(settings, "EXPORT_ENCRYPTION_SECRET", "")
        with pytest.raises(ValueError, match="EXPORT_ENCRYPTION_SECRET"):
            _ = compliance_exporter.envelope
    finally:
        object.__setattr__(settings, "ENVIRONMENT", orig_env)
        object.__setattr__(settings, "EXPORT_ENCRYPTION_SECRET", orig_secret)


def test_cross_analyst_ownership_queue_fallback_multiturn_and_unassigned(tmp_path, client):
    engine, session_factory, override = _setup_sqlite_db(tmp_path)
    _provision_user(session_factory, email="admin@g.local", password="AdminPassword!1", role="ADMIN")
    analyst1_id = _provision_user(session_factory, email="an1@g.local", password="AnalystPassword!1", role="ANALYST")
    analyst2_id = _provision_user(session_factory, email="an2@g.local", password="AnalystPassword!2", role="ANALYST")
    _provision_user(session_factory, email="aud@g.local", password="AuditorPassword!1", role="AUDITOR")

    asg2_id = _seed_case(session_factory, conv_id="conv_owned_by_2", audit_id="aud_owned_2", assigned_to=analyst2_id)
    asg1_id = _seed_case(session_factory, conv_id="conv_owned_by_1", audit_id="aud_owned_1", assigned_to=analyst1_id)

    # Multi-turn case: turn 1 assigned to analyst2, turn 2 has its own AuditLog without a separate assignment row
    async def _seed_extra() -> None:
        async with session_factory() as session:
            tenant_id = "org_guardaxis-test"
            app_id = "app_guardaxis-test"
            session.add(Message(tenant_id=tenant_id, conv_id="conv_owned_by_2", turn=2, role="user", content="Turn 2 follow-up"))
            session.add(
                AuditLog(
                    tenant_id=tenant_id,
                    application_id=app_id,
                    audit_id="aud_owned_2_turn2",
                    conv_id="conv_owned_by_2",
                    turn=2,
                    verdict="BLOCK",
                    score=90.0,
                    confidence=0.9,
                    prev_hash="a" * 64,
                    content_hash="b" * 64,
                )
            )
            # Unassigned case (no assignment row at all)
            session.add(Conversation(tenant_id=tenant_id, application_id=app_id, conv_id="conv_unassigned", user_id="enduser_2", platform="web"))
            session.add(Message(tenant_id=tenant_id, conv_id="conv_unassigned", turn=1, role="user", content="Unassigned message"))
            session.add(
                AuditLog(
                    tenant_id=tenant_id,
                    application_id=app_id,
                    audit_id="aud_unassigned",
                    conv_id="conv_unassigned",
                    turn=1,
                    verdict="ESCALATE",
                    score=65.0,
                    confidence=0.7,
                    prev_hash="0" * 64,
                    content_hash="c" * 64,
                )
            )
            await session.commit()

    asyncio.run(_seed_extra())
    client.app.dependency_overrides[get_db] = override

    try:
        t_admin = client.post("/auth/login", json={"organization_slug": "guardaxis-test", "email": "admin@g.local", "password": "AdminPassword!1"}).json()["session_token"]
        t_an1 = client.post("/auth/login", json={"organization_slug": "guardaxis-test", "email": "an1@g.local", "password": "AnalystPassword!1"}).json()["session_token"]
        t_an2 = client.post("/auth/login", json={"organization_slug": "guardaxis-test", "email": "an2@g.local", "password": "AnalystPassword!2"}).json()["session_token"]
        t_aud = client.post("/auth/login", json={"organization_slug": "guardaxis-test", "email": "aud@g.local", "password": "AuditorPassword!1"}).json()["session_token"]

        # Queue fallback must never expose analyst2's or unassigned cases to analyst1
        q_an1 = client.get("/analyst/queue?conv_id=conv_owned_by_2", headers={"x-session-token": t_an1})
        assert q_an1.status_code == 200
        assert q_an1.json() == []

        q_unassigned = client.get("/analyst/queue?conv_id=conv_unassigned", headers={"x-session-token": t_an1})
        assert q_unassigned.status_code == 200
        assert q_unassigned.json() == []

        # Multi-turn ownership: analyst1 blocked on turn 2 audit_id & conversation; analyst2 allowed
        assert client.get("/conversation/conv_owned_by_2", headers={"x-session-token": t_an1}).status_code == 403
        assert client.get("/analyst/case/aud_owned_2_turn2", headers={"x-session-token": t_an1}).status_code == 403
        assert (
            client.post(
                "/analyst/action",
                headers={"x-session-token": t_an1},
                json={"audit_id": "aud_owned_2_turn2", "action": "ALLOW"},
            ).status_code
            == 403
        )
        assert client.get("/analyst/case/aud_owned_2_turn2", headers={"x-session-token": t_an2}).status_code == 200

        # Explicit unassigned policy: ANALYST denied (403), ADMIN allowed (200), AUDITOR read-only allowed (200)
        assert client.get("/conversation/conv_unassigned", headers={"x-session-token": t_an1}).status_code == 403
        assert client.get("/analyst/case/aud_unassigned", headers={"x-session-token": t_an1}).status_code == 403
        assert (
            client.post(
                "/analyst/action",
                headers={"x-session-token": t_an1},
                json={"audit_id": "aud_unassigned", "action": "ALLOW"},
            ).status_code
            == 403
        )
        assert client.get("/conversation/conv_unassigned", headers={"x-session-token": t_admin}).status_code == 200
        assert client.get("/conversation/conv_unassigned", headers={"x-session-token": t_aud}).status_code == 200

        # Mismatched assignment_id and audit_id rejected even when both belong to analyst1/analyst2
        mismatch = client.post(
            "/analyst/action",
            headers={"x-session-token": t_an1},
            json={"assignment_id": asg1_id, "audit_id": "aud_owned_2", "action": "ALLOW"},
        )
        assert mismatch.status_code == 400

        # Cross-analyst bulk action with one owned and one unowned assignment is rejected
        bulk_mixed = client.post(
            "/analyst/bulk-action",
            headers={"x-session-token": t_an1},
            json={"assignment_ids": [asg1_id, asg2_id], "action": "MONITOR", "comment": "Mixed"},
        )
        assert bulk_mixed.status_code == 403
    finally:
        asyncio.run(engine.dispose())


def test_sqlite_worker_detection_and_process_lock(tmp_path, monkeypatch):
    from backend.main import _acquire_sqlite_process_lock, _release_sqlite_process_lock
    from sqlalchemy.engine import make_url

    monkeypatch.setattr(settings, "DATABASE_URL", f"sqlite+aiosqlite:///{(tmp_path / 'lock.sqlite3').as_posix()}")

    for bad_workers in ("0", "-1", "notanint"):
        monkeypatch.setenv("WEB_CONCURRENCY", bad_workers)
        with pytest.raises(RuntimeError, match="Invalid WEB_CONCURRENCY"):
            validate_runtime_safety()

    monkeypatch.setenv("WEB_CONCURRENCY", "1")
    monkeypatch.setenv("UVICORN_WORKERS", "2")
    with pytest.raises(RuntimeError, match="Multi-worker SQLite"):
        validate_runtime_safety()

    monkeypatch.delenv("UVICORN_WORKERS", raising=False)
    monkeypatch.setenv("GUNICORN_CMD_ARGS", "--workers=3")
    with pytest.raises(RuntimeError, match="Multi-worker SQLite"):
        validate_runtime_safety()

    monkeypatch.delenv("GUNICORN_CMD_ARGS", raising=False)
    db_url = make_url(settings.DATABASE_URL)
    lock_handle = _acquire_sqlite_process_lock(db_url)
    try:
        with pytest.raises(RuntimeError, match="Multi-worker SQLite"):
            _acquire_sqlite_process_lock(db_url)
    finally:
        _release_sqlite_process_lock(lock_handle)


def test_redis_production_requirements_and_fail_closed(monkeypatch):
    from backend.services.redis_manager import RedisManager, SessionStoreUnavailableError

    # Non-local Settings require non-empty authenticated REDIS_DSN
    with pytest.raises(ValueError, match="REDIS_DSN"):
        type(settings).model_validate(
            {
                **settings.model_dump(),
                "ENVIRONMENT": "production",
                "EXPORT_ENCRYPTION_SECRET": "prod-export-secret-0123456789abcdef0123456789",
                "REDIS_DSN": "",
            }
        )
    with pytest.raises(ValueError, match="authentication credentials"):
        type(settings).model_validate(
            {
                **settings.model_dump(),
                "ENVIRONMENT": "production",
                "EXPORT_ENCRYPTION_SECRET": "prod-export-secret-0123456789abcdef0123456789",
                "REDIS_DSN": "redis://redis.internal:6379/0",
            }
        )

    # Empty-DSN RedisManager never falls back to memory in non-local environments
    empty_rm = RedisManager("")
    orig_env = settings.ENVIRONMENT
    try:
        object.__setattr__(settings, "ENVIRONMENT", "production")
        with pytest.raises(SessionStoreUnavailableError):
            asyncio.run(empty_rm.create_session(analyst_id="u1", email="u1@g.local", roles=["ANALYST"]))
        with pytest.raises(SessionStoreUnavailableError):
            asyncio.run(empty_rm.validate_session("tok"))
        with pytest.raises(SessionStoreUnavailableError):
            asyncio.run(empty_rm.revoke_session("tok"))
        with pytest.raises(SessionStoreUnavailableError):
            asyncio.run(empty_rm.revoke_user_sessions("u1"))
    finally:
        object.__setattr__(settings, "ENVIRONMENT", orig_env)


def test_authenticated_redis_session_lifecycle_when_configured():
    from urllib.parse import urlsplit, urlunsplit
    from backend.services.redis_manager import RedisManager, SessionStoreUnavailableError

    auth_dsn = os.environ.get("GUARDAXIS_TEST_AUTH_REDIS_DSN", "").strip()
    if not auth_dsn:
        pytest.skip("GUARDAXIS_TEST_AUTH_REDIS_DSN not set; authenticated Redis/Valkey instance unavailable.")

    live_rm = RedisManager(auth_dsn)
    assert live_rm.is_redis_available

    async def _exercise() -> None:
        try:
            # 1. Create & validate session
            token1 = await live_rm.create_session(
                analyst_id="auth_redis_user",
                email="auth_redis@guardaxis.local",
                roles=["ANALYST"],
                ttl_seconds=30,
            )
            data1 = await live_rm.validate_session(token1)
            assert data1 is not None
            assert data1["analyst_id"] == "auth_redis_user"

            # 2. Revoke single session and verify rejection
            await live_rm.revoke_session(token1)
            assert await live_rm.validate_session(token1) is None

            # 3. Create multiple sessions, revoke all for user, and verify all are rejected
            token2 = await live_rm.create_session(
                analyst_id="auth_redis_user",
                email="auth_redis@guardaxis.local",
                roles=["ANALYST"],
                ttl_seconds=30,
            )
            token3 = await live_rm.create_session(
                analyst_id="auth_redis_user",
                email="auth_redis@guardaxis.local",
                roles=["ANALYST"],
                ttl_seconds=30,
            )
            assert await live_rm.validate_session(token2) is not None
            assert await live_rm.validate_session(token3) is not None
            await live_rm.revoke_user_sessions("auth_redis_user")
            assert await live_rm.validate_session(token2) is None
            assert await live_rm.validate_session(token3) is None

            # 4. Confirm in-memory fallback was never used
            assert live_rm._memory_sessions == {}

            # 5. Confirm unauthenticated client against the same endpoint fails closed
            parsed = urlsplit(auth_dsn)
            host_port = f"{parsed.hostname}:{parsed.port or 6379}"
            unauth_dsn = urlunsplit((parsed.scheme, host_port, parsed.path or "/0", "", ""))
            unauth_rm = RedisManager(unauth_dsn)
            try:
                with pytest.raises(SessionStoreUnavailableError):
                    await unauth_rm.create_session(
                        analyst_id="unauth_user",
                        email="unauth@guardaxis.local",
                        roles=["ANALYST"],
                    )
            finally:
                if unauth_rm._client is not None:
                    await unauth_rm._client.aclose()
        finally:
            if live_rm._client is not None:
                await live_rm._client.aclose()

    asyncio.run(_exercise())


def test_redos_validation_and_bounded_evaluation(tmp_path, client):
    import time
    from backend.pipeline.preprocessor import Preprocessor
    from backend.pipeline.rules_engine import PolicyEngine, RuleDefinition
    from backend.pipeline.signal_extractor import SignalResult

    engine, session_factory, override = _setup_sqlite_db(tmp_path)
    _provision_user(
        session_factory,
        email="admin@g.local",
        password="AdminPassword!1",
        role="ADMIN",
        is_platform_admin=True,
    )
    client.app.dependency_overrides[get_db] = override
    rules_file = Path("config/rules.yaml")
    original_rules = rules_file.read_text(encoding="utf-8")

    try:
        t_admin = client.post("/auth/login", json={"organization_slug": "guardaxis-test", "email": "admin@g.local", "password": "AdminPassword!1"}).json()["session_token"]
        for evil in ("(a+)+$", "([a-zA-Z]+)*$", "(a|aa)+$", "a" * 600):
            bad_yaml = (
                "rules:\n"
                "  - id: R-EVIL\n"
                "    name: ReDoS\n"
                "    verdict: BLOCK\n"
                "    priority: 1\n"
                "    match_type: regex\n"
                f"    conditions: ['{evil}']\n"
            )
            resp = client.put("/admin/rules", headers={"x-session-token": t_admin}, json={"yaml_text": bad_yaml})
            assert resp.status_code == 422
            assert rules_file.read_text(encoding="utf-8") == original_rules

        # Verify PolicyEngine evaluates pathological patterns in bounded time
        pe = PolicyEngine()
        evil_rule = RuleDefinition(
            id="R-TEST",
            name="Evil",
            verdict="BLOCK",
            priority=1,
            match_type="regex",
            conditions=["(a+)+$"],
        )
        adversarial = "a" * 40 + "!"
        start = time.perf_counter()
        assert pe._check_regex_rule(evil_rule, adversarial) is False
        assert (time.perf_counter() - start) < 0.5
        # Verify existing R-009 card regex semantics remain intact
        card_res = pe.check(
            Preprocessor().process("my card is 4111 2222 3333 4444", []),
            SignalResult(),
        )
        assert "R-009" in card_res.fired_rules
    finally:
        rules_file.write_text(original_rules, encoding="utf-8")
        asyncio.run(engine.dispose())


def test_admin_config_atomic_validation(tmp_path, client):
    engine, session_factory, override = _setup_sqlite_db(tmp_path)
    _provision_user(
        session_factory,
        email="admin@g.local",
        password="AdminPassword!1",
        role="ADMIN",
        is_platform_admin=True,
    )
    client.app.dependency_overrides[get_db] = override

    orig_timeout = settings.LLM_TIMEOUT_SECONDS
    orig_pass = settings.PASS_THRESHOLD
    orig_escalate = settings.ESCALATE_THRESHOLD
    orig_block = settings.BLOCK_THRESHOLD
    orig_policy_snapshot = policy_runtime_module.policy_runtime.snapshot()

    try:
        t_admin = client.post("/auth/login", json={"organization_slug": "guardaxis-test", "email": "admin@g.local", "password": "AdminPassword!1"}).json()["session_token"]
        bad = client.put(
            "/admin/config",
            headers={"x-session-token": t_admin},
            json={
                "llm_timeout_seconds": 99.0,
                "pass_threshold": 80,
                "escalate_threshold": 60,
            },
        )
        assert bad.status_code == 422
        assert settings.LLM_TIMEOUT_SECONDS == orig_timeout
        assert settings.PASS_THRESHOLD == orig_pass
        assert settings.ESCALATE_THRESHOLD == orig_escalate

        good = client.put(
            "/admin/config",
            headers={"x-session-token": t_admin},
            json={"pass_threshold": 40, "escalate_threshold": 60, "block_threshold": 85},
        )
        assert good.status_code == 200
        assert settings.PASS_THRESHOLD == 40
        assert settings.ESCALATE_THRESHOLD == 60
        assert settings.BLOCK_THRESHOLD == 85
    finally:
        object.__setattr__(settings, "LLM_TIMEOUT_SECONDS", orig_timeout)
        object.__setattr__(settings, "PASS_THRESHOLD", orig_pass)
        object.__setattr__(settings, "ESCALATE_THRESHOLD", orig_escalate)
        object.__setattr__(settings, "BLOCK_THRESHOLD", orig_block)
        policy_runtime_module.policy_runtime._snapshot = orig_policy_snapshot
        asyncio.run(engine.dispose())


def test_alert_stream_isolation_and_cors(tmp_path, client):
    from backend.middleware.rbac import build_role_context
    from backend.routers.alerts import _is_alert_visible_to_operator

    an1_ctx = build_role_context(analyst_id="an1", email="an1@g.local", roles=["ANALYST"], auth_type="session")
    admin_ctx = build_role_context(analyst_id="adm", email="adm@g.local", roles=["ADMIN"], auth_type="session")
    aud_ctx = build_role_context(analyst_id="aud", email="aud@g.local", roles=["AUDITOR"], auth_type="session")

    ev_an1 = {"conv_id": "c1", "assigned_to": "an1"}
    ev_an2 = {"conv_id": "c2", "assigned_to": "an2"}
    ev_unassigned = {"conv_id": "c3", "assigned_to": None}

    assert _is_alert_visible_to_operator(ev_an1, an1_ctx) is True
    assert _is_alert_visible_to_operator(ev_an2, an1_ctx) is False
    assert _is_alert_visible_to_operator(ev_unassigned, an1_ctx) is False
    assert _is_alert_visible_to_operator(ev_an2, admin_ctx) is True
    assert _is_alert_visible_to_operator(ev_an2, aud_ctx) is True

    # Verify /alerts/stream CORS policy (no wildcard '*', only configured origins)
    engine, session_factory, override = _setup_sqlite_db(tmp_path)
    _provision_user(session_factory, email="admin@g.local", password="AdminPassword!1", role="ADMIN")
    client.app.dependency_overrides[get_db] = override
    try:
        t_admin = client.post("/auth/login", json={"organization_slug": "guardaxis-test", "email": "admin@g.local", "password": "AdminPassword!1"}).json()["session_token"]
        from backend.core.queue import alert_queue
        import asyncio as _asyncio

        async def _check_cors():
            from starlette.requests import Request
            from backend.routers.alerts import alerts_stream

            scope_ok = {
                "type": "http",
                "method": "GET",
                "path": "/alerts/stream",
                "headers": [(b"origin", b"http://localhost:5173")],
            }
            resp_ok = await alerts_stream(Request(scope_ok), identity=admin_ctx)
            assert resp_ok.headers.get("access-control-allow-origin") == "http://localhost:5173"

            scope_bad = {
                "type": "http",
                "method": "GET",
                "path": "/alerts/stream",
                "headers": [(b"origin", b"https://evil.example")],
            }
            resp_bad = await alerts_stream(Request(scope_bad), identity=admin_ctx)
            assert "access-control-allow-origin" not in resp_bad.headers

        _asyncio.run(_check_cors())
        assert t_admin
    finally:
        asyncio.run(engine.dispose())
