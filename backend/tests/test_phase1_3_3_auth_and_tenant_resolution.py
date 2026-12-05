"""
Phase 1.3.3: Trusted authentication & organization-scoped tenant resolution tests.
"""
from __future__ import annotations

import asyncio
import os
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from sqlalchemy import create_engine, text
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", ".."))

from backend.db.database import Base, get_db
from backend.db.models import (
    AnalystUser,
    Application,
    ApplicationApiKey,
    AuditLog,
    Organization,
    OrganizationMembership,
    UserRole,
)
from backend.security.auth import hash_api_key
from backend.security.passwords import hash_password
from backend.services.redis_manager import RedisManager, SessionStoreUnavailableError, redis_manager
from config.settings import settings


def _setup_sqlite_db(tmp_path: Path):
    db_path = tmp_path / "phase1_3_3_test.sqlite3"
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


def test_mandatory_org_slug_and_generic_login_failures(tmp_path, client):
    engine, session_factory, override = _setup_sqlite_db(tmp_path)

    async def _seed() -> None:
        async with session_factory() as session:
            org_active = Organization(id="org_a", slug="org-a", name="Org A", status="active")
            org_inactive = Organization(id="org_off", slug="org-off", name="Org Off", status="inactive")
            org_no_mem = Organization(id="org_b", slug="org-b", name="Org B", status="active")
            session.add_all([org_active, org_inactive, org_no_mem])
            await session.flush()

            u_ok = AnalystUser(
                id="u_ok",
                email="user@g.local",
                display_name="User",
                password_hash=hash_password("ValidPass!123"),
                password_updated_at=datetime.now(timezone.utc),
                status="active",
                is_active=True,
            )
            u_inact = AnalystUser(
                id="u_inact",
                email="inactive@g.local",
                display_name="Inactive",
                password_hash=hash_password("ValidPass!123"),
                password_updated_at=datetime.now(timezone.utc),
                status="inactive",
                is_active=False,
            )
            session.add_all([u_ok, u_inact])
            await session.flush()

            session.add(OrganizationMembership(tenant_id="org_a", analyst_id="u_ok", status="active", is_active=True))
            session.add(OrganizationMembership(tenant_id="org_off", analyst_id="u_ok", status="active", is_active=True))
            session.add(OrganizationMembership(tenant_id="org_a", analyst_id="u_inact", status="active", is_active=True))
            # Inactive membership in org_b
            session.add(OrganizationMembership(tenant_id="org_b", analyst_id="u_ok", status="inactive", is_active=False))
            await session.flush()
            session.add(UserRole(tenant_id="org_a", analyst_id="u_ok", role_name="ANALYST"))
            await session.commit()

    asyncio.run(_seed())
    client.app.dependency_overrides[get_db] = override

    try:
        # Missing organization_slug -> 422
        assert (
            client.post("/auth/login", json={"email": "user@g.local", "password": "ValidPass!123"}).status_code
            == 422
        )

        # All invalid login conditions return identical generic 401
        cases = [
            {"organization_slug": "nonexistent", "email": "user@g.local", "password": "ValidPass!123"},
            {"organization_slug": "org-off", "email": "user@g.local", "password": "ValidPass!123"},
            {"organization_slug": "org-a", "email": "unknown@g.local", "password": "ValidPass!123"},
            {"organization_slug": "org-a", "email": "user@g.local", "password": "WrongPassword!1"},
            {"organization_slug": "org-a", "email": "inactive@g.local", "password": "ValidPass!123"},
            {"organization_slug": "org-b", "email": "user@g.local", "password": "ValidPass!123"},
        ]
        for payload in cases:
            resp = client.post("/auth/login", json=payload)
            assert resp.status_code == 401
            assert resp.json() == {"detail": "Invalid email or password."}
    finally:
        asyncio.run(engine.dispose())


def test_multi_org_login_isolation_immediate_role_and_membership_revocation(tmp_path, client):
    engine, session_factory, override = _setup_sqlite_db(tmp_path)

    async def _seed() -> None:
        async with session_factory() as session:
            session.add_all(
                [
                    Organization(id="org_a", slug="org-a", name="Org A", status="active"),
                    Organization(id="org_b", slug="org-b", name="Org B", status="active"),
                ]
            )
            await session.flush()
            session.add_all(
                [
                    AnalystUser(
                        id="multi_user",
                        email="multi@g.local",
                        display_name="Multi",
                        password_hash=hash_password("MultiPass!123"),
                        password_updated_at=datetime.now(timezone.utc),
                        status="active",
                        is_active=True,
                    ),
                    AnalystUser(
                        id="admin_a",
                        email="adma@g.local",
                        display_name="Admin A",
                        password_hash=hash_password("AdminPass!123"),
                        password_updated_at=datetime.now(timezone.utc),
                        status="active",
                        is_active=True,
                    ),
                ]
            )
            await session.flush()
            session.add_all(
                [
                    OrganizationMembership(tenant_id="org_a", analyst_id="multi_user"),
                    OrganizationMembership(tenant_id="org_b", analyst_id="multi_user"),
                    OrganizationMembership(tenant_id="org_a", analyst_id="admin_a"),
                ]
            )
            await session.flush()
            session.add_all(
                [
                    UserRole(tenant_id="org_a", analyst_id="multi_user", role_name="ADMIN"),
                    UserRole(tenant_id="org_b", analyst_id="multi_user", role_name="ANALYST"),
                    UserRole(tenant_id="org_a", analyst_id="admin_a", role_name="ADMIN"),
                ]
            )
            await session.commit()

    asyncio.run(_seed())
    client.app.dependency_overrides[get_db] = override

    try:
        login_a = client.post(
            "/auth/login",
            json={"organization_slug": "org-a", "email": "multi@g.local", "password": "MultiPass!123"},
        )
        login_b = client.post(
            "/auth/login",
            json={"organization_slug": "org-b", "email": "multi@g.local", "password": "MultiPass!123"},
        )
        assert login_a.status_code == 200
        assert login_b.status_code == 200
        tok_a = login_a.json()["session_token"]
        tok_b = login_b.json()["session_token"]

        assert login_a.json()["tenant_id"] == "org_a"
        assert login_a.json()["roles"] == ["ADMIN"]
        assert login_b.json()["tenant_id"] == "org_b"
        assert login_b.json()["roles"] == ["ANALYST"]

        # Org A ADMIN token works on admin route; Org B ANALYST token is rejected (403)
        assert client.get("/admin/users", headers={"x-session-token": tok_a}).status_code == 200
        assert client.get("/admin/users", headers={"x-session-token": tok_b}).status_code == 403

        # Admin A downgrades multi_user in Org A from ADMIN -> ANALYST
        tok_admin_a = client.post(
            "/auth/login",
            json={"organization_slug": "org-a", "email": "adma@g.local", "password": "AdminPass!123"},
        ).json()["session_token"]
        patch_resp = client.patch(
            "/admin/users/multi_user",
            headers={"x-session-token": tok_admin_a},
            json={"role": "ANALYST"},
        )
        assert patch_resp.status_code == 200
        # Org A session revoked on role downgrade (401), while Org B session still works!
        assert client.get("/auth/me", headers={"x-session-token": tok_a}).status_code == 401
        assert client.get("/auth/me", headers={"x-session-token": tok_b}).status_code == 200

        # Re-login to Org A as ANALYST, then verify DB-level role change takes effect immediately on next request
        tok_a2 = client.post(
            "/auth/login",
            json={"organization_slug": "org-a", "email": "multi@g.local", "password": "MultiPass!123"},
        ).json()["session_token"]
        assert client.get("/auth/me", headers={"x-session-token": tok_a2}).json()["roles"] == ["ANALYST"]

        async def _mutate_role_and_membership() -> None:
            from sqlalchemy import update

            async with session_factory() as session:
                await session.execute(
                    update(UserRole)
                    .where(UserRole.tenant_id == "org_a")
                    .where(UserRole.analyst_id == "multi_user")
                    .values(role_name="AUDITOR")
                )
                await session.commit()

        asyncio.run(_mutate_role_and_membership())
        assert client.get("/auth/me", headers={"x-session-token": tok_a2}).json()["roles"] == ["AUDITOR"]

        # Deactivating membership in Org A takes effect immediately on next request, Org B stays active
        assert (
            client.delete("/admin/users/multi_user", headers={"x-session-token": tok_admin_a}).status_code == 200
        )
        assert client.get("/auth/me", headers={"x-session-token": tok_a2}).status_code == 401
        assert client.get("/auth/me", headers={"x-session-token": tok_b}).status_code == 200

        # Once Org A membership is deactivated, Org A admin cannot reset global password (404),
        # and Org B's active session remains intact.
        assert (
            client.post(
                "/admin/users/multi_user/password",
                headers={"x-session-token": tok_admin_a},
                json={"password": "NewMultiPass!456"},
            ).status_code
            == 404
        )
        assert client.get("/auth/me", headers={"x-session-token": tok_b}).status_code == 200
    finally:
        asyncio.run(engine.dispose())


def test_db_backed_machine_api_keys_metrics_isolation_and_nonlocal_rejection(tmp_path, monkeypatch, client):
    engine, session_factory, override = _setup_sqlite_db(tmp_path)
    raw_key_a1 = "gx_live_a1_secret_token"
    raw_key_a2 = "gx_live_a2_secret_token"
    raw_key_revoked = "gx_revoked_secret_token"
    raw_key_expired = "gx_expired_secret_token"

    async def _seed() -> None:
        async with session_factory() as session:
            session.add_all(
                [
                    Organization(id="org_a", slug="org-a", name="Org A", status="active"),
                    Organization(id="org_b", slug="org-b", name="Org B", status="active"),
                ]
            )
            await session.flush()
            session.add_all(
                [
                    Application(id="app_a1", tenant_id="org_a", name="App A1", slug="app-a1"),
                    Application(id="app_a2", tenant_id="org_a", name="App A2", slug="app-a2"),
                    Application(id="app_b1", tenant_id="org_b", name="App B1", slug="app-b1"),
                ]
            )
            await session.flush()
            session.add_all(
                [
                    ApplicationApiKey(
                        id="k_a1",
                        tenant_id="org_a",
                        application_id="app_a1",
                        name="key-a1",
                        key_prefix="gx_live_a1",
                        key_hash=hash_api_key(raw_key_a1),
                        is_active=True,
                    ),
                    ApplicationApiKey(
                        id="k_a2",
                        tenant_id="org_a",
                        application_id="app_a2",
                        name="key-a2",
                        key_prefix="gx_live_a2",
                        key_hash=hash_api_key(raw_key_a2),
                        is_active=True,
                    ),
                    ApplicationApiKey(
                        id="k_rev",
                        tenant_id="org_a",
                        application_id="app_a1",
                        name="key-rev",
                        key_prefix="gx_revoked",
                        key_hash=hash_api_key(raw_key_revoked),
                        is_active=False,
                    ),
                    ApplicationApiKey(
                        id="k_exp",
                        tenant_id="org_a",
                        application_id="app_a1",
                        name="key-exp",
                        key_prefix="gx_expired",
                        key_hash=hash_api_key(raw_key_expired),
                        is_active=True,
                        expires_at=datetime.now(timezone.utc) - timedelta(minutes=5),
                    ),
                ]
            )
            now = datetime.now(timezone.utc)
            session.add_all(
                [
                    AuditLog(
                        tenant_id="org_a",
                        application_id="app_a1",
                        audit_id="aud_a1",
                        conv_id="c_a1",
                        turn=1,
                        verdict="BLOCK",
                        score=90.0,
                        confidence=0.9,
                        prev_hash="0" * 64,
                        content_hash="1" * 64,
                        created_at=now,
                    ),
                    AuditLog(
                        tenant_id="org_a",
                        application_id="app_a2",
                        audit_id="aud_a2",
                        conv_id="c_a2",
                        turn=1,
                        verdict="PASS",
                        score=10.0,
                        confidence=0.9,
                        prev_hash="0" * 64,
                        content_hash="2" * 64,
                        created_at=now,
                    ),
                    AuditLog(
                        tenant_id="org_b",
                        application_id="app_b1",
                        audit_id="aud_b1",
                        conv_id="c_b1",
                        turn=1,
                        verdict="ESCALATE",
                        score=65.0,
                        confidence=0.8,
                        prev_hash="0" * 64,
                        content_hash="3" * 64,
                        created_at=now,
                    ),
                ]
            )
            await session.commit()

    asyncio.run(_seed())
    client.app.dependency_overrides[get_db] = override
    monkeypatch.setattr("backend.main.async_session_factory", session_factory)

    try:
        # Revoked and expired DB keys rejected
        assert client.get("/metrics", headers={"x-api-key": raw_key_revoked}).status_code == 401
        assert client.get("/metrics", headers={"x-api-key": raw_key_expired}).status_code == 401

        # Machine key cannot access human-only routes
        for method, path in (
            ("GET", "/admin/users"),
            ("GET", "/auth/me"),
            ("GET", "/alerts/stream"),
            ("GET", "/internal/analytics/summary"),
        ):
            assert client.request(method, path, headers={"x-api-key": raw_key_a1}).status_code == 403

        # Machine metrics strictly scoped to bound (tenant_id, application_id)
        m_a1 = client.get("/metrics", headers={"x-api-key": raw_key_a1})
        assert m_a1.status_code == 200
        assert m_a1.json()["total"] == 1
        assert m_a1.json()["block_count"] == 1
        assert m_a1.json()["pass_count"] == 0

        m_a2 = client.get("/metrics", headers={"x-api-key": raw_key_a2})
        assert m_a2.status_code == 200
        assert m_a2.json()["total"] == 1
        assert m_a2.json()["pass_count"] == 1
        assert m_a2.json()["block_count"] == 0

        # Legacy env API_KEYS rejected in non-local environments
        orig_env = settings.ENVIRONMENT
        orig_redis = settings.REDIS_DSN
        try:
            object.__setattr__(settings, "REDIS_DSN", "rediss://:prod-pass@redis.internal:6379/0")
            object.__setattr__(settings, "ENVIRONMENT", "production")
            assert settings.effective_api_keys == set()
            assert client.get("/metrics", headers={"x-api-key": "test-api-key"}).status_code == 401
            # DB-backed key still succeeds in non-local mode
            assert client.get("/metrics", headers={"x-api-key": raw_key_a1}).status_code == 200
        finally:
            object.__setattr__(settings, "ENVIRONMENT", orig_env)
            object.__setattr__(settings, "REDIS_DSN", orig_redis)
    finally:
        asyncio.run(engine.dispose())


def test_authenticated_redis_org_session_isolation():
    auth_dsn = os.environ.get("GUARDAXIS_TEST_AUTH_REDIS_DSN", "").strip()
    if not auth_dsn:
        pytest.skip("GUARDAXIS_TEST_AUTH_REDIS_DSN not set; authenticated Redis integration skipped.")

    rm = RedisManager(auth_dsn)
    assert rm.is_redis_available

    async def _run() -> None:
        try:
            tok_a = await rm.create_session(
                analyst_id="u_redis",
                tenant_id="org_a",
                email="u@g.local",
                roles=["ADMIN"],
                ttl_seconds=30,
            )
            tok_b = await rm.create_session(
                analyst_id="u_redis",
                tenant_id="org_b",
                email="u@g.local",
                roles=["ANALYST"],
                ttl_seconds=30,
            )
            assert (await rm.validate_session(tok_a))["tenant_id"] == "org_a"
            assert (await rm.validate_session(tok_b))["tenant_id"] == "org_b"

            # Org-specific revocation invalidates org_a only
            await rm.revoke_user_tenant_sessions("u_redis", "org_a")
            assert await rm.validate_session(tok_a) is None
            assert await rm.validate_session(tok_b) is not None

            # Global revocation invalidates org_b too
            await rm.revoke_user_sessions("u_redis")
            assert await rm.validate_session(tok_b) is None
        finally:
            if rm._client is not None:
                await rm._client.aclose()

    asyncio.run(_run())


def test_postgres_security_definer_and_preauth_lookup_adversarial(monkeypatch):
    pg_dsn = os.environ.get("GUARDAXIS_TEST_PG_DSN", "").strip()
    if not pg_dsn:
        pytest.skip("GUARDAXIS_TEST_PG_DSN not set; PostgreSQL SECURITY DEFINER verification skipped.")

    from alembic import command
    from alembic.config import Config

    sync_dsn = pg_dsn.replace("postgresql+asyncpg://", "postgresql://", 1)
    monkeypatch.setattr(settings, "DATABASE_URL", pg_dsn)
    cfg = Config(str(Path(__file__).resolve().parents[2] / "alembic.ini"))
    cfg.set_main_option("sqlalchemy.url", sync_dsn)
    command.upgrade(cfg, "0004_phase1_3_legacy_backfill")

    engine = create_engine(sync_dsn)
    try:
        with engine.begin() as conn:
            conn.execute(text("INSERT INTO organizations (id, slug, name) VALUES ('org_sd', 'org-sd', 'Org SD')"))
            conn.execute(
                text(
                    "INSERT INTO analysts (id, email, display_name, password_hash, status, is_active) "
                    "VALUES ('an_sd', 'sd@g.local', 'SD', 'hash', 'active', true)"
                )
            )
            conn.execute(
                text(
                    "INSERT INTO organization_memberships (id, tenant_id, analyst_id, status, is_active) "
                    "VALUES ('mem_sd', 'org_sd', 'an_sd', 'active', true)"
                )
            )

            # Create dedicated NOLOGIN NOBYPASSRLS function-owner role & runtime role in disposable DB
            conn.execute(text("CREATE ROLE gx_test_fn_owner NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS"))
            conn.execute(text("CREATE ROLE gx_test_app_role NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS"))
            conn.execute(text("GRANT USAGE ON SCHEMA public TO gx_test_fn_owner, gx_test_app_role"))
            conn.execute(
                text(
                    "GRANT SELECT ON public.organizations, public.analysts, public.organization_memberships "
                    "TO gx_test_fn_owner"
                )
            )
            conn.execute(
                text(
                    "CREATE OR REPLACE FUNCTION public.fn_test_resolve_login(p_org_slug text, p_email text) "
                    "RETURNS TABLE(tenant_id varchar, analyst_id varchar) "
                    "LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog, public AS $$ "
                    "SELECT o.id, a.id FROM public.organizations o "
                    "JOIN public.organization_memberships m ON m.tenant_id = o.id "
                    "JOIN public.analysts a ON a.id = m.analyst_id "
                    "WHERE o.slug = lower(trim(p_org_slug)) AND a.email = lower(trim(p_email)) "
                    "AND o.status = 'active' AND a.is_active = true AND m.is_active = true; "
                    "$$"
                )
            )
            conn.execute(text("ALTER FUNCTION public.fn_test_resolve_login(text, text) OWNER TO gx_test_fn_owner"))
            conn.execute(text("REVOKE ALL ON FUNCTION public.fn_test_resolve_login(text, text) FROM PUBLIC"))
            conn.execute(text("GRANT EXECUTE ON FUNCTION public.fn_test_resolve_login(text, text) TO gx_test_app_role"))

            # Verify role attributes: NOLOGIN, NOSUPERUSER, NOBYPASSRLS
            rol = conn.execute(
                text("SELECT rolcanlogin, rolsuper, rolbypassrls FROM pg_roles WHERE rolname = 'gx_test_fn_owner'")
            ).one()
            assert tuple(rol) == (False, False, False)

            # Verify fn_owner has zero privileges on tenant operational tables
            assert (
                conn.execute(
                    text("SELECT has_table_privilege('gx_test_fn_owner', 'public.conversations', 'SELECT')")
                ).scalar_one()
                is False
            )
            assert (
                conn.execute(
                    text("SELECT has_table_privilege('gx_test_fn_owner', 'public.audit_log', 'SELECT')")
                ).scalar_one()
                is False
            )

            # Verify public cannot execute the function
            assert (
                conn.execute(
                    text("SELECT has_function_privilege('public', 'public.fn_test_resolve_login(text, text)', 'EXECUTE')")
                ).scalar_one()
                is False
            )

            # Adversarial search_path shadowing test under gx_test_app_role
            conn.execute(text("CREATE SCHEMA evil_shadow"))
            conn.execute(
                text("CREATE TABLE evil_shadow.organizations (id varchar(64), slug varchar(64), status varchar(32))")
            )
            conn.execute(
                text("INSERT INTO evil_shadow.organizations VALUES ('evil_org', 'org-sd', 'active')")
            )
            conn.execute(text("GRANT USAGE ON SCHEMA evil_shadow TO gx_test_app_role"))
            conn.execute(text("SET LOCAL ROLE gx_test_app_role"))
            conn.execute(text("SET LOCAL search_path = evil_shadow, pg_catalog"))
            resolved = conn.execute(
                text("SELECT tenant_id, analyst_id FROM public.fn_test_resolve_login('org-sd', 'sd@g.local')")
            ).one()
            assert resolved == ("org_sd", "an_sd")
    finally:
        engine.dispose()
