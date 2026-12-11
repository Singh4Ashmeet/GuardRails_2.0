"""
Phase 1.3.5.7: Cross-tenant admin mutation authorization adversarial tests (PostgreSQL 18.3).
"""
from __future__ import annotations

import asyncio
import os
import sys
from pathlib import Path

import pytest
from alembic import command
from alembic.config import Config
from fastapi import HTTPException
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, select, text
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine
from sqlalchemy.pool import NullPool

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", ".."))

from backend.db import database as db_module
from backend.db.database import get_db, tenant_session
from backend.db.models import AnalystUser, OrganizationMembership
from backend.main import app
from backend.middleware.rbac import RoleContext
from backend.routers.admin import (
    AdminPasswordResetRequest,
    AdminUserRequest,
    AdminUserUpdateRequest,
    _require_tenant_analyst_for_mutation,
    create_user,
    deactivate_user,
    list_users,
    set_user_password,
    update_user,
)
from backend.security.passwords import hash_password
from backend.services.redis_manager import redis_manager
from config.settings import settings


def _require_pg_dsns() -> tuple[str, str]:
    mig_dsn = os.environ.get("GUARDAXIS_TEST_PG_MIGRATOR_DSN", "").strip()
    app_dsn = os.environ.get("GUARDAXIS_TEST_PG_APP_DSN", "").strip()
    if not mig_dsn or not app_dsn:
        pytest.skip(
            "GUARDAXIS_TEST_PG_MIGRATOR_DSN / GUARDAXIS_TEST_PG_APP_DSN not set; "
            "live PostgreSQL 18 Phase 1.3.5.7 admin authorization suite skipped."
        )
    return mig_dsn, app_dsn


def _reset_and_seed_pg_1357(mig_dsn: str, app_dsn: str) -> None:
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
                    "VALUES ('org_1357_a', 'org-1357-a', 'Org 1357 A', 'active'), "
                    "('org_1357_b', 'org-1357-b', 'Org 1357 B', 'active')"
                )
            )
            conn.execute(
                text(
                    "INSERT INTO analysts (id, email, display_name, password_hash, status, is_active) "
                    "VALUES "
                    "('ad_1357_a', 'admin_a@1357.local', 'Admin A', :pa, 'active', true), "
                    "('an_1357_a', 'only_a@1357.local', 'Only A', :pa, 'active', true), "
                    "('ad_1357_b', 'admin_b@1357.local', 'Admin B', :pb, 'active', true), "
                    "('an_1357_b', 'only_b@1357.local', 'Only B', :pb, 'active', true), "
                    "('an_1357_sh', 'shared@1357.local', 'Shared User', :ps, 'active', true)"
                ),
                {
                    "pa": hash_password("TenantAPass!123"),
                    "pb": hash_password("TenantBPass!123"),
                    "ps": hash_password("SharedPass!123"),
                },
            )

            # Tenant A memberships & roles
            conn.execute(text("SELECT pg_catalog.set_config('app.current_tenant_id', 'org_1357_a', true)"))
            conn.execute(
                text(
                    "INSERT INTO organization_memberships (id, tenant_id, analyst_id) "
                    "VALUES ('m_a1', 'org_1357_a', 'ad_1357_a'), "
                    "('m_a2', 'org_1357_a', 'an_1357_a'), "
                    "('m_ash_a', 'org_1357_a', 'an_1357_sh')"
                )
            )
            conn.execute(
                text(
                    "INSERT INTO user_roles (id, tenant_id, analyst_id, role_name) "
                    "VALUES ('r_a1', 'org_1357_a', 'ad_1357_a', 'ADMIN'), "
                    "('r_a2', 'org_1357_a', 'an_1357_a', 'ANALYST'), "
                    "('r_ash_a', 'org_1357_a', 'an_1357_sh', 'ANALYST')"
                )
            )

            # Tenant B memberships & roles
            conn.execute(text("SELECT pg_catalog.set_config('app.current_tenant_id', 'org_1357_b', true)"))
            conn.execute(
                text(
                    "INSERT INTO organization_memberships (id, tenant_id, analyst_id) "
                    "VALUES ('m_b1', 'org_1357_b', 'ad_1357_b'), "
                    "('m_b2', 'org_1357_b', 'an_1357_b'), "
                    "('m_ash_b', 'org_1357_b', 'an_1357_sh')"
                )
            )
            conn.execute(
                text(
                    "INSERT INTO user_roles (id, tenant_id, analyst_id, role_name) "
                    "VALUES ('r_b1', 'org_1357_b', 'ad_1357_b', 'ADMIN'), "
                    "('r_b2', 'org_1357_b', 'an_1357_b', 'ANALYST'), "
                    "('r_ash_b', 'org_1357_b', 'an_1357_sh', 'ANALYST')"
                )
            )
    finally:
        mig_engine.dispose()
        app_engine.dispose()


def test_cross_tenant_admin_mutation_isolation_and_concurrency(monkeypatch):
    mig_dsn, app_dsn = _require_pg_dsns()
    monkeypatch.setattr(settings, "DATABASE_URL", app_dsn)
    monkeypatch.setattr(settings, "MIGRATION_DATABASE_URL", mig_dsn)
    _reset_and_seed_pg_1357(mig_dsn, app_dsn)

    async_engine = create_async_engine(app_dsn, echo=False, future=True, poolclass=NullPool)
    session_factory = async_sessionmaker(async_engine, class_=AsyncSession, expire_on_commit=False)
    monkeypatch.setattr(db_module, "engine", async_engine)
    monkeypatch.setattr(db_module, "async_session_factory", session_factory)
    monkeypatch.setattr("backend.main.async_session_factory", session_factory)

    async def _override_get_db():
        async with session_factory() as session:
            try:
                yield session
            finally:
                await session.close()

    app.dependency_overrides[get_db] = _override_get_db

    try:
        with TestClient(app) as client:
            tok_admin_a = client.post(
                "/auth/login",
                json={"organization_slug": "org-1357-a", "email": "admin_a@1357.local", "password": "TenantAPass!123"},
            ).json()["session_token"]
            tok_only_a = client.post(
                "/auth/login",
                json={"organization_slug": "org-1357-a", "email": "only_a@1357.local", "password": "TenantAPass!123"},
            ).json()["session_token"]
            tok_shared_b = client.post(
                "/auth/login",
                json={"organization_slug": "org-1357-b", "email": "shared@1357.local", "password": "SharedPass!123"},
            ).json()["session_token"]

            # 1-4. Tenant A cannot update, reset password, or deactivate Tenant B-only analyst;
            # responses for foreign vs non-existent IDs are identical 404s.
            patch_b = client.patch(
                "/admin/users/an_1357_b",
                json={"email": "hijacked@1357.local", "display_name": "Hijacked", "team": "evil"},
                headers={"x-session-token": tok_admin_a},
            )
            patch_missing = client.patch(
                "/admin/users/nonexistent_analyst_999",
                json={"email": "hijacked@1357.local", "display_name": "Hijacked", "team": "evil"},
                headers={"x-session-token": tok_admin_a},
            )
            assert patch_b.status_code == 404
            assert patch_missing.status_code == 404
            assert patch_b.json() == patch_missing.json()

            pwd_b = client.post(
                "/admin/users/an_1357_b/password",
                json={"password": "AttackerPassword!123"},
                headers={"x-session-token": tok_admin_a},
            )
            pwd_missing = client.post(
                "/admin/users/nonexistent_analyst_999/password",
                json={"password": "AttackerPassword!123"},
                headers={"x-session-token": tok_admin_a},
            )
            assert pwd_b.status_code == 404
            assert pwd_missing.status_code == 404
            assert pwd_b.json() == pwd_missing.json()

            del_b = client.delete(
                "/admin/users/an_1357_b",
                headers={"x-session-token": tok_admin_a},
            )
            del_missing = client.delete(
                "/admin/users/nonexistent_analyst_999",
                headers={"x-session-token": tok_admin_a},
            )
            assert del_b.status_code == 404
            assert del_missing.status_code == 404
            assert del_b.json() == del_missing.json()

            # Verify Tenant B-only analyst can still log in with original password
            login_b_only = client.post(
                "/auth/login",
                json={"organization_slug": "org-1357-b", "email": "only_b@1357.local", "password": "TenantBPass!123"},
            )
            assert login_b_only.status_code == 200

            # 5. Tenant A admin can list its own members (never Tenant B-only) and manage
            # tenant-scoped roles/activation on its own member, while global identity fields are rejected (403).
            users_a = client.get("/admin/users", headers={"x-session-token": tok_admin_a})
            assert users_a.status_code == 200
            emails_a = {u["email"] for u in users_a.json()}
            assert emails_a == {"admin_a@1357.local", "only_a@1357.local", "shared@1357.local"}

            upd_a = client.patch(
                "/admin/users/an_1357_a",
                json={"roles": ["ANALYST", "AUDITOR"]},
                headers={"x-session-token": tok_admin_a},
            )
            assert upd_a.status_code == 200

            # Non-admin ANALYST receives 403 on admin endpoints
            assert client.get("/admin/users", headers={"x-session-token": tok_only_a}).status_code == 403

            # Phase 1.3.5.7.1: Tenant A cannot mutate global identity attributes or credentials
            # on its own or shared analysts (403), and Tenant B login/sessions stay intact.
            assert (
                client.post(
                    "/admin/users/an_1357_sh/password",
                    json={"password": "HijackedSharedPass!1"},
                    headers={"x-session-token": tok_admin_a},
                ).status_code
                == 403
            )
            for global_payload in (
                {"password": "HijackedSharedPass!2"},
                {"email": "hijacked_shared@1357.local"},
                {"display_name": "Hijacked Name"},
                {"team": "hijacked-team"},
            ):
                resp_global = client.patch(
                    "/admin/users/an_1357_sh",
                    json=global_payload,
                    headers={"x-session-token": tok_admin_a},
                )
                assert resp_global.status_code == 403

            assert client.get("/auth/me", headers={"x-session-token": tok_shared_b}).status_code == 200
            assert (
                client.post(
                    "/auth/login",
                    json={"organization_slug": "org-1357-b", "email": "shared@1357.local", "password": "SharedPass!123"},
                ).status_code
                == 200
            )

            # Phase 1.3.5.7.2: POST /admin/users cannot create global identities or attach external identities
            create_global_resp = client.post(
                "/admin/users",
                headers={"x-session-token": tok_admin_a},
                json={
                    "organization_slug": "org-1357-a",
                    "email": "new_global@1357.local",
                    "display_name": "New Global",
                    "role": "ANALYST",
                    "password": "NewGlobalPass!123",
                },
            )
            assert create_global_resp.status_code == 403

            attach_b_resp = client.post(
                "/admin/users",
                headers={"x-session-token": tok_admin_a},
                json={
                    "organization_slug": "org-1357-a",
                    "email": "only_b@1357.local",
                    "display_name": "Only B",
                    "role": "ANALYST",
                    "password": "IgnoredPassword!123",
                },
            )
            assert attach_b_resp.status_code == 403

            # Phase 1.3.5.7.2: PATCH {"is_active": False} on shared analyst updates ONLY Tenant A
            # membership, preserves global AnalystUser.is_active & Tenant B session, and never calls
            # global revoke_user_sessions.
            global_revokes: list[str] = []
            tenant_revokes: list[tuple[str, str]] = []
            orig_revoke_global = redis_manager.revoke_user_sessions
            orig_revoke_tenant = redis_manager.revoke_user_tenant_sessions

            async def _spy_revoke_global(user_id: str) -> int:
                global_revokes.append(user_id)
                return await orig_revoke_global(user_id)

            async def _spy_revoke_tenant(user_id: str, tenant_id: str) -> int:
                tenant_revokes.append((user_id, tenant_id))
                return await orig_revoke_tenant(user_id, tenant_id)

            monkeypatch.setattr(redis_manager, "revoke_user_sessions", _spy_revoke_global)
            monkeypatch.setattr(redis_manager, "revoke_user_tenant_sessions", _spy_revoke_tenant)

            patch_deact = client.patch(
                "/admin/users/an_1357_sh",
                json={"is_active": False},
                headers={"x-session-token": tok_admin_a},
            )
            assert patch_deact.status_code == 200
            assert patch_deact.json() == {"success": True}
            assert global_revokes == []
            assert ("an_1357_sh", "org_1357_a") in tenant_revokes
            assert client.get("/auth/me", headers={"x-session-token": tok_shared_b}).status_code == 200

            async def _verify_shared_global_intact() -> None:
                async with tenant_session("org_1357_b", session_factory=session_factory) as sb:
                    sh_user = (
                        await sb.execute(select(AnalystUser).where(AnalystUser.id == "an_1357_sh"))
                    ).scalar_one()
                    assert sh_user.is_active is True
                    assert sh_user.email == "shared@1357.local"
                    assert sh_user.display_name == "Shared User"
                    mem_b = (
                        await sb.execute(
                            select(OrganizationMembership)
                            .where(OrganizationMembership.tenant_id == "org_1357_b")
                            .where(OrganizationMembership.analyst_id == "an_1357_sh")
                        )
                    ).scalar_one()
                    assert mem_b.is_active is True

                    # Ensure new_global@1357.local was never created and only_b has no Tenant A membership
                    new_g = (
                        await sb.execute(select(AnalystUser).where(AnalystUser.email == "new_global@1357.local"))
                    ).scalar_one_or_none()
                    assert new_g is None

                async with tenant_session("org_1357_a", session_factory=session_factory) as sa:
                    mem_a_sh = (
                        await sa.execute(
                            select(OrganizationMembership)
                            .where(OrganizationMembership.tenant_id == "org_1357_a")
                            .where(OrganizationMembership.analyst_id == "an_1357_sh")
                        )
                    ).scalar_one()
                    assert mem_a_sh.is_active is False

                    mem_b_in_a = (
                        await sa.execute(
                            select(OrganizationMembership)
                            .where(OrganizationMembership.tenant_id == "org_1357_a")
                            .where(OrganizationMembership.analyst_id == "an_1357_b")
                        )
                    ).scalar_one_or_none()
                    assert mem_b_in_a is None

            asyncio.run(_verify_shared_global_intact())

            # Re-activate shared analyst in Tenant A so DELETE test below exercises DELETE path too
            assert (
                client.patch(
                    "/admin/users/an_1357_sh",
                    json={"is_active": True},
                    headers={"x-session-token": tok_admin_a},
                ).status_code
                == 200
            )
            global_revokes.clear()
            tenant_revokes.clear()

            # 6 & 7. Shared analyst: Tenant A deactivation revokes ONLY Tenant A membership/sessions,
            # leaving Tenant B membership & active session intact.
            del_sh_a = client.delete("/admin/users/an_1357_sh", headers={"x-session-token": tok_admin_a})
            assert del_sh_a.status_code == 200
            assert global_revokes == []
            assert ("an_1357_sh", "org_1357_a") in tenant_revokes
            assert (
                client.post(
                    "/auth/login",
                    json={"organization_slug": "org-1357-a", "email": "shared@1357.local", "password": "SharedPass!123"},
                ).status_code
                == 401
            )
            assert client.get("/auth/me", headers={"x-session-token": tok_shared_b}).status_code == 200
            assert (
                client.post(
                    "/auth/login",
                    json={"organization_slug": "org-1357-b", "email": "shared@1357.local", "password": "SharedPass!123"},
                ).status_code
                == 200
            )

            # 9. Self-deactivation and last-admin protection preserved
            assert client.delete("/admin/users/ad_1357_a", headers={"x-session-token": tok_admin_a}).status_code == 409
            assert (
                client.patch(
                    "/admin/users/ad_1357_a",
                    json={"roles": ["ANALYST"]},
                    headers={"x-session-token": tok_admin_a},
                ).status_code
                == 409
            )

            # Cleanly deactivate an_1357_a in Tenant A
            assert client.delete("/admin/users/an_1357_a", headers={"x-session-token": tok_admin_a}).status_code == 200

        # 8. Concurrent membership revocation racing with mutation (FOR UPDATE serialization)
        async def _verify_concurrent_revocation_race() -> None:
            # an_1357_a's membership is now inactive in Tenant A;
            # test that a racing revocation blocks require_active_membership=True.
            async with tenant_session("org_1357_a", session_factory=session_factory) as s:
                mem = (
                    await s.execute(
                        select(OrganizationMembership)
                        .where(OrganizationMembership.tenant_id == "org_1357_a")
                        .where(OrganizationMembership.analyst_id == "an_1357_a")
                    )
                ).scalar_one()
                mem.is_active = True
                mem.status = "active"

            entered_lock = asyncio.Event()
            release_revoke = asyncio.Event()

            async def _revoke_first() -> None:
                async with tenant_session("org_1357_a", session_factory=session_factory) as s1:
                    mem = (
                        await s1.execute(
                            select(OrganizationMembership)
                            .where(OrganizationMembership.tenant_id == "org_1357_a")
                            .where(OrganizationMembership.analyst_id == "an_1357_a")
                            .with_for_update()
                        )
                    ).scalar_one()
                    entered_lock.set()
                    await release_revoke.wait()
                    mem.is_active = False
                    mem.status = "inactive"

            async def _attempt_password_mutation() -> int:
                await entered_lock.wait()
                async with tenant_session("org_1357_a", session_factory=session_factory) as s2:
                    try:
                        await _require_tenant_analyst_for_mutation(
                            s2,
                            tenant_id="org_1357_a",
                            analyst_id="an_1357_a",
                            require_active_membership=True,
                        )
                        return 200
                    except Exception as exc:
                        return getattr(exc, "status_code", 500)

            t1 = asyncio.create_task(_revoke_first())
            t2 = asyncio.create_task(_attempt_password_mutation())
            await asyncio.sleep(0.1)
            release_revoke.set()
            _, status_code = await asyncio.gather(t1, t2)
            assert status_code == 404

            # Verify Tenant B-only analyst row remained completely untouched
            async with tenant_session("org_1357_b", session_factory=session_factory) as sb:
                an_b = (
                    await sb.execute(select(AnalystUser).where(AnalystUser.id == "an_1357_b"))
                ).scalar_one()
                assert an_b.email == "only_b@1357.local"
                assert an_b.display_name == "Only B"

            # Phase 1.3.5.7.2: Any actor.tenant_id is None path in admin user routes fails closed (403),
            # even if is_platform_admin=True (no implicit platform-admin bypass).
            for platform_flag in (False, True):
                unscoped_actor = RoleContext(
                    analyst_id="ad_1357_a",
                    email="admin_a@1357.local",
                    roles=["ADMIN"],
                    tenant_id=None,
                    is_platform_admin=platform_flag,
                )
                async with session_factory() as raw_db:
                    for make_coro in (
                        lambda: list_users(actor=unscoped_actor, db=raw_db),
                        lambda: create_user(
                            payload=AdminUserRequest(
                                email="x@1357.local",
                                display_name="X",
                                role="ANALYST",
                                password="ValidPassword!1",
                            ),
                            actor=unscoped_actor,
                        ),
                        lambda: update_user(
                            analyst_id="an_1357_b",
                            payload=AdminUserUpdateRequest(is_active=False),
                            actor=unscoped_actor,
                            db=raw_db,
                        ),
                        lambda: set_user_password(
                            analyst_id="an_1357_b",
                            payload=AdminPasswordResetRequest(password="BlockedReset!123"),
                            actor=unscoped_actor,
                            db=raw_db,
                        ),
                        lambda: deactivate_user(analyst_id="an_1357_b", actor=unscoped_actor, db=raw_db),
                    ):
                        with pytest.raises(HTTPException) as exc_info:
                            await make_coro()
                        assert exc_info.value.status_code == 403

        asyncio.run(_verify_concurrent_revocation_race())
    finally:
        app.dependency_overrides.clear()
        asyncio.run(async_engine.dispose())
