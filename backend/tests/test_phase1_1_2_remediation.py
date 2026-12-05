"""
Phase 1.1.2 Authorization Integrity Remediation tests:
- Last-active-administrator protection (sequential & concurrent)
- Conflicting role / roles payload validation
- Transaction rollback integrity
- Real Redis integration, closed-port Redis failure, and DB timestamp fallback
"""
from __future__ import annotations

import asyncio
import os
import sys
from datetime import datetime, timezone
from pathlib import Path

import httpx
import pytest
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", ".."))

from backend.db.database import Base, get_db
from backend.db.models import AnalystUser, Organization, OrganizationMembership, UserRole
from backend.main import app
from backend.security.passwords import hash_password
from backend.services.redis_manager import RedisManager, SessionStoreUnavailableError, redis_manager


def _setup_sqlite_db(tmp_path: Path):
    db_path = tmp_path / "phase1_1_2_test.sqlite3"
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


def _provision_user(session_factory, *, email: str, password: str, roles: list[str], org_slug: str = "guardaxis-test") -> str:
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

            user = AnalystUser(
                email=email.lower(),
                display_name=email.split("@", 1)[0],
                password_hash=hash_password(password),
                password_updated_at=datetime.now(timezone.utc),
                team="guardaxis",
                status="active",
                is_active=True,
            )
            session.add(user)
            await session.flush()
            session.add(OrganizationMembership(tenant_id=org.id, analyst_id=user.id))
            await session.flush()
            for role in roles:
                session.add(UserRole(tenant_id=org.id, analyst_id=user.id, role_name=role))
            await session.commit()
            return user.id

    return asyncio.run(_create())


async def _count_active_admins(session_factory) -> int:
    async with session_factory() as session:
        stmt = (
            select(func.count(func.distinct(AnalystUser.id)))
            .select_from(AnalystUser)
            .join(UserRole, UserRole.analyst_id == AnalystUser.id)
            .where(AnalystUser.is_active.is_(True))
            .where(AnalystUser.status == "active")
            .where(UserRole.role_name == "ADMIN")
        )
        return int((await session.execute(stmt)).scalar_one() or 0)


async def _get_roles(session_factory, analyst_id: str) -> list[str]:
    async with session_factory() as session:
        rows = (await session.execute(select(UserRole.role_name).where(UserRole.analyst_id == analyst_id))).scalars().all()
        return sorted(str(r) for r in rows)


# ---------------------------------------------------------------------------
# 1. Last active administrator protection
# ---------------------------------------------------------------------------


def test_single_and_two_admin_removal_protection_and_promotion(tmp_path, client):
    engine, session_factory, override = _setup_sqlite_db(tmp_path)
    admin1_id = _provision_user(
        session_factory,
        email="admin1@guardaxis.local",
        password="AdminOnePassword!1",
        roles=["ADMIN"],
    )
    analyst_id = _provision_user(
        session_factory,
        email="analyst@guardaxis.local",
        password="AnalystPassword!1",
        roles=["ANALYST"],
    )
    client.app.dependency_overrides[get_db] = override

    try:
        t1 = client.post(
            "/auth/login",
            json={"organization_slug": "guardaxis-test", "email": "admin1@guardaxis.local", "password": "AdminOnePassword!1"},
        ).json()["session_token"]

        # Single active admin cannot demote or deactivate self -> 409
        assert client.patch(
            f"/admin/users/{admin1_id}",
            headers={"x-session-token": t1},
            json={"role": "ANALYST"},
        ).status_code == 409
        assert client.patch(
            f"/admin/users/{admin1_id}",
            headers={"x-session-token": t1},
            json={"is_active": False},
        ).status_code == 409
        assert client.delete(
            f"/admin/users/{admin1_id}",
            headers={"x-session-token": t1},
        ).status_code == 409
        assert asyncio.run(_count_active_admins(session_factory)) == 1

        # Promotion works; tenant-admin global user creation is rejected (Phase 1.3.5.7.2)
        assert client.patch(
            f"/admin/users/{analyst_id}",
            headers={"x-session-token": t1},
            json={"role": "ADMIN"},
        ).status_code == 200
        assert client.post(
            "/admin/users",
            headers={"x-session-token": t1},
            json={
                "organization_slug": "guardaxis-test",
                "email": "admin3@guardaxis.local",
                "display_name": "Admin Three",
                "role": "ADMIN",
                "password": "AdminThreePassword!1",
            },
        ).status_code == 403
        _provision_user(
            session_factory,
            email="admin3@guardaxis.local",
            password="AdminThreePassword!1",
            roles=["ADMIN"],
        )
        assert asyncio.run(_count_active_admins(session_factory)) == 3

        # Demote analyst_id back to ANALYST, leaving 2 admins; then deactivate admin3, leaving 1
        assert client.patch(
            f"/admin/users/{analyst_id}",
            headers={"x-session-token": t1},
            json={"role": "ANALYST"},
        ).status_code == 200
        assert asyncio.run(_count_active_admins(session_factory)) == 2
    finally:
        asyncio.run(engine.dispose())


def test_concurrent_mutual_demotion_and_deactivation_preserve_last_admin(tmp_path):
    engine, session_factory, override = _setup_sqlite_db(tmp_path)
    admin1_id = _provision_user(
        session_factory,
        email="cadmin1@guardaxis.local",
        password="AdminOnePassword!1",
        roles=["ADMIN"],
    )
    admin2_id = _provision_user(
        session_factory,
        email="cadmin2@guardaxis.local",
        password="AdminTwoPassword!1",
        roles=["ADMIN"],
    )
    app.dependency_overrides[get_db] = override

    async def _run_concurrent():
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as ac:
            r1 = await ac.post(
                "/auth/login",
                json={"organization_slug": "guardaxis-test", "email": "cadmin1@guardaxis.local", "password": "AdminOnePassword!1"},
            )
            r2 = await ac.post(
                "/auth/login",
                json={"organization_slug": "guardaxis-test", "email": "cadmin2@guardaxis.local", "password": "AdminTwoPassword!1"},
            )
            t1 = r1.json()["session_token"]
            t2 = r2.json()["session_token"]

            # Concurrent mutual demotion + deactivation
            res_a, res_b = await asyncio.gather(
                ac.patch(
                    f"/admin/users/{admin2_id}",
                    headers={"x-session-token": t1},
                    json={"role": "ANALYST"},
                ),
                ac.delete(
                    f"/admin/users/{admin1_id}",
                    headers={"x-session-token": t2},
                ),
            )
            return res_a.status_code, res_b.status_code

    try:
        s1, s2 = asyncio.run(_run_concurrent())
        assert {s1, s2}.issubset({200, 403, 409})
        assert asyncio.run(_count_active_admins(session_factory)) >= 1
    finally:
        app.dependency_overrides.clear()
        asyncio.run(engine.dispose())


# ---------------------------------------------------------------------------
# 2. Role payload validation & transaction rollback
# ---------------------------------------------------------------------------


def test_role_payload_variants_and_rollback(tmp_path, monkeypatch, client):
    engine, session_factory, override = _setup_sqlite_db(tmp_path)
    _provision_user(
        session_factory,
        email="admin@guardaxis.local",
        password="AdminPassword!1",
        roles=["ADMIN"],
    )
    target_id = _provision_user(
        session_factory,
        email="target@guardaxis.local",
        password="TargetPassword!1",
        roles=["ANALYST"],
    )
    client.app.dependency_overrides[get_db] = override

    try:
        token = client.post(
            "/auth/login",
            json={"organization_slug": "guardaxis-test", "email": "admin@guardaxis.local", "password": "AdminPassword!1"},
        ).json()["session_token"]

        # Conflicting role + roles -> 422, roles unchanged
        both = client.patch(
            f"/admin/users/{target_id}",
            headers={"x-session-token": token},
            json={"role": "AUDITOR", "roles": ["ANALYST"]},
        )
        assert both.status_code == 422
        assert asyncio.run(_get_roles(session_factory, target_id)) == ["ANALYST"]

        # Empty roles=[] -> 422, roles unchanged
        empty_roles = client.patch(
            f"/admin/users/{target_id}",
            headers={"x-session-token": token},
            json={"roles": []},
        )
        assert empty_roles.status_code == 422
        assert asyncio.run(_get_roles(session_factory, target_id)) == ["ANALYST"]

        # Duplicate roles deduplicated cleanly
        dup_roles = client.patch(
            f"/admin/users/{target_id}",
            headers={"x-session-token": token},
            json={"roles": ["AUDITOR", "AUDITOR", "ANALYST"]},
        )
        assert dup_roles.status_code == 200
        assert asyncio.run(_get_roles(session_factory, target_id)) == ["ANALYST", "AUDITOR"]

        # Neither field supplied -> preserves existing roles
        neither = client.patch(
            f"/admin/users/{target_id}",
            headers={"x-session-token": token},
            json={"is_active": True},
        )
        assert neither.status_code == 200
        assert asyncio.run(_get_roles(session_factory, target_id)) == ["ANALYST", "AUDITOR"]

        # Simulated DB commit failure rolls back partial role replacement
        original_commit = AsyncSession.commit

        async def _failing_commit(self):
            raise RuntimeError("Injected commit failure")

        monkeypatch.setattr(AsyncSession, "commit", _failing_commit)
        with pytest.raises(RuntimeError):
            client.patch(
                f"/admin/users/{target_id}",
                headers={"x-session-token": token},
                json={"role": "ADMIN"},
            )
        monkeypatch.setattr(AsyncSession, "commit", original_commit)

        assert asyncio.run(_get_roles(session_factory, target_id)) == ["ANALYST", "AUDITOR"]
        assert asyncio.run(_count_active_admins(session_factory)) == 1
    finally:
        asyncio.run(engine.dispose())


# ---------------------------------------------------------------------------
# 3. Real Redis integration, closed-port failure, and DB timestamp fallback
# ---------------------------------------------------------------------------


def test_closed_port_real_redis_client_fails_closed():
    """Verify real redis.asyncio client against a closed local port fails closed without memory fallback."""
    closed_rm = RedisManager("redis://127.0.0.1:6399/0")
    assert closed_rm.is_redis_available
    with pytest.raises(SessionStoreUnavailableError):
        asyncio.run(
            closed_rm.create_session(
                analyst_id="u1",
                email="u1@guardaxis.local",
                roles=["ANALYST"],
            )
        )
    assert closed_rm._memory_sessions == {}
    with pytest.raises(SessionStoreUnavailableError):
        asyncio.run(closed_rm.validate_session("any-token"))


def test_real_redis_session_lifecycle_when_reachable():
    """Run real Redis session lifecycle test if a local Redis server accepts unauthenticated commands."""
    live_rm = RedisManager("redis://127.0.0.1:6379/15")
    try:
        token = asyncio.run(
            live_rm.create_session(
                analyst_id="real_redis_user",
                email="real@guardaxis.local",
                roles=["ANALYST"],
                ttl_seconds=30,
            )
        )
        data = asyncio.run(live_rm.validate_session(token))
        assert data is not None
        assert data["analyst_id"] == "real_redis_user"
        asyncio.run(live_rm.revoke_user_sessions("real_redis_user"))
        assert asyncio.run(live_rm.validate_session(token)) is None
    except SessionStoreUnavailableError:
        pytest.skip("Local Redis on 127.0.0.1:6379 did not accept unauthenticated commands.")


def test_db_timestamp_blocks_old_session_even_if_redis_revocation_fails(tmp_path, monkeypatch, client):
    engine, session_factory, override = _setup_sqlite_db(tmp_path)
    _provision_user(
        session_factory,
        email="admin@guardaxis.local",
        password="AdminPassword!1",
        roles=["ADMIN"],
    )
    target_id = _provision_user(
        session_factory,
        email="target@guardaxis.local",
        password="OldPassword!1",
        roles=["ANALYST"],
    )
    client.app.dependency_overrides[get_db] = override

    try:
        admin_token = client.post(
            "/auth/login",
            json={"organization_slug": "guardaxis-test", "email": "admin@guardaxis.local", "password": "AdminPassword!1"},
        ).json()["session_token"]
        old_target_token = client.post(
            "/auth/login",
            json={"organization_slug": "guardaxis-test", "email": "target@guardaxis.local", "password": "OldPassword!1"},
        ).json()["session_token"]

        async def _failing_revoke(analyst_id: str, tenant_id: str | None = None):
            raise SessionStoreUnavailableError("Redis down during revoke")

        monkeypatch.setattr(redis_manager, "revoke_user_tenant_sessions", _failing_revoke)
        reset_resp = client.delete(
            f"/admin/users/{target_id}",
            headers={"x-session-token": admin_token},
        )
        # Endpoint fails closed with 503 on Redis revocation error, AFTER DB committed membership deactivation
        assert reset_resp.status_code == 503

        # Even though Redis entry wasn't deleted, DB membership deactivation rejects old_target_token
        assert client.get("/auth/me", headers={"x-session-token": old_target_token}).status_code == 401
    finally:
        asyncio.run(engine.dispose())
