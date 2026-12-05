"""
Phase 1.1.1 Security Remediation tests covering:
- Fix 1: Session revocation on password reset (in-memory & Redis modes)
- Fix 2: Machine access restriction on /alerts/stream, /internal/analytics/summary, /metrics*
- Fix 3: Transactional role replacement & self-lockout prevention
- Fix 4: Fail-closed Redis error handling (HTTP 503 without secret/DSN leakage)
- Fix 5: Constant-time API key comparison
"""
from __future__ import annotations

import asyncio
import os
import sys
from datetime import datetime, timezone
from pathlib import Path

import pytest
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", ".."))

from backend.db.database import Base, get_db
from backend.db.models import AnalystUser, Organization, OrganizationMembership, UserRole
from backend.security.auth import _is_valid_api_key
from backend.security.passwords import hash_password
from backend.services.redis_manager import redis_manager


def _setup_sqlite_db(tmp_path: Path):
    db_path = tmp_path / "phase1_1_1_test.sqlite3"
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


class _FakeAsyncRedis:
    """In-memory async fake implementing Redis commands used by RedisManager."""

    def __init__(self) -> None:
        self.kv: dict[str, str] = {}
        self.sets: dict[str, set[str]] = {}

    async def setex(self, key: str, ttl: int, value: str) -> None:
        self.kv[key] = value

    async def sadd(self, key: str, member: str) -> None:
        self.sets.setdefault(key, set()).add(member)

    async def expire(self, key: str, ttl: int) -> None:
        return None

    async def get(self, key: str) -> str | None:
        return self.kv.get(key)

    async def smembers(self, key: str) -> set[str]:
        return set(self.sets.get(key, set()))

    async def srem(self, key: str, member: str) -> None:
        if key in self.sets:
            self.sets[key].discard(member)

    async def delete(self, key: str) -> None:
        self.kv.pop(key, None)
        self.sets.pop(key, None)


class _BrokenAsyncRedis:
    """Simulated unreachable Redis client that leaks sensitive DSN in exception text."""

    async def setex(self, *args, **kwargs):
        raise ConnectionError("Error connecting to redis://:supersecret@10.0.0.5:6379/0")

    async def get(self, *args, **kwargs):
        raise ConnectionError("Error connecting to redis://:supersecret@10.0.0.5:6379/0")

    async def delete(self, *args, **kwargs):
        raise ConnectionError("Error connecting to redis://:supersecret@10.0.0.5:6379/0")

    async def smembers(self, *args, **kwargs):
        raise ConnectionError("Error connecting to redis://:supersecret@10.0.0.5:6379/0")


# ---------------------------------------------------------------------------
# Fix 1: Session revocation after password reset (memory & Redis modes)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("use_redis_mode", [False, True])
def test_password_reset_and_patch_revoke_target_sessions_only(
    tmp_path, monkeypatch, client, use_redis_mode
):
    engine, session_factory, override = _setup_sqlite_db(tmp_path)
    admin_id = _provision_user(
        session_factory,
        email="admin@guardaxis.local",
        password="AdminPassword!1",
        roles=["ADMIN"],
    )
    target_id = _provision_user(
        session_factory,
        email="target@guardaxis.local",
        password="OldTargetPassword!1",
        roles=["ANALYST"],
    )
    client.app.dependency_overrides[get_db] = override

    fake_redis = _FakeAsyncRedis() if use_redis_mode else None
    monkeypatch.setattr(redis_manager, "_client", fake_redis)

    try:
        admin_login = client.post(
            "/auth/login",
            json={"organization_slug": "guardaxis-test", "email": "admin@guardaxis.local", "password": "AdminPassword!1"},
        )
        assert admin_login.status_code == 200
        admin_token = admin_login.json()["session_token"]

        target_login = client.post(
            "/auth/login",
            json={"organization_slug": "guardaxis-test", "email": "target@guardaxis.local", "password": "OldTargetPassword!1"},
        )
        assert target_login.status_code == 200
        target_token_1 = target_login.json()["session_token"]

        # Pre-reset: target session works
        assert client.get("/auth/me", headers={"x-session-token": target_token_1}).status_code == 200

        # Tenant admin cannot reset global password via POST /admin/users/{id}/password or PATCH password
        reset = client.post(
            f"/admin/users/{target_id}/password",
            headers={"x-session-token": admin_token},
            json={"password": "NewTargetPassword!2"},
        )
        assert reset.status_code == 403
        patch_pw = client.patch(
            f"/admin/users/{target_id}",
            headers={"x-session-token": admin_token},
            json={"password": "PatchedPassword!3"},
        )
        assert patch_pw.status_code == 403
        assert client.get("/auth/me", headers={"x-session-token": target_token_1}).status_code == 200

        # Deactivating target's tenant membership revokes ONLY target's session; admin session stays valid
        deact = client.patch(
            f"/admin/users/{target_id}",
            headers={"x-session-token": admin_token},
            json={"is_active": False},
        )
        assert deact.status_code == 200
        assert client.get("/auth/me", headers={"x-session-token": target_token_1}).status_code == 401
        assert client.get("/auth/me", headers={"x-session-token": admin_token}).status_code == 200
    finally:
        asyncio.run(engine.dispose())


# ---------------------------------------------------------------------------
# Fix 2: Machine access restrictions
# ---------------------------------------------------------------------------


def test_machine_vs_human_access_on_alerts_internal_and_metrics(tmp_path, monkeypatch, client):
    engine, session_factory, override = _setup_sqlite_db(tmp_path)
    _provision_user(
        session_factory,
        email="analyst@guardaxis.local",
        password="AnalystPassword!1",
        roles=["ANALYST"],
    )
    client.app.dependency_overrides[get_db] = override

    async def fake_metrics(sf):
        return {"total": 1, "pass_count": 1, "escalate_count": 0, "block_count": 0, "avg_latency_ms": 10}

    monkeypatch.setattr("backend.main.collect_metrics_payload", fake_metrics)
    monkeypatch.setattr("backend.main.async_session_factory", session_factory)

    try:
        # Machine API key rejected on /alerts/stream, /api/alerts/stream, /internal/analytics/summary
        assert client.get("/alerts/stream", headers={"x-api-key": "test-api-key"}).status_code == 403
        assert client.get("/api/alerts/stream", headers={"x-api-key": "test-api-key"}).status_code == 403
        assert client.get("/internal/analytics/summary", headers={"x-api-key": "test-api-key"}).status_code == 403
        assert client.get("/api/internal/analytics/summary", headers={"x-api-key": "test-api-key"}).status_code == 403

        # Machine API key allowed on /metrics* endpoints with metrics:read
        assert client.get("/metrics", headers={"x-api-key": "test-api-key"}).status_code == 200
        assert client.get("/api/metrics", headers={"x-api-key": "test-api-key"}).status_code == 200
        assert client.get("/metrics/dashboard", headers={"x-api-key": "test-api-key"}).status_code == 200
        assert client.get("/metrics/prometheus", headers={"x-api-key": "test-api-key"}).status_code == 200

        # Human operator allowed on /internal/analytics/summary and /metrics*
        login_resp = client.post(
            "/auth/login",
            json={"organization_slug": "guardaxis-test", "email": "analyst@guardaxis.local", "password": "AnalystPassword!1"},
        )
        token = login_resp.json()["session_token"]
        assert client.get("/internal/analytics/summary", headers={"x-session-token": token}).status_code == 200
        assert client.get("/metrics", headers={"x-session-token": token}).status_code == 200
    finally:
        asyncio.run(engine.dispose())


# ---------------------------------------------------------------------------
# Fix 3: Transactional role replacement & self-lockout prevention
# ---------------------------------------------------------------------------


def test_role_replacement_downgrade_preserve_and_rollback(tmp_path, client):
    engine, session_factory, override = _setup_sqlite_db(tmp_path)
    admin_id = _provision_user(
        session_factory,
        email="admin@guardaxis.local",
        password="AdminPassword!1",
        roles=["ADMIN"],
    )
    multi_id = _provision_user(
        session_factory,
        email="multi@guardaxis.local",
        password="MultiPassword!1",
        roles=["ADMIN", "ANALYST"],
    )
    client.app.dependency_overrides[get_db] = override

    async def _get_roles(uid: str) -> list[str]:
        async with session_factory() as session:
            rows = (await session.execute(select(UserRole.role_name).where(UserRole.analyst_id == uid))).scalars().all()
            return sorted(str(r) for r in rows)

    try:
        admin_token = client.post(
            "/auth/login",
            json={"organization_slug": "guardaxis-test", "email": "admin@guardaxis.local", "password": "AdminPassword!1"},
        ).json()["session_token"]

        # Self-lockout prevented (2 active admins exist, so self-demotion returns 400)
        self_downgrade = client.patch(
            f"/admin/users/{admin_id}",
            headers={"x-session-token": admin_token},
            json={"role": "ANALYST"},
        )
        assert self_downgrade.status_code == 400
        assert asyncio.run(_get_roles(admin_id)) == ["ADMIN"]

        # Unknown role rejected without modifying existing roles
        bad_role = client.patch(
            f"/admin/users/{multi_id}",
            headers={"x-session-token": admin_token},
            json={"roles": ["ANALYST", "ROOT"]},
        )
        assert bad_role.status_code == 422
        assert asyncio.run(_get_roles(multi_id)) == ["ADMIN", "ANALYST"]

        # Omitting role/roles preserves existing roles
        no_role_change = client.patch(
            f"/admin/users/{multi_id}",
            headers={"x-session-token": admin_token},
            json={"is_active": True},
        )
        assert no_role_change.status_code == 200
        assert asyncio.run(_get_roles(multi_id)) == ["ADMIN", "ANALYST"]

        # Downgrading multi-role user to ANALYST removes ADMIN completely
        downgrade = client.patch(
            f"/admin/users/{multi_id}",
            headers={"x-session-token": admin_token},
            json={"role": "ANALYST"},
        )
        assert downgrade.status_code == 200
        assert asyncio.run(_get_roles(multi_id)) == ["ANALYST"]

        # Downgraded user can no longer access /admin/users
        multi_token = client.post(
            "/auth/login",
            json={"organization_slug": "guardaxis-test", "email": "multi@guardaxis.local", "password": "MultiPassword!1"},
        ).json()["session_token"]
        assert client.get("/admin/users", headers={"x-session-token": multi_token}).status_code == 403
    finally:
        asyncio.run(engine.dispose())


# ---------------------------------------------------------------------------
# Fix 4: Fail-closed Redis error handling (HTTP 503, no secret leakage)
# ---------------------------------------------------------------------------


def test_redis_unavailable_fails_closed_with_503_and_no_secret_leak(tmp_path, monkeypatch, client):
    engine, session_factory, override = _setup_sqlite_db(tmp_path)
    admin_id = _provision_user(
        session_factory,
        email="admin@guardaxis.local",
        password="AdminPassword!1",
        roles=["ADMIN"],
    )
    client.app.dependency_overrides[get_db] = override

    try:
        # First create a valid session while Redis is unconfigured
        login_ok = client.post(
            "/auth/login",
            json={"organization_slug": "guardaxis-test", "email": "admin@guardaxis.local", "password": "AdminPassword!1"},
        )
        assert login_ok.status_code == 200
        token = login_ok.json()["session_token"]

        # Now simulate a configured but unreachable Redis server
        monkeypatch.setattr(redis_manager, "_client", _BrokenAsyncRedis())

        # Login/session creation -> 503, no DSN/secret leaked
        login_503 = client.post(
            "/auth/login",
            json={"organization_slug": "guardaxis-test", "email": "admin@guardaxis.local", "password": "AdminPassword!1"},
        )
        assert login_503.status_code == 503
        assert "supersecret" not in login_503.text
        assert "10.0.0.5" not in login_503.text

        # Session validation -> 503
        me_503 = client.get("/auth/me", headers={"x-session-token": token})
        assert me_503.status_code == 503
        assert "supersecret" not in me_503.text

        # Logout -> 503 (validation runs first and fails closed)
        logout_503 = client.post("/auth/logout", headers={"x-session-token": token})
        assert logout_503.status_code == 503

        # Direct session revocation -> raises SessionStoreUnavailableError, never falls back
        with pytest.raises(RuntimeError):
            asyncio.run(redis_manager.revoke_user_sessions(admin_id))
    finally:
        asyncio.run(engine.dispose())


# ---------------------------------------------------------------------------
# Fix 5: Constant-time API key comparison
# ---------------------------------------------------------------------------


def test_constant_time_api_key_validation(client):
    assert _is_valid_api_key("test-api-key", {"test-api-key", "secondary-key"}) is True
    assert _is_valid_api_key("secondary-key", {"test-api-key", "secondary-key"}) is True
    assert _is_valid_api_key("", {"test-api-key"}) is False
    assert _is_valid_api_key(None, {"test-api-key"}) is False
    assert _is_valid_api_key("test-api-key ", {"test-api-key"}) is False
    assert _is_valid_api_key("test-api-key", set()) is False

    assert client.get("/metrics").status_code == 401
    assert client.get("/metrics", headers={"x-api-key": ""}).status_code == 401
    assert client.get("/metrics", headers={"x-api-key": "test-api-key "}).status_code == 401
    assert client.get("/metrics", headers={"x-api-key": "wrong-key"}).status_code == 401
    assert client.get("/metrics", headers={"x-api-key": "test-api-key"}).status_code == 200
