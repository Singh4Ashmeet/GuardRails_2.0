"""
Phase 1.1 Authentication & Identity Hardening regression tests.

Exercises real SQLAlchemy SQLite persistence, Argon2id password verification,
session hashing/expiration/revocation, human vs machine identity separation,
role validation, and Alembic migration preservation.
"""
from __future__ import annotations

import asyncio
import hashlib
import os
import sqlite3
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

import pytest
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", ".."))

from backend.db.database import Base, get_db
from backend.db.models import AnalystUser, Organization, OrganizationMembership, UserRole
from backend.middleware.rbac import ALLOWED_HUMAN_ROLES, build_machine_context, validate_role
from backend.security.passwords import hash_password, verify_password
from backend.security.provisioning import provision_operator
from backend.services.redis_manager import redis_manager


def _setup_sqlite_db(tmp_path: Path):
    db_path = tmp_path / "phase1_1_test.sqlite3"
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
    password: str | None,
    role: str = "ANALYST",
    is_active: bool = True,
    status: str = "active",
    raw_password_hash: str | None = None,
    org_slug: str = "guardaxis-test",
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

            pw_hash = raw_password_hash if raw_password_hash is not None else (hash_password(password) if password else None)
            user = AnalystUser(
                email=email.lower(),
                display_name=email.split("@", 1)[0],
                password_hash=pw_hash,
                password_updated_at=datetime.now(timezone.utc) if pw_hash else None,
                team="guardaxis",
                status=status,
                is_active=is_active,
            )
            session.add(user)
            await session.flush()
            session.add(
                OrganizationMembership(
                    tenant_id=org.id,
                    analyst_id=user.id,
                    status=status,
                    is_active=is_active,
                )
            )
            await session.flush()
            session.add(UserRole(tenant_id=org.id, analyst_id=user.id, role_name=role))
            await session.commit()
            return user.id

    return asyncio.run(_create())


# ---------------------------------------------------------------------------
# 1. Password authentication
# ---------------------------------------------------------------------------


def test_argon2id_hashing_and_verification():
    pw_hash = hash_password("CorrectHorseBatteryStaple!")
    assert pw_hash.startswith("$argon2id$")
    assert "CorrectHorseBatteryStaple!" not in pw_hash
    assert verify_password("CorrectHorseBatteryStaple!", pw_hash) is True
    assert verify_password("WrongPassword!", pw_hash) is False
    assert verify_password("", pw_hash) is False
    assert verify_password(None, pw_hash) is False


def test_malformed_stored_password_hash_fails_safely(tmp_path, client):
    engine, session_factory, override = _setup_sqlite_db(tmp_path)
    _provision_user(
        session_factory,
        email="corrupt@guardaxis.local",
        password=None,
        role="ANALYST",
        raw_password_hash="not-a-valid-argon2-hash",
    )
    client.app.dependency_overrides[get_db] = override
    try:
        resp = client.post(
            "/auth/login",
            json={"organization_slug": "guardaxis-test", "email": "corrupt@guardaxis.local", "password": "SomePassword123!"},
        )
        assert resp.status_code == 401
        assert resp.json()["detail"] == "Invalid email or password."
    finally:
        asyncio.run(engine.dispose())


def test_login_password_scenarios_and_no_hash_leak(tmp_path, client):
    engine, session_factory, override = _setup_sqlite_db(tmp_path)
    admin_id = _provision_user(
        session_factory,
        email="admin@guardaxis.local",
        password="AdminStrongPassword!1",
        role="ADMIN",
    )
    client.app.dependency_overrides[get_db] = override
    try:
        # Missing password -> 422
        missing_pw = client.post("/auth/login", json={"organization_slug": "guardaxis-test", "email": "admin@guardaxis.local"})
        assert missing_pw.status_code == 422

        # Empty password -> 422
        empty_pw = client.post("/auth/login", json={"organization_slug": "guardaxis-test", "email": "admin@guardaxis.local", "password": ""})
        assert empty_pw.status_code == 422

        # Incorrect password -> 401 generic
        wrong_pw = client.post(
            "/auth/login",
            json={"organization_slug": "guardaxis-test", "email": "admin@guardaxis.local", "password": "WrongPassword!1"},
        )
        assert wrong_pw.status_code == 401
        assert wrong_pw.json()["detail"] == "Invalid email or password."

        # Correct password -> 200 and no password_hash in any response
        ok = client.post(
            "/auth/login",
            json={"organization_slug": "guardaxis-test", "email": "admin@guardaxis.local", "password": "AdminStrongPassword!1"},
        )
        assert ok.status_code == 200
        body = ok.json()
        assert body["analyst_id"] == admin_id
        assert body["principal_type"] == "human"
        assert body["roles"] == ["ADMIN"]
        assert "password_hash" not in str(body)

        token = body["session_token"]
        me = client.get("/auth/me", headers={"x-session-token": token})
        assert me.status_code == 200
        assert "password_hash" not in str(me.json())

        users = client.get("/admin/users", headers={"x-session-token": token})
        assert users.status_code == 200
        assert "password_hash" not in str(users.json())
    finally:
        asyncio.run(engine.dispose())


# ---------------------------------------------------------------------------
# 2. Account lifecycle & no login-time bootstrap
# ---------------------------------------------------------------------------


def test_unknown_and_disabled_accounts_cannot_login_and_no_auto_create(tmp_path, client):
    engine, session_factory, override = _setup_sqlite_db(tmp_path)
    _provision_user(
        session_factory,
        email="disabled@guardaxis.local",
        password="DisabledUserPass!1",
        role="ADMIN",
        is_active=False,
        status="inactive",
    )
    client.app.dependency_overrides[get_db] = override
    try:
        # Unknown account must fail and must NOT auto-create an ADMIN
        unknown = client.post(
            "/auth/login",
            json={"organization_slug": "guardaxis-test", "email": "attacker@evil.com",
                "password": "AnyPassword123!",
                "requested_role": "ADMIN",
            },
        )
        assert unknown.status_code == 403  # requested_role rejected

        unknown_no_role = client.post(
            "/auth/login",
            json={"organization_slug": "guardaxis-test", "email": "attacker@evil.com", "password": "AnyPassword123!"},
        )
        assert unknown_no_role.status_code == 401

        async def _count_users() -> int:
            async with session_factory() as session:
                rows = (await session.execute(select(AnalystUser))).scalars().all()
                return len(rows)

        # Only the pre-provisioned disabled user exists
        assert asyncio.run(_count_users()) == 1

        # Disabled user cannot log in
        disabled = client.post(
            "/auth/login",
            json={"organization_slug": "guardaxis-test", "email": "disabled@guardaxis.local", "password": "DisabledUserPass!1"},
        )
        assert disabled.status_code == 401
        assert disabled.json()["detail"] == "Invalid email or password."
    finally:
        asyncio.run(engine.dispose())


def test_provisioned_analyst_cannot_self_elevate_via_requested_role(tmp_path, client):
    engine, session_factory, override = _setup_sqlite_db(tmp_path)
    _provision_user(
        session_factory,
        email="analyst@guardaxis.local",
        password="AnalystPassword!1",
        role="ANALYST",
    )
    client.app.dependency_overrides[get_db] = override
    try:
        elevate = client.post(
            "/auth/login",
            json={"organization_slug": "guardaxis-test", "email": "analyst@guardaxis.local",
                "password": "AnalystPassword!1",
                "requested_role": "ADMIN",
            },
        )
        assert elevate.status_code == 403
    finally:
        asyncio.run(engine.dispose())


# ---------------------------------------------------------------------------
# 3. Identity separation (human vs machine)
# ---------------------------------------------------------------------------


def test_api_key_creates_machine_identity_and_never_admin(tmp_path, client):
    engine, session_factory, override = _setup_sqlite_db(tmp_path)
    _provision_user(
        session_factory,
        email="analyst@guardaxis.local",
        password="AnalystPassword!1",
        role="ANALYST",
    )
    client.app.dependency_overrides[get_db] = override
    try:
        machine_ctx = build_machine_context()
        assert machine_ctx.principal_type == "machine"
        assert machine_ctx.roles == []
        assert not machine_ctx.has_any_role("ADMIN")

        # Invalid API key fails
        bad_key = client.get("/metrics", headers={"x-api-key": "wrong-key"})
        assert bad_key.status_code == 401

        # Valid API key can access machine metrics endpoint
        ok_metrics = client.get("/metrics", headers={"x-api-key": "test-api-key"})
        assert ok_metrics.status_code == 200

        # Valid API key CANNOT access admin, analyst, or /auth/me endpoints
        assert client.get("/admin/users", headers={"x-api-key": "test-api-key"}).status_code == 403
        assert client.get("/admin/config", headers={"x-api-key": "test-api-key"}).status_code == 403
        assert client.get("/analyst/queue", headers={"x-api-key": "test-api-key"}).status_code == 403
        assert client.get("/auth/me", headers={"x-api-key": "test-api-key"}).status_code == 403
        assert client.post("/auth/logout", headers={"x-api-key": "test-api-key"}).status_code == 403

        # Conflicting credentials (session + API key) rejected
        login_resp = client.post(
            "/auth/login",
            json={"organization_slug": "guardaxis-test", "email": "analyst@guardaxis.local", "password": "AnalystPassword!1"},
        )
        token = login_resp.json()["session_token"]
        conflict = client.get(
            "/metrics",
            headers={"x-api-key": "test-api-key", "x-session-token": token},
        )
        assert conflict.status_code == 401

        # Conflicting session headers (x-session-token != Authorization Bearer) rejected
        token_conflict = client.get(
            "/auth/me",
            headers={"x-session-token": token, "Authorization": "Bearer different-token"},
        )
        assert token_conflict.status_code == 401
    finally:
        asyncio.run(engine.dispose())


# ---------------------------------------------------------------------------
# 4. Session & token security
# ---------------------------------------------------------------------------


def test_session_hashing_expiration_revocation_and_tamper_resistance(tmp_path, client):
    engine, session_factory, override = _setup_sqlite_db(tmp_path)
    user_id = _provision_user(
        session_factory,
        email="auditor@guardaxis.local",
        password="AuditorPassword!1",
        role="AUDITOR",
    )
    client.app.dependency_overrides[get_db] = override
    try:
        login_resp = client.post(
            "/auth/login",
            json={"organization_slug": "guardaxis-test", "email": "auditor@guardaxis.local", "password": "AuditorPassword!1"},
        )
        assert login_resp.status_code == 200
        token = login_resp.json()["session_token"]

        # Raw token must NOT be stored as key in _memory_sessions
        assert token not in redis_manager._memory_sessions
        token_hash = hashlib.sha256(token.encode("utf-8")).hexdigest()
        assert token_hash in redis_manager._memory_sessions

        # Tampered principal_type in stored session is rejected
        exp, payload = redis_manager._memory_sessions[token_hash]
        tampered = dict(payload)
        tampered["principal_type"] = "machine"
        redis_manager._memory_sessions[token_hash] = (exp, tampered)
        assert client.get("/auth/me", headers={"x-session-token": token}).status_code == 401

        # Tampered email/identity claim is rejected
        tampered_email = dict(payload)
        tampered_email["email"] = "admin@guardaxis.local"
        redis_manager._memory_sessions[token_hash] = (exp, tampered_email)
        assert client.get("/auth/me", headers={"x-session-token": token}).status_code == 401

        # Restore valid payload, verify /auth/me works and AUDITOR cannot access ADMIN routes
        redis_manager._memory_sessions[token_hash] = (exp, payload)
        assert client.get("/auth/me", headers={"x-session-token": token}).status_code == 200
        assert client.get("/admin/users", headers={"x-session-token": token}).status_code == 403

        # Logout revokes session
        logout_resp = client.post("/api/logout", headers={"Authorization": f"Bearer {token}"})
        assert logout_resp.status_code == 200
        assert client.get("/auth/me", headers={"x-session-token": token}).status_code == 401

        # Expired session is rejected
        expired_token = asyncio.run(
            redis_manager.create_session(
                analyst_id=user_id,
                email="auditor@guardaxis.local",
                roles=["AUDITOR"],
                ttl_seconds=1,
            )
        )
        expired_hash = hashlib.sha256(expired_token.encode("utf-8")).hexdigest()
        _, exp_payload = redis_manager._memory_sessions[expired_hash]
        exp_payload["expires_at"] = int(time.time()) - 10
        redis_manager._memory_sessions[expired_hash] = (time.time() - 10, exp_payload)
        assert client.get("/auth/me", headers={"x-session-token": expired_token}).status_code == 401
    finally:
        asyncio.run(engine.dispose())


# ---------------------------------------------------------------------------
# 5. Role validation & explicit provisioning
# ---------------------------------------------------------------------------


def test_role_allowlist_and_admin_user_provisioning(tmp_path, client):
    assert ALLOWED_HUMAN_ROLES == frozenset({"ADMIN", "ANALYST", "AUDITOR"})
    with pytest.raises(ValueError):
        validate_role("SUPERADMIN")

    engine, session_factory, override = _setup_sqlite_db(tmp_path)
    asyncio.run(
        (
            lambda: None
        )
        if False
        else _provision_via_helper(session_factory)
    )
    client.app.dependency_overrides[get_db] = override
    try:
        login_resp = client.post(
            "/auth/login",
            json={"organization_slug": "guardaxis-test", "email": "rootadmin@guardaxis.local", "password": "RootAdminPassword!1"},
        )
        assert login_resp.status_code == 200
        admin_token = login_resp.json()["session_token"]

        # Tenant admins cannot create global AnalystUser identities via POST /admin/users (Phase 1.3.5.7.2)
        created = client.post(
            "/admin/users",
            headers={"x-session-token": admin_token},
            json={
                "organization_slug": "guardaxis-test",
                "email": "newanalyst@guardaxis.local",
                "display_name": "New Analyst",
                "role": "ANALYST",
                "password": "EnrolledPassword!1",
            },
        )
        assert created.status_code == 403

        new_id = asyncio.run(_provision_analyst_via_helper(session_factory))

        # Reject unknown role on PATCH /admin/users/{analyst_id}
        bad_role = client.patch(
            f"/admin/users/{new_id}",
            headers={"x-session-token": admin_token},
            json={"role": "SUPERUSER"},
        )
        assert bad_role.status_code == 422

        enroll = client.post(
            f"/admin/users/{new_id}/password",
            headers={"x-session-token": admin_token},
            json={"password": "OtherPassword!1"},
        )
        assert enroll.status_code == 403

        # Now analyst can log in, and cannot access /admin/users
        analyst_login = client.post(
            "/auth/login",
            json={"organization_slug": "guardaxis-test", "email": "newanalyst@guardaxis.local", "password": "EnrolledPassword!1"},
        )
        assert analyst_login.status_code == 200
        analyst_token = analyst_login.json()["session_token"]
        assert client.get("/admin/users", headers={"x-session-token": analyst_token}).status_code == 403
    finally:
        asyncio.run(engine.dispose())


async def _provision_via_helper(session_factory):
    from backend.security.provisioning import provision_organization

    async with session_factory() as session:
        await provision_organization(session, slug="guardaxis-test", name="GuardAxis Test")
        await provision_operator(
            session,
            email="rootadmin@guardaxis.local",
            display_name="Root Admin",
            password="RootAdminPassword!1",
            role="ADMIN",
            organization_slug="guardaxis-test",
        )


async def _provision_analyst_via_helper(session_factory) -> str:
    async with session_factory() as session:
        analyst = await provision_operator(
            session,
            email="newanalyst@guardaxis.local",
            display_name="New Analyst",
            password="EnrolledPassword!1",
            role="ANALYST",
            organization_slug="guardaxis-test",
        )
        return analyst.id


# ---------------------------------------------------------------------------
# 6. Alembic migration 0001 -> 0002 verification (isolated temp SQLite)
# ---------------------------------------------------------------------------


def test_alembic_upgrade_preserves_existing_analysts(tmp_path):
    db_path = tmp_path / "alembic_upgrade_test.sqlite3"
    env = dict(os.environ)
    env["DATABASE_URL"] = f"sqlite+aiosqlite:///{db_path.as_posix()}"
    env["GUARDAXIS_BOOTSTRAP_ORG_SLUG"] = "legacy-test-org"
    env["GUARDAXIS_BOOTSTRAP_APP_ID"] = "legacy_test_app"

    # Upgrade to baseline 0001
    res1 = subprocess.run(
        [sys.executable, "-m", "alembic", "upgrade", "0001_baseline_schema"],
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert res1.returncode == 0, res1.stderr

    # Insert an existing analyst record before 0002
    conn = sqlite3.connect(str(db_path))
    conn.execute(
        "INSERT INTO analysts (id, email, display_name, team, status, is_active) "
        "VALUES ('legacy_1', 'legacy@guardaxis.local', 'Legacy Analyst', 'guardaxis', 'active', 1)"
    )
    conn.commit()
    conn.close()

    # Upgrade to head (0002_phase1_1_auth_hardening)
    res2 = subprocess.run(
        [sys.executable, "-m", "alembic", "upgrade", "head"],
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert res2.returncode == 0, res2.stderr

    # Verify legacy row preserved with nullable password_hash = None
    conn = sqlite3.connect(str(db_path))
    row = conn.execute(
        "SELECT id, email, password_hash, password_updated_at FROM analysts WHERE id='legacy_1'"
    ).fetchone()
    cols = {r[1] for r in conn.execute("PRAGMA table_info(analysts)").fetchall()}
    conn.close()

    assert row == ("legacy_1", "legacy@guardaxis.local", None, None)
    assert {"password_hash", "password_updated_at"}.issubset(cols)
    assert cols == set(Base.metadata.tables["analysts"].columns.keys())
