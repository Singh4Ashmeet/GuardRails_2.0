"""
Phase 1.3.2: Legacy data migration & organization-scoped provisioning tests.
"""
from __future__ import annotations

import asyncio
import os
import sys
from datetime import datetime, timezone
from pathlib import Path

import pytest
from alembic import command
from alembic.config import Config
from sqlalchemy import create_engine, event, text
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", ".."))

from backend.db.database import Base
from backend.db.models import OrganizationMembership, UserRole
from backend.security.passwords import hash_password, verify_password
from backend.security.provisioning import (
    deactivate_org_membership,
    provision_application,
    provision_operator,
    provision_organization,
)
from config.settings import settings


def _alembic_config(db_url: str) -> Config:
    cfg = Config(str(Path(__file__).resolve().parents[2] / "alembic.ini"))
    cfg.set_main_option("sqlalchemy.url", db_url)
    return cfg


def _sqlite_fk_engine(db_path: Path):
    engine = create_engine(f"sqlite:///{db_path.as_posix()}")

    @event.listens_for(engine, "connect")
    def _enable_fk(dbapi_conn, _record):
        cursor = dbapi_conn.cursor()
        cursor.execute("PRAGMA foreign_keys=ON")
        cursor.close()

    return engine


def _seed_legacy_sqlite(engine) -> str:
    pw_hash = hash_password("LegacyPass!123")
    pw_ts = datetime(2026, 12, 1, 12, 0, 0, tzinfo=timezone.utc)
    with engine.begin() as conn:
        conn.execute(
            text(
                "INSERT INTO analysts (id, email, display_name, password_hash, password_updated_at, team, status, is_active) "
                "VALUES ('an_admin', 'adm@legacy.local', 'Legacy Admin', :ph, :pts, 'sec', 'active', 1)"
            ),
            {"ph": pw_hash, "pts": pw_ts},
        )
        conn.execute(
            text(
                "INSERT INTO analysts (id, email, display_name, password_hash, password_updated_at, team, status, is_active) "
                "VALUES ('an_analyst', 'an@legacy.local', 'Legacy Analyst', :ph, :pts, 'sec', 'active', 1)"
            ),
            {"ph": pw_hash, "pts": pw_ts},
        )
        conn.execute(text("INSERT INTO user_roles (id, analyst_id, role_name) VALUES ('ur_1', 'an_admin', 'ADMIN')"))
        conn.execute(text("INSERT INTO user_roles (id, analyst_id, role_name) VALUES ('ur_2', 'an_analyst', 'ANALYST')"))
        conn.execute(
            text(
                "INSERT INTO conversations (id, conv_id, user_id, platform) "
                "VALUES ('11111111111111111111111111111111', 'conv_1', 'u1', 'web')"
            )
        )
        conn.execute(
            text(
                "INSERT INTO messages (id, conv_id, turn, role, content) "
                "VALUES ('22222222222222222222222222222222', 'conv_1', 1, 'user', 'legacy msg')"
            )
        )
        conn.execute(
            text(
                "INSERT INTO audit_log (id, audit_id, conv_id, turn, verdict, score, confidence, prev_hash, content_hash) "
                "VALUES ('33333333333333333333333333333333', 'aud_1', 'conv_1', 1, 'ESCALATE', 70.0, 0.8, :ph0, :ch0)"
            ),
            {"ph0": "0" * 64, "ch0": "a" * 64},
        )
        conn.execute(
            text(
                "INSERT INTO analyst_actions (id, audit_id, analyst_id, action, is_false_positive, resolution_ms) "
                "VALUES ('44444444444444444444444444444444', 'aud_1', 'an_analyst', 'MONITOR', 0, 100)"
            )
        )
        conn.execute(
            text(
                "INSERT INTO conversation_assignments (id, conv_id, audit_id, assigned_to, status, priority, is_false_positive) "
                "VALUES ('asg_1', 'conv_1', 'aud_1', 'an_analyst', 'pending', 70, 0)"
            )
        )
        conn.execute(
            text(
                "INSERT INTO analyst_sessions (id, analyst_id, session_token, is_active) "
                "VALUES ('sess_1', 'an_analyst', 'tokhash_1', 1)"
            )
        )
        conn.execute(
            text(
                "INSERT INTO audit_events (id, event_type, analyst_id, conversation_id, prev_hash, content_hash) "
                "VALUES ('evt_1', 'legacy_event', 'an_analyst', 'conv_1', :ph0, :ch0)"
            ),
            {"ph0": "0" * 64, "ch0": "b" * 64},
        )
    return pw_hash


def test_empty_database_creates_no_synthetic_org_or_app(tmp_path, monkeypatch):
    db_path = tmp_path / "empty_0004.sqlite3"
    monkeypatch.setattr(settings, "DATABASE_URL", f"sqlite+aiosqlite:///{db_path.as_posix()}")
    monkeypatch.delenv("GUARDAXIS_BOOTSTRAP_ORG_SLUG", raising=False)
    monkeypatch.delenv("GUARDAXIS_BOOTSTRAP_APP_ID", raising=False)

    cfg = _alembic_config(f"sqlite:///{db_path.as_posix()}")
    command.upgrade(cfg, "0004_phase1_3_legacy_backfill")

    engine = _sqlite_fk_engine(db_path)
    try:
        with engine.connect() as conn:
            assert conn.execute(text("SELECT COUNT(*) FROM organizations")).scalar_one() == 0
            assert conn.execute(text("SELECT COUNT(*) FROM applications")).scalar_one() == 0
    finally:
        engine.dispose()


def test_non_empty_db_missing_or_invalid_bootstrap_aborts_cleanly(tmp_path, monkeypatch):
    db_path = tmp_path / "abort_0004.sqlite3"
    monkeypatch.setattr(settings, "DATABASE_URL", f"sqlite+aiosqlite:///{db_path.as_posix()}")
    cfg = _alembic_config(f"sqlite:///{db_path.as_posix()}")
    command.upgrade(cfg, "0003_phase1_3_tenant_schema")

    engine = _sqlite_fk_engine(db_path)
    try:
        _seed_legacy_sqlite(engine)

        # Missing both
        monkeypatch.delenv("GUARDAXIS_BOOTSTRAP_ORG_SLUG", raising=False)
        monkeypatch.delenv("GUARDAXIS_BOOTSTRAP_APP_ID", raising=False)
        with pytest.raises(RuntimeError, match="GUARDAXIS_BOOTSTRAP_ORG_SLUG"):
            command.upgrade(cfg, "0004_phase1_3_legacy_backfill")

        # Missing app id
        monkeypatch.setenv("GUARDAXIS_BOOTSTRAP_ORG_SLUG", "acme-bank")
        with pytest.raises(RuntimeError, match="GUARDAXIS_BOOTSTRAP_ORG_SLUG"):
            command.upgrade(cfg, "0004_phase1_3_legacy_backfill")

        # Missing org slug
        monkeypatch.delenv("GUARDAXIS_BOOTSTRAP_ORG_SLUG", raising=False)
        monkeypatch.setenv("GUARDAXIS_BOOTSTRAP_APP_ID", "app_core")
        with pytest.raises(RuntimeError, match="GUARDAXIS_BOOTSTRAP_ORG_SLUG"):
            command.upgrade(cfg, "0004_phase1_3_legacy_backfill")

        # Ambiguous / conflicting org-app relationship
        with engine.begin() as conn:
            conn.execute(text("INSERT INTO organizations (id, slug, name) VALUES ('other_org', 'other-org', 'Other')"))
            conn.execute(
                text(
                    "INSERT INTO applications (id, tenant_id, name, slug) "
                    "VALUES ('app_core', 'other_org', 'Core', 'core')"
                )
            )
        monkeypatch.setenv("GUARDAXIS_BOOTSTRAP_ORG_SLUG", "acme-bank")
        monkeypatch.setenv("GUARDAXIS_BOOTSTRAP_APP_ID", "app_core")
        with pytest.raises(RuntimeError, match="Bootstrap ambiguity"):
            command.upgrade(cfg, "0004_phase1_3_legacy_backfill")
    finally:
        engine.dispose()


def test_valid_backfill_idempotency_passwords_roles_and_counts(tmp_path, monkeypatch):
    db_path = tmp_path / "valid_0004.sqlite3"
    monkeypatch.setattr(settings, "DATABASE_URL", f"sqlite+aiosqlite:///{db_path.as_posix()}")
    cfg = _alembic_config(f"sqlite:///{db_path.as_posix()}")
    command.upgrade(cfg, "0003_phase1_3_tenant_schema")

    engine = _sqlite_fk_engine(db_path)
    try:
        orig_hash = _seed_legacy_sqlite(engine)
        monkeypatch.setenv("GUARDAXIS_BOOTSTRAP_ORG_SLUG", "acme-bank")
        monkeypatch.setenv("GUARDAXIS_BOOTSTRAP_APP_ID", "app_retail")

        command.upgrade(cfg, "0004_phase1_3_legacy_backfill")

        # Idempotent rerun of 0004 upgrade logic via downgrade->upgrade or re-running _audit
        with engine.connect() as conn:
            org = conn.execute(text("SELECT id, slug FROM organizations")).one()
            assert org[1] == "acme-bank"
            org_id = org[0]

            app = conn.execute(text("SELECT id, tenant_id FROM applications")).one()
            assert app == ("app_retail", org_id)

            # Password preserved & analyst not promoted to ADMIN
            adm = conn.execute(
                text("SELECT password_hash, is_platform_admin FROM analysts WHERE id = 'an_admin'")
            ).one()
            assert adm[0] == orig_hash
            assert verify_password("LegacyPass!123", adm[0])
            assert bool(adm[1]) is False

            roles = {
                r[0]: (r[1], r[2])
                for r in conn.execute(text("SELECT analyst_id, tenant_id, role_name FROM user_roles")).fetchall()
            }
            assert roles["an_admin"] == (org_id, "ADMIN")
            assert roles["an_analyst"] == (org_id, "ANALYST")

            memberships = conn.execute(
                text("SELECT COUNT(*) FROM organization_memberships WHERE tenant_id = :oid"),
                {"oid": org_id},
            ).scalar_one()
            assert memberships == 2

            for table in (
                "conversations",
                "messages",
                "audit_log",
                "analyst_actions",
                "user_roles",
                "conversation_assignments",
                "analyst_sessions",
                "audit_events",
            ):
                assert conn.execute(text(f"SELECT COUNT(*) FROM {table} WHERE tenant_id IS NULL")).scalar_one() == 0
                assert conn.execute(text(f"SELECT COUNT(*) FROM {table} WHERE tenant_id = :oid"), {"oid": org_id}).scalar_one() >= 1

            # Audit marker recorded
            assert (
                conn.execute(
                    text("SELECT COUNT(*) FROM audit_events WHERE event_type = 'legacy_tenant_backfill'")
                ).scalar_one()
                == 1
            )

            # Cross-tenant insertion rejected after attribution
        with engine.begin() as conn:
            conn.execute(text("INSERT INTO organizations (id, slug, name) VALUES ('org_b', 'org-b', 'Org B')"))
        with pytest.raises(IntegrityError):
            with engine.begin() as conn:
                conn.execute(
                    text(
                        "INSERT INTO messages (id, tenant_id, conv_id, turn, role, content) "
                        "VALUES ('55555555555555555555555555555555', 'org_b', 'conv_1', 2, 'user', 'cross')"
                    )
                )

        # Downgrade & re-upgrade
        command.downgrade(cfg, "0003_phase1_3_tenant_schema")
        with engine.connect() as conn:
            assert conn.execute(text("SELECT COUNT(*) FROM organizations")).scalar_one() == 0
            assert conn.execute(text("SELECT tenant_id FROM conversations WHERE conv_id = 'conv_1'")).scalar_one() is None

        command.upgrade(cfg, "0004_phase1_3_legacy_backfill")
        with engine.connect() as conn:
            assert conn.execute(text("SELECT COUNT(*) FROM conversations WHERE tenant_id IS NULL")).scalar_one() == 0
    finally:
        engine.dispose()


def test_orphaned_records_and_invalid_roles_abort_without_partial_writes(tmp_path, monkeypatch):
    db_path = tmp_path / "orphan_0004.sqlite3"
    monkeypatch.setattr(settings, "DATABASE_URL", f"sqlite+aiosqlite:///{db_path.as_posix()}")
    monkeypatch.setenv("GUARDAXIS_BOOTSTRAP_ORG_SLUG", "acme-bank")
    monkeypatch.setenv("GUARDAXIS_BOOTSTRAP_APP_ID", "app_retail")
    cfg = _alembic_config(f"sqlite:///{db_path.as_posix()}")
    command.upgrade(cfg, "0003_phase1_3_tenant_schema")

    # Insert invalid legacy role without FK-blocking orphan
    engine = create_engine(f"sqlite:///{db_path.as_posix()}")
    try:
        with engine.begin() as conn:
            conn.execute(
                text(
                    "INSERT INTO analysts (id, email, display_name, team, status, is_active) "
                    "VALUES ('an_bad', 'bad@legacy.local', 'Bad Role', 'sec', 'active', 1)"
                )
            )
            conn.execute(
                text("INSERT INTO user_roles (id, analyst_id, role_name) VALUES ('ur_bad', 'an_bad', 'SUPERUSER')")
            )
        with pytest.raises(RuntimeError, match="invalid or orphaned legacy role"):
            command.upgrade(cfg, "0004_phase1_3_legacy_backfill")
        with engine.connect() as conn:
            assert conn.execute(text("SELECT COUNT(*) FROM organizations")).scalar_one() == 0
    finally:
        engine.dispose()


def test_org_scoped_provisioning_boundaries_and_last_admin(tmp_path):
    db_path = tmp_path / "provisioning_p132.sqlite3"
    engine = create_async_engine(f"sqlite+aiosqlite:///{db_path.as_posix()}")

    async def _run() -> None:
        async with engine.begin() as conn:
            await conn.run_sync(Base.metadata.create_all)
        session_factory = async_sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)

        async with session_factory() as session:
            # Missing organization must fail clearly
            with pytest.raises(ValueError, match="organization_slug or organization_id is required"):
                await provision_operator(
                    session,
                    email="no_org@g.local",
                    display_name="No Org",
                    password="ValidPassword!1",
                    role="ADMIN",
                )

            org_a = await provision_organization(session, slug="org-a", name="Org A")
            org_b = await provision_organization(session, slug="org-b", name="Org B")
            await provision_application(session, organization_slug="org-a", slug="app-a", name="App A")

            adm_a1 = await provision_operator(
                session,
                email="adma1@g.local",
                display_name="Admin A1",
                password="ValidPassword!1",
                role="ADMIN",
                organization_slug="org-a",
            )
            adm_a2 = await provision_operator(
                session,
                email="adma2@g.local",
                display_name="Admin A2",
                password="ValidPassword!1",
                role="ADMIN",
                organization_slug="org-a",
            )
            assert adm_a1.is_platform_admin is False

            # Same human can be provisioned into org_b as ANALYST without mutating org_a
            same_user_in_b = await provision_operator(
                session,
                email="adma1@g.local",
                display_name="Admin A1",
                password="ValidPassword!1",
                role="ANALYST",
                organization_slug="org-b",
            )
            assert same_user_in_b.id == adm_a1.id

            # org_b still has 0 admins -> provision one admin in org_b
            adm_b1 = await provision_operator(
                session,
                email="admb1@g.local",
                display_name="Admin B1",
                password="ValidPassword!1",
                role="ADMIN",
                organization_slug="org-b",
            )

            # Cannot deactivate last admin in org_b even though org_a has 2 admins
            with pytest.raises(ValueError, match="last active administrator"):
                await deactivate_org_membership(
                    session,
                    organization_id=org_b.id,
                    analyst_id=adm_b1.id,
                )

            # Can deactivate one of two admins in org_a; cannot deactivate the remaining one
            await deactivate_org_membership(session, organization_id=org_a.id, analyst_id=adm_a2.id)
            with pytest.raises(ValueError, match="last active administrator"):
                await deactivate_org_membership(session, organization_id=org_a.id, analyst_id=adm_a1.id)

            # Verify org_b membership for adm_a1 was untouched
            from sqlalchemy import select

            mem_b = (
                await session.execute(
                    select(OrganizationMembership)
                    .where(OrganizationMembership.tenant_id == org_b.id)
                    .where(OrganizationMembership.analyst_id == adm_a1.id)
                )
            ).scalar_one()
            assert mem_b.is_active is True

    try:
        asyncio.run(_run())
    finally:
        asyncio.run(engine.dispose())


def test_postgres_legacy_backfill_and_transactional_abort(monkeypatch):
    pg_dsn = os.environ.get("GUARDAXIS_TEST_PG_DSN", "").strip()
    if not pg_dsn:
        pytest.skip("GUARDAXIS_TEST_PG_DSN not set; live PostgreSQL 0004 verification skipped.")

    sync_dsn = pg_dsn.replace("postgresql+asyncpg://", "postgresql://", 1)
    monkeypatch.setattr(settings, "DATABASE_URL", pg_dsn)
    cfg = _alembic_config(sync_dsn)

    # Start clean at 0003
    command.upgrade(cfg, "0003_phase1_3_tenant_schema")
    engine = create_engine(sync_dsn)
    try:
        pw_hash = hash_password("PgLegacyPass!1")
        with engine.begin() as conn:
            conn.execute(
                text(
                    "INSERT INTO analysts (id, email, display_name, password_hash, team, status, is_active) "
                    "VALUES ('pg_an_1', 'pgan1@legacy.local', 'PG Admin', :ph, 'sec', 'active', true)"
                ),
                {"ph": pw_hash},
            )
            conn.execute(
                text("INSERT INTO user_roles (id, analyst_id, role_name) VALUES ('pg_ur_1', 'pg_an_1', 'ADMIN')")
            )
            conn.execute(
                text(
                    "INSERT INTO conversations (id, conv_id, user_id, platform) "
                    "VALUES ('11111111-1111-1111-1111-111111111111', 'pg_conv_1', 'u1', 'web')"
                )
            )
            conn.execute(
                text(
                    "INSERT INTO messages (id, conv_id, turn, role, content) "
                    "VALUES ('22222222-2222-2222-2222-222222222222', 'pg_conv_1', 1, 'user', 'pg msg')"
                )
            )

        # Missing bootstrap config aborts transactionally
        monkeypatch.delenv("GUARDAXIS_BOOTSTRAP_ORG_SLUG", raising=False)
        monkeypatch.delenv("GUARDAXIS_BOOTSTRAP_APP_ID", raising=False)
        with pytest.raises(RuntimeError, match="GUARDAXIS_BOOTSTRAP_ORG_SLUG"):
            command.upgrade(cfg, "0004_phase1_3_legacy_backfill")

        with engine.connect() as conn:
            assert conn.execute(text("SELECT COUNT(*) FROM organizations")).scalar_one() == 0

        # Valid explicit backfill succeeds
        monkeypatch.setenv("GUARDAXIS_BOOTSTRAP_ORG_SLUG", "pg-acme")
        monkeypatch.setenv("GUARDAXIS_BOOTSTRAP_APP_ID", "pg_app_1")
        command.upgrade(cfg, "0004_phase1_3_legacy_backfill")

        with engine.connect() as conn:
            org_id = conn.execute(text("SELECT id FROM organizations WHERE slug = 'pg-acme'")).scalar_one()
            assert conn.execute(text("SELECT COUNT(*) FROM conversations WHERE tenant_id IS NULL")).scalar_one() == 0
            assert conn.execute(text("SELECT COUNT(*) FROM messages WHERE tenant_id = :oid"), {"oid": org_id}).scalar_one() == 1
            assert conn.execute(text("SELECT COUNT(*) FROM user_roles WHERE tenant_id = :oid"), {"oid": org_id}).scalar_one() == 1
            assert conn.execute(text("SELECT password_hash FROM analysts WHERE id = 'pg_an_1'")).scalar_one() == pw_hash

        # Downgrade & re-upgrade cleanly
        command.downgrade(cfg, "0003_phase1_3_tenant_schema")
        command.upgrade(cfg, "0004_phase1_3_legacy_backfill")
        with engine.connect() as conn:
            assert conn.execute(text("SELECT COUNT(*) FROM conversations WHERE tenant_id IS NULL")).scalar_one() == 0
    finally:
        engine.dispose()
