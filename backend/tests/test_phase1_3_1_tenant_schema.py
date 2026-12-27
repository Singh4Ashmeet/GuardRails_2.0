"""
Phase 1.3.1: Tenant identity & schema foundation tests.
"""
from __future__ import annotations

import os
import sys
from pathlib import Path

import pytest
from alembic import command
from alembic.config import Config
from sqlalchemy import create_engine, event, inspect, text
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", ".."))

from backend.db.database import Base
from backend.db.models import (
    AnalystUser,
    Application,
    ApplicationApiKey,
    AuditLog,
    Conversation,
    ConversationAssignment,
    Message,
    Organization,
    OrganizationMembership,
    UserRole,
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


def test_alembic_upgrade_preserves_legacy_records_and_downgrade(tmp_path, monkeypatch):
    db_path = tmp_path / "phase1_3_1_migration.sqlite3"
    async_url = f"sqlite+aiosqlite:///{db_path.as_posix()}"
    sync_url = f"sqlite:///{db_path.as_posix()}"
    monkeypatch.setattr(settings, "DATABASE_URL", async_url)

    cfg = _alembic_config(sync_url)
    command.upgrade(cfg, "0002_phase1_1_auth_hardening")

    engine = _sqlite_fk_engine(db_path)
    try:
        with engine.begin() as conn:
            conn.execute(
                text(
                    "INSERT INTO analysts (id, email, display_name, team, status, is_active) "
                    "VALUES ('an_legacy', 'legacy@guardaxis.local', 'Legacy User', 'sec', 'active', 1)"
                )
            )
            conn.execute(
                text(
                    "INSERT INTO user_roles (id, analyst_id, role_name) "
                    "VALUES ('ur_legacy', 'an_legacy', 'ADMIN')"
                )
            )
            conn.execute(
                text(
                    "INSERT INTO conversations (id, conv_id, user_id, platform) "
                    "VALUES ('11111111111111111111111111111111', 'conv_legacy', 'u1', 'web')"
                )
            )
            conn.execute(
                text(
                    "INSERT INTO messages (id, conv_id, turn, role, content) "
                    "VALUES ('22222222222222222222222222222222', 'conv_legacy', 1, 'user', 'hello legacy')"
                )
            )

        # Upgrade to 0003
        command.upgrade(cfg, "0003_phase1_3_tenant_schema")

        inspector = inspect(engine)
        tables = set(inspector.get_table_names())
        assert {
            "organizations",
            "applications",
            "application_api_keys",
            "organization_memberships",
        }.issubset(tables)

        # Verify explicit historical schema contract at revision 0003
        expected_0003_tables = {
            "alembic_version",
            "analysts",
            "user_roles",
            "conversations",
            "messages",
            "audit_log",
            "analyst_actions",
            "conversation_assignments",
            "analyst_sessions",
            "audit_events",
            "organizations",
            "applications",
            "application_api_keys",
            "organization_memberships",
        }
        assert expected_0003_tables.issubset(tables)
        assert {"tenant_id", "application_id"}.issubset(
            {c["name"] for c in inspector.get_columns("conversations")}
        )
        assert "is_platform_admin" in {
            c["name"] for c in inspector.get_columns("analysts")
        }

        # Verify legacy records survived unchanged with NULL tenant_id (no arbitrary default tenant)
        with engine.connect() as conn:
            an_row = conn.execute(
                text("SELECT email, is_platform_admin FROM analysts WHERE id = 'an_legacy'")
            ).one()
            assert an_row[0] == "legacy@guardaxis.local"
            assert bool(an_row[1]) is False

            conv_row = conn.execute(
                text("SELECT tenant_id, application_id FROM conversations WHERE conv_id = 'conv_legacy'")
            ).one()
            assert conv_row == (None, None)

            msg_row = conn.execute(
                text("SELECT tenant_id, content FROM messages WHERE conv_id = 'conv_legacy'")
            ).one()
            assert msg_row == (None, "hello legacy")

            assert conn.execute(text("SELECT COUNT(*) FROM organizations")).scalar_one() == 0

        # Downgrade back to 0002 cleanly
        command.downgrade(cfg, "0002_phase1_1_auth_hardening")
        inspector_after = inspect(engine)
        tables_after = set(inspector_after.get_table_names())
        for removed in (
            "organizations",
            "applications",
            "application_api_keys",
            "organization_memberships",
        ):
            assert removed not in tables_after
        assert "tenant_id" not in {c["name"] for c in inspector_after.get_columns("conversations")}
    finally:
        engine.dispose()


def test_current_head_orm_schema_parity(tmp_path, monkeypatch):
    """Verify ORM Base.metadata matches the current Alembic head schema."""
    db_path = tmp_path / "current_head_parity.sqlite3"
    async_url = f"sqlite+aiosqlite:///{db_path.as_posix()}"
    sync_url = f"sqlite:///{db_path.as_posix()}"
    monkeypatch.setattr(settings, "DATABASE_URL", async_url)

    cfg = _alembic_config(sync_url)
    command.upgrade(cfg, "head")

    engine = _sqlite_fk_engine(db_path)
    try:
        inspector = inspect(engine)
        tables = set(inspector.get_table_names())
        for table_name, table_obj in Base.metadata.tables.items():
            assert table_name in tables, f"Missing table at head: {table_name}"
            migrated_cols = {col["name"] for col in inspector.get_columns(table_name)}
            model_cols = {col.name for col in table_obj.columns}
            assert model_cols == migrated_cols, f"Column mismatch at head on {table_name}"
    finally:
        engine.dispose()


def test_tenant_models_and_composite_constraints_on_migrated_sqlite(tmp_path, monkeypatch):
    db_path = tmp_path / "phase1_3_1_constraints.sqlite3"
    monkeypatch.setattr(settings, "DATABASE_URL", f"sqlite+aiosqlite:///{db_path.as_posix()}")
    cfg = _alembic_config(f"sqlite:///{db_path.as_posix()}")
    command.upgrade(cfg, "0003_phase1_3_tenant_schema")

    engine = _sqlite_fk_engine(db_path)
    try:
        with Session(engine) as session:
            org_a = Organization(id="org_a", slug="org-a", name="Org A")
            org_b = Organization(id="org_b", slug="org-b", name="Org B")
            session.add_all([org_a, org_b])
            session.flush()

            app_a = Application(id="app_a", tenant_id="org_a", name="App A", slug="app-a")
            app_b = Application(id="app_b", tenant_id="org_b", name="App B", slug="app-b")
            session.add_all([app_a, app_b])
            session.flush()

            analyst = AnalystUser(
                id="an_1",
                email="an1@guardaxis.local",
                display_name="Analyst 1",
            )
            session.add(analyst)
            session.flush()

            mem_a = OrganizationMembership(id="mem_a", tenant_id="org_a", analyst_id="an_1")
            mem_b = OrganizationMembership(id="mem_b", tenant_id="org_b", analyst_id="an_1")
            session.add_all([mem_a, mem_b])
            session.commit()

            # 3. Organization membership uniqueness
            session.add(OrganizationMembership(id="mem_dup", tenant_id="org_a", analyst_id="an_1"))
            with pytest.raises(IntegrityError):
                session.flush()
            session.rollback()

        with Session(engine) as session:
            # 4. Organization-scoped role uniqueness (same analyst can hold ADMIN in org_a and ANALYST in org_b)
            session.add(UserRole(id="r1", tenant_id="org_a", analyst_id="an_1", role_name="ADMIN"))
            session.add(UserRole(id="r2", tenant_id="org_b", analyst_id="an_1", role_name="ANALYST"))
            session.commit()

            session.add(UserRole(id="r3", tenant_id="org_a", analyst_id="an_1", role_name="ADMIN"))
            with pytest.raises(IntegrityError):
                session.flush()
            session.rollback()

        with Session(engine) as session:
            # 5. Application API-key uniqueness (key_hash + (tenant_id, application_id, name))
            session.add(
                ApplicationApiKey(
                    id="k1",
                    tenant_id="org_a",
                    application_id="app_a",
                    name="prod-key",
                    key_prefix="gx_a1",
                    key_hash="h" * 64,
                )
            )
            session.commit()
            session.add(
                ApplicationApiKey(
                    id="k2",
                    tenant_id="org_a",
                    application_id="app_a",
                    name="prod-key",
                    key_prefix="gx_a2",
                    key_hash="i" * 64,
                )
            )
            with pytest.raises(IntegrityError):
                session.flush()
            session.rollback()

        with Session(engine) as session:
            # 6. Composite tenant/application FK integrity: org_a cannot reference app_b
            session.add(
                ApplicationApiKey(
                    id="k_cross",
                    tenant_id="org_a",
                    application_id="app_b",
                    name="cross-key",
                    key_prefix="gx_x1",
                    key_hash="j" * 64,
                )
            )
            with pytest.raises(IntegrityError):
                session.flush()
            session.rollback()

        with Session(engine) as session:
            # 7. Composite conversation/message & assignment FK integrity
            session.add(
                Conversation(
                    tenant_id="org_a",
                    application_id="app_a",
                    conv_id="conv_a1",
                    user_id="u1",
                    platform="web",
                )
            )
            session.commit()
            session.add(
                Message(
                    tenant_id="org_b",
                    conv_id="conv_a1",
                    turn=1,
                    role="user",
                    content="cross-tenant message",
                )
            )
            with pytest.raises(IntegrityError):
                session.flush()
            session.rollback()

        with Session(engine) as session:
            session.add(
                ConversationAssignment(
                    id="asg_cross",
                    tenant_id="org_b",
                    conv_id="conv_a1",
                    audit_id="aud_1",
                )
            )
            with pytest.raises(IntegrityError):
                session.flush()
            session.rollback()

            # Valid same-tenant AuditLog & Message succeed
            session.add(
                Message(
                    tenant_id="org_a",
                    conv_id="conv_a1",
                    turn=1,
                    role="user",
                    content="valid message",
                )
            )
            session.add(
                AuditLog(
                    tenant_id="org_a",
                    application_id="app_a",
                    audit_id="aud_a1",
                    conv_id="conv_a1",
                    turn=1,
                    verdict="PASS",
                    score=10.0,
                    confidence=0.9,
                    prev_hash="0" * 64,
                    content_hash="a" * 64,
                )
            )
            session.commit()
    finally:
        engine.dispose()


def test_postgres_migration_and_composite_constraints_when_configured(monkeypatch):
    pg_dsn = os.environ.get("GUARDAXIS_TEST_PG_DSN", "").strip()
    if not pg_dsn:
        pytest.skip("GUARDAXIS_TEST_PG_DSN not set; live PostgreSQL schema verification skipped.")

    sync_dsn = pg_dsn.replace("postgresql+asyncpg://", "postgresql://", 1)
    monkeypatch.setattr(settings, "DATABASE_URL", pg_dsn)
    cfg = _alembic_config(sync_dsn)

    # 1. Start at 0002 and insert legacy records
    command.upgrade(cfg, "0002_phase1_1_auth_hardening")
    engine = create_engine(sync_dsn)
    try:
        with engine.begin() as conn:
            conn.execute(
                text(
                    "INSERT INTO analysts (id, email, display_name, team, status, is_active) "
                    "VALUES ('an_pg_legacy', 'pglegacy@guardaxis.local', 'PG Legacy', 'sec', 'active', true)"
                )
            )
            conn.execute(
                text(
                    "INSERT INTO conversations (id, conv_id, user_id, platform) "
                    "VALUES ('11111111-1111-1111-1111-111111111111', 'conv_pg_legacy', 'u1', 'web')"
                )
            )
            conn.execute(
                text(
                    "INSERT INTO messages (id, conv_id, turn, role, content) "
                    "VALUES ('22222222-2222-2222-2222-222222222222', 'conv_pg_legacy', 1, 'user', 'pg legacy msg')"
                )
            )

        # 2. Upgrade 0002 -> 0003 and inspect tables, columns, indexes, FKs, unique constraints
        command.upgrade(cfg, "0003_phase1_3_tenant_schema")
        inspector = inspect(engine)
        tables = set(inspector.get_table_names())

        # This assertion is intentionally scoped to the schema owned by
        # revision 0003.  Base.metadata describes the current head, so it also
        # contains tables introduced by later revisions (OpenBao bindings,
        # control-plane authorization, retention, and failure-policy state)
        # and audit-event columns introduced by 0008.  Comparing the entire
        # current model to a historical revision made this live PostgreSQL
        # check fail even when 0003 itself was correct.
        phase_13_tables = {
            "conversations",
            "messages",
            "audit_log",
            "analyst_actions",
            "analysts",
            "user_roles",
            "conversation_assignments",
            "analyst_sessions",
            "audit_events",
            "organizations",
            "applications",
            "application_api_keys",
            "organization_memberships",
        }
        assert phase_13_tables <= tables
        later_audit_columns = {"audit_scope", "chain_version", "chain_seq"}
        for table_name in phase_13_tables:
            table_obj = Base.metadata.tables[table_name]
            assert table_name in tables
            expected_columns = {c.name for c in table_obj.columns}
            if table_name == "audit_events":
                expected_columns -= later_audit_columns
            assert expected_columns == {c["name"] for c in inspector.get_columns(table_name)}

        # 5. Existing legacy records remain intact with NULL tenant_id
        with engine.connect() as conn:
            row = conn.execute(
                text("SELECT tenant_id, application_id FROM conversations WHERE conv_id = 'conv_pg_legacy'")
            ).one()
            assert row == (None, None)
            msg = conn.execute(
                text("SELECT tenant_id, content FROM messages WHERE conv_id = 'conv_pg_legacy'")
            ).one()
            assert msg == (None, "pg legacy msg")

        # 3 & 4. Composite tenant/application and conversation foreign keys reject cross-tenant references
        with Session(engine) as session:
            session.add_all(
                [
                    Organization(id="pg_org_a", slug="pg-org-a", name="PG Org A"),
                    Organization(id="pg_org_b", slug="pg-org-b", name="PG Org B"),
                ]
            )
            session.flush()
            session.add_all(
                [
                    Application(id="pg_app_a", tenant_id="pg_org_a", name="PG App A", slug="pg-app-a"),
                    Application(id="pg_app_b", tenant_id="pg_org_b", name="PG App B", slug="pg-app-b"),
                ]
            )
            session.commit()

            # Cross-tenant application FK rejected
            session.add(
                ApplicationApiKey(
                    id="pg_k_cross",
                    tenant_id="pg_org_a",
                    application_id="pg_app_b",
                    name="cross-key",
                    key_prefix="gx_pgx",
                    key_hash="p" * 64,
                )
            )
            with pytest.raises(IntegrityError):
                session.flush()
            session.rollback()

            # Same-tenant conversation created, cross-tenant message FK rejected
            session.add(
                Conversation(
                    tenant_id="pg_org_a",
                    application_id="pg_app_a",
                    conv_id="pg_conv_a1",
                    user_id="u1",
                    platform="web",
                )
            )
            session.commit()

            session.add(
                Message(
                    tenant_id="pg_org_b",
                    conv_id="pg_conv_a1",
                    turn=1,
                    role="user",
                    content="cross-tenant pg msg",
                )
            )
            with pytest.raises(IntegrityError):
                session.flush()
            session.rollback()

            session.add(
                ConversationAssignment(
                    id="pg_asg_cross",
                    tenant_id="pg_org_b",
                    conv_id="pg_conv_a1",
                    audit_id="pg_aud_1",
                )
            )
            with pytest.raises(IntegrityError):
                session.flush()
            session.rollback()

        # 6. Downgrade to 0002 succeeds (first remove 0003-only rows)
        with engine.begin() as conn:
            conn.execute(text("DELETE FROM conversations WHERE conv_id = 'pg_conv_a1'"))
            conn.execute(text("DELETE FROM applications"))
            conn.execute(text("DELETE FROM organizations"))
        command.downgrade(cfg, "0002_phase1_1_auth_hardening")
        inspector_down = inspect(engine)
        assert "organizations" not in set(inspector_down.get_table_names())
        assert "tenant_id" not in {c["name"] for c in inspector_down.get_columns("conversations")}

        # 7. Re-upgrade to 0003 succeeds and legacy records remain intact
        command.upgrade(cfg, "0003_phase1_3_tenant_schema")
        with engine.connect() as conn:
            assert (
                conn.execute(text("SELECT content FROM messages WHERE conv_id = 'conv_pg_legacy'")).scalar_one()
                == "pg legacy msg"
            )
    finally:
        engine.dispose()
