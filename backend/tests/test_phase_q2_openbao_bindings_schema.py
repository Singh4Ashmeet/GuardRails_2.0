"""Focused schema, constraint, PostgreSQL privilege, and RLS tests for Q2.1.3.4a."""
from __future__ import annotations

import os
import sys
import uuid
from pathlib import Path

import pytest
from alembic import command
from alembic.config import Config
from sqlalchemy import create_engine, inspect, text
from sqlalchemy.exc import IntegrityError, ProgrammingError

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", ".."))

from backend.db.database import Base
from backend.db.models import OpenBaoCluster, TenantOpenBaoBinding
from backend.tests.pg_fixture import dsn_for_database
from config.settings import settings


def test_models_registered_and_foreign_keys_configured() -> None:
    assert "openbao_clusters" in Base.metadata.tables
    assert "tenant_openbao_bindings" in Base.metadata.tables
    assert OpenBaoCluster.__tablename__ == "openbao_clusters"
    assert TenantOpenBaoBinding.__tablename__ == "tenant_openbao_bindings"

    bindings_table = Base.metadata.tables["tenant_openbao_bindings"]
    fk_targets = {fk.target_fullname: fk.ondelete for fk in bindings_table.foreign_keys}
    assert fk_targets["organizations.id"] == "RESTRICT"
    assert fk_targets["openbao_clusters.id"] == "RESTRICT"
    assert fk_targets["tenant_openbao_bindings.id"] == "RESTRICT"
    assert fk_targets["analysts.id"] == "RESTRICT"


def test_sqlite_schema_constraints_and_partial_unique_indexes(tmp_path: Path) -> None:
    db_path = tmp_path / "q2_schema.sqlite3"
    engine = create_engine(f"sqlite:///{db_path.as_posix()}")

    with engine.begin() as conn:
        conn.execute(text("PRAGMA foreign_keys=ON"))
    Base.metadata.create_all(engine)

    with engine.begin() as conn:
        conn.execute(text("PRAGMA foreign_keys=ON"))
        conn.execute(
            text(
                "INSERT INTO organizations (id, slug, name, status) "
                "VALUES ('org_a', 'org-a', 'Org A', 'active'), ('org_b', 'org-b', 'Org B', 'active')"
            )
        )
        conn.execute(
            text(
                "INSERT INTO openbao_clusters (id, cluster_key, environment, openbao_cluster_id, approle_mount_accessor, transit_mount, status, created_at, updated_at) "
                "VALUES ('cl_1', 'local-dev-1', 'local-dev', 'bao-cid-1', 'auth_approle_1', 'transit', 'active', CURRENT_TIMESTAMP, CURRENT_TIMESTAMP)"
            )
        )

        # Invalid cluster status rejected
        with pytest.raises(IntegrityError):
            conn.execute(
                text(
                    "INSERT INTO openbao_clusters (id, cluster_key, environment, openbao_cluster_id, approle_mount_accessor, transit_mount, status, created_at, updated_at) "
                    "VALUES ('cl_bad', 'bad', 'local-dev', 'bao-cid-bad', 'acc', 'transit', 'invalid_status', CURRENT_TIMESTAMP, CURRENT_TIMESTAMP)"
                )
            )

    with engine.begin() as conn:
        conn.execute(text("PRAGMA foreign_keys=ON"))
        # NULL required field rejected
        with pytest.raises(IntegrityError):
            conn.execute(
                text(
                    "INSERT INTO tenant_openbao_bindings (id, tenant_id, cluster_id, openbao_entity_id, approle_name, approle_role_id, transit_key_name, status, created_at, updated_at) "
                    "VALUES ('b_null', 'org_a', 'cl_1', NULL, 'role_a', 'rid_a', 'k_a', 'pending', CURRENT_TIMESTAMP, CURRENT_TIMESTAMP)"
                )
            )

    with engine.begin() as conn:
        conn.execute(text("PRAGMA foreign_keys=ON"))
        conn.execute(
            text(
                "INSERT INTO tenant_openbao_bindings (id, tenant_id, cluster_id, openbao_entity_id, approle_name, approle_role_id, transit_key_name, status, created_at, updated_at) "
                "VALUES ('b1', 'org_a', 'cl_1', 'ent_1', 'role_1', 'rid_1', 'local-dev--org_a--kek', 'active', CURRENT_TIMESTAMP, CURRENT_TIMESTAMP)"
            )
        )

        # FK ON DELETE RESTRICT prevents deleting referenced org or cluster
        with pytest.raises(IntegrityError):
            conn.execute(text("DELETE FROM organizations WHERE id = 'org_a'"))
        with pytest.raises(IntegrityError):
            conn.execute(text("DELETE FROM openbao_clusters WHERE id = 'cl_1'"))

    # Duplicate live binding rejected
    with engine.begin() as conn:
        with pytest.raises(IntegrityError):
            conn.execute(
                text(
                    "INSERT INTO tenant_openbao_bindings (id, tenant_id, cluster_id, openbao_entity_id, approle_name, approle_role_id, transit_key_name, status, created_at, updated_at) "
                    "VALUES ('b2', 'org_a', 'cl_1', 'ent_2', 'role_2', 'rid_2', 'local-dev--org_a--kek', 'pending', CURRENT_TIMESTAMP, CURRENT_TIMESTAMP)"
                )
            )

    # deprovisioned releases reservation
    with engine.begin() as conn:
        conn.execute(text("UPDATE tenant_openbao_bindings SET status = 'deprovisioned' WHERE id = 'b1'"))
        conn.execute(
            text(
                "INSERT INTO tenant_openbao_bindings (id, tenant_id, cluster_id, openbao_entity_id, approle_name, approle_role_id, transit_key_name, status, created_at, updated_at) "
                "VALUES ('b3', 'org_a', 'cl_1', 'ent_1', 'role_1', 'rid_1', 'local-dev--org_a--kek', 'active', CURRENT_TIMESTAMP, CURRENT_TIMESTAMP)"
            )
        )

    engine.dispose()


def _require_pg_dsns() -> tuple[str, str, str]:
    mig_dsn = os.environ.get("GUARDAXIS_TEST_PG_MIGRATOR_DSN", "").strip()
    app_dsn = os.environ.get("GUARDAXIS_TEST_PG_APP_DSN", "").strip()
    cp_dsn = os.environ.get("GUARDAXIS_TEST_PG_CONTROL_PLANE_DSN", "").strip()
    if not mig_dsn or not app_dsn or not cp_dsn:
        pytest.skip(
            "GUARDAXIS_TEST_PG_MIGRATOR_DSN / GUARDAXIS_TEST_PG_APP_DSN / "
            "GUARDAXIS_TEST_PG_CONTROL_PLANE_DSN not set; live PostgreSQL tests skipped."
        )
    return mig_dsn, app_dsn, cp_dsn


def test_postgres_openbao_bindings_rls_privileges_rotation_and_migration(monkeypatch: pytest.MonkeyPatch) -> None:
    mig_dsn, app_dsn, cp_dsn = _require_pg_dsns()
    admin_dsn = os.environ.get("GUARDAXIS_TEST_PG_ADMIN_DSN", "").strip() or mig_dsn
    sync_admin_base = admin_dsn.replace("postgresql+asyncpg://", "postgresql://", 1)
    temp_db = f"guardaxis_bindings_{uuid.uuid4().hex[:10]}"
    admin_engine = create_engine(dsn_for_database(sync_admin_base, "postgres"), isolation_level="AUTOCOMMIT")
    with admin_engine.connect() as conn:
        conn.execute(text(f'CREATE DATABASE "{temp_db}"'))
    sync_mig = dsn_for_database(mig_dsn.replace("postgresql+asyncpg://", "postgresql://", 1), temp_db)
    sync_admin = dsn_for_database(sync_admin_base, temp_db)
    sync_app = dsn_for_database(app_dsn.replace("postgresql+asyncpg://", "postgresql://", 1), temp_db)
    sync_cp = dsn_for_database(cp_dsn.replace("postgresql+asyncpg://", "postgresql://", 1), temp_db)

    monkeypatch.setattr(settings, "MIGRATION_DATABASE_URL", mig_dsn)
    monkeypatch.setattr(settings, "DATABASE_URL", app_dsn)

    cfg = Config(str(Path(__file__).resolve().parents[2] / "alembic.ini"))
    cfg.set_main_option("sqlalchemy.url", sync_admin)

    # 15. Upgrade from prior head, downgrade, and re-upgrade
    command.upgrade(cfg, "0006_phase1_3_siem_outbox")
    command.upgrade(cfg, "0007_phase_q2_openbao_bindings")
    command.downgrade(cfg, "0006_phase1_3_siem_outbox")
    command.upgrade(cfg, "0007_phase_q2_openbao_bindings")

    mig_engine = create_engine(sync_admin)
    app_engine = create_engine(sync_app)
    cp_engine = create_engine(sync_cp)

    try:
        # 6 & 7. Neither guardaxis_app nor guardaxis_control_plane has BYPASSRLS or table ownership
        with mig_engine.connect() as conn:
            roles = {
                row[0]: row[1]
                for row in conn.execute(
                    text(
                        "SELECT rolname, rolbypassrls FROM pg_roles "
                        "WHERE rolname IN ('guardaxis_app', 'guardaxis_control_plane', 'guardaxis_migrator')"
                    )
                ).all()
            }
            assert roles["guardaxis_app"] is False
            assert roles["guardaxis_control_plane"] is False
            assert roles["guardaxis_migrator"] is False

            owners = {
                row[0]: row[1]
                for row in conn.execute(
                    text(
                        "SELECT tablename, tableowner FROM pg_tables "
                        "WHERE schemaname = 'public' AND tablename IN ('openbao_clusters', 'tenant_openbao_bindings')"
                    )
                ).all()
            }
            assert owners == {
                "openbao_clusters": "guardaxis_migrator",
                "tenant_openbao_bindings": "guardaxis_migrator",
            }

            rls_flags = conn.execute(
                text(
                    "SELECT relrowsecurity, relforcerowsecurity FROM pg_class "
                    "WHERE relname = 'tenant_openbao_bindings'"
                )
            ).one()
            assert tuple(rls_flags) == (True, True)

        # Seed organizations and analyst via app_engine (existing Phase 1.3.4 pattern)
        with app_engine.begin() as conn:
            conn.execute(
                text(
                    "INSERT INTO organizations (id, slug, name, status) "
                    "VALUES ('org_a', 'org-a', 'Org A', 'active'), ('org_b', 'org-b', 'Org B', 'active')"
                )
            )
            conn.execute(
                text(
                    "INSERT INTO analysts (id, email, display_name, password_hash, status, is_active, is_platform_admin) "
                    "VALUES ('an_plat', 'plat@g.local', 'Platform Admin', 'hash', 'active', true, true)"
                )
            )

        # Control-plane can read actor revalidation columns, but NOT unrelated tables/columns
        with cp_engine.connect() as conn:
            org_rows = conn.execute(text("SELECT id, status FROM organizations ORDER BY id")).all()
            assert len(org_rows) == 2
            an_row = conn.execute(
                text("SELECT id, is_active, status, is_platform_admin FROM analysts WHERE id = 'an_plat'")
            ).one()
            assert tuple(an_row) == ("an_plat", True, "active", True)

            for forbidden_sql in (
                "SELECT email FROM analysts",
                "SELECT password_hash FROM analysts",
                "SELECT * FROM conversations",
                "SELECT * FROM messages",
                "SELECT * FROM audit_log",
                "SELECT * FROM audit_events",
                "INSERT INTO audit_events (id, tenant_id, event_type) VALUES ('ae1', 'org_a', 'test')",
            ):
                with pytest.raises(ProgrammingError):
                    conn.execute(text(forbidden_sql))
                conn.rollback()

        # Control-plane seeds two clusters and bindings for Org A & Org B
        with cp_engine.begin() as conn:
            conn.execute(
                text(
                    "INSERT INTO openbao_clusters (id, cluster_key, environment, openbao_cluster_id, approle_mount_accessor, transit_mount, status, created_at, updated_at) "
                    "VALUES "
                    "('cl_x', 'prod-x', 'prod', 'bao-x', 'acc_x', 'transit', 'active', now(), now()), "
                    "('cl_y', 'prod-y', 'prod', 'bao-y', 'acc_y', 'transit', 'active', now(), now())"
                )
            )
            conn.execute(
                text(
                    "INSERT INTO tenant_openbao_bindings (id, tenant_id, cluster_id, openbao_entity_id, approle_name, approle_role_id, transit_key_name, status, provisioned_by_analyst_id, created_at, updated_at) "
                    "VALUES "
                    "('ba_1', 'org_a', 'cl_x', 'ent_a1', 'org_a', 'rid_a1', 'prod--org_a--kek', 'active', 'an_plat', now(), now()), "
                    "('bb_1', 'org_b', 'cl_x', 'ent_b1', 'org_b', 'rid_b1', 'prod--org_b--kek', 'active', 'an_plat', now(), now())"
                )
            )

        # 1 & 2. RLS: guardaxis_app sees only active tenant's binding; missing context fails closed
        with app_engine.begin() as conn:
            no_ctx = conn.execute(text("SELECT id FROM tenant_openbao_bindings")).all()
            assert no_ctx == []

            conn.execute(text("SELECT pg_catalog.set_config('app.current_tenant_id', 'org_a', true)"))
            rows_a = conn.execute(text("SELECT id, tenant_id FROM tenant_openbao_bindings")).all()
            assert rows_a == [("ba_1", "org_a")]

            conn.execute(text("SELECT pg_catalog.set_config('app.current_tenant_id', 'org_b', true)"))
            rows_b = conn.execute(text("SELECT id, tenant_id FROM tenant_openbao_bindings")).all()
            assert rows_b == [("bb_1", "org_b")]

            # Runtime can read openbao_clusters
            clusters = conn.execute(text("SELECT cluster_key FROM openbao_clusters ORDER BY cluster_key")).all()
            assert clusters == [("prod-x",), ("prod-y",)]

        # 3 & 4. Runtime cannot INSERT/UPDATE/DELETE bindings or modify openbao_clusters
        for denied_sql in (
            "INSERT INTO tenant_openbao_bindings (id, tenant_id, cluster_id, openbao_entity_id, approle_name, approle_role_id, transit_key_name, status, created_at, updated_at) VALUES ('x', 'org_a', 'cl_x', 'e', 'n', 'r', 'k', 'pending', now(), now())",
            "UPDATE tenant_openbao_bindings SET status = 'suspended' WHERE id = 'ba_1'",
            "DELETE FROM tenant_openbao_bindings WHERE id = 'ba_1'",
            "INSERT INTO openbao_clusters (id, cluster_key, environment, openbao_cluster_id, approle_mount_accessor, transit_mount, status, created_at, updated_at) VALUES ('cl_z', 'z', 'prod', 'bz', 'az', 'transit', 'active', now(), now())",
            "UPDATE openbao_clusters SET status = 'retired' WHERE id = 'cl_x'",
        ):
            with app_engine.begin() as conn:
                conn.execute(text("SELECT pg_catalog.set_config('app.current_tenant_id', 'org_a', true)"))
                with pytest.raises(ProgrammingError):
                    conn.execute(text(denied_sql))

        # Control-plane cannot DELETE bindings or clusters
        with cp_engine.begin() as conn:
            with pytest.raises(ProgrammingError):
                conn.execute(text("DELETE FROM tenant_openbao_bindings WHERE id = 'ba_1'"))

        # 8-13. Invalid state, duplicate live/rotating, identity reservations, and Section 3 rotation
        with cp_engine.begin() as conn:
            with pytest.raises(IntegrityError):
                conn.execute(
                    text(
                        "INSERT INTO tenant_openbao_bindings (id, tenant_id, cluster_id, openbao_entity_id, approle_name, approle_role_id, transit_key_name, status, created_at, updated_at) "
                        "VALUES ('bad_st', 'org_a', 'cl_y', 'e_bad', 'n_bad', 'r_bad', 'k', 'bogus', now(), now())"
                    )
                )

        # Insert rotating binding B for org_a on cl_x
        with cp_engine.begin() as conn:
            conn.execute(
                text(
                    "INSERT INTO tenant_openbao_bindings (id, tenant_id, cluster_id, openbao_entity_id, approle_name, approle_role_id, transit_key_name, status, created_at, updated_at) "
                    "VALUES ('ba_2', 'org_a', 'cl_x', 'ent_a2', 'org_a_v2', 'rid_a2', 'prod--org_a--kek', 'rotating', now(), now())"
                )
            )

        # Duplicate rotating rejected
        with cp_engine.begin() as conn:
            with pytest.raises(IntegrityError):
                conn.execute(
                    text(
                        "INSERT INTO tenant_openbao_bindings (id, tenant_id, cluster_id, openbao_entity_id, approle_name, approle_role_id, transit_key_name, status, created_at, updated_at) "
                        "VALUES ('ba_3', 'org_a', 'cl_x', 'ent_a3', 'org_a_v3', 'rid_a3', 'prod--org_a--kek', 'rotating', now(), now())"
                    )
                )

        # Atomic cutover: ba_1 -> cleanup_pending, ba_2 -> active
        with cp_engine.begin() as conn:
            conn.execute(text("UPDATE tenant_openbao_bindings SET status = 'cleanup_pending' WHERE id = 'ba_1'"))
            conn.execute(text("UPDATE tenant_openbao_bindings SET status = 'active' WHERE id = 'ba_2'"))

        # Identity of ba_1 remains reserved during cleanup_pending and cleanup_verified
        for ret_status in ("cleanup_pending", "cleanup_verified"):
            with cp_engine.begin() as conn:
                conn.execute(text("UPDATE tenant_openbao_bindings SET status = :st WHERE id = 'ba_1'"), {"st": ret_status})
            for col_vals in (
                ("'ent_a1'", "'other_name'", "'other_rid'"),
                ("'other_ent'", "'org_a'", "'other_rid'"),
                ("'other_ent'", "'other_name'", "'rid_a1'"),
            ):
                with cp_engine.begin() as conn:
                    with pytest.raises(IntegrityError):
                        conn.execute(
                            text(
                                f"INSERT INTO tenant_openbao_bindings (id, tenant_id, cluster_id, openbao_entity_id, approle_name, approle_role_id, transit_key_name, status, created_at, updated_at) "
                                f"VALUES ('dup_id', 'org_b', 'cl_x', {col_vals[0]}, {col_vals[1]}, {col_vals[2]}, 'k', 'rotating', now(), now())"
                            )
                        )

        # 11. Multiple retiring bindings can coexist for (tenant_id, cluster_id)
        with cp_engine.begin() as conn:
            conn.execute(
                text(
                    "INSERT INTO tenant_openbao_bindings (id, tenant_id, cluster_id, openbao_entity_id, approle_name, approle_role_id, transit_key_name, status, created_at, updated_at) "
                    "VALUES ('ba_ret2', 'org_a', 'cl_x', 'ent_a_old', 'org_a_old', 'rid_a_old', 'prod--org_a--kek', 'cleanup_pending', now(), now())"
                )
            )

        # 14. Cross-cluster migration: org_a holds destination binding on cl_y alongside cl_x
        with cp_engine.begin() as conn:
            conn.execute(
                text(
                    "INSERT INTO tenant_openbao_bindings (id, tenant_id, cluster_id, openbao_entity_id, approle_name, approle_role_id, transit_key_name, status, migrated_from_binding_id, created_at, updated_at) "
                    "VALUES ('ba_y', 'org_a', 'cl_y', 'ent_ay', 'org_a', 'rid_ay', 'prod--org_a--kek', 'rotating', 'ba_2', now(), now())"
                )
            )

        # After cleanup verification -> deprovisioned releases ba_1's identity reservations
        with cp_engine.begin() as conn:
            conn.execute(text("UPDATE tenant_openbao_bindings SET status = 'deprovisioned', deprovisioned_at = now() WHERE id = 'ba_1'"))
            conn.execute(
                text(
                    "INSERT INTO tenant_openbao_bindings (id, tenant_id, cluster_id, openbao_entity_id, approle_name, approle_role_id, transit_key_name, status, created_at, updated_at) "
                    "VALUES ('ba_reused', 'org_a', 'cl_x', 'ent_a1', 'org_a', 'rid_a1', 'prod--org_a--kek', 'rotating', now(), now())"
                )
            )

        assert inspect(mig_engine).has_table("tenant_openbao_bindings")
    finally:
        mig_engine.dispose()
        app_engine.dispose()
        cp_engine.dispose()
        with admin_engine.connect() as conn:
            conn.execute(
                text(
                    "SELECT pg_terminate_backend(pid) FROM pg_stat_activity "
                    "WHERE datname = :db AND pid <> pg_backend_pid()"
                ),
                {"db": temp_db},
            )
            conn.execute(text(f'DROP DATABASE IF EXISTS "{temp_db}"'))
        admin_engine.dispose()
