"""Schema, constraint, immutability, and PG16 RLS tests for Q2.1.3.5 Loop 2.7."""
from __future__ import annotations

import os
import secrets
import uuid
from datetime import datetime, timedelta, timezone
from urllib.parse import urlparse, urlunparse

import pytest
from alembic import command
from alembic.config import Config
from sqlalchemy import create_engine, event, text
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import sessionmaker

from backend.db.database import Base
from config.settings import settings
from backend.db.models import (
    AnalystUser,
    ComplianceExport,
    HistoricalKeyReference,
    OpenBaoCluster,
    Organization,
    RewrapOperation,
    TenantOpenBaoBinding,
)


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


def _sha256_hex() -> str:
    return secrets.token_hex(32)


def _sqlite_session_factory():
    engine = create_engine("sqlite:///:memory:", future=True)

    @event.listens_for(engine, "connect")
    def _enable_fk(dbapi_conn, _record):
        cursor = dbapi_conn.cursor()
        cursor.execute("PRAGMA foreign_keys=ON")
        cursor.close()

    Base.metadata.create_all(engine)
    return engine, sessionmaker(bind=engine, future=True)


def _seed_sqlite_fixtures(session, *, tenant_id: str = "org_a", suffix: str = "a"):
    now = _utcnow()
    org = Organization(
        id=tenant_id,
        slug=f"slug-{tenant_id}",
        name=f"Org {tenant_id}",
        status="active",
        created_at=now,
    )
    analyst = AnalystUser(
        id=f"analyst_{suffix}",
        email=f"analyst_{suffix}@example.com",
        display_name=f"Analyst {suffix}",
        status="active",
        is_active=True,
        is_platform_admin=False,
        created_at=now,
    )
    cluster = OpenBaoCluster(
        id=f"cluster_{suffix}",
        cluster_key=f"ck_{suffix}",
        environment="local-dev",
        openbao_cluster_id=f"ob_{suffix}",
        approle_mount_accessor=f"acc_{suffix}",
        transit_mount="transit",
        status="active",
        created_at=now,
        updated_at=now,
    )
    binding1 = TenantOpenBaoBinding(
        id=f"bind_{suffix}_1",
        tenant_id=tenant_id,
        cluster_id=cluster.id,
        openbao_entity_id=f"ent_{suffix}_1",
        approle_name=f"role_{suffix}_1",
        approle_role_id=f"rid_{suffix}_1",
        transit_key_name=f"local-dev--{tenant_id}--kek",
        status="active",
        provisioning_state="verified",
        verified_at=now,
        provisioning_config_digest="f" * 64,
        created_at=now,
        updated_at=now,
    )
    binding2 = TenantOpenBaoBinding(
        id=f"bind_{suffix}_2",
        tenant_id=tenant_id,
        cluster_id=cluster.id,
        openbao_entity_id=f"ent_{suffix}_2",
        approle_name=f"role_{suffix}_2",
        approle_role_id=f"rid_{suffix}_2",
        transit_key_name=f"local-dev--{tenant_id}--kek",
        status="cleanup_pending",
        created_at=now,
        updated_at=now,
    )
    session.add_all([org, analyst, cluster, binding1, binding2])
    session.commit()
    return org, analyst, cluster, binding1, binding2


def test_compliance_export_valid_and_constraint_rejections():
    _engine, Session = _sqlite_session_factory()
    now = _utcnow()
    retention_until = now + timedelta(days=365)

    with Session() as s:
        org, analyst, cluster, b1, _b2 = _seed_sqlite_fixtures(s, tenant_id="org_a", suffix="a")
        exp = ComplianceExport(
            id="exp_1",
            tenant_id=org.id,
            conversation_id="conv_1",
            envelope_version=3,
            binding_id=b1.id,
            cluster_id=cluster.id,
            transit_key_name=b1.transit_key_name,
            transit_key_version=1,
            purpose="compliance-export",
            content_digest=_sha256_hex(),
            delivery_mode="streamed",
            artifact_storage_reference=None,
            retention_state="active",
            retention_until=retention_until,
            rewrap_state="none",
            rewrapped_at=None,
            supersedes_export_id=None,
            created_by_analyst_id=analyst.id,
            created_at=now,
        )
        s.add(exp)
        s.commit()

        # Invalid digest rejected by ORM validator
        with pytest.raises(ValueError, match="SHA-256"):
            ComplianceExport(
                id="exp_bad_digest",
                tenant_id=org.id,
                conversation_id="conv_1",
                envelope_version=3,
                binding_id=b1.id,
                cluster_id=cluster.id,
                transit_key_name=b1.transit_key_name,
                transit_key_version=1,
                content_digest="not-a-sha256",
                retention_until=retention_until,
                created_by_analyst_id=analyst.id,
                created_at=now,
            )

        # server_retained rejected in Loop 2.7
        s.add(
            ComplianceExport(
                id="exp_server_retained",
                tenant_id=org.id,
                conversation_id="conv_1",
                envelope_version=3,
                binding_id=b1.id,
                cluster_id=cluster.id,
                transit_key_name=b1.transit_key_name,
                transit_key_version=1,
                content_digest=_sha256_hex(),
                delivery_mode="server_retained",
                artifact_storage_reference=None,
                retention_until=retention_until,
                created_by_analyst_id=analyst.id,
                created_at=now,
            )
        )
        with pytest.raises(IntegrityError):
            s.commit()
        s.rollback()

        # Rewrap state = completed without rewrapped_at rejected
        s.add(
            ComplianceExport(
                id="exp_bad_rewrap",
                tenant_id=org.id,
                conversation_id="conv_1",
                envelope_version=3,
                binding_id=b1.id,
                cluster_id=cluster.id,
                transit_key_name=b1.transit_key_name,
                transit_key_version=1,
                content_digest=_sha256_hex(),
                retention_until=retention_until,
                rewrap_state="completed",
                rewrapped_at=None,
                created_by_analyst_id=analyst.id,
                created_at=now,
            )
        )
        with pytest.raises(IntegrityError):
            s.commit()
        s.rollback()

        # Self-referencing supersedes_export_id rejected
        s.add(
            ComplianceExport(
                id="exp_self_ref",
                tenant_id=org.id,
                conversation_id="conv_1",
                envelope_version=3,
                binding_id=b1.id,
                cluster_id=cluster.id,
                transit_key_name=b1.transit_key_name,
                transit_key_version=1,
                content_digest=_sha256_hex(),
                retention_until=retention_until,
                supersedes_export_id="exp_self_ref",
                created_by_analyst_id=analyst.id,
                created_at=now,
            )
        )
        with pytest.raises(IntegrityError):
            s.commit()
        s.rollback()

        # Missing retention_until rejected
        s.add(
            ComplianceExport(
                id="exp_no_retention",
                tenant_id=org.id,
                conversation_id="conv_1",
                envelope_version=3,
                binding_id=b1.id,
                cluster_id=cluster.id,
                transit_key_name=b1.transit_key_name,
                transit_key_version=1,
                content_digest=_sha256_hex(),
                retention_until=None,
                created_by_analyst_id=analyst.id,
                created_at=now,
            )
        )
        with pytest.raises(IntegrityError):
            s.commit()
        s.rollback()


def test_cross_tenant_composite_fk_and_delete_restrict():
    _engine, Session = _sqlite_session_factory()
    now = _utcnow()
    retention_until = now + timedelta(days=30)

    with Session() as s:
        org_a, analyst_a, cluster_a, b_a1, _ = _seed_sqlite_fixtures(s, tenant_id="org_a", suffix="a")
        org_b, _analyst_b, _cluster_b, b_b1, _ = _seed_sqlite_fixtures(s, tenant_id="org_b", suffix="b")

        # Attempt to register org_a export using org_b binding -> rejected by composite FK
        s.add(
            ComplianceExport(
                id="exp_cross_tenant",
                tenant_id=org_a.id,
                conversation_id="conv_x",
                envelope_version=3,
                binding_id=b_b1.id,
                cluster_id=cluster_a.id,
                transit_key_name=b_b1.transit_key_name,
                transit_key_version=1,
                content_digest=_sha256_hex(),
                retention_until=retention_until,
                created_by_analyst_id=analyst_a.id,
                created_at=now,
            )
        )
        with pytest.raises(IntegrityError):
            s.commit()
        s.rollback()

        # Valid export prevents deleting binding or cluster
        s.add(
            ComplianceExport(
                id="exp_valid",
                tenant_id=org_a.id,
                conversation_id="conv_valid",
                envelope_version=3,
                binding_id=b_a1.id,
                cluster_id=cluster_a.id,
                transit_key_name=b_a1.transit_key_name,
                transit_key_version=1,
                content_digest=_sha256_hex(),
                retention_until=retention_until,
                created_by_analyst_id=analyst_a.id,
                created_at=now,
            )
        )
        s.commit()

        s.delete(b_a1)
        with pytest.raises(IntegrityError):
            s.commit()
        s.rollback()


def test_historical_key_reference_and_rewrap_constraints():
    _engine, Session = _sqlite_session_factory()
    now = _utcnow()

    with Session() as s:
        org, analyst, cluster, b1, b2 = _seed_sqlite_fixtures(s, tenant_id="org_a", suffix="a")

        # key_destroyed with legacy_untracked_hold=True rejected
        s.add(
            HistoricalKeyReference(
                id="hkr_bad_legacy",
                tenant_id=org.id,
                binding_id=b1.id,
                cluster_id=cluster.id,
                transit_key_name=b1.transit_key_name,
                transit_key_version=1,
                active_export_count=0,
                custody_state="key_destroyed",
                legacy_untracked_hold=True,
                created_at=now,
                updated_at=now,
            )
        )
        with pytest.raises(IntegrityError):
            s.commit()
        s.rollback()

        # eligible_for_cleanup with active_export_count > 0 rejected
        s.add(
            HistoricalKeyReference(
                id="hkr_bad_count",
                tenant_id=org.id,
                binding_id=b1.id,
                cluster_id=cluster.id,
                transit_key_name=b1.transit_key_name,
                transit_key_version=1,
                active_export_count=1,
                custody_state="eligible_for_cleanup",
                legacy_untracked_hold=False,
                created_at=now,
                updated_at=now,
            )
        )
        with pytest.raises(IntegrityError):
            s.commit()
        s.rollback()

        # Negative active_export_count rejected
        s.add(
            HistoricalKeyReference(
                id="hkr_neg_count",
                tenant_id=org.id,
                binding_id=b1.id,
                cluster_id=cluster.id,
                transit_key_name=b1.transit_key_name,
                transit_key_version=1,
                active_export_count=-1,
                custody_state="retention_hold",
                legacy_untracked_hold=True,
                created_at=now,
                updated_at=now,
            )
        )
        with pytest.raises(IntegrityError):
            s.commit()
        s.rollback()

        # Create valid export for rewrap_operations tests
        exp = ComplianceExport(
            id="exp_rw",
            tenant_id=org.id,
            conversation_id="conv_rw",
            envelope_version=3,
            binding_id=b1.id,
            cluster_id=cluster.id,
            transit_key_name=b1.transit_key_name,
            transit_key_version=1,
            content_digest=_sha256_hex(),
            retention_until=now + timedelta(days=90),
            created_by_analyst_id=analyst.id,
            created_at=now,
        )
        s.add(exp)
        s.commit()

        # Same source and target binding rejected
        s.add(
            RewrapOperation(
                id="rw_same",
                tenant_id=org.id,
                export_id=exp.id,
                source_binding_id=b1.id,
                target_binding_id=b1.id,
                status="pending",
                attempt_count=0,
                created_at=now,
                updated_at=now,
            )
        )
        with pytest.raises(IntegrityError):
            s.commit()
        s.rollback()

        # Verified without digest/completed_at rejected
        s.add(
            RewrapOperation(
                id="rw_bad_verified",
                tenant_id=org.id,
                export_id=exp.id,
                source_binding_id=b1.id,
                target_binding_id=b2.id,
                status="verified",
                attempt_count=1,
                verification_digest=None,
                completed_at=None,
                created_at=now,
                updated_at=now,
            )
        )
        with pytest.raises(IntegrityError):
            s.commit()
        s.rollback()

        # Failed without failure_reason_code rejected
        s.add(
            RewrapOperation(
                id="rw_bad_failed",
                tenant_id=org.id,
                export_id=exp.id,
                source_binding_id=b1.id,
                target_binding_id=b2.id,
                status="failed",
                attempt_count=1,
                failure_reason_code=None,
                created_at=now,
                updated_at=now,
            )
        )
        with pytest.raises(IntegrityError):
            s.commit()
        s.rollback()

        # Partial unique index: only one active (pending/in_progress) rewrap per export
        s.add(
            RewrapOperation(
                id="rw_active_1",
                tenant_id=org.id,
                export_id=exp.id,
                source_binding_id=b1.id,
                target_binding_id=b2.id,
                status="pending",
                attempt_count=0,
                created_at=now,
                updated_at=now,
            )
        )
        s.commit()

        s.add(
            RewrapOperation(
                id="rw_active_2",
                tenant_id=org.id,
                export_id=exp.id,
                source_binding_id=b1.id,
                target_binding_id=b2.id,
                status="in_progress",
                attempt_count=0,
                created_at=now,
                updated_at=now,
            )
        )
        with pytest.raises(IntegrityError):
            s.commit()
        s.rollback()


def test_binding_level_legacy_hold_and_explicit_reference_semantics():
    _engine, Session = _sqlite_session_factory()
    now = _utcnow()

    with Session() as s:
        org_a, _analyst_a, cluster_a, b_a1, _b_a2 = _seed_sqlite_fixtures(s, tenant_id="org_a", suffix="a")
        _org_b, _analyst_b, _cluster_b, b_b1, _b_b2 = _seed_sqlite_fixtures(s, tenant_id="org_b", suffix="b")

        # Post-migration binding defaults to legacy_untracked_hold=False
        assert b_a1.legacy_untracked_hold is False
        assert b_a1.legacy_hold_released_at is None

        # Omitting legacy_untracked_hold on HistoricalKeyReference fails (must be explicit)
        s.add(
            HistoricalKeyReference(
                id="hkr_missing_hold",
                tenant_id=org_a.id,
                binding_id=b_a1.id,
                cluster_id=cluster_a.id,
                transit_key_name=b_a1.transit_key_name,
                transit_key_version=1,
                active_export_count=0,
                custody_state="active_custody",
                created_at=now,
                updated_at=now,
            )
        )
        with pytest.raises(IntegrityError):
            s.commit()
        s.rollback()

        # New references can be created with explicit legacy_untracked_hold=False across multiple key versions
        for ver in (1, 2):
            s.add(
                HistoricalKeyReference(
                    id=f"hkr_new_v{ver}",
                    tenant_id=org_a.id,
                    binding_id=b_a1.id,
                    cluster_id=cluster_a.id,
                    transit_key_name=b_a1.transit_key_name,
                    transit_key_version=ver,
                    active_export_count=0,
                    custody_state="active_custody",
                    legacy_untracked_hold=False,
                    created_at=now,
                    updated_at=now,
                )
            )
        s.commit()

        # Cross-tenant HistoricalKeyReference rejected by composite FK
        s.add(
            HistoricalKeyReference(
                id="hkr_cross_tenant",
                tenant_id=org_a.id,
                binding_id=b_b1.id,
                cluster_id=cluster_a.id,
                transit_key_name=b_b1.transit_key_name,
                transit_key_version=1,
                active_export_count=0,
                custody_state="active_custody",
                legacy_untracked_hold=False,
                created_at=now,
                updated_at=now,
            )
        )
        with pytest.raises(IntegrityError):
            s.commit()
        s.rollback()


def _replace_dsn_db(dsn: str, db_name: str) -> str:
    dsn = dsn.replace("postgresql+asyncpg://", "postgresql://", 1)
    parsed = urlparse(dsn)
    return urlunparse(parsed._replace(path=f"/{db_name}"))


def test_pg16_retention_migration_rls_immutability_and_legacy_hold(
    monkeypatch: pytest.MonkeyPatch,
):
    pg16_dsn = os.environ.get("GUARDAXIS_TEST_PG16_DSN", "").strip()
    if not pg16_dsn:
        pytest.skip("GUARDAXIS_TEST_PG16_DSN not set; PG16 retention schema integration tests skipped.")

    temp_db = f"guardaxis_ret_{uuid.uuid4().hex[:10]}"
    admin_engine = create_engine(_replace_dsn_db(pg16_dsn, "postgres"), isolation_level="AUTOCOMMIT", future=True)
    with admin_engine.connect() as conn:
        conn.execute(text(f'CREATE DATABASE "{temp_db}"'))

    db_dsn = _replace_dsn_db(pg16_dsn, temp_db)
    async_dsn = db_dsn.replace("postgresql://", "postgresql+asyncpg://", 1)
    engine = None
    try:
        monkeypatch.setattr(settings, "MIGRATION_DATABASE_URL", async_dsn)
        monkeypatch.setattr(settings, "DATABASE_URL", async_dsn)
        cfg = Config("alembic.ini")
        cfg.set_main_option("sqlalchemy.url", db_dsn)
        command.upgrade(cfg, "0013_phase_q2_reconcile")

        engine = create_engine(db_dsn, future=True)
        now = _utcnow()

        # Seed existing tenant_openbao_bindings BEFORE 0014 upgrade to verify legacy hold backfill
        with engine.begin() as conn:
            conn.execute(
                text(
                    "INSERT INTO organizations (id, slug, name, status, created_at) "
                    "VALUES ('org_a', 'slug-a', 'Org A', 'active', :now), "
                    "('org_b', 'slug-b', 'Org B', 'active', :now)"
                ),
                {"now": now},
            )
            conn.execute(
                text(
                    "INSERT INTO analysts (id, email, display_name, team, status, is_active, is_platform_admin, created_at) "
                    "VALUES ('analyst_a', 'a@example.com', 'A', 'guardaxis', 'active', true, false, :now)"
                ),
                {"now": now},
            )
            conn.execute(
                text(
                    "INSERT INTO openbao_clusters (id, cluster_key, environment, openbao_cluster_id, approle_mount_accessor, transit_mount, status, created_at, updated_at) "
                    "VALUES ('cl_a', 'ck_a', 'local-dev', 'ob_a', 'acc_a', 'transit', 'active', :now, :now)"
                ),
                {"now": now},
            )
            conn.execute(
                text(
                    "INSERT INTO tenant_openbao_bindings (id, tenant_id, cluster_id, openbao_entity_id, approle_name, approle_role_id, transit_key_name, status, created_at, updated_at) "
                    "VALUES ('bind_a1', 'org_a', 'cl_a', 'ent_a1', 'role_a1', 'rid_a1', 'local-dev--org_a--kek', 'active', :now, :now), "
                    "('bind_a2', 'org_a', 'cl_a', 'ent_a2', 'role_a2', 'rid_a2', 'local-dev--org_a--kek', 'cleanup_pending', :now, :now), "
                    "('bind_b1', 'org_b', 'cl_a', 'ent_b1', 'role_b1', 'rid_b1', 'local-dev--org_b--kek', 'active', :now, :now)"
                ),
                {"now": now},
            )

        # Upgrade to 0014_q2_retention and verify alembic_version.version_num
        command.upgrade(cfg, "0014_q2_retention")
        with engine.begin() as conn:
            ver_num = conn.execute(text("SELECT version_num FROM public.alembic_version")).scalar_one()
            assert ver_num == "0014_q2_retention"

        # Upgrade to head (0016_q2_binding_provisioning)
        command.upgrade(cfg, "head")

        # 10. Binding-level legacy hold backfill protects existing bindings without fabricated key versions
        with engine.begin() as conn:
            binding_holds = conn.execute(
                text(
                    "SELECT id, legacy_untracked_hold, legacy_hold_released_at "
                    "FROM public.tenant_openbao_bindings ORDER BY id"
                )
            ).fetchall()
            assert len(binding_holds) == 3
            assert all(r.legacy_untracked_hold is True and r.legacy_hold_released_at is None for r in binding_holds)

            ref_count = conn.execute(text("SELECT COUNT(*) FROM public.historical_key_references")).scalar_one()
            assert ref_count == 0

            # Multi-version references on a legacy-held binding cannot become eligible_for_cleanup
            for ver in (1, 2):
                with pytest.raises(Exception, match="legacy_untracked_hold"):
                    with conn.begin_nested():
                        conn.execute(
                            text(
                                "INSERT INTO public.historical_key_references "
                                "(id, tenant_id, binding_id, cluster_id, transit_key_name, transit_key_version, "
                                "active_export_count, custody_state, legacy_untracked_hold, created_at, updated_at) "
                                "VALUES (:id, 'org_a', 'bind_a1', 'cl_a', 'local-dev--org_a--kek', :ver, "
                                "0, 'eligible_for_cleanup', false, :now, :now)"
                            ),
                            {"id": f"hkr_blocked_v{ver}", "ver": ver, "now": now},
                        )

            # Upserts cannot clear an existing legacy_untracked_hold=true on historical_key_references
            conn.execute(
                text(
                    "INSERT INTO public.historical_key_references "
                    "(id, tenant_id, binding_id, cluster_id, transit_key_name, transit_key_version, "
                    "active_export_count, custody_state, legacy_untracked_hold, created_at, updated_at) "
                    "VALUES ('hkr_hold_v1', 'org_a', 'bind_a1', 'cl_a', 'local-dev--org_a--kek', 1, "
                    "0, 'retention_hold', true, :now, :now)"
                ),
                {"now": now},
            )
            with pytest.raises(Exception, match="cannot be cleared"):
                with conn.begin_nested():
                    conn.execute(
                        text(
                            "INSERT INTO public.historical_key_references "
                            "(id, tenant_id, binding_id, cluster_id, transit_key_name, transit_key_version, "
                            "active_export_count, custody_state, legacy_untracked_hold, created_at, updated_at) "
                            "VALUES ('hkr_hold_v1_upd', 'org_a', 'bind_a1', 'cl_a', 'local-dev--org_a--kek', 1, "
                            "0, 'active_custody', false, :now, :now) "
                            "ON CONFLICT (tenant_id, binding_id, transit_key_version) "
                            "DO UPDATE SET legacy_untracked_hold = EXCLUDED.legacy_untracked_hold"
                        ),
                        {"now": now},
                    )

        # 3, 4, 5. RLS isolation and guardaxis_app cannot clear binding-level legacy_untracked_hold
        digest = _sha256_hex()
        with engine.begin() as conn:
            conn.execute(text("SET LOCAL ROLE guardaxis_app"))
            conn.execute(text("SELECT pg_catalog.set_config('app.current_tenant_id', 'org_a', true)"))
            with pytest.raises(Exception):
                conn.execute(
                    text("UPDATE public.tenant_openbao_bindings SET legacy_untracked_hold = false WHERE id = 'bind_a1'")
                )
        with engine.begin() as conn:
            conn.execute(text("SET LOCAL ROLE guardaxis_app"))
            conn.execute(text("SELECT pg_catalog.set_config('app.current_tenant_id', 'org_a', true)"))
            conn.execute(
                text(
                    "INSERT INTO public.compliance_exports "
                    "(id, tenant_id, conversation_id, envelope_version, binding_id, cluster_id, "
                    "transit_key_name, transit_key_version, purpose, content_digest, delivery_mode, "
                    "artifact_storage_reference, retention_state, retention_until, rewrap_state, "
                    "rewrapped_at, supersedes_export_id, created_by_analyst_id, created_at) "
                    "VALUES ('exp_pg_a', 'org_a', 'conv_1', 3, 'bind_a1', 'cl_a', "
                    "'local-dev--org_a--kek', 1, 'compliance-export', :digest, 'streamed', "
                    "NULL, 'active', :ret, 'none', NULL, NULL, 'analyst_a', :now)"
                ),
                {"digest": digest, "ret": now + timedelta(days=30), "now": now},
            )

        with engine.begin() as conn:
            conn.execute(text("SET LOCAL ROLE guardaxis_app"))
            conn.execute(text("SELECT pg_catalog.set_config('app.current_tenant_id', 'org_b', true)"))
            seen = conn.execute(text("SELECT COUNT(*) FROM public.compliance_exports")).scalar_one()
            assert seen == 0

            # Cross-tenant insert blocked by RLS
            with pytest.raises(Exception):
                conn.execute(
                    text(
                        "INSERT INTO public.compliance_exports "
                        "(id, tenant_id, conversation_id, envelope_version, binding_id, cluster_id, "
                        "transit_key_name, transit_key_version, purpose, content_digest, delivery_mode, "
                        "retention_state, retention_until, rewrap_state, created_by_analyst_id, created_at) "
                        "VALUES ('exp_pg_bad', 'org_a', 'conv_1', 3, 'bind_a1', 'cl_a', "
                        "'local-dev--org_a--kek', 1, 'compliance-export', :digest, 'streamed', "
                        "'active', :ret, 'none', 'analyst_a', :now)"
                    ),
                    {"digest": digest, "ret": now + timedelta(days=30), "now": now},
                )

        # 6, 7, 8, 9, 11, 12. Least-privilege column grants, immutability trigger, composite FK, RESTRICT, reconciliation
        with engine.begin() as conn:
            conn.execute(text("SET LOCAL ROLE guardaxis_control_plane"))
            # Column-level UPDATE grant denies provenance column updates at privilege layer
            with pytest.raises(Exception, match="permission denied"):
                with conn.begin_nested():
                    conn.execute(
                        text("UPDATE public.compliance_exports SET content_digest = :d WHERE id = 'exp_pg_a'"),
                        {"d": _sha256_hex()},
                    )

        with engine.begin() as conn:
            # Privileged migration/owner connection has UPDATE, so immutability trigger enforces provenance protection
            with pytest.raises(Exception, match="immutable"):
                conn.execute(
                    text("UPDATE public.compliance_exports SET content_digest = :d WHERE id = 'exp_pg_a'"),
                    {"d": _sha256_hex()},
                )

        with engine.begin() as conn:
            conn.execute(text("SET LOCAL ROLE guardaxis_control_plane"))
            # Lifecycle update succeeds
            conn.execute(
                text("UPDATE public.compliance_exports SET retention_state = 'retention_hold' WHERE id = 'exp_pg_a'")
            )
            # Reconciliation detects count mismatch (aggregate=0 vs authoritative=1)
            mismatch = conn.execute(
                text(
                    "SELECT r.active_export_count, "
                    "(SELECT COUNT(*) FROM public.compliance_exports e WHERE e.binding_id = r.binding_id AND e.retention_state IN ('active', 'retention_hold')) AS actual_count "
                    "FROM public.historical_key_references r WHERE r.binding_id = 'bind_a1'"
                )
            ).one()
            assert mismatch.active_export_count == 0 and mismatch.actual_count == 1

            # Duplicate active rewrap rejected
            conn.execute(
                text(
                    "INSERT INTO public.rewrap_operations "
                    "(id, tenant_id, export_id, source_binding_id, target_binding_id, status, attempt_count, created_at, updated_at) "
                    "VALUES ('rw_pg_1', 'org_a', 'exp_pg_a', 'bind_a1', 'bind_a2', 'pending', 0, :now, :now)"
                ),
                {"now": now},
            )
            with pytest.raises(Exception):
                with conn.begin_nested():
                    conn.execute(
                        text(
                            "INSERT INTO public.rewrap_operations "
                            "(id, tenant_id, export_id, source_binding_id, target_binding_id, status, attempt_count, created_at, updated_at) "
                            "VALUES ('rw_pg_2', 'org_a', 'exp_pg_a', 'bind_a1', 'bind_a2', 'in_progress', 0, :now, :now)"
                        ),
                        {"now": now},
                    )

        # 2. Downgrade safety refuses when populated
        with pytest.raises(RuntimeError, match="Refusing destructive downgrade"):
            command.downgrade(cfg, "0013_phase_q2_reconcile")

        # Clearing tables allows clean downgrade
        with engine.begin() as conn:
            conn.execute(text("DELETE FROM public.rewrap_operations"))
            conn.execute(text("DELETE FROM public.compliance_exports"))
            conn.execute(text("DELETE FROM public.historical_key_references"))
        command.downgrade(cfg, "0013_phase_q2_reconcile")
        command.upgrade(cfg, "head")
    finally:
        if engine is not None:
            engine.dispose()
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
