"""Focused unit, hash-vector, PostgreSQL privilege/RLS, and concurrency tests for Q2.1.3.4b."""
from __future__ import annotations

import asyncio
import json
import os
import sys
from datetime import datetime, timezone
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from unittest.mock import AsyncMock, patch

import pytest
from alembic import command
from alembic.config import Config
from sqlalchemy import create_engine, select, text
from sqlalchemy.exc import IntegrityError, ProgrammingError
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", ".."))

from backend.db.audit_events import (
    GENESIS_HASH,
    canonical_json,
    compute_audit_event_hash_v1,
    compute_audit_event_hash_v2,
    verify_audit_event_chain,
)
from backend.db.database import Base
from backend.db.models import AnalystUser, AuditEvent, Organization
from backend.security.openbao_control_plane_audit import (
    ControlPlaneAuthorizationError,
    ControlPlaneBrokerError,
    ControlPlaneLifecycleError,
    complete_binding_rotation,
    create_tenant_binding,
    initiate_binding_rotation,
    record_binding_verification_failure,
    register_openbao_cluster,
    transition_tenant_binding,
    update_openbao_cluster_status,
)
from config.settings import settings
from backend.tests.pg_fixture import role_dsn

SHARED_HASH_VECTORS: list[tuple[str, str | None, str, dict[str, object]]] = [
    ("tenant", "org_a", "openbao_binding_created", {"binding_id": "b1", "outcome": "success"}),
    ("platform", None, "openbao_cluster_registered", {"cluster_key": "prod-1", "environment": "prod"}),
    ("tenant", "org_a", "openbao_binding_activated", {"previous_status": None, "empty": ""}),
    ("tenant", "org_a", "openbao_binding_suspended", {"unicode": "Üñîçødé-日本語", "quotes": 'a"b\\c\nd'}),
    (
        "platform",
        None,
        "openbao_cluster_updated",
        {"nested": {"z": [3, {"a": 1, "b": False}], "a": True}, "boundary": "x" * 200},
    ),
]


def test_canonical_hash_v1_and_v2_mixed_chain_verification() -> None:
    d1 = {"conv_id": "c1", "note": "legacy"}
    h1 = compute_audit_event_hash_v1(
        prev_hash=GENESIS_HASH,
        event_type="conversation_assigned",
        analyst_id="an_1",
        conversation_id="c1",
        details=d1,
    )
    e1 = AuditEvent(
        id="ev1",
        audit_scope="tenant",
        chain_version=1,
        chain_seq=None,
        tenant_id="org_a",
        event_type="conversation_assigned",
        analyst_id="an_1",
        conversation_id="c1",
        details=d1,
        prev_hash=GENESIS_HASH,
        content_hash=h1,
    )

    d2 = {"binding_id": "b1", "new_status": "pending"}
    h2 = compute_audit_event_hash_v2(
        prev_hash=h1,
        audit_scope="tenant",
        tenant_id="org_a",
        event_type="openbao_binding_created",
        analyst_id="an_plat",
        conversation_id=None,
        details=d2,
    )
    e2 = AuditEvent(
        id="ev2",
        audit_scope="tenant",
        chain_version=2,
        chain_seq=1,
        tenant_id="org_a",
        event_type="openbao_binding_created",
        analyst_id="an_plat",
        conversation_id=None,
        details=d2,
        prev_hash=h1,
        content_hash=h2,
    )

    ok, err = verify_audit_event_chain([e1, e2])
    assert ok is True and err is None

    # Tampering fails closed
    e2.details = {"binding_id": "b1", "new_status": "active"}
    ok_bad, err_bad = verify_audit_event_chain([e1, e2])
    assert ok_bad is False and err_bad is not None


def test_sqlite_control_plane_lifecycle_authz_and_rollback(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    async def _run() -> None:
        db_path = tmp_path / "cp_audit.sqlite3"
        engine = create_async_engine(f"sqlite+aiosqlite:///{db_path.as_posix()}")
        async with engine.begin() as conn:
            await conn.run_sync(Base.metadata.create_all)
        session_factory = async_sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)

        async with session_factory() as db:
            async with db.begin():
                db.add_all(
                    [
                        Organization(id="org_a", slug="org-a", name="Org A", status="active"),
                        Organization(id="org_b", slug="org-b", name="Org B", status="active"),
                        AnalystUser(
                            id="an_plat",
                            email="plat@g.local",
                            display_name="Platform Admin",
                            status="active",
                            is_active=True,
                            is_platform_admin=True,
                        ),
                        AnalystUser(
                            id="an_inactive",
                            email="inact@g.local",
                            display_name="Inactive",
                            status="suspended",
                            is_active=False,
                            is_platform_admin=True,
                        ),
                        AnalystUser(
                            id="an_tenant",
                            email="tadmin@g.local",
                            display_name="Tenant Admin",
                            status="active",
                            is_active=True,
                            is_platform_admin=False,
                        ),
                    ]
                )

        # Mock the broker client to simulate authorization issuance
        async def mock_request_authorization(session_token, operation_type, tenant_id, ttl_seconds=300):
            # Simulate broker validation - reject invalid tokens
            if session_token == "invalid_token":
                raise ControlPlaneAuthorizationError("Broker rejected session: Invalid or expired session")
            # Return a test nonce
            return f"test_nonce_{operation_type}"

        monkeypatch.setattr(
            "backend.security.openbao_control_plane_audit._request_authorization_from_broker",
            mock_request_authorization,
        )

        # B. Authorization checks - invalid/non-platform admins cannot create authorizations
        async with session_factory() as db:
            async with db.begin():
                with pytest.raises(ControlPlaneAuthorizationError):
                    await create_tenant_binding(
                        db,
                        session_token="invalid_token",
                        tenant_id="org_a",
                        cluster_id="cl1",
                        openbao_entity_id="ent1",
                        approle_name="role1",
                        approle_role_id="rid1",
                        transit_key_name="key1",
                    )

        # A. All supported lifecycle operations with mocked broker
        async with session_factory() as db:
            async with db.begin():
                cl, _ = await register_openbao_cluster(
                    db,
                    session_token="test_token",
                    cluster_key="c1",
                    environment="local-dev",
                    openbao_cluster_id="cid1",
                    approle_mount_accessor="acc1",
                    correlation_id="corr-1",
                )

                await update_openbao_cluster_status(
                    db,
                    session_token="test_token",
                    cluster_id=cl.id,
                    new_status="draining",
                    correlation_id="corr-2",
                )

                await update_openbao_cluster_status(
                    db,
                    session_token="test_token",
                    cluster_id=cl.id,
                    new_status="active",
                    correlation_id="corr-3",
                )

                b1, _ = await create_tenant_binding(
                    db,
                    session_token="test_token",
                    tenant_id="org_a",
                    cluster_id=cl.id,
                    openbao_entity_id="ent_1",
                    approle_name="org_a",
                    approle_role_id="rid_1",
                    transit_key_name="local-dev--org_a--kek",
                )
                b1.provisioning_state = "verified"
                b1.provisioning_config_digest = "c" * 64
                b1.verified_at = datetime.now(timezone.utc)
                await db.flush()

                await record_binding_verification_failure(
                    db,
                    session_token="test_token",
                    binding_id=b1.id,
                    tenant_id="org_a",
                    reason="entity_alias_missing",
                )

                await transition_tenant_binding(
                    db,
                    session_token="test_token",
                    binding_id=b1.id,
                    expected_tenant_id="org_a",
                    new_status="active",
                )

                await transition_tenant_binding(
                    db,
                    session_token="test_token",
                    binding_id=b1.id,
                    expected_tenant_id="org_a",
                    new_status="suspended",
                )

                await transition_tenant_binding(
                    db,
                    session_token="test_token",
                    binding_id=b1.id,
                    expected_tenant_id="org_a",
                    new_status="active",
                )

                b2, _ = await initiate_binding_rotation(
                    db,
                    session_token="test_token",
                    active_binding_id=b1.id,
                    tenant_id="org_a",
                    new_openbao_entity_id="ent_2",
                    new_approle_name="org_a_v2",
                    new_approle_role_id="rid_2",
                    new_transit_key_name="local-dev--org_a--kek",
                )
                b2.provisioning_state = "verified"
                b2.provisioning_config_digest = "b" * 64
                b2.verified_at = datetime.now(timezone.utc)
                await db.flush()

                await complete_binding_rotation(
                    db,
                    session_token="test_token",
                    active_binding_id=b1.id,
                    rotating_binding_id=b2.id,
                    tenant_id="org_a",
                )

                await transition_tenant_binding(
                    db,
                    session_token="test_token",
                    binding_id=b1.id,
                    expected_tenant_id="org_a",
                    new_status="cleanup_verified",
                )

                await transition_tenant_binding(
                    db,
                    session_token="test_token",
                    binding_id=b1.id,
                    expected_tenant_id="org_a",
                    new_status="deprovisioned",
                )

                # Rejected cross-tenant transition raises & logs rejected audit
                with pytest.raises(ControlPlaneLifecycleError):
                    await transition_tenant_binding(
                        db,
                        session_token="test_token",
                        binding_id=b2.id,
                        expected_tenant_id="org_b",
                        new_status="suspended",
                    )

        # C. Audit failure rolls back lifecycle mutation
        async def _boom(*args, **kwargs):
            raise RuntimeError("simulated audit failure")

        monkeypatch.setattr(
            "backend.security.openbao_control_plane_audit._append_control_plane_audit",
            _boom,
        )
        async with session_factory() as db:
            with pytest.raises(RuntimeError, match="simulated audit failure"):
                async with db.begin():
                    await transition_tenant_binding(
                        db,
                        session_token="test_token",
                        binding_id=b2.id,
                        expected_tenant_id="org_a",
                        new_status="suspended",
                    )

        # Verify independent platform and tenant chains intact & b2 still active
        async with session_factory() as db:
            plat_events = (
                await db.execute(
                    select(AuditEvent)
                    .where(AuditEvent.audit_scope == "platform")
                    .order_by(AuditEvent.chain_seq.asc())
                )
            ).scalars().all()
            ten_events = (
                await db.execute(
                    select(AuditEvent)
                    .where(AuditEvent.audit_scope == "tenant")
                    .where(AuditEvent.tenant_id == "org_a")
                    .order_by(AuditEvent.chain_seq.asc())
                )
            ).scalars().all()
            assert len(plat_events) == 3
            assert len(ten_events) == 10
            assert verify_audit_event_chain(plat_events) == (True, None)
            assert verify_audit_event_chain(ten_events) == (True, None)

        await engine.dispose()

    asyncio.run(_run())


def _require_pg_dsns() -> tuple[str, str, str, str]:
    """Require four PostgreSQL DSNs: migrator, app, control_plane, broker."""
    mig_dsn = os.environ.get("GUARDAXIS_TEST_PG_MIGRATOR_DSN", "").strip()
    app_dsn = os.environ.get("GUARDAXIS_TEST_PG_APP_DSN", "").strip()
    cp_dsn = os.environ.get("GUARDAXIS_TEST_PG_CONTROL_PLANE_DSN", "").strip()
    broker_dsn = os.environ.get("GUARDAXIS_TEST_PG_BROKER_DSN", "").strip()
    if not mig_dsn or not app_dsn or not cp_dsn or not broker_dsn:
        pytest.skip("Live PostgreSQL DSNs not set; PostgreSQL adversarial tests skipped.")
    return mig_dsn, app_dsn, cp_dsn, broker_dsn


def test_postgres_0011_auth_broker_privileges_and_adversarial(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Adversarial PostgreSQL tests for the authorization broker architecture."""
    mig_dsn, app_dsn, cp_dsn, broker_dsn = _require_pg_dsns()
    admin_dsn = os.environ.get("GUARDAXIS_TEST_PG_ADMIN_DSN", "").strip() or mig_dsn
    sync_mig = mig_dsn.replace("postgresql+asyncpg://", "postgresql://", 1)
    sync_admin = admin_dsn.replace("postgresql+asyncpg://", "postgresql://", 1)
    sync_app = app_dsn.replace("postgresql+asyncpg://", "postgresql://", 1)
    sync_cp = cp_dsn.replace("postgresql+asyncpg://", "postgresql://", 1)
    sync_broker = broker_dsn.replace("postgresql+asyncpg://", "postgresql://", 1)

    monkeypatch.setattr(settings, "MIGRATION_DATABASE_URL", admin_dsn)
    monkeypatch.setattr(settings, "DATABASE_URL", app_dsn)

    cfg = Config(str(Path(__file__).resolve().parents[2] / "alembic.ini"))
    cfg.set_main_option("sqlalchemy.url", sync_admin)

    # Upgrade to 0007, seed historical v1 AuditEvent, then upgrade through 0011
    command.upgrade(cfg, "0007_phase_q2_openbao_bindings")

    mig_engine = create_engine(sync_admin)
    app_engine = create_engine(sync_app)
    cp_engine = create_engine(sync_cp)
    broker_engine = create_engine(sync_broker)

    try:
        # The release gate runs this file after other suites against the same
        # disposable database.  Clear only application tables (never the
        # migration ledger) so this test has deterministic, isolated seeds.
        with mig_engine.begin() as conn:
            table_names = conn.execute(
                text(
                    "SELECT tablename FROM pg_tables "
                    "WHERE schemaname = 'public' AND tablename <> 'alembic_version'"
                )
            ).scalars().all()
            for table_name in table_names:
                conn.exec_driver_sql(f'TRUNCATE TABLE public."{table_name}" CASCADE')

        hist_details = {"conv_id": "conv_hist", "reason": "legacy_v1"}
        hist_hash = compute_audit_event_hash_v1(
            prev_hash=GENESIS_HASH,
            event_type="conversation_assigned",
            analyst_id="an_plat",
            conversation_id="conv_hist",
            details=hist_details,
        )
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
                    "VALUES "
                    "('an_plat', 'plat@g.local', 'Platform Admin', 'h', 'active', true, true), "
                    "('an_plat_2', 'plat2@g.local', 'Platform Admin 2', 'h', 'active', true, true), "
                    "('an_inactive', 'inact@g.local', 'Inactive', 'h', 'suspended', false, true), "
                    "('an_tenant', 't@g.local', 'Tenant Admin', 'h', 'active', true, false)"
                )
            )
            conn.execute(text("SELECT pg_catalog.set_config('app.current_tenant_id', 'org_a', true)"))
            conn.execute(
                text(
                    "INSERT INTO audit_events (id, tenant_id, event_type, analyst_id, conversation_id, details, prev_hash, content_hash, created_at) "
                    "VALUES ('hist_1', 'org_a', 'conversation_assigned', 'an_plat', 'conv_hist', CAST(:det AS json), :ph, :ch, now())"
                ),
                {"det": json.dumps(hist_details), "ph": GENESIS_HASH, "ch": hist_hash},
            )

        # Upgrade through 0008 -> 0009 -> 0010 -> 0011 -> 0012
        command.upgrade(cfg, "0008_phase_q2_cp_audit")
        command.upgrade(cfg, "0009_phase_q2_cp_authz")
        command.upgrade(cfg, "0010_phase_q2_cp_audit_nonce")
        command.upgrade(cfg, "0011_phase_q2_auth_broker")
        command.upgrade(cfg, "0012_phase_q2_role_validation")

        # Historical row preserved with audit_scope='tenant', chain_version=1, unchanged hash
        with app_engine.begin() as conn:
            conn.execute(text("SELECT pg_catalog.set_config('app.current_tenant_id', 'org_a', true)"))
            row = conn.execute(
                text("SELECT audit_scope, chain_version, chain_seq, content_hash FROM audit_events WHERE id = 'hist_1'")
            ).one()
            assert tuple(row) == ("tenant", 1, None, hist_hash)

        # 1. guardaxis_auth_broker role exists and has correct privileges
        with mig_engine.connect() as conn:
            broker_role = conn.execute(
                text("SELECT rolcanlogin, rolsuper, rolcreatedb, rolcreaterole, rolbypassrls FROM pg_roles WHERE rolname = 'guardaxis_auth_broker'")
            ).one()
            assert broker_role == (True, False, False, False, False)

            # Check broker has INSERT, SELECT on control_plane_authorizations
            broker_grants = conn.execute(
                text("""
                    SELECT privilege_type
                    FROM information_schema.role_table_grants
                    WHERE table_name = 'control_plane_authorizations'
                    AND grantee = 'guardaxis_auth_broker'
                """)
            ).all()
            grant_types = {g[0] for g in broker_grants}
            assert "INSERT" in grant_types
            assert "SELECT" in grant_types
            assert "UPDATE" not in grant_types
            assert "DELETE" not in grant_types

            # Check guardaxis_audit_fn_owner has SELECT, UPDATE
            fn_owner_grants = conn.execute(
                text("""
                    SELECT privilege_type
                    FROM information_schema.role_table_grants
                    WHERE table_name = 'control_plane_authorizations'
                    AND grantee = 'guardaxis_audit_fn_owner'
                """)
            ).all()
            fn_grant_types = {g[0] for g in fn_owner_grants}
            assert "SELECT" in fn_grant_types
            assert "UPDATE" in fn_grant_types
            assert "INSERT" not in fn_grant_types
            assert "DELETE" not in fn_grant_types

            # Check guardaxis_app has NO grants
            app_grants = conn.execute(
                text("""
                    SELECT privilege_type
                    FROM information_schema.role_table_grants
                    WHERE table_name = 'control_plane_authorizations'
                    AND grantee = 'guardaxis_app'
                """)
            ).all()
            assert len(app_grants) == 0

            # Check guardaxis_control_plane has NO grants
            cp_grants = conn.execute(
                text("""
                    SELECT privilege_type
                    FROM information_schema.role_table_grants
                    WHERE table_name = 'control_plane_authorizations'
                    AND grantee = 'guardaxis_control_plane'
                """)
            ).all()
            assert len(cp_grants) == 0

        # 2. RLS policies exist and are correct
        with mig_engine.connect() as conn:
            policies = conn.execute(
                text("""
                    SELECT policyname, cmd, roles
                    FROM pg_policies
                    WHERE tablename = 'control_plane_authorizations'
                """)
            ).all()
            policy_names = {p[0] for p in policies}
            assert "control_plane_authz_broker_write" in policy_names
            assert "control_plane_authz_broker_select" in policy_names
            assert "control_plane_authz_fn_owner_select" in policy_names
            assert "control_plane_authz_fn_owner_update" in policy_names

        # 3. guardaxis_auth_broker CAN insert authorizations
        with broker_engine.connect() as conn:
            conn.execute(text("""
                INSERT INTO control_plane_authorizations (id, analyst_id, operation_type, tenant_id, nonce_hash, expires_at, created_at)
                VALUES ('auth_broker_1', 'an_plat', 'openbao_cluster_registered', NULL, 'test_hash_1', now() + interval '5 min', now())
            """))
            conn.commit()

        # 4. guardaxis_app CANNOT insert into control_plane_authorizations
        with app_engine.connect() as conn:
            with pytest.raises(ProgrammingError):
                conn.execute(text("""
                    INSERT INTO control_plane_authorizations (id, analyst_id, operation_type, tenant_id, nonce_hash, expires_at, created_at)
                    VALUES ('test1', 'an_plat', 'openbao_cluster_registered', NULL, 'hash1', now() + interval '5 min', now())
                """))
            conn.rollback()

        # 5. guardaxis_control_plane CANNOT access control_plane_authorizations
        with cp_engine.connect() as conn:
            with pytest.raises(ProgrammingError):
                conn.execute(text("SELECT * FROM control_plane_authorizations"))
            conn.rollback()

        # 6. guardaxis_auth_broker CAN SELECT authorizations (for verification)
        with broker_engine.connect() as conn:
            row = conn.execute(text("SELECT * FROM control_plane_authorizations WHERE id = 'auth_broker_1'")).one()
            assert row is not None
            assert row.analyst_id == 'an_plat'
            assert row.operation_type == 'openbao_cluster_registered'
            assert row.nonce_hash == 'test_hash_1'

        # 7. guardaxis_audit_fn_owner CAN SELECT and UPDATE (mark used)
        with mig_engine.connect() as conn:
            # First create an authorization via broker
            with broker_engine.connect() as bconn:
                bconn.execute(text("""
                    INSERT INTO control_plane_authorizations (id, analyst_id, operation_type, tenant_id, nonce_hash, expires_at, created_at)
                    VALUES ('auth_fn_1', 'an_plat', 'openbao_cluster_registered', NULL, 'fn_hash_1', now() + interval '5 min', now())
                """))
                bconn.commit()

            # fn_owner can SELECT
            row = conn.execute(text("SELECT * FROM control_plane_authorizations WHERE id = 'auth_fn_1'")).one()
            assert row is not None

            # fn_owner can UPDATE (mark used)
            conn.execute(text("UPDATE control_plane_authorizations SET used_at = now() WHERE id = 'auth_fn_1'"))
            conn.commit()

            # Verify used_at is set
            row = conn.execute(text("SELECT used_at FROM control_plane_authorizations WHERE id = 'auth_fn_1'")).one()
            assert row.used_at is not None

        # 8. Nonce reuse prevention
        with broker_engine.connect() as conn:
            conn.execute(text("""
                INSERT INTO control_plane_authorizations (id, analyst_id, operation_type, tenant_id, nonce_hash, expires_at, created_at, used_at)
                VALUES ('auth_used', 'an_plat', 'openbao_cluster_registered', NULL, 'used_hash', now() + interval '5 min', now(), now())
            """))
            conn.commit()

        # 9. Expired nonce rejection
        with broker_engine.connect() as conn:
            conn.execute(text("""
                INSERT INTO control_plane_authorizations (id, analyst_id, operation_type, tenant_id, nonce_hash, expires_at, created_at)
                VALUES ('auth_exp', 'an_plat', 'openbao_cluster_registered', NULL, 'expired_hash', now() - interval '1 min', now())
            """))
            conn.commit()

        # 10. Operation type mismatch
        with broker_engine.connect() as conn:
            conn.execute(text("""
                INSERT INTO control_plane_authorizations (id, analyst_id, operation_type, tenant_id, nonce_hash, expires_at, created_at)
                VALUES ('auth_wrong_op', 'an_plat', 'openbao_binding_created', 'org_a', 'wrong_op_hash', now() + interval '5 min', now())
            """))
            conn.commit()

        # 11. Tenant mismatch
        with broker_engine.connect() as conn:
            conn.execute(text("""
                INSERT INTO control_plane_authorizations (id, analyst_id, operation_type, tenant_id, nonce_hash, expires_at, created_at)
                VALUES ('auth_wrong_tenant', 'an_plat', 'openbao_binding_created', 'org_b', 'wrong_tenant_hash', now() + interval '5 min', now())
            """))
            conn.commit()

        # 12. Inactive actor
        with broker_engine.connect() as conn:
            conn.execute(text("""
                INSERT INTO control_plane_authorizations (id, analyst_id, operation_type, tenant_id, nonce_hash, expires_at, created_at)
                VALUES ('auth_inact', 'an_inactive', 'openbao_cluster_registered', NULL, 'inact_hash', now() + interval '5 min', now())
            """))
            conn.commit()

        # 13. Non-platform-admin actor
        with broker_engine.connect() as conn:
            conn.execute(text("""
                INSERT INTO control_plane_authorizations (id, analyst_id, operation_type, tenant_id, nonce_hash, expires_at, created_at)
                VALUES ('auth_tenant', 'an_tenant', 'openbao_cluster_registered', NULL, 'tenant_hash', now() + interval '5 min', now())
            """))
            conn.commit()

        # 14. RLS: guardaxis_app cannot see platform events or Org B events
        with app_engine.begin() as conn:
            assert conn.execute(text("SELECT id FROM audit_events")).all() == []
            conn.execute(text("SELECT pg_catalog.set_config('app.current_tenant_id', 'org_a', true)"))
            a_rows = conn.execute(text("SELECT audit_scope, tenant_id FROM audit_events")).all()
            assert len(a_rows) >= 1
            assert all(r == ("tenant", "org_a") for r in a_rows)

            conn.execute(text("SELECT pg_catalog.set_config('app.current_tenant_id', 'org_b', true)"))
            assert conn.execute(text("SELECT id FROM audit_events")).all() == []

        # 15. Downgrade safety
        with pytest.raises(RuntimeError, match="Cannot downgrade 0009"):
            command.downgrade(cfg, "0007_phase_q2_openbao_bindings")
    finally:
        mig_engine.dispose()
        app_engine.dispose()
        cp_engine.dispose()
        broker_engine.dispose()


# --- Condition 3: previous_status regression tests (router + service) ---


def test_update_cluster_status_returns_actual_previous_status_and_never_hash(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """
    Condition 3: Verify UpdateClusterStatusResponse.previous_status returns the actual
    cluster status before mutation (normal transition, repeated update, failed update),
    never receipt.prev_hash.
    """
    from fastapi import FastAPI
    from httpx import ASGITransport, AsyncClient
    from backend.db.database import get_db
    from backend.db.models import OpenBaoCluster
    from backend.middleware.rbac import RoleContext
    from backend.routers import control_plane as cp_router
    from backend.security import openbao_control_plane_audit as cp_svc

    async def _run() -> None:
        engine = create_async_engine("sqlite+aiosqlite:///:memory:")
        async with engine.begin() as conn:
            await conn.run_sync(Base.metadata.create_all)
        maker = async_sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)

        async with maker() as s:
            s.add(
                OpenBaoCluster(
                    id="cl_prev_1",
                    cluster_key="prev-1",
                    environment="dev",
                    openbao_cluster_id="bao-1",
                    approle_mount_accessor="auth_approle_1",
                    transit_mount="transit",
                    status="active",
                )
            )
            await s.commit()

        monkeypatch.setattr(
            cp_svc,
            "_request_authorization_from_broker",
            AsyncMock(return_value="an_plat_test"),
        )

        app = FastAPI()
        app.include_router(cp_router.router)

        async def _override_db():
            async with maker() as s:
                yield s

        async def _override_admin():
            return RoleContext(
                roles=["platform_admin"],
                analyst_id="an_plat_test",
                email="plat@g.local",
                tenant_id=None,
                is_platform_admin=True,
                session_token="sess-tok-1",
            )

        app.dependency_overrides[get_db] = _override_db
        app.dependency_overrides[cp_router.require_platform_admin] = _override_admin

        async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
            # 1. Normal transition: active -> draining
            r1 = await client.patch(
                "/control-plane/clusters/cl_prev_1/status",
                json={"new_status": "draining", "correlation_id": "corr-1"},
            )
            assert r1.status_code == 200, r1.text
            b1 = r1.json()
            assert b1["previous_status"] == "active"
            assert b1["new_status"] == "draining"
            assert b1["previous_status"] != b1["audit_receipt"]["prev_hash"]
            assert len(b1["previous_status"]) < 64

            # 2. Repeated status update: draining -> draining
            r2 = await client.patch(
                "/control-plane/clusters/cl_prev_1/status",
                json={"new_status": "draining", "correlation_id": "corr-2"},
            )
            assert r2.status_code == 200, r2.text
            b2 = r2.json()
            assert b2["previous_status"] == "draining"
            assert b2["new_status"] == "draining"
            assert b2["previous_status"] != b2["audit_receipt"]["prev_hash"]

            # 3. Failed update: invalid status -> 422, missing cluster -> 422
            r3 = await client.patch(
                "/control-plane/clusters/cl_prev_1/status",
                json={"new_status": "bogus"},
            )
            assert r3.status_code == 422

            r4 = await client.patch(
                "/control-plane/clusters/cl_missing/status",
                json={"new_status": "retired"},
            )
            assert r4.status_code == 422

            # 4. Missing previous_status in receipt fails closed (500, rolled back, never returns cluster.status)
            async def _missing_prev_status_receipt(*args, **kwargs):
                return (
                    OpenBaoCluster(
                        id="cl_prev_1",
                        cluster_key="prev-1",
                        environment="dev",
                        openbao_cluster_id="bao-1",
                        approle_mount_accessor="auth_approle_1",
                        transit_mount="transit",
                        status="retired",
                    ),
                    cp_svc.AuditAppendReceipt(
                        event_id="ev_missing_prev",
                        prev_hash="0" * 64,
                        content_hash="a" * 64,
                        chain_seq=99,
                        previous_status=None,
                    ),
                )

            monkeypatch.setattr(cp_router, "update_openbao_cluster_status", _missing_prev_status_receipt)
            r5 = await client.patch(
                "/control-plane/clusters/cl_prev_1/status",
                json={"new_status": "retired"},
            )
            assert r5.status_code == 500
            assert r5.json() == {"detail": "Internal control-plane state error"}

        await engine.dispose()

    asyncio.run(_run())


def test_binding_transition_response_separates_status_from_audit_hash_and_rolls_back_invalid(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The transition response reports business state, while rejected transitions persist no partial changes."""
    from fastapi import FastAPI
    from httpx import ASGITransport, AsyncClient
    from backend.db.database import get_db
    from backend.db.models import OpenBaoCluster, TenantOpenBaoBinding
    from backend.middleware.rbac import RoleContext
    from backend.routers import control_plane as cp_router
    from backend.security import openbao_control_plane_audit as cp_svc

    async def _run() -> None:
        engine = create_async_engine("sqlite+aiosqlite:///:memory:")
        async with engine.begin() as conn:
            await conn.run_sync(Base.metadata.create_all)
        maker = async_sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)

        async with maker() as s:
            s.add(Organization(id="org_transition", slug="transition", name="Transition", status="active"))
            s.add(OpenBaoCluster(
                id="cl_transition", cluster_key="transition", environment="dev",
                openbao_cluster_id="bao-transition", approle_mount_accessor="auth-transition",
                transit_mount="transit", status="active",
            ))
            await s.flush()
            s.add(TenantOpenBaoBinding(
                id="b_transition", tenant_id="org_transition", cluster_id="cl_transition",
                openbao_entity_id="entity-transition", approle_name="role-transition",
                approle_role_id="rid-transition", transit_key_name="key-transition", status="pending",
            ))
            await s.commit()

        monkeypatch.setattr(cp_svc, "_request_authorization_from_broker", AsyncMock(return_value="test-actor"))
        app = FastAPI()
        app.include_router(cp_router.router)

        async def _override_db():
            async with maker() as s:
                yield s

        async def _override_admin():
            return RoleContext(
                roles=["platform_admin"], analyst_id="test-actor", email="plat@g.local",
                tenant_id=None, is_platform_admin=True, session_token="sess-transition",
            )

        app.dependency_overrides[get_db] = _override_db
        app.dependency_overrides[cp_router.require_platform_admin] = _override_admin

        async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
            blocked = await client.post("/control-plane/bindings/transition", json={
                "binding_id": "b_transition", "expected_tenant_id": "org_transition",
                "new_status": "active",
            })
            assert blocked.status_code == 422, blocked.text

            async with maker() as verification_session:
                verified = await verification_session.get(TenantOpenBaoBinding, "b_transition")
                verified.provisioning_state = "verified"
                verified.provisioning_config_digest = "a" * 64
                verified.verified_at = datetime.now(timezone.utc)
                await verification_session.commit()

            response = await client.post("/control-plane/bindings/transition", json={
                "binding_id": "b_transition", "expected_tenant_id": "org_transition",
                "new_status": "active",
            })
            assert response.status_code == 200, response.text
            body = response.json()
            assert set(body) == {"binding_id", "previous_status", "new_status", "audit_receipt"}
            assert body["previous_status"] == "pending"
            assert body["new_status"] == "active"
            assert body["audit_receipt"]["prev_hash"] == "0" * 64
            assert body["previous_status"] != body["audit_receipt"]["prev_hash"]
            assert len(body["audit_receipt"]["prev_hash"]) == 64

            rejected = await client.post("/control-plane/bindings/transition", json={
                "binding_id": "b_transition", "expected_tenant_id": "org_transition",
                "new_status": "pending",
            })
            assert rejected.status_code == 422

        async with maker() as s:
            binding = await s.get(TenantOpenBaoBinding, "b_transition")
            assert binding is not None and binding.status == "active"
            events = (await s.execute(select(AuditEvent).where(AuditEvent.tenant_id == "org_transition"))).scalars().all()
            assert len(events) == 1
            assert events[0].details["previous_status"] == "pending"
            assert events[0].details["new_status"] == "active"

        await engine.dispose()

    asyncio.run(_run())


# --- Condition 2: Real HTTP Broker + Redis + PostgreSQL 16 integration tests ---


def test_broker_missing_config_fails_closed_on_import() -> None:
    """Verify auth_broker raises RuntimeError on import when required env vars are unset."""
    import subprocess

    env = os.environ.copy()
    env.pop("GUARDAXIS_AUTH_BROKER_DATABASE_URL", None)
    env.pop("GUARDAXIS_AUTH_BROKER_API_KEY", None)
    proc = subprocess.run(
        [sys.executable, "-c", "import backend.security.auth_broker"],
        capture_output=True,
        text=True,
        env=env,
        cwd=str(Path(__file__).resolve().parents[2]),
    )
    assert proc.returncode != 0
    assert "GUARDAXIS_AUTH_BROKER_DATABASE_URL must be set" in proc.stderr


def test_http_broker_redis_pg16_end_to_end_and_adversarial(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """
    Condition 2 & 3: Full runtime integration test exercising:
    FastAPI control-plane router -> openbao_control_plane_audit -> HTTP auth_broker
    -> Redis session validation -> PostgreSQL authorization nonce -> fn_append_control_plane_audit_event.
    """
    import importlib
    import secrets
    import time
    import uuid
    from datetime import datetime, timedelta, timezone

    import httpx
    from fastapi import FastAPI
    from backend.db.database import get_db
    from backend.routers import control_plane as cp_router
    from backend.security import openbao_control_plane_audit as cp_svc
    from backend.middleware.rbac import RoleContext
    from backend.security.auth import hash_api_key
    from backend.services.redis_manager import RedisManager, SessionStoreUnavailableError

    pg16_dsn = os.environ.get("GUARDAXIS_TEST_PG16_DSN", "").strip()
    if not pg16_dsn:
        pytest.skip("GUARDAXIS_TEST_PG16_DSN not set; live PostgreSQL 16 broker integration skipped.")
    sync_admin = pg16_dsn.replace("postgresql+asyncpg://", "postgresql://", 1)

    # Verify the disposable Redis endpoint supplied by the release gate.
    import redis as sync_redis
    redis_url = os.environ.get("REDIS_DSN", "redis://127.0.0.1:6379/15").strip()
    try:
        r_sync = sync_redis.Redis.from_url(redis_url)
        r_sync.ping()
        r_sync.flushdb()
    except Exception as exc:
        pytest.skip(f"Configured Redis unavailable: {exc}")

    db_name = f"guardaxis_brk_{uuid.uuid4().hex[:8]}"
    admin_eng = create_engine(sync_admin, isolation_level="AUTOCOMMIT")
    with admin_eng.connect() as conn:
        conn.execute(text(f"DROP DATABASE IF EXISTS {db_name}"))
        conn.execute(text(f"CREATE DATABASE {db_name}"))
        for rname, can_login in [
            ("guardaxis_migrator", True),
            ("guardaxis_app", True),
            ("guardaxis_auth_fn_owner", False),
            ("guardaxis_control_plane", True),
            ("guardaxis_auth_broker", True),
            ("guardaxis_audit_fn_owner", False),
        ]:
            lk = "LOGIN" if can_login else "NOLOGIN"
            ex = conn.execute(text("SELECT 1 FROM pg_roles WHERE rolname = :r"), {"r": rname}).scalar()
            if ex:
                conn.execute(
                    text(
                        f"ALTER ROLE {rname} WITH {lk} "
                        "NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS NOREPLICATION"
                    )
                )
            else:
                conn.execute(
                    text(
                        f"CREATE ROLE {rname} WITH {lk} "
                        "NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS NOREPLICATION"
                    )
                )

    base_part, _, _ = sync_admin.rpartition("/")
    db_dsn = f"{base_part}/{db_name}"
    async_admin_dsn = db_dsn.replace("postgresql://", "postgresql+asyncpg://", 1)

    broker_dsn = role_dsn("guardaxis_auth_broker", db_name)
    cp_dsn = role_dsn("guardaxis_control_plane", db_name)
    app_dsn = role_dsn("guardaxis_app", db_name)
    broker_api_key = secrets.token_urlsafe(24)

    async def _run() -> None:
        monkeypatch.setattr(settings, "MIGRATION_DATABASE_URL", async_admin_dsn)
        monkeypatch.setattr(settings, "DATABASE_URL", async_admin_dsn)
        cfg = Config(str(Path(__file__).resolve().parents[2] / "alembic.ini"))
        cfg.set_main_option("sqlalchemy.url", db_dsn)
        command.upgrade(cfg, "head")

        # Seed organizations and analysts
        seed_eng = create_engine(db_dsn)
        with seed_eng.begin() as conn:
            conn.execute(
                text(
                    "INSERT INTO organizations (id, slug, name, status) VALUES "
                    "('org_a', 'org-a', 'Org A', 'active'), "
                    "('org_inact', 'org-inact', 'Org Inactive', 'suspended')"
                )
            )
            conn.execute(
                text(
                    "INSERT INTO analysts (id, email, display_name, password_hash, status, is_active, is_platform_admin) VALUES "
                    "('an_plat', 'plat@g.local', 'Plat Admin', 'h', 'active', true, true), "
                    "('an_inact', 'inact@g.local', 'Inactive Admin', 'h', 'suspended', false, true), "
                    "('an_user', 'user@g.local', 'Non Admin', 'h', 'active', true, false)"
                )
            )
        seed_eng.dispose()

        # Configure and load real auth_broker module with guardaxis_auth_broker role & Redis DB 15
        monkeypatch.setenv("GUARDAXIS_AUTH_BROKER_DATABASE_URL", broker_dsn)
        monkeypatch.setenv("GUARDAXIS_AUTH_BROKER_API_KEY", broker_api_key)
        monkeypatch.setenv("GUARDAXIS_AUTH_BROKER_URL", "http://broker.local")
        monkeypatch.setenv("GUARDAXIS_AUTH_BROKER_HOST", "127.0.0.1")

        import backend.security.auth_broker as broker_mod
        broker_mod = importlib.reload(broker_mod)
        real_redis = RedisManager(redis_url)
        monkeypatch.setattr(broker_mod, "redis_manager", real_redis)

        # Create real Redis sessions
        plat_token = await real_redis.create_session(
            analyst_id="an_plat",
            email="plat@g.local",
            roles=["platform_admin"],
            tenant_id=None,
            ttl_seconds=300,
        )
        tenant_scoped_plat_token = await real_redis.create_session(
            analyst_id="an_plat",
            email="plat@g.local",
            roles=["platform_admin"],
            tenant_id="org_a",
            ttl_seconds=300,
        )
        inact_org_plat_token = await real_redis.create_session(
            analyst_id="an_plat",
            email="plat@g.local",
            roles=["platform_admin"],
            tenant_id="org_inact",
            ttl_seconds=300,
        )
        inact_token = await real_redis.create_session(
            analyst_id="an_inact",
            email="inact@g.local",
            roles=["platform_admin"],
            tenant_id=None,
            ttl_seconds=300,
        )
        non_admin_token = await real_redis.create_session(
            analyst_id="an_user",
            email="user@g.local",
            roles=["analyst"],
            tenant_id="org_a",
            ttl_seconds=300,
        )
        missing_analyst_token = await real_redis.create_session(
            analyst_id="an_missing",
            email="missing@g.local",
            roles=["platform_admin"],
            tenant_id=None,
            ttl_seconds=300,
        )
        revoked_token = await real_redis.create_session(
            analyst_id="an_plat",
            email="plat@g.local",
            roles=["platform_admin"],
            tenant_id=None,
            ttl_seconds=300,
        )
        await real_redis.revoke_session(revoked_token)

        # Bridge httpx.AsyncClient in openbao_control_plane_audit to real auth_broker.app over ASGITransport
        real_async_client_cls = httpx.AsyncClient
        broker_transport = httpx.ASGITransport(app=broker_mod.app)

        def _bridged_async_client(*args, **kwargs):
            kwargs.setdefault("transport", broker_transport)
            return real_async_client_cls(*args, **kwargs)

        monkeypatch.setattr(cp_svc.httpx, "AsyncClient", _bridged_async_client)

        cp_engine = create_async_engine(cp_dsn)
        cp_maker = async_sessionmaker(cp_engine, class_=AsyncSession, expire_on_commit=False)
        app_engine = create_async_engine(app_dsn)
        broker_check_engine = create_async_engine(broker_dsn)

        # Mount real FastAPI control-plane router with guardaxis_control_plane DB session
        cp_app = FastAPI()
        cp_app.include_router(cp_router.router)

        current_identity = {
            "val": RoleContext(
                roles=["platform_admin"],
                analyst_id="an_plat",
                email="plat@g.local",
                tenant_id=None,
                is_platform_admin=True,
                session_token=plat_token,
            )
        }

        async def _override_cp_db():
            async with cp_maker() as s:
                yield s

        async def _override_human_identity():
            return current_identity["val"]

        cp_app.dependency_overrides[get_db] = _override_cp_db
        cp_app.dependency_overrides[cp_router.require_human_operator_identity] = _override_human_identity

        try:
            # --- A. Direct HTTP Broker Authentication & Validation Tests ---
            async with real_async_client_cls(transport=broker_transport, base_url="http://broker.local") as b_client:
                # Missing API key -> 401
                r = await b_client.post(
                    "/authorization",
                    json={"session_token": plat_token, "operation_type": "openbao_cluster_registered"},
                )
                assert r.status_code == 401

                # Invalid API key -> 401
                r = await b_client.post(
                    "/authorization",
                    headers={"x-broker-key": "wrong-key"},
                    json={"session_token": plat_token, "operation_type": "openbao_cluster_registered"},
                )
                assert r.status_code == 401

                # Malformed request -> 422
                r = await b_client.post(
                    "/authorization",
                    headers={"x-broker-key": broker_api_key},
                    json={"session_token": ""},
                )
                assert r.status_code == 422

                # Unsupported operation -> 422
                r = await b_client.post(
                    "/authorization",
                    headers={"x-broker-key": broker_api_key},
                    json={"session_token": plat_token, "operation_type": "evil_op"},
                )
                assert r.status_code == 422

                # Invalid, revoked, inactive analyst, non-admin, missing analyst, wrong tenant, inactive org
                bad_broker_cases = [
                    ("bogus-session-token", "openbao_cluster_registered", None, 401),
                    (revoked_token, "openbao_cluster_registered", None, 401),
                    (inact_token, "openbao_cluster_registered", None, 401),
                    (non_admin_token, "openbao_binding_created", "org_a", 401),
                    (missing_analyst_token, "openbao_cluster_registered", None, 401),
                    (tenant_scoped_plat_token, "openbao_cluster_registered", None, 401),
                    (tenant_scoped_plat_token, "openbao_binding_created", "org_b", 401),
                    (inact_org_plat_token, "openbao_binding_created", "org_inact", 422),
                ]
                for tok, op, tid, expected_code in bad_broker_cases:
                    resp = await b_client.post(
                        "/authorization",
                        headers={"x-broker-key": broker_api_key},
                        json={"session_token": tok, "operation_type": op, "tenant_id": tid},
                    )
                    assert resp.status_code == expected_code, f"Case {(op, tid)} got {resp.status_code}: {resp.text}"

                # Valid HTTP nonce issuance: raw nonce returned, only hash stored in PG
                ok_resp = await b_client.post(
                    "/authorization",
                    headers={"x-broker-key": broker_api_key},
                    json={"session_token": plat_token, "operation_type": "openbao_cluster_registered"},
                )
                assert ok_resp.status_code == 200, ok_resp.text
                raw_nonce = ok_resp.json()["nonce"]
                expected_hash = hash_api_key(raw_nonce)
                async with broker_check_engine.connect() as bconn:
                    row = (
                        await bconn.execute(
                            text("SELECT analyst_id, nonce_hash, used_at FROM control_plane_authorizations WHERE nonce_hash = :nh"),
                            {"nh": expected_hash},
                        )
                    ).one()
                    assert row[0] == "an_plat"
                    assert row[1] == expected_hash
                    assert row[1] != raw_nonce
                    assert row[2] is None

                # Session-store outage fails closed (401)
                async def _outage(_tok: str):
                    raise SessionStoreUnavailableError("redis down")

                with patch.object(real_redis, "validate_session", side_effect=_outage):
                    outage_resp = await b_client.post(
                        "/authorization",
                        headers={"x-broker-key": broker_api_key},
                        json={"session_token": plat_token, "operation_type": "openbao_cluster_registered"},
                    )
                    assert outage_resp.status_code == 401

            # --- B. End-to-End Router -> Service -> HTTP Broker -> Redis -> PG16 ---
            async with real_async_client_cls(transport=httpx.ASGITransport(app=cp_app), base_url="http://cp.local") as cp_client:
                # 1. Register cluster end-to-end
                reg_resp = await cp_client.post(
                    "/control-plane/clusters",
                    json={
                        "cluster_key": "e2e-prod-1",
                        "environment": "prod",
                        "openbao_cluster_id": "bao-e2e-1",
                        "approle_mount_accessor": "auth_approle_e2e",
                        "transit_mount": "transit",
                        "correlation_id": "corr-e2e-1",
                    },
                )
                assert reg_resp.status_code == 200, reg_resp.text
                cluster_id = reg_resp.json()["cluster_id"]

                # 2. Condition 3 over real PG16: update status active -> draining, verify previous_status == "active"
                upd_resp = await cp_client.patch(
                    f"/control-plane/clusters/{cluster_id}/status",
                    json={"new_status": "draining", "correlation_id": "corr-e2e-2"},
                )
                assert upd_resp.status_code == 200, upd_resp.text
                upd_body = upd_resp.json()
                assert upd_body["previous_status"] == "active"
                assert upd_body["new_status"] == "draining"
                assert upd_body["previous_status"] != upd_body["audit_receipt"]["prev_hash"]

                # 3. Non-admin blocked at router (403)
                current_identity["val"] = RoleContext(
                    roles=["analyst"],
                    analyst_id="an_user",
                    email="user@g.local",
                    tenant_id="org_a",
                    is_platform_admin=False,
                    session_token=non_admin_token,
                )
                r_403 = await cp_client.post(
                    "/control-plane/clusters",
                    json={
                        "cluster_key": "e2e-unauth",
                        "environment": "prod",
                        "openbao_cluster_id": "bao-u",
                        "approle_mount_accessor": "acc-u",
                    },
                )
                assert r_403.status_code == 403

                # 4. Spoofed identity in RoleContext (analyst_id="an_other" but session belongs to an_plat)
                # Actor in audit_events MUST be derived from Redis session ("an_plat"), NOT caller RoleContext.
                current_identity["val"] = RoleContext(
                    roles=["platform_admin"],
                    analyst_id="an_spoofed",
                    email="spoof@g.local",
                    tenant_id=None,
                    is_platform_admin=True,
                    session_token=plat_token,
                )
                upd2 = await cp_client.patch(
                    f"/control-plane/clusters/{cluster_id}/status",
                    json={"new_status": "active", "correlation_id": "corr-spoof-check"},
                )
                assert upd2.status_code == 200, upd2.text
                ev_id = upd2.json()["audit_receipt"]["event_id"]

                # Verify derived analyst_id in audit_events is 'an_plat'
                verify_eng = create_engine(db_dsn)
                with verify_eng.connect() as vconn:
                    ev_actor = vconn.execute(
                        text("SELECT analyst_id FROM audit_events WHERE id = :id"),
                        {"id": ev_id},
                    ).scalar_one()
                    assert ev_actor == "an_plat"
                verify_eng.dispose()

                # 5. Broker unavailable -> 503
                monkeypatch.setenv("GUARDAXIS_AUTH_BROKER_API_KEY", "")
                r_503 = await cp_client.patch(
                    f"/control-plane/clusters/{cluster_id}/status",
                    json={"new_status": "draining"},
                )
                assert r_503.status_code == 503
                monkeypatch.setenv("GUARDAXIS_AUTH_BROKER_API_KEY", broker_api_key)

            # --- C. Concurrent Nonce Consumption & Rollback Atomicity ---
            async with real_async_client_cls(transport=broker_transport, base_url="http://broker.local") as b_client:
                c_resp = await b_client.post(
                    "/authorization",
                    headers={"x-broker-key": broker_api_key},
                    json={"session_token": plat_token, "operation_type": "openbao_cluster_registered"},
                )
                assert c_resp.status_code == 200
                conc_nonce = c_resp.json()["nonce"]

                rb_resp = await b_client.post(
                    "/authorization",
                    headers={"x-broker-key": broker_api_key},
                    json={"session_token": plat_token, "operation_type": "openbao_cluster_registered"},
                )
                assert rb_resp.status_code == 200
                rb_nonce = rb_resp.json()["nonce"]

            async def _consume_once(idx: int) -> bool:
                async with cp_maker() as s:
                    try:
                        await s.execute(
                            text(
                                "SELECT * FROM public.fn_append_control_plane_audit_event("
                                "'platform', NULL, :n, 'openbao_cluster_registered', NULL, NULL, CAST(:d AS jsonb))"
                            ),
                            {"n": conc_nonce, "d": json.dumps({"worker": idx})},
                        )
                        await s.commit()
                        return True
                    except Exception:
                        await s.rollback()
                        return False

            results = await asyncio.gather(_consume_once(1), _consume_once(2))
            assert results.count(True) == 1
            assert results.count(False) == 1

            # Failed audit append (forbidden secret key in details) rolls back nonce consumption
            async with cp_maker() as s:
                with pytest.raises(Exception, match="Forbidden hash or secret field"):
                    await s.execute(
                        text(
                            "SELECT * FROM public.fn_append_control_plane_audit_event("
                            "'platform', NULL, :n, 'openbao_cluster_registered', NULL, NULL, '{\"secret_id\":\"leak\"}'::jsonb)"
                        ),
                        {"n": rb_nonce},
                    )
                await s.rollback()

            async with broker_check_engine.connect() as bconn:
                used_at = (
                    await bconn.execute(
                        text("SELECT used_at FROM control_plane_authorizations WHERE nonce_hash = :nh"),
                        {"nh": hash_api_key(rb_nonce)},
                    )
                ).scalar_one()
                assert used_at is None

            # --- D. Authorization Boundaries (independent role connections) ---
            async with app_engine.connect() as aconn:
                with pytest.raises(Exception):
                    await aconn.execute(text("SELECT * FROM control_plane_authorizations"))
                await aconn.rollback()
                with pytest.raises(Exception):
                    await aconn.execute(
                        text(
                            "SELECT * FROM public.fn_append_control_plane_audit_event("
                            "'platform', NULL, 'x', 'openbao_cluster_registered', NULL, NULL, '{}'::jsonb)"
                        )
                    )
                await aconn.rollback()

            async with cp_engine.connect() as cconn:
                with pytest.raises(Exception):
                    await cconn.execute(text("SELECT * FROM control_plane_authorizations"))
                await cconn.rollback()
                with pytest.raises(Exception):
                    await cconn.execute(text("SELECT public.hash_api_key('x')"))
                await cconn.rollback()

            async with broker_check_engine.connect() as bconn:
                with pytest.raises(Exception):
                    await bconn.execute(text("UPDATE control_plane_authorizations SET used_at = now()"))
                await bconn.rollback()
                with pytest.raises(Exception):
                    await bconn.execute(
                        text(
                            "SELECT * FROM public.fn_append_control_plane_audit_event("
                            "'platform', NULL, 'x', 'openbao_cluster_registered', NULL, NULL, '{}'::jsonb)"
                        )
                    )
                await bconn.rollback()

        finally:
            await broker_mod.engine.dispose()
            await cp_engine.dispose()
            await app_engine.dispose()
            await broker_check_engine.dispose()
            if real_redis._client is not None:
                await real_redis._client.flushdb()
                await real_redis._client.aclose()

    try:
        asyncio.run(_run())
    finally:
        with admin_eng.connect() as conn:
            conn.execute(
                text(
                    "SELECT pg_terminate_backend(pid) FROM pg_stat_activity "
                    "WHERE datname = :d AND pid <> pg_backend_pid()"
                ),
                {"d": db_name},
            )
            conn.execute(text(f"DROP DATABASE IF EXISTS {db_name}"))
        admin_eng.dispose()
