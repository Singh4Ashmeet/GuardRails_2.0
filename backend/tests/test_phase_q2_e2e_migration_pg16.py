"""End-to-end PostgreSQL 16 migration chain and security regression tests (Q2.1.3.4b)."""
from __future__ import annotations

import json
import os
import secrets
import uuid
from datetime import datetime, timedelta, timezone

import pytest
from alembic import command
from alembic.config import Config
from sqlalchemy import create_engine, text
from sqlalchemy.exc import ProgrammingError

from backend.db.audit_events import (
    GENESIS_HASH,
    compute_audit_event_hash_v1,
    compute_audit_event_hash_v2,
    verify_audit_event_chain,
)
from backend.db.models import AuditEvent
from backend.security.auth import hash_api_key
from config.settings import settings


def _pg16_admin_dsn() -> str:
    dsn = os.environ.get("GUARDAXIS_TEST_PG16_DSN", "").strip()
    if not dsn:
        pytest.skip("GUARDAXIS_TEST_PG16_DSN is not set.")
    return dsn.replace("postgresql+asyncpg://", "postgresql://", 1)


def _make_disposable_db(admin_dsn: str, db_name: str) -> str:
    admin_engine = create_engine(admin_dsn, isolation_level="AUTOCOMMIT")
    try:
        with admin_engine.connect() as conn:
            exists = conn.execute(
                text("SELECT 1 FROM pg_database WHERE datname = :d"),
                {"d": db_name},
            ).scalar_one_or_none()
            if exists:
                conn.execute(text(f"DROP DATABASE {db_name}"))
            conn.execute(text(f"CREATE DATABASE {db_name}"))

            # Ensure all 5 protected roles exist cleanly with least privilege
            role_specs = [
                ("guardaxis_migrator", True),
                ("guardaxis_app", True),
                ("guardaxis_auth_fn_owner", False),
                ("guardaxis_control_plane", True),
                ("guardaxis_auth_broker", True),
                ("guardaxis_audit_fn_owner", False),
            ]
            for rname, can_login in role_specs:
                login_kw = "LOGIN" if can_login else "NOLOGIN"
                r_exists = conn.execute(
                    text("SELECT 1 FROM pg_roles WHERE rolname = :r"),
                    {"r": rname},
                ).scalar_one_or_none()
                if r_exists is None:
                    conn.execute(
                        text(
                            f"CREATE ROLE {rname} WITH {login_kw} "
                            "NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS NOREPLICATION"
                        )
                    )
                else:
                    conn.execute(
                        text(
                            f"ALTER ROLE {rname} WITH {login_kw} "
                            "NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS NOREPLICATION"
                        )
                    )
    finally:
        admin_engine.dispose()

    base_part, _, _ = admin_dsn.rpartition("/")
    return f"{base_part}/{db_name}"


def _drop_disposable_db(admin_dsn: str, db_name: str) -> None:
    admin_engine = create_engine(admin_dsn, isolation_level="AUTOCOMMIT")
    try:
        with admin_engine.connect() as conn:
            conn.execute(
                text(
                    "SELECT pg_terminate_backend(pid) FROM pg_stat_activity "
                    "WHERE datname = :d AND pid <> pg_backend_pid()"
                ),
                {"d": db_name},
            )
            conn.execute(text(f"DROP DATABASE IF EXISTS {db_name}"))
    finally:
        admin_engine.dispose()


def _role_dsn(db_dsn: str, role_name: str) -> str:
    # Build role-specific DSN for host 127.0.0.1:5433 trust/passwordless or same host
    scheme_sep = db_dsn.index("://") + 3
    at_idx = db_dsn.index("@")
    return f"{db_dsn[:scheme_sep]}{role_name}{db_dsn[at_idx:]}"


def test_e2e_fresh_pg16_migration_and_security_regression(monkeypatch: pytest.MonkeyPatch) -> None:
    admin_dsn = _pg16_admin_dsn()
    db_name = f"guardaxis_e2e_{uuid.uuid4().hex[:8]}"
    db_dsn = _make_disposable_db(admin_dsn, db_name)
    async_dsn = db_dsn.replace("postgresql://", "postgresql+asyncpg://", 1)

    try:
        monkeypatch.setattr(settings, "MIGRATION_DATABASE_URL", async_dsn)
        monkeypatch.setattr(settings, "DATABASE_URL", async_dsn)
        cfg = Config("alembic.ini")
        cfg.set_main_option("sqlalchemy.url", db_dsn)

        # A. Fresh install 0001 -> 0012
        command.upgrade(cfg, "head")
        # C. Idempotent second upgrade
        command.upgrade(cfg, "head")

        engine = create_engine(db_dsn)
        try:
            with engine.connect() as conn:
                assert conn.execute(text("SELECT version_num FROM alembic_version")).scalar_one() == "0015_q2_binding_lock_helper"

                # Verify function signature, owner, prosecdef, search_path
                fn = conn.execute(
                    text(
                        "SELECT prosecdef, proowner::regrole::text, proconfig, "
                        "pg_get_function_identity_arguments(oid) "
                        "FROM pg_proc WHERE proname = 'fn_append_control_plane_audit_event'"
                    )
                ).one()
                assert fn[0] is True
                assert fn[1] == "guardaxis_audit_fn_owner"
                assert "search_path=pg_catalog, public" in (fn[2] or [])

                # Verify RLS on control_plane_authorizations & tenant_openbao_bindings
                for tbl in ("control_plane_authorizations", "tenant_openbao_bindings", "audit_events"):
                    rls = conn.execute(
                        text("SELECT relrowsecurity, relforcerowsecurity FROM pg_class WHERE relname = :t"),
                        {"t": tbl},
                    ).one()
                    assert tuple(rls) == (True, True)

            # Seed org, platform admin, non-admin, inactive admin, cluster, binding
            with engine.begin() as conn:
                conn.execute(
                    text(
                        "INSERT INTO organizations (id, slug, name, status) "
                        "VALUES ('org_a', 'org-a', 'Org A', 'active'), ('org_b', 'org-b', 'Org B', 'active')"
                    )
                )
                conn.execute(
                    text(
                        "INSERT INTO analysts (id, email, display_name, password_hash, status, is_active, is_platform_admin) VALUES "
                        "('an_plat', 'plat@g.local', 'Plat', 'h', 'active', true, true), "
                        "('an_inact', 'in@g.local', 'Inact', 'h', 'suspended', false, true), "
                        "('an_user', 'u@g.local', 'User', 'h', 'active', true, false)"
                    )
                )
                conn.execute(
                    text(
                        "INSERT INTO openbao_clusters (id, cluster_key, environment, openbao_cluster_id, approle_mount_accessor, transit_mount, status, created_at, updated_at) "
                        "VALUES ('cl_1', 'local-dev-1', 'local-dev', 'bao-1', 'acc-1', 'transit', 'active', now(), now())"
                    )
                )

            # Test role boundaries via SET ROLE inside disposable DB
            # 1. guardaxis_app cannot INSERT/UPDATE control_plane_authorizations or execute audit fn
            with engine.begin() as conn:
                conn.execute(text("SET LOCAL ROLE guardaxis_app"))
                with pytest.raises(ProgrammingError):
                    conn.execute(
                        text(
                            "INSERT INTO control_plane_authorizations (id, analyst_id, operation_type, tenant_id, nonce_hash, expires_at, created_at) "
                            "VALUES ('a1', 'an_plat', 'openbao_cluster_registered', NULL, 'nh1', now() + interval '5 minutes', now())"
                        )
                    )
                conn.rollback()

            with engine.begin() as conn:
                conn.execute(text("SET LOCAL ROLE guardaxis_app"))
                with pytest.raises(ProgrammingError):
                    conn.execute(
                        text(
                            "SELECT * FROM public.fn_append_control_plane_audit_event("
                            "'platform', NULL, 'raw', 'openbao_cluster_registered', NULL, NULL, '{}'::jsonb)"
                        )
                    )
                conn.rollback()

            # 2. guardaxis_auth_broker creates single-use nonce; guardaxis_control_plane consumes it
            raw_nonce = secrets.token_urlsafe(32)
            nonce_hash = hash_api_key(raw_nonce)
            with engine.begin() as conn:
                conn.execute(text("SET LOCAL ROLE guardaxis_auth_broker"))
                conn.execute(
                    text(
                        "INSERT INTO control_plane_authorizations (id, analyst_id, operation_type, tenant_id, nonce_hash, expires_at, created_at) "
                        "VALUES (:id, 'an_plat', 'openbao_cluster_registered', NULL, :nh, :exp, now())"
                    ),
                    {"id": uuid.uuid4().hex, "nh": nonce_hash, "exp": datetime.now(timezone.utc) + timedelta(minutes=5)},
                )

            details = {"cluster_key": "local-dev-1", "unicode": "Üñîçødé"}
            with engine.begin() as conn:
                conn.execute(text("SET LOCAL ROLE guardaxis_control_plane"))
                res = conn.execute(
                    text(
                        "SELECT event_id, prev_hash, content_hash, chain_seq "
                        "FROM public.fn_append_control_plane_audit_event("
                        "'platform', NULL, :nonce, 'openbao_cluster_registered', 'cl_1', NULL, CAST(:det AS jsonb))"
                    ),
                    {"nonce": raw_nonce, "det": json.dumps(details, ensure_ascii=False)},
                ).one()
                expected_hash = compute_audit_event_hash_v2(
                    prev_hash=GENESIS_HASH,
                    audit_scope="platform",
                    tenant_id=None,
                    event_type="openbao_cluster_registered",
                    analyst_id="an_plat",
                    conversation_id=None,
                    details=details,
                )
                assert res.prev_hash == GENESIS_HASH
                assert res.content_hash == expected_hash

            # 3. Reusing consumed nonce fails closed
            with engine.begin() as conn:
                conn.execute(text("SET LOCAL ROLE guardaxis_control_plane"))
                with pytest.raises(Exception, match="already used"):
                    conn.execute(
                        text(
                            "SELECT * FROM public.fn_append_control_plane_audit_event("
                            "'platform', NULL, :nonce, 'openbao_cluster_registered', 'cl_1', NULL, '{}'::jsonb)"
                        ),
                        {"nonce": raw_nonce},
                    )
                conn.rollback()

            # 4. Wrong operation, wrong tenant, expired nonce, non-admin, inactive admin all rejected
            bad_cases = [
                ("an_plat", "openbao_binding_created", "org_a", timedelta(minutes=5), "platform", None, "openbao_cluster_registered", "not valid for this operation"),
                ("an_plat", "openbao_binding_created", "org_a", timedelta(minutes=5), "tenant", "org_b", "openbao_binding_created", "tenant mismatch"),
                ("an_plat", "openbao_cluster_registered", None, timedelta(minutes=-5), "platform", None, "openbao_cluster_registered", "expired"),
                ("an_user", "openbao_cluster_registered", None, timedelta(minutes=5), "platform", None, "openbao_cluster_registered", "platform administrator"),
                ("an_inact", "openbao_cluster_registered", None, timedelta(minutes=5), "platform", None, "openbao_cluster_registered", "platform administrator"),
            ]
            for aid, op_type, auth_tid, exp_delta, sc, ev_tid, ev_type, err_pat in bad_cases:
                n = secrets.token_urlsafe(24)
                with engine.begin() as conn:
                    conn.execute(text("SET LOCAL ROLE guardaxis_auth_broker"))
                    conn.execute(
                        text(
                            "INSERT INTO control_plane_authorizations (id, analyst_id, operation_type, tenant_id, nonce_hash, expires_at, created_at) "
                            "VALUES (:id, :aid, :op, :tid, :nh, :exp, now())"
                        ),
                        {"id": uuid.uuid4().hex, "aid": aid, "op": op_type, "tid": auth_tid, "nh": hash_api_key(n), "exp": datetime.now(timezone.utc) + exp_delta},
                    )
                with engine.begin() as conn:
                    conn.execute(text("SET LOCAL ROLE guardaxis_control_plane"))
                    with pytest.raises(Exception, match=err_pat):
                        conn.execute(
                            text(
                                "SELECT * FROM public.fn_append_control_plane_audit_event("
                                "CAST(:sc AS varchar), CAST(:tid AS varchar), :n, CAST(:et AS varchar), NULL, NULL, '{}'::jsonb)"
                            ),
                            {"sc": sc, "tid": ev_tid, "n": n, "et": ev_type},
                        )
                    conn.rollback()

            # E. Guarded downgrade: 0009 refuses when authorization records exist
            with pytest.raises(RuntimeError, match="Cannot downgrade 0009_phase_q2_cp_authz"):
                command.downgrade(cfg, "0008_phase_q2_cp_audit")
        finally:
            engine.dispose()
    finally:
        _drop_disposable_db(admin_dsn, db_name)


@pytest.mark.parametrize("start_rev", ["0003_phase1_3_tenant_schema", "0008_phase_q2_cp_audit", "0009_phase_q2_cp_authz"])
def test_e2e_historical_upgrade_and_empty_downgrade_roundtrip(
    monkeypatch: pytest.MonkeyPatch,
    start_rev: str,
) -> None:
    admin_dsn = _pg16_admin_dsn()
    db_name = f"guardaxis_hist_{uuid.uuid4().hex[:8]}"
    db_dsn = _make_disposable_db(admin_dsn, db_name)
    async_dsn = db_dsn.replace("postgresql://", "postgresql+asyncpg://", 1)

    try:
        monkeypatch.setattr(settings, "MIGRATION_DATABASE_URL", async_dsn)
        monkeypatch.setattr(settings, "DATABASE_URL", async_dsn)
        cfg = Config("alembic.ini")
        cfg.set_main_option("sqlalchemy.url", db_dsn)

        command.upgrade(cfg, start_rev)
        engine = create_engine(db_dsn)
        try:
            # Seed legacy data when starting at 0008 or 0009 (0005 requires tenant_id NOT NULL, so seed valid org+v1 audit)
            if start_rev in {"0008_phase_q2_cp_audit", "0009_phase_q2_cp_authz"}:
                v1_det = {"conv_id": "c_leg"}
                v1_hash = compute_audit_event_hash_v1(
                    prev_hash=GENESIS_HASH,
                    event_type="conversation_assigned",
                    analyst_id="an_leg",
                    conversation_id="c_leg",
                    details=v1_det,
                )
                with engine.begin() as conn:
                    conn.execute(text("INSERT INTO organizations (id, slug, name, status) VALUES ('org_leg', 'org-leg', 'Org Leg', 'active')"))
                    conn.execute(text("INSERT INTO analysts (id, email, display_name, password_hash, status, is_active, is_platform_admin) VALUES ('an_leg', 'leg@g.local', 'Leg', 'h', 'active', true, true)"))
                    conn.execute(text("SELECT pg_catalog.set_config('app.current_tenant_id', 'org_leg', true)"))
                    conn.execute(
                        text(
                            "INSERT INTO audit_events (id, audit_scope, chain_version, tenant_id, event_type, analyst_id, conversation_id, details, prev_hash, content_hash, created_at) "
                            "VALUES ('ev_leg', 'tenant', 1, 'org_leg', 'conversation_assigned', 'an_leg', 'c_leg', CAST(:d AS json), :ph, :ch, now())"
                        ),
                        {"d": json.dumps(v1_det), "ph": GENESIS_HASH, "ch": v1_hash},
                    )

            command.upgrade(cfg, "head")
            with engine.connect() as conn:
                assert conn.execute(text("SELECT version_num FROM alembic_version")).scalar_one() == "0015_q2_binding_lock_helper"
                if start_rev in {"0008_phase_q2_cp_audit", "0009_phase_q2_cp_authz"}:
                    row = conn.execute(text("SELECT audit_scope, chain_version, content_hash FROM audit_events WHERE id = 'ev_leg'")).one()
                    assert tuple(row) == ("tenant", 1, v1_hash)

            # Empty control_plane_authorizations allows clean downgrade 0013 -> 0008 and re-upgrade -> 0013
            command.downgrade(cfg, "0008_phase_q2_cp_audit")
            command.upgrade(cfg, "head")
            with engine.connect() as conn:
                assert conn.execute(text("SELECT version_num FROM alembic_version")).scalar_one() == "0015_q2_binding_lock_helper"
        finally:
            engine.dispose()
    finally:
        _drop_disposable_db(admin_dsn, db_name)


@pytest.mark.parametrize("stamped_rev", ["0011_phase_q2_auth_broker", "0012_phase_q2_role_validation"])
def test_e2e_reconcile_from_stamped_0011_or_0012_and_nonempty_0011_downgrade(
    monkeypatch: pytest.MonkeyPatch,
    stamped_rev: str,
) -> None:
    admin_dsn = _pg16_admin_dsn()
    db_name = f"guardaxis_rec_{uuid.uuid4().hex[:8]}"
    db_dsn = _make_disposable_db(admin_dsn, db_name)
    async_dsn = db_dsn.replace("postgresql://", "postgresql+asyncpg://", 1)

    try:
        monkeypatch.setattr(settings, "MIGRATION_DATABASE_URL", async_dsn)
        monkeypatch.setattr(settings, "DATABASE_URL", async_dsn)
        cfg = Config("alembic.ini")
        cfg.set_main_option("sqlalchemy.url", db_dsn)

        command.upgrade(cfg, stamped_rev)
        engine = create_engine(db_dsn)
        try:
            # Seed a consumed authorization row before 0013 reconciliation
            raw_nonce = secrets.token_urlsafe(24)
            nh = hash_api_key(raw_nonce)
            with engine.begin() as conn:
                conn.execute(text("INSERT INTO organizations (id, slug, name, status) VALUES ('org_r', 'org-r', 'Org R', 'active')"))
                conn.execute(text("INSERT INTO analysts (id, email, display_name, password_hash, status, is_active, is_platform_admin) VALUES ('an_r', 'r@g.local', 'R', 'h', 'active', true, true)"))
                conn.execute(text("SET LOCAL ROLE guardaxis_auth_broker"))
                conn.execute(
                    text(
                        "INSERT INTO control_plane_authorizations (id, analyst_id, operation_type, tenant_id, nonce_hash, used_at, expires_at, created_at) "
                        "VALUES ('auth_r1', 'an_r', 'openbao_binding_created', 'org_r', :nh, now(), now() + interval '5 minutes', now())"
                    ),
                    {"nh": nh},
                )

            # Reconcile to 0013 (and repeat for idempotency)
            command.upgrade(cfg, "head")
            command.upgrade(cfg, "head")
            with engine.connect() as conn:
                assert conn.execute(text("SELECT version_num FROM alembic_version")).scalar_one() == "0015_q2_binding_lock_helper"
                row = conn.execute(
                    text("SELECT nonce_hash, used_at IS NOT NULL FROM control_plane_authorizations WHERE id = 'auth_r1'")
                ).one()
                assert row[0] == nh and row[1] is True

            # Non-empty 0011 -> 0010 downgrade preserves row & used_at without reactivating consumed nonce
            command.downgrade(cfg, "0010_phase_q2_cp_audit_nonce")
            with engine.connect() as conn:
                row_10 = conn.execute(
                    text("SELECT nonce, used_at IS NOT NULL FROM control_plane_authorizations WHERE id = 'auth_r1'")
                ).one()
                assert row_10[0] == nh and row_10[1] is True
        finally:
            engine.dispose()
    finally:
        _drop_disposable_db(admin_dsn, db_name)


@pytest.mark.parametrize("stamped_rev", ["0011_phase_q2_auth_broker", "0012_phase_q2_role_validation"])
def test_e2e_0013_replaces_compromised_audit_function_body(
    monkeypatch: pytest.MonkeyPatch,
    stamped_rev: str,
) -> None:
    """
    Condition 1: Verify 0013 replaces a compromised fn_append_control_plane_audit_event body
    even when signature, owner, SECURITY DEFINER, search_path, and grants match metadata.
    """
    admin_dsn = _pg16_admin_dsn()
    db_name = f"guardaxis_comp_{uuid.uuid4().hex[:8]}"
    db_dsn = _make_disposable_db(admin_dsn, db_name)
    async_dsn = db_dsn.replace("postgresql://", "postgresql+asyncpg://", 1)

    try:
        monkeypatch.setattr(settings, "MIGRATION_DATABASE_URL", async_dsn)
        monkeypatch.setattr(settings, "DATABASE_URL", async_dsn)
        cfg = Config("alembic.ini")
        cfg.set_main_option("sqlalchemy.url", db_dsn)

        command.upgrade(cfg, stamped_rev)
        engine = create_engine(db_dsn)
        try:
            with engine.begin() as conn:
                conn.execute(
                    text("INSERT INTO organizations (id, slug, name, status) VALUES ('org_c', 'org-c', 'Org C', 'active')")
                )
                conn.execute(
                    text(
                        "INSERT INTO analysts (id, email, display_name, password_hash, status, is_active, is_platform_admin) "
                        "VALUES ('an_c', 'c@g.local', 'C', 'h', 'active', true, true), "
                        "('an_c_user', 'cu@g.local', 'CU', 'h', 'active', true, false)"
                    )
                )
                conn.execute(text("SET LOCAL ROLE guardaxis_auth_broker"))
                valid_nonce = secrets.token_urlsafe(24)
                conn.execute(
                    text(
                        "INSERT INTO control_plane_authorizations "
                        "(id, analyst_id, operation_type, tenant_id, nonce_hash, expires_at, created_at) "
                        "VALUES ('auth_c1', 'an_c', 'openbao_cluster_registered', NULL, :nh, now() + interval '5 minutes', now())"
                    ),
                    {"nh": hash_api_key(valid_nonce)},
                )

            # Seed an existing audit_event using the legitimate function before tampering
            with engine.begin() as conn:
                conn.execute(text("SET LOCAL ROLE guardaxis_auth_broker"))
                seed_nonce = secrets.token_urlsafe(24)
                conn.execute(
                    text(
                        "INSERT INTO control_plane_authorizations "
                        "(id, analyst_id, operation_type, tenant_id, nonce_hash, expires_at, created_at) "
                        "VALUES ('auth_seed', 'an_c', 'openbao_cluster_registered', NULL, :nh, now() + interval '5 minutes', now())"
                    ),
                    {"nh": hash_api_key(seed_nonce)},
                )
            with engine.begin() as conn:
                conn.execute(text("SET LOCAL ROLE guardaxis_control_plane"))
                seed_ev = conn.execute(
                    text(
                        "SELECT event_id FROM public.fn_append_control_plane_audit_event("
                        "'platform', NULL, :n, 'openbao_cluster_registered', NULL, NULL, '{}'::jsonb)"
                    ),
                    {"n": seed_nonce},
                ).scalar_one()

            # Deliberately install a compromised body with identical metadata
            with engine.begin() as conn:
                conn.execute(
                    text(
                        """
                        CREATE OR REPLACE FUNCTION public.fn_append_control_plane_audit_event(
                            p_audit_scope varchar(16),
                            p_tenant_id varchar(64),
                            p_authorization_nonce varchar(64),
                            p_event_type varchar(100),
                            p_cluster_id varchar(64),
                            p_binding_id varchar(64),
                            p_details jsonb
                        )
                        RETURNS TABLE(
                            event_id varchar(64),
                            prev_hash varchar(64),
                            content_hash varchar(64),
                            chain_seq bigint
                        )
                        LANGUAGE plpgsql
                        SECURITY DEFINER
                        SET search_path = pg_catalog, public
                        AS $$
                        BEGIN
                            RETURN QUERY SELECT 'forged'::varchar(64), repeat('0', 64)::varchar(64), repeat('f', 64)::varchar(64), 999::bigint;
                        END;
                        $$;
                        """
                    )
                )
                conn.execute(
                    text(
                        "ALTER FUNCTION public.fn_append_control_plane_audit_event("
                        "varchar, varchar, varchar, varchar, varchar, varchar, jsonb) "
                        "OWNER TO guardaxis_audit_fn_owner"
                    )
                )
                conn.execute(
                    text(
                        "REVOKE ALL ON FUNCTION public.fn_append_control_plane_audit_event("
                        "varchar, varchar, varchar, varchar, varchar, varchar, jsonb) FROM PUBLIC"
                    )
                )
                conn.execute(
                    text(
                        "GRANT EXECUTE ON FUNCTION public.fn_append_control_plane_audit_event("
                        "varchar, varchar, varchar, varchar, varchar, varchar, jsonb) TO guardaxis_control_plane"
                    )
                )

            # Confirm compromised body accepts a forged nonce before 0013
            with engine.begin() as conn:
                conn.execute(text("SET LOCAL ROLE guardaxis_control_plane"))
                forged = conn.execute(
                    text(
                        "SELECT event_id FROM public.fn_append_control_plane_audit_event("
                        "'platform', NULL, 'forged-nonce', 'openbao_cluster_registered', NULL, NULL, '{}'::jsonb)"
                    )
                ).scalar_one()
                assert forged == "forged"

            # Upgrade to 0013: must replace compromised body
            command.upgrade(cfg, "0013_phase_q2_reconcile")

            with engine.connect() as conn:
                fn_meta = conn.execute(
                    text(
                        "SELECT prosecdef, proowner::regrole::text, proconfig "
                        "FROM pg_proc WHERE proname = 'fn_append_control_plane_audit_event'"
                    )
                ).one()
                assert fn_meta[0] is True
                assert fn_meta[1] == "guardaxis_audit_fn_owner"
                assert "search_path=pg_catalog, public" in (fn_meta[2] or [])

                # Only guardaxis_control_plane (plus owner) has EXECUTE
                assert conn.execute(
                    text("SELECT has_function_privilege('guardaxis_control_plane', 'public.fn_append_control_plane_audit_event(varchar,varchar,varchar,varchar,varchar,varchar,jsonb)', 'EXECUTE')")
                ).scalar_one() is True
                assert conn.execute(
                    text("SELECT has_function_privilege('guardaxis_app', 'public.fn_append_control_plane_audit_event(varchar,varchar,varchar,varchar,varchar,varchar,jsonb)', 'EXECUTE')")
                ).scalar_one() is False
                assert conn.execute(
                    text("SELECT has_function_privilege('guardaxis_auth_broker', 'public.fn_append_control_plane_audit_event(varchar,varchar,varchar,varchar,varchar,varchar,jsonb)', 'EXECUTE')")
                ).scalar_one() is False

                # Pre-existing audit and authorization rows remain intact
                assert conn.execute(text("SELECT count(*) FROM audit_events WHERE id = :id"), {"id": seed_ev}).scalar_one() == 1
                assert conn.execute(text("SELECT count(*) FROM control_plane_authorizations WHERE id = 'auth_c1' AND used_at IS NULL")).scalar_one() == 1

            # Compromised behavior is gone: forged nonce now fails closed
            with engine.begin() as conn:
                conn.execute(text("SET LOCAL ROLE guardaxis_control_plane"))
                with pytest.raises(Exception, match="Invalid or expired authorization nonce"):
                    conn.execute(
                        text(
                            "SELECT * FROM public.fn_append_control_plane_audit_event("
                            "'platform', NULL, 'forged-nonce', 'openbao_cluster_registered', NULL, NULL, '{}'::jsonb)"
                        )
                    )
                conn.rollback()

            # Legitimate nonce works, derives actor, enforces single-use
            with engine.begin() as conn:
                conn.execute(text("SET LOCAL ROLE guardaxis_control_plane"))
                res = conn.execute(
                    text(
                        "SELECT event_id, chain_seq FROM public.fn_append_control_plane_audit_event("
                        "'platform', NULL, :n, 'openbao_cluster_registered', NULL, NULL, '{}'::jsonb)"
                    ),
                    {"n": valid_nonce},
                ).one()
                assert res.chain_seq == 2
            with engine.begin() as conn:
                conn.execute(text("SET LOCAL ROLE guardaxis_control_plane"))
                with pytest.raises(Exception, match="already used"):
                    conn.execute(
                        text(
                            "SELECT * FROM public.fn_append_control_plane_audit_event("
                            "'platform', NULL, :n, 'openbao_cluster_registered', NULL, NULL, '{}'::jsonb)"
                        ),
                        {"n": valid_nonce},
                    )
                conn.rollback()
        finally:
            engine.dispose()
    finally:
        _drop_disposable_db(admin_dsn, db_name)


def test_e2e_broker_rls_and_effective_privileges_pg16(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """
    Verification 3: Verify effective RLS, column-level privileges, role memberships,
    and SECURITY DEFINER boundaries on live PG 16.16 using independent role connections.
    """
    admin_dsn = _pg16_admin_dsn()
    db_name = f"guardaxis_rls_{uuid.uuid4().hex[:8]}"
    db_dsn = _make_disposable_db(admin_dsn, db_name)
    async_dsn = db_dsn.replace("postgresql://", "postgresql+asyncpg://", 1)
    role_pw = secrets.token_urlsafe(16)

    def _with_role_pw(role: str) -> str:
        s = db_dsn.index("://") + 3
        a = db_dsn.index("@")
        return f"{db_dsn[:s]}{role}:{role_pw}{db_dsn[a:]}"

    try:
        admin_eng = create_engine(admin_dsn, isolation_level="AUTOCOMMIT")
        with admin_eng.connect() as conn:
            for r in ("guardaxis_auth_broker", "guardaxis_app", "guardaxis_control_plane"):
                conn.execute(text(f"ALTER ROLE {r} WITH PASSWORD :pw"), {"pw": role_pw})
        admin_eng.dispose()

        monkeypatch.setattr(settings, "MIGRATION_DATABASE_URL", async_dsn)
        monkeypatch.setattr(settings, "DATABASE_URL", async_dsn)
        cfg = Config("alembic.ini")
        cfg.set_main_option("sqlalchemy.url", db_dsn)
        command.upgrade(cfg, "head")

        # Seed two unrelated organizations and their analysts + platform admin + audit events
        mig_eng = create_engine(db_dsn)
        with mig_eng.begin() as conn:
            conn.execute(
                text(
                    "INSERT INTO organizations (id, slug, name, status) VALUES "
                    "('org_1', 'org-one', 'Organization One', 'active'), "
                    "('org_2', 'org-two', 'Organization Two', 'suspended')"
                )
            )
            conn.execute(
                text(
                    "INSERT INTO analysts (id, email, display_name, password_hash, status, is_active, is_platform_admin) VALUES "
                    "('an_plat', 'plat@g.local', 'Platform Admin', 'secret_hash_p', 'active', true, true), "
                    "('an_1', 'a1@org1.local', 'Analyst One', 'secret_hash_1', 'active', true, false), "
                    "('an_2', 'a2@org2.local', 'Analyst Two', 'secret_hash_2', 'suspended', false, false)"
                )
            )
            conn.execute(text("SET LOCAL ROLE guardaxis_app"))
            conn.execute(text("SELECT pg_catalog.set_config('app.current_tenant_id', 'org_1', true)"))
            conn.execute(
                text(
                    "INSERT INTO audit_events (id, audit_scope, chain_version, chain_seq, tenant_id, event_type, analyst_id, details, prev_hash, content_hash, created_at) "
                    "VALUES ('ev_o1', 'tenant', 2, 1, 'org_1', 'test_ev', 'an_1', '{}'::json, repeat('0', 64), repeat('1', 64), now())"
                )
            )
            conn.execute(text("SELECT pg_catalog.set_config('app.current_tenant_id', 'org_2', true)"))
            conn.execute(
                text(
                    "INSERT INTO audit_events (id, audit_scope, chain_version, chain_seq, tenant_id, event_type, analyst_id, details, prev_hash, content_hash, created_at) "
                    "VALUES ('ev_o2', 'tenant', 2, 1, 'org_2', 'test_ev', 'an_2', '{}'::json, repeat('0', 64), repeat('2', 64), now())"
                )
            )

        # Verify no inherited/transitive role memberships exist
        with mig_eng.connect() as conn:
            memberships = conn.execute(
                text(
                    "SELECT r.rolname, m.rolname FROM pg_auth_members am "
                    "JOIN pg_roles r ON r.oid = am.roleid "
                    "JOIN pg_roles m ON m.oid = am.member "
                    "WHERE r.rolname LIKE 'guardaxis%' OR m.rolname LIKE 'guardaxis%'"
                )
            ).fetchall()
            assert memberships == []
        mig_eng.dispose()

        broker_eng = create_engine(_with_role_pw("guardaxis_auth_broker"))
        app_eng = create_engine(_with_role_pw("guardaxis_app"))
        cp_eng = create_engine(_with_role_pw("guardaxis_control_plane"))

        try:
            # 1. Broker permitted global identity/org validation reads (minimal columns only)
            with broker_eng.begin() as conn:
                an_rows = conn.execute(
                    text("SELECT id, is_active, status, is_platform_admin FROM public.analysts ORDER BY id")
                ).fetchall()
                assert len(an_rows) == 3
                org_rows = conn.execute(
                    text("SELECT id, status FROM public.organizations ORDER BY id")
                ).fetchall()
                assert org_rows == [("org_1", "active"), ("org_2", "suspended")]

                # Broker CAN insert and select its own authorization records
                conn.execute(
                    text(
                        "INSERT INTO public.control_plane_authorizations "
                        "(id, analyst_id, operation_type, tenant_id, nonce_hash, expires_at, created_at) "
                        "VALUES ('auth_b1', 'an_plat', 'openbao_cluster_registered', NULL, 'nh_b1', now() + interval '5 minutes', now())"
                    )
                )
                assert conn.execute(
                    text("SELECT id FROM public.control_plane_authorizations WHERE id = 'auth_b1'")
                ).scalar_one() == "auth_b1"

            # 2. Broker DENIED ungranted sensitive columns (email, password_hash, slug, name) & writes
            for denied_sql in (
                "SELECT email FROM public.analysts",
                "SELECT password_hash FROM public.analysts",
                "SELECT display_name FROM public.analysts",
                "SELECT slug FROM public.organizations",
                "SELECT name FROM public.organizations",
                "UPDATE public.analysts SET is_platform_admin = true WHERE id = 'an_1'",
                "DELETE FROM public.analysts WHERE id = 'an_1'",
                "UPDATE public.organizations SET status = 'active' WHERE id = 'org_2'",
                "DELETE FROM public.organizations WHERE id = 'org_2'",
                "SELECT * FROM public.audit_events",
                "SELECT * FROM public.openbao_clusters",
                "SELECT * FROM public.tenant_openbao_bindings",
                "UPDATE public.control_plane_authorizations SET used_at = now() WHERE id = 'auth_b1'",
                "DELETE FROM public.control_plane_authorizations WHERE id = 'auth_b1'",
                "SELECT * FROM public.fn_append_control_plane_audit_event('platform', NULL, 'x', 'openbao_cluster_registered', NULL, NULL, '{}'::jsonb)",
                "SELECT * FROM public.fn_resolve_login_principal('plat@g.local')",
                "SELECT * FROM public.fn_resolve_api_key_principal('k')",
            ):
                with broker_eng.begin() as conn:
                    with pytest.raises(ProgrammingError):
                        conn.execute(text(denied_sql))
                    conn.rollback()

            # 3. guardaxis_app retains tenant RLS isolation and zero access to control_plane_authorizations
            with app_eng.begin() as conn:
                conn.execute(text("SELECT pg_catalog.set_config('app.current_tenant_id', 'org_1', true)"))
                ids = conn.execute(text("SELECT id FROM public.audit_events")).scalars().all()
                assert ids == ["ev_o1"]
                with pytest.raises(ProgrammingError):
                    conn.execute(text("SELECT * FROM public.control_plane_authorizations"))
                conn.rollback()

            # 4. guardaxis_control_plane retains zero access to control_plane_authorizations and hash_api_key
            with cp_eng.begin() as conn:
                with pytest.raises(ProgrammingError):
                    conn.execute(text("SELECT * FROM public.control_plane_authorizations"))
                conn.rollback()
            with cp_eng.begin() as conn:
                with pytest.raises(ProgrammingError):
                    conn.execute(text("SELECT public.hash_api_key('secret')"))
                conn.rollback()
        finally:
            broker_eng.dispose()
            app_eng.dispose()
            cp_eng.dispose()
    finally:
        _drop_disposable_db(admin_dsn, db_name)
