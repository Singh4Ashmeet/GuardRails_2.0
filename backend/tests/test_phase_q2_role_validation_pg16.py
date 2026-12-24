"""Adversarial PostgreSQL 16 tests for migration 0012_phase_q2_role_validation."""
from __future__ import annotations

import importlib.util
import os
from pathlib import Path

import pytest
from sqlalchemy import create_engine, text

from backend.tests.pg_fixture import restore_authoritative_role_passwords

_MIGRATION_PATH = (
    Path(__file__).resolve().parents[1]
    / "migrations"
    / "versions"
    / "0012_phase_q2_role_validation.py"
)
_SPEC = importlib.util.spec_from_file_location("mig_0012_role_validation", _MIGRATION_PATH)
assert _SPEC is not None and _SPEC.loader is not None
_MOD = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(_MOD)

PROTECTED_ROLES = _MOD.PROTECTED_ROLES
validate_all_protected_roles = _MOD.validate_all_protected_roles


def _pg16_dsn() -> str:
    dsn = os.environ.get("GUARDAXIS_TEST_PG16_DSN", "").strip()
    if not dsn:
        pytest.skip("GUARDAXIS_TEST_PG16_DSN is not set.")
    return dsn.replace("postgresql+asyncpg://", "postgresql://", 1)


def _ensure_clean_protected_roles(conn) -> None:
    for role_name, must_login in PROTECTED_ROLES:
        login_kw = "LOGIN" if must_login else "NOLOGIN"
        exists = conn.execute(
            text("SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = :r"),
            {"r": role_name},
        ).scalar_one_or_none()
        if exists is None:
            conn.execute(
                text(
                    f"CREATE ROLE {role_name} WITH {login_kw} "
                    "NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS NOREPLICATION"
                )
            )
        else:
            conn.execute(
                text(
                    f"ALTER ROLE {role_name} WITH {login_kw} "
                    "NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS NOREPLICATION"
                )
            )


@pytest.fixture
def pg16_conn():
    engine = create_engine(_pg16_dsn())
    with engine.begin() as conn:
        _ensure_clean_protected_roles(conn)
        restore_authoritative_role_passwords(conn)
    try:
        with engine.connect() as conn:
            conn = conn.execution_options(isolation_level="AUTOCOMMIT")
            yield conn
    finally:
        with engine.begin() as conn:
            _ensure_clean_protected_roles(conn)
            restore_authoritative_role_passwords(conn)
            for test_role in (
                "q2_test_unauth_role",
                "q2_test_priv_target",
                "q2_test_mid_role",
                "q2_test_attacker",
            ):
                conn.execute(text(f"DROP ROLE IF EXISTS {test_role}"))
        engine.dispose()


def test_clean_roles_pass_and_idempotent(pg16_conn) -> None:
    validate_all_protected_roles(pg16_conn)
    validate_all_protected_roles(pg16_conn)


@pytest.mark.parametrize(
    ("role_name", "must_login"),
    PROTECTED_ROLES,
)
@pytest.mark.parametrize(
    ("bad_alter", "expected_token"),
    [
        ("SUPERUSER", "SUPERUSER"),
        ("CREATEDB", "CREATEDB"),
        ("CREATEROLE", "CREATEROLE"),
        ("BYPASSRLS", "BYPASSRLS"),
        ("REPLICATION", "REPLICATION"),
    ],
)
def test_forbidden_attributes_rejected(pg16_conn, role_name: str, must_login: bool, bad_alter: str, expected_token: str) -> None:
    login_kw = "LOGIN" if must_login else "NOLOGIN"
    try:
        pg16_conn.execute(text(f"ALTER ROLE {role_name} WITH {bad_alter}"))
        with pytest.raises(RuntimeError, match=expected_token):
            validate_all_protected_roles(pg16_conn)
    finally:
        pg16_conn.execute(
            text(
                f"ALTER ROLE {role_name} WITH {login_kw} "
                "NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS NOREPLICATION"
            )
        )


@pytest.mark.parametrize(("role_name", "must_login"), PROTECTED_ROLES)
def test_wrong_login_state_rejected(pg16_conn, role_name: str, must_login: bool) -> None:
    wrong_kw = "NOLOGIN" if must_login else "LOGIN"
    right_kw = "LOGIN" if must_login else "NOLOGIN"
    expected_msg = "must have LOGIN" if must_login else "must be NOLOGIN"
    try:
        pg16_conn.execute(text(f"ALTER ROLE {role_name} WITH {wrong_kw}"))
        with pytest.raises(RuntimeError, match=expected_msg):
            validate_all_protected_roles(pg16_conn)
    finally:
        pg16_conn.execute(text(f"ALTER ROLE {role_name} WITH {right_kw}"))


def test_missing_role_rejected(pg16_conn) -> None:
    try:
        pg16_conn.execute(text("REASSIGN OWNED BY guardaxis_auth_broker TO postgres"))
        pg16_conn.execute(text("DROP OWNED BY guardaxis_auth_broker"))
        pg16_conn.execute(text("DROP ROLE guardaxis_auth_broker"))
        with pytest.raises(RuntimeError, match="guardaxis_auth_broker.*does not exist"):
            validate_all_protected_roles(pg16_conn)
    finally:
        _ensure_clean_protected_roles(pg16_conn)


def test_direct_membership_both_directions_rejected(pg16_conn) -> None:
    pg16_conn.execute(text("CREATE ROLE q2_test_unauth_role WITH NOLOGIN"))
    try:
        # Direction A: unauthorized role granted TO protected role
        pg16_conn.execute(text("GRANT q2_test_unauth_role TO guardaxis_app"))
        with pytest.raises(RuntimeError, match="unauthorized granted role membership"):
            validate_all_protected_roles(pg16_conn)
        pg16_conn.execute(text("REVOKE q2_test_unauth_role FROM guardaxis_app"))

        # Direction B: unauthorized role made a member OF protected role
        pg16_conn.execute(text("GRANT guardaxis_control_plane TO q2_test_unauth_role"))
        with pytest.raises(RuntimeError, match="unauthorized member role"):
            validate_all_protected_roles(pg16_conn)
    finally:
        pg16_conn.execute(text("REVOKE q2_test_unauth_role FROM guardaxis_app"))
        pg16_conn.execute(text("REVOKE guardaxis_control_plane FROM q2_test_unauth_role"))
        pg16_conn.execute(text("DROP ROLE IF EXISTS q2_test_unauth_role"))


@pytest.mark.parametrize(
    "builtin_role",
    [
        "pg_read_all_data",
        "pg_write_all_data",
        "pg_monitor",
        "pg_signal_backend",
        "pg_execute_server_program",
        "pg_read_server_files",
        "pg_write_server_files",
    ],
)
def test_dangerous_builtin_roles_rejected(pg16_conn, builtin_role: str) -> None:
    try:
        pg16_conn.execute(text(f"GRANT {builtin_role} TO guardaxis_app"))
        with pytest.raises(RuntimeError, match=builtin_role):
            validate_all_protected_roles(pg16_conn)
    finally:
        pg16_conn.execute(text(f"REVOKE {builtin_role} FROM guardaxis_app"))


def test_migrator_set_only_fn_owner_memberships_and_supabase_createrole_compat(pg16_conn) -> None:
    pg16_conn.execute(
        text("REVOKE guardaxis_auth_fn_owner, guardaxis_audit_fn_owner FROM guardaxis_migrator")
    )
    pg16_conn.execute(
        text(
            "GRANT guardaxis_auth_fn_owner, guardaxis_audit_fn_owner "
            "TO guardaxis_migrator WITH INHERIT FALSE, SET TRUE, ADMIN FALSE"
        )
    )
    try:
        validate_all_protected_roles(pg16_conn)

        # Unsafe INHERIT TRUE on migrator -> fn_owner must be rejected
        pg16_conn.execute(
            text(
                "GRANT guardaxis_auth_fn_owner TO guardaxis_migrator "
                "WITH INHERIT TRUE, SET TRUE, ADMIN FALSE"
            )
        )
        with pytest.raises(RuntimeError, match="unauthorized"):
            validate_all_protected_roles(pg16_conn)
        pg16_conn.execute(
            text(
                "GRANT guardaxis_auth_fn_owner TO guardaxis_migrator "
                "WITH INHERIT FALSE, SET TRUE, ADMIN FALSE"
            )
        )

        # Unsafe ADMIN TRUE on migrator -> fn_owner must be rejected
        pg16_conn.execute(
            text(
                "GRANT guardaxis_auth_fn_owner TO guardaxis_migrator "
                "WITH INHERIT FALSE, SET TRUE, ADMIN TRUE"
            )
        )
        with pytest.raises(RuntimeError, match="unauthorized"):
            validate_all_protected_roles(pg16_conn)
        pg16_conn.execute(
            text("REVOKE guardaxis_auth_fn_owner FROM guardaxis_migrator")
        )
        pg16_conn.execute(
            text(
                "GRANT guardaxis_auth_fn_owner TO guardaxis_migrator "
                "WITH INHERIT FALSE, SET TRUE, ADMIN FALSE"
            )
        )

        # guardaxis_app must never become a member of guardaxis_migrator or fn_owner
        pg16_conn.execute(text("GRANT guardaxis_migrator TO guardaxis_app"))
        with pytest.raises(RuntimeError, match="unauthorized"):
            validate_all_protected_roles(pg16_conn)
        pg16_conn.execute(text("REVOKE guardaxis_migrator FROM guardaxis_app"))

        pg16_conn.execute(text("GRANT guardaxis_auth_fn_owner TO guardaxis_app"))
        with pytest.raises(RuntimeError, match="unauthorized"):
            validate_all_protected_roles(pg16_conn)
        pg16_conn.execute(text("REVOKE guardaxis_auth_fn_owner FROM guardaxis_app"))

        # Unrelated NOSUPERUSER CREATEROLE role (not the database bootstrap owner)
        # MUST be rejected even with ADMIN-only membership on protected roles.
        pg16_conn.execute(
            text("CREATE ROLE q2_test_attacker WITH LOGIN NOSUPERUSER CREATEROLE NOBYPASSRLS")
        )
        for target_role in ("guardaxis_migrator", "guardaxis_app", "guardaxis_auth_fn_owner"):
            pg16_conn.execute(
                text(
                    f"GRANT {target_role} TO q2_test_attacker "
                    "WITH INHERIT FALSE, SET FALSE, ADMIN TRUE"
                )
            )
            with pytest.raises(RuntimeError, match="unauthorized member role"):
                validate_all_protected_roles(pg16_conn)
            pg16_conn.execute(text(f"REVOKE {target_role} FROM q2_test_attacker"))
    finally:
        pg16_conn.execute(text("REVOKE guardaxis_migrator FROM guardaxis_app"))
        pg16_conn.execute(text("REVOKE guardaxis_auth_fn_owner FROM guardaxis_app"))
        for target_role in ("guardaxis_migrator", "guardaxis_app", "guardaxis_auth_fn_owner"):
            pg16_conn.execute(text(f"REVOKE {target_role} FROM q2_test_attacker"))
        pg16_conn.execute(text("DROP ROLE IF EXISTS q2_test_attacker"))
        pg16_conn.execute(
            text("REVOKE guardaxis_auth_fn_owner, guardaxis_audit_fn_owner FROM guardaxis_migrator")
        )
        pg16_conn.execute(
            text(
                "GRANT guardaxis_auth_fn_owner, guardaxis_audit_fn_owner "
                "TO guardaxis_migrator WITH INHERIT FALSE, SET TRUE, ADMIN FALSE"
            )
        )


def test_legitimate_supabase_db_owner_admin_only_accepted_and_set_rejected(pg16_conn) -> None:
    db_name = "q2_test_supa_bootstrap_db"
    pg16_conn.execute(
        text("CREATE ROLE q2_test_supa_owner WITH LOGIN NOSUPERUSER CREATEROLE CREATEDB NOBYPASSRLS")
    )
    pg16_conn.execute(text(f"DROP DATABASE IF EXISTS {db_name}"))
    pg16_conn.execute(text(f"CREATE DATABASE {db_name} OWNER q2_test_supa_owner"))
    supa_dsn = _pg16_dsn().rsplit("/", 1)[0] + f"/{db_name}"
    supa_engine = create_engine(supa_dsn)
    try:
        with supa_engine.connect() as sconn:
            sconn = sconn.execution_options(isolation_level="AUTOCOMMIT")
            sconn.execute(
                text(
                    "GRANT guardaxis_migrator, guardaxis_app, guardaxis_auth_fn_owner, "
                    "guardaxis_audit_fn_owner, guardaxis_control_plane, guardaxis_auth_broker "
                    "TO q2_test_supa_owner WITH INHERIT FALSE, SET FALSE, ADMIN TRUE"
                )
            )
            sconn.execute(
                text("REVOKE guardaxis_auth_fn_owner, guardaxis_audit_fn_owner FROM guardaxis_migrator")
            )
            sconn.execute(
                text(
                    "GRANT guardaxis_auth_fn_owner, guardaxis_audit_fn_owner "
                    "TO guardaxis_migrator WITH INHERIT FALSE, SET TRUE, ADMIN FALSE"
                )
            )
            # Legitimate database bootstrap owner with ADMIN-only passes
            validate_all_protected_roles(sconn)

            # Escalating that bootstrap owner to SET TRUE or INHERIT TRUE fails closed
            sconn.execute(
                text(
                    "GRANT guardaxis_migrator TO q2_test_supa_owner "
                    "WITH INHERIT FALSE, SET TRUE, ADMIN TRUE"
                )
            )
            with pytest.raises(RuntimeError, match="unauthorized member role"):
                validate_all_protected_roles(sconn)
            sconn.execute(
                text(
                    "GRANT guardaxis_migrator TO q2_test_supa_owner "
                    "WITH INHERIT TRUE, SET FALSE, ADMIN TRUE"
                )
            )
            with pytest.raises(RuntimeError, match="unauthorized member role"):
                validate_all_protected_roles(sconn)
    finally:
        supa_engine.dispose()
        pg16_conn.execute(
            text(
                "SELECT pg_terminate_backend(pid) FROM pg_stat_activity "
                "WHERE datname = :d AND pid <> pg_backend_pid()"
            ),
            {"d": db_name},
        )
        pg16_conn.execute(text(f"DROP DATABASE IF EXISTS {db_name}"))
        for role_name, _ in PROTECTED_ROLES:
            pg16_conn.execute(text(f"REVOKE {role_name} FROM q2_test_supa_owner"))
        pg16_conn.execute(text("DROP ROLE IF EXISTS q2_test_supa_owner"))
        pg16_conn.execute(
            text("REVOKE guardaxis_auth_fn_owner, guardaxis_audit_fn_owner FROM guardaxis_migrator")
        )
        pg16_conn.execute(
            text(
                "GRANT guardaxis_auth_fn_owner, guardaxis_audit_fn_owner "
                "TO guardaxis_migrator WITH INHERIT FALSE, SET TRUE, ADMIN FALSE"
            )
        )


def test_transitive_membership_both_directions_rejected(pg16_conn) -> None:
    pg16_conn.execute(text("CREATE ROLE q2_test_priv_target WITH NOLOGIN BYPASSRLS"))
    pg16_conn.execute(text("CREATE ROLE q2_test_mid_role WITH NOLOGIN"))
    pg16_conn.execute(text("CREATE ROLE q2_test_attacker WITH NOLOGIN"))
    try:
        # Transitive Direction A: guardaxis_app -> mid -> priv_target (BYPASSRLS)
        pg16_conn.execute(text("GRANT q2_test_priv_target TO q2_test_mid_role"))
        pg16_conn.execute(text("GRANT q2_test_mid_role TO guardaxis_app"))
        with pytest.raises(RuntimeError, match="q2_test_priv_target.*BYPASSRLS"):
            validate_all_protected_roles(pg16_conn)
        pg16_conn.execute(text("REVOKE q2_test_mid_role FROM guardaxis_app"))

        # Transitive Direction B: attacker -> mid -> guardaxis_auth_fn_owner
        pg16_conn.execute(text("GRANT guardaxis_auth_fn_owner TO q2_test_mid_role"))
        pg16_conn.execute(text("GRANT q2_test_mid_role TO q2_test_attacker"))
        with pytest.raises(RuntimeError, match="q2_test_attacker -> q2_test_mid_role -> guardaxis_auth_fn_owner"):
            validate_all_protected_roles(pg16_conn)
    finally:
        pg16_conn.execute(text("REVOKE q2_test_mid_role FROM guardaxis_app"))
        pg16_conn.execute(text("REVOKE guardaxis_auth_fn_owner FROM q2_test_mid_role"))
        pg16_conn.execute(text("REVOKE q2_test_mid_role FROM q2_test_attacker"))
        pg16_conn.execute(text("REVOKE q2_test_priv_target FROM q2_test_mid_role"))
        pg16_conn.execute(text("DROP ROLE IF EXISTS q2_test_attacker"))
        pg16_conn.execute(text("DROP ROLE IF EXISTS q2_test_mid_role"))
        pg16_conn.execute(text("DROP ROLE IF EXISTS q2_test_priv_target"))
