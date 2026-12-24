"""Disposable PostgreSQL 16 security tests for scripts/bootstrap_pg_roles.sql."""
from __future__ import annotations

import os
from pathlib import Path

import pytest
from sqlalchemy import create_engine, text
from sqlalchemy.engine import make_url

from backend.tests.pg_fixture import restore_authoritative_role_passwords

_BOOTSTRAP_SQL = (
    Path(__file__).resolve().parents[2] / "scripts" / "bootstrap_pg_roles.sql"
).read_text(encoding="utf-8")

_PROTECTED_ROLES = (
    ("guardaxis_migrator", True),
    ("guardaxis_app", True),
    ("guardaxis_control_plane", True),
    ("guardaxis_auth_broker", True),
    ("guardaxis_auth_fn_owner", False),
    ("guardaxis_audit_fn_owner", False),
)

_PROTECTED_ROLE_NAMES = tuple(name for name, _ in _PROTECTED_ROLES)


def _pg16_dsn() -> str:
    dsn = os.environ.get("GUARDAXIS_TEST_PG16_DSN", "").strip()
    if not dsn:
        pytest.skip("GUARDAXIS_TEST_PG16_DSN is not set.")
    return dsn.replace("postgresql+asyncpg://", "postgresql://", 1)


def _has_public_create(conn, role_name: str) -> bool:
    return bool(
        conn.execute(
            text("SELECT pg_catalog.has_schema_privilege(:r, 'public', 'CREATE')"),
            {"r": role_name},
        ).scalar_one()
    )


def _membership_rows(conn) -> list[tuple]:
    return [
        tuple(row)
        for row in conn.execute(
            text(
                """
                SELECT r.rolname, m.rolname, am.inherit_option, am.set_option, am.admin_option
                FROM pg_catalog.pg_auth_members am
                JOIN pg_catalog.pg_roles r ON r.oid = am.roleid
                JOIN pg_catalog.pg_roles m ON m.oid = am.member
                WHERE r.rolname = ANY(:roles) OR m.rolname = ANY(:roles)
                ORDER BY r.rolname, m.rolname, am.inherit_option, am.set_option, am.admin_option
                """
            ),
            {"roles": list(_PROTECTED_ROLE_NAMES)},
        ).fetchall()
    ]


def _reset_protected_roles_clean(conn) -> None:
    for role_name, must_login in _PROTECTED_ROLES:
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
    while True:
        row = conn.execute(
            text(
                """
                SELECT r.rolname AS role_name, m.rolname AS member_name, g.rolname AS grantor_name
                FROM pg_catalog.pg_auth_members am
                JOIN pg_catalog.pg_roles r ON r.oid = am.roleid
                JOIN pg_catalog.pg_roles m ON m.oid = am.member
                JOIN pg_catalog.pg_roles g ON g.oid = am.grantor
                WHERE r.rolname = ANY(:roles) OR m.rolname = ANY(:roles)
                ORDER BY (m.rolname = 'guardaxis_migrator') DESC, r.rolname, m.rolname
                LIMIT 1
                """
            ),
            {"roles": list(_PROTECTED_ROLE_NAMES)},
        ).first()
        if row is None:
            break
        conn.execute(text(f"SET ROLE {row.grantor_name}"))
        try:
            conn.execute(text(f"REVOKE {row.role_name} FROM {row.member_name} CASCADE"))
        finally:
            conn.execute(text("RESET ROLE"))


@pytest.fixture
def supa_bootstrap_env():
    admin_dsn = _pg16_dsn()
    db_name = "q2_test_bootstrap_sql_db"
    admin_engine = create_engine(admin_dsn, isolation_level="AUTOCOMMIT")
    with admin_engine.connect() as conn:
        conn.execute(
            text(
                "SELECT pg_terminate_backend(pid) FROM pg_stat_activity "
                "WHERE datname = :d AND pid <> pg_backend_pid()"
            ),
            {"d": db_name},
        )
        conn.execute(text(f"DROP DATABASE IF EXISTS {db_name}"))
        for temp_role in ("q2_bs_attacker_createrole", "q2_bs_other_grantor", "q2_bs_supa_owner"):
            exists = conn.execute(
                text("SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = :r"),
                {"r": temp_role},
            ).scalar_one_or_none()
            if exists is not None:
                conn.execute(text(f"DROP OWNED BY {temp_role}"))
                conn.execute(text(f"DROP ROLE {temp_role}"))
        _reset_protected_roles_clean(conn)
        conn.execute(
            text(
                "CREATE ROLE q2_bs_supa_owner WITH LOGIN "
                "NOSUPERUSER CREATEROLE CREATEDB NOBYPASSRLS PASSWORD 'bs_owner_pw'"
            )
        )
        conn.execute(text(f"CREATE DATABASE {db_name} OWNER q2_bs_supa_owner"))
        # Simulate Supabase's NOSUPERUSER CREATEROLE database owner holding
        # automatic ADMIN-only creator memberships on the GuardAxis roles.
        conn.execute(
            text(
                "GRANT guardaxis_migrator, guardaxis_app, guardaxis_control_plane, "
                "guardaxis_auth_broker, guardaxis_auth_fn_owner, guardaxis_audit_fn_owner "
                "TO q2_bs_supa_owner WITH INHERIT FALSE, SET FALSE, ADMIN TRUE"
            )
        )

    db_admin_dsn = make_url(admin_dsn).set(database=db_name).render_as_string(hide_password=False)
    owner_dsn = (
        make_url(db_admin_dsn)
        .set(username="q2_bs_supa_owner", password="bs_owner_pw")
        .render_as_string(hide_password=False)
    )
    db_admin_engine = create_engine(db_admin_dsn, isolation_level="AUTOCOMMIT")
    owner_engine = create_engine(owner_dsn, isolation_level="AUTOCOMMIT")
    with db_admin_engine.connect() as conn:
        conn.execute(text("GRANT USAGE, CREATE ON SCHEMA public TO q2_bs_supa_owner"))
    try:
        yield db_admin_engine, owner_engine
    finally:
        owner_engine.dispose()
        db_admin_engine.dispose()
        with admin_engine.connect() as conn:
            conn.execute(
                text(
                    "SELECT pg_terminate_backend(pid) FROM pg_stat_activity "
                    "WHERE datname = :d AND pid <> pg_backend_pid()"
                ),
                {"d": db_name},
            )
            conn.execute(text(f"DROP DATABASE IF EXISTS {db_name}"))
            _reset_protected_roles_clean(conn)
            for temp_role in ("q2_bs_attacker_createrole", "q2_bs_other_grantor", "q2_bs_supa_owner"):
                exists = conn.execute(
                    text("SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = :r"),
                    {"r": temp_role},
                ).scalar_one_or_none()
                if exists is not None:
                    conn.execute(text(f"DROP OWNED BY {temp_role}"))
                    conn.execute(text(f"DROP ROLE {temp_role}"))
            conn.execute(
                text(
                    "GRANT guardaxis_auth_fn_owner, guardaxis_audit_fn_owner "
                    "TO guardaxis_migrator WITH INHERIT FALSE, SET TRUE, ADMIN FALSE"
                )
            )
            restore_authoritative_role_passwords(conn)
        admin_engine.dispose()


def _exec_bootstrap(engine) -> None:
    raw = engine.raw_connection()
    try:
        with raw.cursor() as cur:
            cur.execute(_BOOTSTRAP_SQL)
        raw.commit()
    except Exception:
        raw.rollback()
        raise
    finally:
        raw.close()


def test_clean_and_repeated_bootstrap_preserves_exact_state(supa_bootstrap_env) -> None:
    _, owner_engine = supa_bootstrap_env
    _exec_bootstrap(owner_engine)
    with owner_engine.connect() as conn:
        first_rows = _membership_rows(conn)
        assert ("guardaxis_auth_fn_owner", "guardaxis_migrator", False, True, False) in first_rows
        assert ("guardaxis_audit_fn_owner", "guardaxis_migrator", False, True, False) in first_rows
        for role in _PROTECTED_ROLE_NAMES:
            assert (role, "q2_bs_supa_owner", False, False, True) in first_rows
        assert len(first_rows) == 8
        assert _has_public_create(conn, "guardaxis_migrator") is True
        assert _has_public_create(conn, "guardaxis_auth_fn_owner") is True
        assert _has_public_create(conn, "guardaxis_audit_fn_owner") is True
        assert _has_public_create(conn, "guardaxis_app") is False
        assert _has_public_create(conn, "guardaxis_control_plane") is False
        assert _has_public_create(conn, "guardaxis_auth_broker") is False

    # Repeated execution must be idempotent and preserve identical memberships.
    _exec_bootstrap(owner_engine)
    with owner_engine.connect() as conn:
        assert _membership_rows(conn) == first_rows
        role_rows = conn.execute(
            text(
                """
                SELECT rolname, rolcanlogin, rolsuper, rolcreatedb, rolcreaterole, rolbypassrls, rolreplication
                FROM pg_catalog.pg_roles
                WHERE rolname = ANY(:roles)
                ORDER BY rolname
                """
            ),
            {"roles": list(_PROTECTED_ROLE_NAMES)},
        ).fetchall()
        assert len(role_rows) == 6
        expected_login = dict(_PROTECTED_ROLES)
        for rname, can_login, rsuper, rcreatedb, rcreaterole, rbypassrls, rrepl in role_rows:
            assert can_login is expected_login[rname]
            assert rsuper is False
            assert rcreatedb is False
            assert rcreaterole is False
            assert rbypassrls is False
            assert rrepl is False


def test_unauthorized_createrole_executor_rejected(supa_bootstrap_env) -> None:
    db_admin_engine, _ = supa_bootstrap_env
    with db_admin_engine.connect() as conn:
        conn.execute(
            text(
                "CREATE ROLE q2_bs_attacker_createrole WITH LOGIN "
                "NOSUPERUSER CREATEROLE NOBYPASSRLS PASSWORD 'att_pw'"
            )
        )
    att_dsn = (
        make_url(str(db_admin_engine.url))
        .set(username="q2_bs_attacker_createrole", password="att_pw")
        .render_as_string(hide_password=False)
    )
    att_engine = create_engine(att_dsn, isolation_level="AUTOCOMMIT")
    try:
        with pytest.raises(Exception, match="Unauthorized bootstrap executor"):
            _exec_bootstrap(att_engine)
    finally:
        att_engine.dispose()
    with db_admin_engine.connect() as conn:
        assert _has_public_create(conn, "guardaxis_migrator") is False


def test_set_false_migrator_membership_rejected_without_schema_create(supa_bootstrap_env) -> None:
    db_admin_engine, owner_engine = supa_bootstrap_env
    _exec_bootstrap(owner_engine)
    with db_admin_engine.connect() as conn:
        conn.execute(
            text("REVOKE CREATE ON SCHEMA public FROM guardaxis_migrator, guardaxis_auth_fn_owner, guardaxis_audit_fn_owner")
        )
        conn.execute(
            text("GRANT guardaxis_auth_fn_owner TO guardaxis_migrator WITH INHERIT FALSE, SET FALSE, ADMIN FALSE")
        )
    with pytest.raises(Exception, match="Unauthorized existing role membership"):
        _exec_bootstrap(owner_engine)
    with db_admin_engine.connect() as conn:
        assert _has_public_create(conn, "guardaxis_migrator") is False


def test_unexpected_protected_role_membership_rejected_without_schema_create(supa_bootstrap_env) -> None:
    db_admin_engine, owner_engine = supa_bootstrap_env
    _exec_bootstrap(owner_engine)
    with db_admin_engine.connect() as conn:
        conn.execute(
            text("REVOKE CREATE ON SCHEMA public FROM guardaxis_migrator, guardaxis_auth_fn_owner, guardaxis_audit_fn_owner")
        )
        conn.execute(text("GRANT guardaxis_app TO guardaxis_control_plane"))
    with pytest.raises(Exception, match="Unauthorized existing role membership"):
        _exec_bootstrap(owner_engine)
    with db_admin_engine.connect() as conn:
        assert _has_public_create(conn, "guardaxis_migrator") is False


def test_superuser_granted_membership_rejected_without_schema_create(supa_bootstrap_env) -> None:
    db_admin_engine, owner_engine = supa_bootstrap_env
    _exec_bootstrap(owner_engine)
    with db_admin_engine.connect() as conn:
        conn.execute(
            text("REVOKE CREATE ON SCHEMA public FROM guardaxis_migrator, guardaxis_auth_fn_owner, guardaxis_audit_fn_owner")
        )
        # Even a superuser grantor is rejected for non-owner migrator grants or unexpected memberships.
        conn.execute(
            text("GRANT guardaxis_auth_fn_owner TO guardaxis_migrator WITH INHERIT FALSE, SET TRUE, ADMIN FALSE")
        )
    with pytest.raises(Exception, match="Unauthorized existing role membership"):
        _exec_bootstrap(owner_engine)
    with db_admin_engine.connect() as conn:
        assert _has_public_create(conn, "guardaxis_migrator") is False


def test_existing_inherit_true_migrator_membership_rejected_without_schema_create(supa_bootstrap_env) -> None:
    db_admin_engine, owner_engine = supa_bootstrap_env
    _exec_bootstrap(owner_engine)
    with db_admin_engine.connect() as conn:
        conn.execute(
            text("REVOKE CREATE ON SCHEMA public FROM guardaxis_migrator, guardaxis_auth_fn_owner, guardaxis_audit_fn_owner")
        )
        conn.execute(
            text("GRANT guardaxis_auth_fn_owner TO guardaxis_migrator WITH INHERIT TRUE, SET TRUE, ADMIN FALSE")
        )
    with pytest.raises(Exception, match="Unauthorized existing role membership"):
        _exec_bootstrap(owner_engine)
    with db_admin_engine.connect() as conn:
        assert _has_public_create(conn, "guardaxis_migrator") is False


def test_existing_admin_true_migrator_membership_rejected_without_schema_create(supa_bootstrap_env) -> None:
    db_admin_engine, owner_engine = supa_bootstrap_env
    _exec_bootstrap(owner_engine)
    with db_admin_engine.connect() as conn:
        conn.execute(
            text("REVOKE CREATE ON SCHEMA public FROM guardaxis_migrator, guardaxis_auth_fn_owner, guardaxis_audit_fn_owner")
        )
        conn.execute(
            text("GRANT guardaxis_audit_fn_owner TO guardaxis_migrator WITH INHERIT FALSE, SET TRUE, ADMIN TRUE")
        )
    with pytest.raises(Exception, match="Unauthorized existing role membership"):
        _exec_bootstrap(owner_engine)
    with db_admin_engine.connect() as conn:
        assert _has_public_create(conn, "guardaxis_migrator") is False


def test_runtime_role_in_migrator_rejected_without_schema_create(supa_bootstrap_env) -> None:
    db_admin_engine, owner_engine = supa_bootstrap_env
    _exec_bootstrap(owner_engine)
    with db_admin_engine.connect() as conn:
        conn.execute(
            text("REVOKE CREATE ON SCHEMA public FROM guardaxis_migrator, guardaxis_auth_fn_owner, guardaxis_audit_fn_owner")
        )
        conn.execute(text("GRANT guardaxis_migrator TO guardaxis_app"))
    with pytest.raises(Exception, match="Unauthorized existing role membership"):
        _exec_bootstrap(owner_engine)
    with db_admin_engine.connect() as conn:
        assert _has_public_create(conn, "guardaxis_migrator") is False


def test_unauthorized_grantor_membership_rejected_without_schema_create(supa_bootstrap_env) -> None:
    db_admin_engine, owner_engine = supa_bootstrap_env
    _exec_bootstrap(owner_engine)
    with db_admin_engine.connect() as conn:
        conn.execute(
            text("REVOKE CREATE ON SCHEMA public FROM guardaxis_migrator, guardaxis_auth_fn_owner, guardaxis_audit_fn_owner")
        )
        conn.execute(
            text("CREATE ROLE q2_bs_other_grantor WITH LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS")
        )
        conn.execute(
            text("GRANT guardaxis_auth_fn_owner TO q2_bs_other_grantor WITH INHERIT FALSE, SET FALSE, ADMIN TRUE")
        )
        conn.execute(text("SET ROLE q2_bs_other_grantor"))
        try:
            conn.execute(
                text("GRANT guardaxis_auth_fn_owner TO guardaxis_migrator WITH INHERIT FALSE, SET TRUE, ADMIN FALSE")
            )
        finally:
            conn.execute(text("RESET ROLE"))
    with pytest.raises(Exception, match="Unauthorized existing role membership"):
        _exec_bootstrap(owner_engine)
    with db_admin_engine.connect() as conn:
        assert _has_public_create(conn, "guardaxis_migrator") is False


def test_unrelated_createrole_membership_rejected_without_schema_create(supa_bootstrap_env) -> None:
    db_admin_engine, owner_engine = supa_bootstrap_env
    _exec_bootstrap(owner_engine)
    with db_admin_engine.connect() as conn:
        conn.execute(
            text("REVOKE CREATE ON SCHEMA public FROM guardaxis_migrator, guardaxis_auth_fn_owner, guardaxis_audit_fn_owner")
        )
        conn.execute(text("CREATE ROLE q2_bs_attacker_createrole WITH LOGIN NOSUPERUSER CREATEROLE NOBYPASSRLS"))
        conn.execute(
            text("GRANT guardaxis_migrator TO q2_bs_attacker_createrole WITH INHERIT FALSE, SET FALSE, ADMIN TRUE")
        )
    with pytest.raises(Exception, match="Unauthorized existing role membership"):
        _exec_bootstrap(owner_engine)
    with db_admin_engine.connect() as conn:
        assert _has_public_create(conn, "guardaxis_migrator") is False


def test_existing_unsafe_role_attribute_rejected_without_schema_create(supa_bootstrap_env) -> None:
    db_admin_engine, owner_engine = supa_bootstrap_env
    _exec_bootstrap(owner_engine)
    with db_admin_engine.connect() as conn:
        conn.execute(
            text("REVOKE CREATE ON SCHEMA public FROM guardaxis_migrator, guardaxis_auth_fn_owner, guardaxis_audit_fn_owner")
        )
        conn.execute(text("ALTER ROLE guardaxis_app WITH CREATEDB"))
    with pytest.raises(Exception, match="unsafe or mismatched attributes"):
        _exec_bootstrap(owner_engine)
    with db_admin_engine.connect() as conn:
        assert _has_public_create(conn, "guardaxis_migrator") is False
