"""Phase Q2.1.3.4b: Role and effective membership validation for PostgreSQL roles.

Revision ID: 0012_phase_q2_role_validation
Revises: 0011_phase_q2_auth_broker
Create Date: 2026-12-06

Validates that the five GuardAxis PostgreSQL roles exist with exact LOGIN/NOLOGIN
settings, have none of the forbidden elevated attributes (SUPERUSER, CREATEDB,
CREATEROLE, BYPASSRLS, REPLICATION), and participate in no unauthorized direct or
transitive role memberships in either direction (granted TO or granted FROM).

This is a forward-only validation migration. Downgrade is a no-op because role
validation does not mutate schema or catalog state.
"""
from __future__ import annotations

from alembic import op
from sqlalchemy import text


revision = "0012_phase_q2_role_validation"
down_revision = "0011_phase_q2_auth_broker"
branch_labels = None
depends_on = None

PROTECTED_ROLES: tuple[tuple[str, bool], ...] = (
    ("guardaxis_migrator", True),
    ("guardaxis_app", True),
    ("guardaxis_auth_fn_owner", False),
    ("guardaxis_audit_fn_owner", False),
    ("guardaxis_control_plane", True),
    ("guardaxis_auth_broker", True),
)


def _validate_role_attributes(conn, role_name: str, *, must_have_login: bool) -> None:
    """Validate existence, LOGIN/NOLOGIN state, and absence of forbidden attributes."""
    result = conn.execute(
        text(
            """
            SELECT rolcanlogin, rolsuper, rolcreatedb, rolcreaterole, rolbypassrls, rolreplication
            FROM pg_catalog.pg_roles
            WHERE rolname = :role_name
            """
        ),
        {"role_name": role_name},
    ).first()

    if result is None:
        raise RuntimeError(f"Required PostgreSQL role {role_name!r} does not exist.")

    rolcanlogin, rolsuper, rolcreatedb, rolcreaterole, rolbypassrls, rolreplication = result

    if must_have_login and not rolcanlogin:
        raise RuntimeError(f"Role {role_name!r} must have LOGIN attribute.")
    if not must_have_login and rolcanlogin:
        raise RuntimeError(f"Role {role_name!r} must be NOLOGIN.")

    forbidden: list[str] = []
    if rolsuper:
        forbidden.append("SUPERUSER")
    if rolcreatedb:
        forbidden.append("CREATEDB")
    if rolcreaterole:
        forbidden.append("CREATEROLE")
    if rolbypassrls:
        forbidden.append("BYPASSRLS")
    if rolreplication:
        forbidden.append("REPLICATION")

    if forbidden:
        raise RuntimeError(
            f"Role {role_name!r} has forbidden attribute(s): {', '.join(forbidden)}."
        )


def _validate_role_memberships(conn, role_name: str) -> None:
    """
    Fail closed if `role_name` has any direct or transitive membership in either direction.

    - Direction A (granted TO `role_name`): prevents `role_name` from inheriting or
      assuming privileges of built-in pg_* roles, privileged roles, or other roles.
    - Direction B (members OF `role_name`): prevents another role from inheriting,
      assuming (`SET ROLE`), or administering `role_name`.
    """
    granted_to_protected = conn.execute(
        text(
            """
            WITH RECURSIVE granted_chain AS (
                SELECT
                    am.roleid,
                    am.member,
                    am.inherit_option,
                    am.set_option,
                    am.admin_option,
                    ARRAY[m.rolname::text, r.rolname::text] AS path,
                    1 AS depth
                FROM pg_catalog.pg_auth_members am
                JOIN pg_catalog.pg_roles r ON r.oid = am.roleid
                JOIN pg_catalog.pg_roles m ON m.oid = am.member
                WHERE m.rolname = :role_name
                UNION ALL
                SELECT
                    am.roleid,
                    am.member,
                    am.inherit_option,
                    am.set_option,
                    am.admin_option,
                    gc.path || r.rolname::text,
                    gc.depth + 1
                FROM pg_catalog.pg_auth_members am
                JOIN granted_chain gc ON am.member = gc.roleid
                JOIN pg_catalog.pg_roles r ON r.oid = am.roleid
                WHERE NOT (r.rolname::text = ANY(gc.path))
            )
            SELECT
                r.rolname AS granted_role,
                r.rolsuper,
                r.rolcreatedb,
                r.rolcreaterole,
                r.rolbypassrls,
                r.rolreplication,
                gc.inherit_option,
                gc.set_option,
                gc.admin_option,
                pg_catalog.array_to_string(gc.path, ' -> ') AS membership_path
            FROM granted_chain gc
            JOIN pg_catalog.pg_roles r ON r.oid = gc.roleid
            ORDER BY gc.depth, r.rolname
            """
        ),
        {"role_name": role_name},
    ).fetchall()

    def is_allowed_migration_owner_membership(row, *, granted_role: str) -> bool:
        return (
            role_name == "guardaxis_migrator"
            and granted_role in {"guardaxis_auth_fn_owner", "guardaxis_audit_fn_owner"}
            and row.membership_path == f"guardaxis_migrator -> {granted_role}"
            and row.inherit_option is False
            and row.set_option is True
            and row.admin_option is False
        )

    unauthorized_granted = [
        row
        for row in granted_to_protected
        if not is_allowed_migration_owner_membership(row, granted_role=row.granted_role)
    ]
    if unauthorized_granted:
        details = []
        for row in unauthorized_granted:
            flags = []
            if row.rolsuper:
                flags.append("SUPERUSER")
            if row.rolcreatedb:
                flags.append("CREATEDB")
            if row.rolcreaterole:
                flags.append("CREATEROLE")
            if row.rolbypassrls:
                flags.append("BYPASSRLS")
            if row.rolreplication:
                flags.append("REPLICATION")
            flag_str = f" [{', '.join(flags)}]" if flags else ""
            details.append(
                f"{row.membership_path}{flag_str} "
                f"(inherit={row.inherit_option}, set={row.set_option}, admin={row.admin_option})"
            )
        raise RuntimeError(
            f"Role {role_name!r} has unauthorized granted role membership(s): {'; '.join(details)}."
        )

    members_of_protected = conn.execute(
        text(
            """
            WITH RECURSIVE member_chain AS (
                SELECT
                    am.roleid,
                    am.member,
                    am.inherit_option,
                    am.set_option,
                    am.admin_option,
                    ARRAY[m.rolname::text, r.rolname::text] AS path,
                    1 AS depth
                FROM pg_catalog.pg_auth_members am
                JOIN pg_catalog.pg_roles r ON r.oid = am.roleid
                JOIN pg_catalog.pg_roles m ON m.oid = am.member
                WHERE r.rolname = :role_name
                UNION ALL
                SELECT
                    am.roleid,
                    am.member,
                    am.inherit_option,
                    am.set_option,
                    am.admin_option,
                    m.rolname::text || mc.path,
                    mc.depth + 1
                FROM pg_catalog.pg_auth_members am
                JOIN member_chain mc ON am.roleid = mc.member
                JOIN pg_catalog.pg_roles m ON m.oid = am.member
                WHERE NOT (m.rolname::text = ANY(mc.path))
            )
            SELECT
                m.rolname AS member_role,
                m.rolsuper AS member_rolsuper,
                m.rolcreaterole AS member_rolcreaterole,
                (
                    m.oid = (
                        SELECT d.datdba
                        FROM pg_catalog.pg_database d
                        WHERE d.datname = pg_catalog.current_database()
                    )
                ) AS member_is_db_owner,
                mc.depth,
                mc.inherit_option,
                mc.set_option,
                mc.admin_option,
                pg_catalog.array_to_string(mc.path, ' -> ') AS membership_path
            FROM member_chain mc
            JOIN pg_catalog.pg_roles m ON m.oid = mc.member
            ORDER BY mc.depth, m.rolname
            """
        ),
        {"role_name": role_name},
    ).fetchall()

    def _is_allowed_member(row) -> bool:
        if (
            role_name in {"guardaxis_auth_fn_owner", "guardaxis_audit_fn_owner"}
            and row.member_role == "guardaxis_migrator"
            and row.membership_path == f"guardaxis_migrator -> {role_name}"
            and row.inherit_option is False
            and row.set_option is True
            and row.admin_option is False
        ):
            return True
        # PostgreSQL 16+ non-superuser CREATEROLE bootstrap roles (e.g., Supabase
        # `postgres`, which owns the current database) automatically receive
        # ADMIN-only (no INHERIT, no SET) membership on roles they create, which
        # also appears at depth 2 via guardaxis_migrator -> fn_owner without
        # granting SET or INHERIT.  Never accept arbitrary CREATEROLE roles that
        # do not own the current database.
        is_bootstrap_db_owner_admin_only = bool(
            row.member_is_db_owner is True
            and row.member_rolsuper is False
            and row.member_rolcreaterole is True
            and row.inherit_option is False
            and row.set_option is False
            and row.admin_option is True
        )
        if not is_bootstrap_db_owner_admin_only:
            return False
        if row.depth == 1:
            return True
        return bool(
            row.depth == 2
            and role_name in {"guardaxis_auth_fn_owner", "guardaxis_audit_fn_owner"}
            and row.membership_path == f"{row.member_role} -> guardaxis_migrator -> {role_name}"
        )

    unauthorized_members = [
        row
        for row in members_of_protected
        if not _is_allowed_member(row)
    ]
    if unauthorized_members:
        details = [
            f"{row.membership_path} "
            f"(inherit={row.inherit_option}, set={row.set_option}, admin={row.admin_option})"
            for row in unauthorized_members
        ]
        raise RuntimeError(
            f"Role {role_name!r} has unauthorized member role(s): {'; '.join(details)}."
        )


def _validate_database_ownership(conn) -> None:
    """Ensure runtime/control-plane/broker/fn-owner roles do not own any database."""
    non_owner_roles = (
        "guardaxis_app",
        "guardaxis_auth_fn_owner",
        "guardaxis_audit_fn_owner",
        "guardaxis_control_plane",
        "guardaxis_auth_broker",
    )
    rows = conn.execute(
        text(
            """
            SELECT d.datname, r.rolname
            FROM pg_catalog.pg_database d
            JOIN pg_catalog.pg_roles r ON r.oid = d.datdba
            WHERE r.rolname IN (
                'guardaxis_app',
                'guardaxis_auth_fn_owner',
                'guardaxis_audit_fn_owner',
                'guardaxis_control_plane',
                'guardaxis_auth_broker'
            )
            """
        )
    ).fetchall()
    if rows:
        details = ", ".join(f"{datname} owned by {rolname}" for datname, rolname in rows)
        raise RuntimeError(f"Protected non-migrator role(s) must not own databases: {details}.")


def validate_all_protected_roles(conn) -> None:
    """Validate attributes, database ownership, and bidirectional memberships for all protected GuardAxis roles."""
    for role_name, must_have_login in PROTECTED_ROLES:
        _validate_role_attributes(conn, role_name, must_have_login=must_have_login)
    _validate_database_ownership(conn)
    for role_name, _ in PROTECTED_ROLES:
        _validate_role_memberships(conn, role_name)


def upgrade() -> None:
    conn = op.get_bind()
    if conn.dialect.name != "postgresql":
        return
    validate_all_protected_roles(conn)


def downgrade() -> None:
    # Validation-only migration: no schema or role state changes to revert.
    pass
