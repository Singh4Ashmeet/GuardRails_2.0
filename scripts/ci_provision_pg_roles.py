"""Create disposable CI roles and emit DSNs to a runner-only env file."""
from __future__ import annotations

import argparse
import secrets
from pathlib import Path
from urllib.parse import quote, urlsplit

from sqlalchemy import create_engine, text


ROLES = (
    ("guardaxis_migrator", True),
    ("guardaxis_app", True),
    ("guardaxis_control_plane", True),
    ("guardaxis_auth_broker", True),
    ("guardaxis_auth_fn_owner", False),
    ("guardaxis_audit_fn_owner", False),
)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--admin-dsn", required=True)
    parser.add_argument("--database", required=True)
    parser.add_argument("--env-file", required=True)
    args = parser.parse_args()

    admin = create_engine(args.admin_dsn, isolation_level="AUTOCOMMIT")
    passwords: dict[str, str] = {}
    with admin.connect() as conn:
        for role, can_login in ROLES:
            password = secrets.token_urlsafe(32)
            passwords[role] = password
            login = "LOGIN" if can_login else "NOLOGIN"
            conn.execute(
                text(
                    f"DO $$ BEGIN "
                    f"IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = '{role}') THEN "
                    f"CREATE ROLE {role} WITH {login} NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS NOREPLICATION; "
                    f"END IF; END $$;"
                )
            )
            if can_login:
                literal = conn.execute(
                    text("SELECT quote_literal(:password)"), {"password": password}
                ).scalar_one()
                conn.exec_driver_sql(f"ALTER ROLE {role} WITH LOGIN PASSWORD {literal}")
            else:
                conn.execute(text(f"ALTER ROLE {role} WITH NOLOGIN"))
        conn.execute(
            text(
                "GRANT USAGE, CREATE ON SCHEMA public "
                "TO guardaxis_migrator, guardaxis_auth_fn_owner, guardaxis_audit_fn_owner"
            )
        )
        # Migration-only ownership transfers in 0005/0011 require SET ROLE to
        # the two NOLOGIN function-owner roles.  Keep the membership narrow:
        # no inheritance and no membership-administration capability.
        conn.execute(text("REVOKE guardaxis_auth_fn_owner, guardaxis_audit_fn_owner FROM guardaxis_migrator"))
        conn.execute(
            text(
                "GRANT guardaxis_auth_fn_owner, guardaxis_audit_fn_owner "
                "TO guardaxis_migrator WITH INHERIT FALSE, SET TRUE, ADMIN FALSE"
            )
        )
    admin.dispose()

    parsed = urlsplit(args.admin_dsn)
    hostport = parsed.hostname or "127.0.0.1"
    if parsed.port:
        hostport = f"{hostport}:{parsed.port}"
    # Keep migration administration separate from the least-privileged
    # migrator login.  Ownership changes for security-definer functions
    # require SET ROLE to the dedicated owner roles, which the runtime
    # migrator must never receive.
    # Test consumers use the asyncpg URL as the canonical form and derive a
    # synchronous psycopg URL only where Alembic/metadata inspection needs it.
    admin_async_dsn = args.admin_dsn
    for prefix in ("postgresql+psycopg://", "postgresql://", "postgres://"):
        if admin_async_dsn.startswith(prefix):
            admin_async_dsn = "postgresql+asyncpg://" + admin_async_dsn[len(prefix):]
            break
    lines = [
        f"GUARDAXIS_TEST_PG16_DSN={admin_async_dsn}",
        f"GUARDAXIS_TEST_PG_ADMIN_DSN={admin_async_dsn}",
    ]
    for role in ("guardaxis_migrator", "guardaxis_app", "guardaxis_control_plane", "guardaxis_auth_broker"):
        key = {
            "guardaxis_migrator": "GUARDAXIS_TEST_PG_MIGRATOR_DSN",
            "guardaxis_app": "GUARDAXIS_TEST_PG_APP_DSN",
            "guardaxis_control_plane": "GUARDAXIS_TEST_PG_CONTROL_PLANE_DSN",
            "guardaxis_auth_broker": "GUARDAXIS_TEST_PG_BROKER_DSN",
        }[role]
        dsn = f"postgresql+asyncpg://{role}:{quote(passwords[role], safe='')}@{hostport}/{args.database}"
        # Fail bootstrap immediately if the emitted credential cannot connect;
        # this prevents stale/mismatched DSNs from reaching the security gate.
        check = create_engine(dsn.replace("postgresql+asyncpg://", "postgresql+psycopg://", 1))
        with check.connect() as conn:
            conn.execute(text("SELECT 1"))
        check.dispose()
        lines.append(f"{key}={dsn}")
    Path(args.env_file).write_text("\n".join(lines) + "\n", encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
