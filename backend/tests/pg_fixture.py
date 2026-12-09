"""Shared, non-mutating helpers for live PostgreSQL integration tests.

The CI bootstrap is the sole owner of protected-role credentials.  Tests may
create disposable databases, but must derive role connections from the DSNs
published by that bootstrap rather than changing a shared role password.
"""
from __future__ import annotations

import os
from urllib.parse import urlsplit, urlunsplit

from sqlalchemy import text
from sqlalchemy.engine import Connection, make_url

ROLE_DSN_ENV = {
    "guardaxis_migrator": "GUARDAXIS_TEST_PG_MIGRATOR_DSN",
    "guardaxis_app": "GUARDAXIS_TEST_PG_APP_DSN",
    "guardaxis_control_plane": "GUARDAXIS_TEST_PG_CONTROL_PLANE_DSN",
    "guardaxis_auth_broker": "GUARDAXIS_TEST_PG_BROKER_DSN",
}


def dsn_for_database(dsn: str, database: str) -> str:
    """Replace only the database component, preserving the credential source."""
    parsed = urlsplit(dsn)
    return urlunsplit((parsed.scheme, parsed.netloc, f"/{database}", parsed.query, parsed.fragment))


def role_dsn(role: str, database: str, *, async_driver: bool = True) -> str:
    """Return the CI-owned credential for *role* pointed at a disposable DB."""
    env_name = ROLE_DSN_ENV[role]
    source = os.environ.get(env_name, "").strip()
    if not source:
        raise RuntimeError(f"{env_name} is required for live role-isolated tests")
    result = dsn_for_database(source, database)
    if async_driver:
        return result.replace("postgresql://", "postgresql+asyncpg://", 1)
    return result.replace("postgresql+asyncpg://", "postgresql://", 1)


def restore_authoritative_role_passwords(conn: Connection) -> None:
    """Restore protected login roles from the CI-owned DSN source.

    A role-validation test must temporarily drop and recreate a protected role.
    PostgreSQL does not preserve its password across that operation, so the
    fixture restores the password held by the authoritative environment DSN
    before the next test can acquire a connection.  The password is never
    returned or logged.
    """
    for role, env_name in ROLE_DSN_ENV.items():
        source = os.environ.get(env_name, "").strip()
        if not source:
            continue
        password = make_url(source).password
        if password is None:
            continue
        literal = conn.execute(text("SELECT quote_literal(:password)"), {"password": password}).scalar_one()
        conn.exec_driver_sql(f'ALTER ROLE "{role}" WITH PASSWORD {literal}')
