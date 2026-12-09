from __future__ import annotations

from backend.tests.pg_fixture import role_dsn


def test_role_dsn_reuses_authoritative_password_without_mutation(monkeypatch) -> None:
    monkeypatch.setenv(
        "GUARDAXIS_TEST_PG_APP_DSN",
        "postgresql+asyncpg://guardaxis_app:owned%2Fpassword@127.0.0.1:5432/shared",
    )

    dsn = role_dsn("guardaxis_app", "disposable_db")

    assert dsn == (
        "postgresql+asyncpg://guardaxis_app:owned%2Fpassword@127.0.0.1:5432/disposable_db"
    )
    assert "ALTER ROLE" not in dsn
