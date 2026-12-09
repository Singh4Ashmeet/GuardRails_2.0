"""
Alembic environment configuration for GuardAxis (reconstructed in Phase 0.1).
"""
from __future__ import annotations

from logging.config import fileConfig

from alembic import context
from sqlalchemy import engine_from_config, pool

from backend.db import models  # noqa: F401 - register all ORM models on Base.metadata
from backend.db.database import Base
from config.settings import settings

config = context.config

if config.config_file_name is not None:
    fileConfig(config.config_file_name)

target_metadata = Base.metadata


def _sync_database_url() -> str:
    """Convert async driver URLs to synchronous driver URLs for Alembic."""
    # Explicit Alembic CLI/programmatic overrides must win over application
    # settings.  This is required for disposable live-test databases and for
    # downgrade/upgrade round trips executed in one process.
    x_args = context.get_x_argument(as_dictionary=True)
    url = x_args.get("sqlalchemy.url", "").strip()
    if not url:
        url = config.get_main_option("sqlalchemy.url", "").strip()
    if not url:
        url = settings.MIGRATION_DATABASE_URL.strip() or settings.DATABASE_URL
    if url.startswith("sqlite+aiosqlite://"):
        return url.replace("sqlite+aiosqlite://", "sqlite://", 1)
    if url.startswith("postgresql+asyncpg://"):
        return url.replace("postgresql+asyncpg://", "postgresql://", 1)
    return url


def run_migrations_offline() -> None:
    """Run migrations in 'offline' mode without logging database credentials."""
    context.configure(
        url=_sync_database_url(),
        target_metadata=target_metadata,
        literal_binds=True,
        dialect_opts={"paramstyle": "named"},
        compare_type=True,
    )

    with context.begin_transaction():
        context.run_migrations()


def run_migrations_online() -> None:
    """Run migrations in 'online' mode without mutating config logs with credentials."""
    section = config.get_section(config.config_ini_section, {})
    section["sqlalchemy.url"] = _sync_database_url()

    connectable = engine_from_config(
        section,
        prefix="sqlalchemy.",
        poolclass=pool.NullPool,
    )

    with connectable.connect() as connection:
        context.configure(
            connection=connection,
            target_metadata=target_metadata,
            compare_type=True,
        )

        with context.begin_transaction():
            context.run_migrations()


if context.is_offline_mode():
    run_migrations_offline()
else:
    run_migrations_online()
