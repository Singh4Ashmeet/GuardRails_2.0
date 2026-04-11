"""
GuardAxis database connection and session management.
Uses SQLAlchemy 2.0 async engine with SQLite by default.
"""
from pathlib import Path
import logging
from typing import AsyncGenerator

from sqlalchemy import event, inspect, text
from sqlalchemy.engine import make_url
from sqlalchemy.ext.asyncio import create_async_engine, async_sessionmaker, AsyncSession
from sqlalchemy.orm import declarative_base

from config.settings import settings

logger = logging.getLogger(__name__)

database_url = make_url(settings.DATABASE_URL)
engine_kwargs = {"echo": settings.ENVIRONMENT == "development"}

if database_url.drivername.startswith("sqlite"):
    database_path = database_url.database
    if database_path and database_path != ":memory:":
        Path(database_path).expanduser().resolve().parent.mkdir(parents=True, exist_ok=True)
    engine_kwargs["connect_args"] = {"timeout": 15}
else:
    engine_kwargs.update(
        {
            "pool_size": 10,
            "max_overflow": 20,
            "pool_pre_ping": True,
        }
    )

if settings.DATABASE_URL.startswith("postgresql+asyncpg://"):
    engine_kwargs["connect_args"] = {
        "timeout": 2,
        "command_timeout": 5,
    }

# Async engine
engine = create_async_engine(
    settings.DATABASE_URL,
    **engine_kwargs,
)

if database_url.drivername.startswith("sqlite"):
    @event.listens_for(engine.sync_engine, "connect")
    def _set_sqlite_pragma(dbapi_connection, _connection_record) -> None:
        cursor = dbapi_connection.cursor()
        cursor.execute("PRAGMA foreign_keys=ON")
        cursor.close()

# Session factory
async_session_factory = async_sessionmaker(
    engine,
    class_=AsyncSession,
    expire_on_commit=False,
)

# Declarative base for ORM models
Base = declarative_base()


async def get_db() -> AsyncGenerator[AsyncSession, None]:
    """FastAPI dependency that yields an async database session."""
    async with async_session_factory() as session:
        try:
            yield session
        except Exception:
            await session.rollback()
            raise
        finally:
            await session.close()


async def init_db():
    """Create all tables on startup. Uses Base.metadata.create_all for MVP."""
    # Import models to register them with Base.metadata
    from backend.db import models  # noqa: F401

    logger.info("Initializing database tables...")
    try:
        async with engine.begin() as conn:
            await conn.run_sync(Base.metadata.create_all)
            await conn.run_sync(_ensure_day2_columns)
            await conn.run_sync(_ensure_day3_columns)
        logger.info("Database tables created successfully.")
    except Exception as e:
        logger.error(f"Failed to initialize database: {e}", exc_info=True)
        raise


def _ensure_day2_columns(sync_conn) -> None:
    """Add lightweight Day 2 columns when running against an older Day 1 schema."""
    inspector = inspect(sync_conn)
    columns = {column["name"] for column in inspector.get_columns("audit_log")}
    if "analysis_context" not in columns:
        sync_conn.execute(text("ALTER TABLE audit_log ADD COLUMN analysis_context JSON"))


def _ensure_day3_columns(sync_conn) -> None:
    """Add lightweight Day 3 columns when running against older schemas."""
    inspector = inspect(sync_conn)
    columns = {column["name"] for column in inspector.get_columns("audit_log")}
    if "analyst_id" not in columns:
        sync_conn.execute(text("ALTER TABLE audit_log ADD COLUMN analyst_id VARCHAR(64)"))
    if "override_reason" not in columns:
        sync_conn.execute(text("ALTER TABLE audit_log ADD COLUMN override_reason TEXT"))

    analyst_action_columns = {
        column["name"] for column in inspector.get_columns("analyst_actions")
    }
    if "assignment_id" not in analyst_action_columns:
        sync_conn.execute(
            text("ALTER TABLE analyst_actions ADD COLUMN assignment_id VARCHAR(64)")
        )
    if "is_false_positive" not in analyst_action_columns:
        sync_conn.execute(
            text(
                "ALTER TABLE analyst_actions ADD COLUMN is_false_positive BOOLEAN DEFAULT FALSE"
            )
        )
    if "resolution_ms" not in analyst_action_columns:
        sync_conn.execute(
            text("ALTER TABLE analyst_actions ADD COLUMN resolution_ms INTEGER DEFAULT 0")
        )
