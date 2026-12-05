"""
GuardAxis database connection and session management.
Uses SQLAlchemy 2.0 async engine with SQLite by default.
"""
from contextlib import asynccontextmanager
from pathlib import Path
import inspect as py_inspect
import logging
import re
from typing import AsyncGenerator, AsyncIterator

from fastapi import Depends, HTTPException, Request, status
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


_TENANT_ID_RE = re.compile(r"^[A-Za-z0-9_-]{1,64}$")


def validate_tenant_id(tenant_id: str | None) -> str:
    """Validate and return a tenant_id safe for PostgreSQL transaction-local binding."""
    if not isinstance(tenant_id, str) or not _TENANT_ID_RE.match(tenant_id):
        raise ValueError("Missing or malformed tenant_id.")
    return tenant_id


async def set_tenant_context(session: AsyncSession, tenant_id: str) -> str:
    """Bind transaction-local app.current_tenant_id inside the active transaction."""
    validated = validate_tenant_id(tenant_id)
    bind = session.get_bind() if hasattr(session, "get_bind") else None
    if bind is not None and bind.dialect.name == "postgresql":
        await session.execute(
            text("SELECT pg_catalog.set_config('app.current_tenant_id', :tenant_id, true)"),
            {"tenant_id": validated},
        )
    return validated


@asynccontextmanager
async def tenant_session(
    tenant_id: str,
    session_factory=None,
) -> AsyncIterator[AsyncSession]:
    """Open an explicit tenant-scoped transaction for background/metrics/CLI callers."""
    validated = validate_tenant_id(tenant_id)
    factory = session_factory or async_session_factory
    async with factory() as session:
        async with session.begin():
            await set_tenant_context(session, validated)
            yield session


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


def filter_supported_kwargs(func, /, **kwargs):
    """Return only keyword arguments accepted by ``func`` (supports test monkeypatches)."""
    try:
        params = py_inspect.signature(func).parameters
    except (TypeError, ValueError):
        return kwargs
    if any(p.kind == py_inspect.Parameter.VAR_KEYWORD for p in params.values()):
        return kwargs
    return {key: value for key, value in kwargs.items() if key in params}


async def get_tenant_db(
    request: Request,
    db: AsyncSession = Depends(get_db),
) -> AsyncSession:
    """FastAPI dependency ensuring an active transaction-local tenant context."""
    identity = getattr(request.state, "identity", None)
    tenant_id = (
        getattr(identity, "tenant_id", None)
        if identity is not None
        else getattr(request.state, "tenant_id", None)
    )
    bind = db.get_bind() if hasattr(db, "get_bind") else None
    dialect_name = getattr(getattr(bind, "dialect", None), "name", None)
    if tenant_id:
        await set_tenant_context(db, str(tenant_id))
    elif dialect_name == "postgresql":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Tenant context is required for this operation.",
        )
    return db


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
