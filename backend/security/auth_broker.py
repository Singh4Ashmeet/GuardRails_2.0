"""
GuardAxis Authorization Broker — isolated authorization issuance service.

This module runs as a separate process with dedicated database credentials.
It validates human administrator sessions independently and issues
short-lived, single-use authorization nonces for control-plane operations.

The broker does not trust caller-supplied analyst IDs. It derives identity
exclusively from the validated session credential.
"""
from __future__ import annotations

import asyncio
import json
import logging
import os
import secrets
import signal
import uuid
from contextlib import asynccontextmanager
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any

from fastapi import Depends, FastAPI, Header, HTTPException, Request, status
from pydantic import BaseModel, Field
from sqlalchemy import select, text
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from backend.core.logging_utils import log_event
from backend.db.models import AnalystUser, ControlPlaneAuthorization, Organization
from backend.security.auth import hash_api_key
from backend.services.redis_manager import SessionStoreUnavailableError, redis_manager

logger = logging.getLogger(__name__)

# Configuration from environment
BROKER_DATABASE_URL = os.environ.get("GUARDAXIS_AUTH_BROKER_DATABASE_URL", "")
REDIS_DSN = os.environ.get("REDIS_DSN", "redis://localhost:6379/0")
BROKER_HOST = os.environ.get("GUARDAXIS_AUTH_BROKER_HOST", "127.0.0.1")
BROKER_PORT = int(os.environ.get("GUARDAXIS_AUTH_BROKER_PORT", "8081"))
BROKER_API_KEY = os.environ.get("GUARDAXIS_AUTH_BROKER_API_KEY", "")

if not BROKER_DATABASE_URL:
    raise RuntimeError("GUARDAXIS_AUTH_BROKER_DATABASE_URL must be set")
if not BROKER_API_KEY:
    raise RuntimeError("GUARDAXIS_AUTH_BROKER_API_KEY must be set")

engine = create_async_engine(BROKER_DATABASE_URL, pool_pre_ping=True)
session_factory = async_sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)

ALLOWED_OPERATION_TYPES: frozenset[str] = frozenset({
    "openbao_cluster_registered",
    "openbao_cluster_updated",
    "openbao_binding_created",
    "openbao_binding_activated",
    "openbao_binding_suspended",
    "openbao_binding_resumed",
    "openbao_binding_rotation_initiated",
    "openbao_binding_rotation_completed",
    "openbao_binding_cleanup_pending",
    "openbao_binding_cleanup_verified",
    "openbao_binding_deprovisioned",
    "openbao_binding_verification_failed",
    "openbao_lifecycle_transition_rejected",
})


class BrokerAuthError(Exception):
    """Raised when broker authentication or validation fails."""
    pass


class BrokerValidationError(Exception):
    """Raised when request validation fails."""
    pass


@dataclass(frozen=True)
class AuthorizationResult:
    nonce: str
    analyst_id: str
    operation_type: str
    tenant_id: str | None
    expires_at: datetime


async def _validate_broker_api_key(
    x_broker_key: str | None = Header(default=None, alias="x-broker-key"),
) -> None:
    """Validate the broker API key for authenticated broker access."""
    if not x_broker_key or not secrets.compare_digest(x_broker_key, BROKER_API_KEY):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid broker credentials",
        )


async def _get_db() -> AsyncSession:
    """Dependency providing a database session."""
    async with session_factory() as session:
        yield session


async def _validate_session_and_derive_actor(
    db: AsyncSession,
    session_token: str,
    expected_operation_type: str,
    expected_tenant_id: str | None,
) -> tuple[str, str | None]:
    """
    Validate session token against Redis and derive the authenticated actor.

    Returns (analyst_id, tenant_id) if valid.
    Raises BrokerAuthError on any validation failure.
    """
    if not session_token or not session_token.strip():
        raise BrokerAuthError("Session token is required")

    try:
        session_data = await redis_manager.validate_session(session_token.strip())
    except SessionStoreUnavailableError as exc:
        log_event(logger, logging.ERROR, "broker_session_store_unavailable", error=type(exc).__name__)
        raise BrokerAuthError("Session store temporarily unavailable") from exc

    if session_data is None:
        raise BrokerAuthError("Invalid or expired session")

    if session_data.get("principal_type") != "human":
        raise BrokerAuthError("Only human operator sessions are accepted")

    analyst_id = session_data.get("analyst_id")
    session_tenant_id = session_data.get("tenant_id")

    if not analyst_id or not isinstance(analyst_id, str):
        raise BrokerAuthError("Session missing analyst identity")

    # For platform-scoped operations, tenant_id must be None
    # For tenant-scoped operations, tenant_id must match
    if expected_tenant_id is None:
        if session_tenant_id is not None:
            raise BrokerAuthError("Platform operation requires platform-scoped session")
    else:
        if session_tenant_id != expected_tenant_id:
            raise BrokerAuthError("Session tenant mismatch")

    # Revalidate against PostgreSQL that this analyst is an active platform admin
    stmt = select(
        AnalystUser.id,
        AnalystUser.is_active,
        AnalystUser.status,
        AnalystUser.is_platform_admin,
    ).where(AnalystUser.id == analyst_id)

    row = (await db.execute(stmt)).first()
    if row is None or not row.is_active or row.status != "active" or not row.is_platform_admin:
        raise BrokerAuthError("Actor is invalid, inactive, or lacks platform administrator authority")

    return analyst_id, session_tenant_id


async def _create_authorization_record(
    db: AsyncSession,
    *,
    analyst_id: str,
    operation_type: str,
    tenant_id: str | None,
    ttl_seconds: int = 300,
) -> AuthorizationResult:
    """Create a single-use authorization nonce record."""
    if operation_type not in ALLOWED_OPERATION_TYPES:
        raise BrokerValidationError(f"Unsupported operation type: {operation_type!r}")

    # Validate tenant_id for tenant-scoped operations
    if tenant_id is not None:
        org_row = (
            await db.execute(
                select(Organization.id, Organization.status).where(Organization.id == tenant_id)
            )
        ).first()
        if org_row is None or org_row.status != "active":
            raise BrokerValidationError("Target organization does not exist or is not active")

    # Generate nonce and its hash
    raw_nonce = secrets.token_urlsafe(32)
    nonce_hash = hash_api_key(raw_nonce)
    now = datetime.now(timezone.utc)
    expires_at = now + timedelta(seconds=ttl_seconds)
    auth_id = uuid.uuid4().hex

    await db.execute(
        text(
            """
            INSERT INTO control_plane_authorizations (
                id, analyst_id, operation_type, tenant_id, nonce_hash, expires_at, created_at
            ) VALUES (
                :id, :analyst_id, :operation_type, :tenant_id, :nonce_hash, :expires_at, :created_at
            )
            """
        ),
        {
            "id": auth_id,
            "analyst_id": analyst_id,
            "operation_type": operation_type,
            "tenant_id": tenant_id,
            "nonce_hash": nonce_hash,
            "expires_at": expires_at,
            "created_at": now,
        },
    )

    return AuthorizationResult(
        nonce=raw_nonce,
        analyst_id=analyst_id,
        operation_type=operation_type,
        tenant_id=tenant_id,
        expires_at=expires_at,
    )


# --- HTTP API Models ---

class CreateAuthorizationRequest(BaseModel):
    session_token: str = Field(..., min_length=1)
    operation_type: str = Field(..., min_length=1, max_length=100)
    tenant_id: str | None = Field(default=None, max_length=64)
    ttl_seconds: int = Field(default=300, ge=60, le=3600)


class CreateAuthorizationResponse(BaseModel):
    nonce: str
    analyst_id: str
    operation_type: str
    tenant_id: str | None
    expires_at: str


class HealthResponse(BaseModel):
    status: str
    service: str = "guardaxis-auth-broker"


# --- FastAPI Application ---

@asynccontextmanager
async def lifespan(app: FastAPI):
    # Startup
    log_event(logger, logging.INFO, "auth_broker_starting")
    yield
    # Shutdown
    await engine.dispose()
    log_event(logger, logging.INFO, "auth_broker_stopped")


app = FastAPI(
    title="GuardAxis Authorization Broker",
    version="1.0.0",
    lifespan=lifespan,
)


@app.get("/health", response_model=HealthResponse)
async def health_check():
    """Health check endpoint."""
    return HealthResponse(status="healthy")


@app.post("/authorization", response_model=CreateAuthorizationResponse)
async def create_authorization(
    request: CreateAuthorizationRequest,
    db: AsyncSession = Depends(_get_db),
    _: None = Depends(_validate_broker_api_key),
):
    """
    Create a single-use authorization nonce for a control-plane operation.

    Validates the session token independently against Redis and PostgreSQL.
    Derives the actor identity from the validated session only.
    """
    try:
        # Reject unsupported operations before touching Redis or PostgreSQL.
        # This keeps malformed requests deterministic (422) even when a
        # backing service is unavailable and prevents needless side effects.
        if request.operation_type not in ALLOWED_OPERATION_TYPES:
            raise BrokerValidationError(
                f"Unsupported operation type: {request.operation_type!r}"
            )
        analyst_id, session_tenant_id = await _validate_session_and_derive_actor(
            db,
            session_token=request.session_token,
            expected_operation_type=request.operation_type,
            expected_tenant_id=request.tenant_id,
        )

        auth_result = await _create_authorization_record(
            db,
            analyst_id=analyst_id,
            operation_type=request.operation_type,
            tenant_id=request.tenant_id,
            ttl_seconds=request.ttl_seconds,
        )

        await db.commit()

        log_event(
            logger,
            logging.INFO,
            "authorization_issued",
            analyst_id=analyst_id,
            operation_type=request.operation_type,
            tenant_id=request.tenant_id,
            nonce_hash=hash_api_key(auth_result.nonce)[:8] + "...",
        )

        return CreateAuthorizationResponse(
            nonce=auth_result.nonce,
            analyst_id=auth_result.analyst_id,
            operation_type=auth_result.operation_type,
            tenant_id=auth_result.tenant_id,
            expires_at=auth_result.expires_at.isoformat(),
        )

    except BrokerAuthError as e:
        await db.rollback()
        log_event(logger, logging.WARNING, "authorization_rejected", reason=str(e))
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail=str(e),
        )
    except BrokerValidationError as e:
        await db.rollback()
        log_event(logger, logging.WARNING, "authorization_invalid_request", reason=str(e))
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail=str(e),
        )
    except Exception as e:
        await db.rollback()
        log_event(logger, logging.ERROR, "authorization_internal_error", error=type(e).__name__)
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Internal authorization error",
        )


# --- CLI Entry Point ---

def main():
    """Run the authorization broker server."""
    import uvicorn

    # Configure logging
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s %(levelname)s [%(name)s] %(message)s",
    )

    uvicorn.run(
        "backend.security.auth_broker:app",
        host=BROKER_HOST,
        port=BROKER_PORT,
        log_level="info",
        access_log=False,
    )


if __name__ == "__main__":
    main()
