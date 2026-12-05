"""
Separated human session and machine API-key authentication dependencies.
"""
from __future__ import annotations

import logging
import re
from datetime import timezone

from fastapi import Depends, Header, HTTPException, Request, status
from sqlalchemy import select, text
from sqlalchemy.ext.asyncio import AsyncSession

from backend.core.logging_utils import log_event
from backend.core.metrics import runtime_metrics
from backend.db.database import get_db
from backend.db.models import AnalystUser, Organization, OrganizationMembership, UserRole
from backend.middleware.rbac import (
    RoleContext,
    build_role_context,
    validate_roles,
)
from backend.security.auth import require_api_key
from backend.services.redis_manager import SessionStoreUnavailableError, redis_manager

logger = logging.getLogger(__name__)


_TENANT_ID_RE = re.compile(r"^[A-Za-z0-9_-]{1,64}$")


async def _bind_pg_tenant_context(db: AsyncSession, tenant_id: str) -> None:
    """Bind transaction-local tenant context on PostgreSQL connections."""
    if not isinstance(tenant_id, str) or not _TENANT_ID_RE.match(tenant_id):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid session tenant context.",
        )
    bind = db.get_bind() if hasattr(db, "get_bind") else None
    if bind is not None and bind.dialect.name == "postgresql":
        await db.execute(
            text("SELECT pg_catalog.set_config('app.current_tenant_id', :tenant_id, true)"),
            {"tenant_id": tenant_id},
        )


async def _load_role_context_from_db(
    db: AsyncSession,
    *,
    analyst_id: str | None = None,
    tenant_id: str | None = None,
    email: str | None = None,
    session_created_at: float | None = None,
) -> RoleContext | None:
    if not tenant_id:
        return None
    stmt = select(AnalystUser)
    if analyst_id:
        stmt = stmt.where(AnalystUser.id == analyst_id)
    elif email:
        stmt = stmt.where(AnalystUser.email == email)
    else:
        return None

    result = await db.execute(stmt)
    analyst = result.scalar_one_or_none()
    if analyst is None or not analyst.is_active or getattr(analyst, "status", "active") != "active":
        return None

    password_updated_at = getattr(analyst, "password_updated_at", None)
    if password_updated_at is not None:
        if password_updated_at.tzinfo is None:
            password_updated_at = password_updated_at.replace(tzinfo=timezone.utc)
        if session_created_at is None or float(session_created_at) < password_updated_at.timestamp():
            return None

    org = (
        await db.execute(
            select(Organization)
            .where(Organization.id == tenant_id)
            .where(Organization.status == "active")
        )
    ).scalar_one_or_none()
    if org is None:
        return None

    membership = (
        await db.execute(
            select(OrganizationMembership)
            .where(OrganizationMembership.tenant_id == tenant_id)
            .where(OrganizationMembership.analyst_id == analyst.id)
            .where(OrganizationMembership.is_active.is_(True))
            .where(OrganizationMembership.status == "active")
        )
    ).scalar_one_or_none()
    if membership is None:
        return None

    role_stmt = (
        select(UserRole.role_name)
        .where(UserRole.tenant_id == tenant_id)
        .where(UserRole.analyst_id == analyst.id)
    )
    role_result = await db.execute(role_stmt)
    raw_roles = [str(role) for role in role_result.scalars().all()]
    if not raw_roles:
        return None
    try:
        roles = validate_roles(raw_roles)
    except ValueError:
        log_event(logger, logging.ERROR, "invalid_persisted_roles", analyst_id=analyst.id)
        return None

    return build_role_context(
        analyst_id=analyst.id,
        email=analyst.email,
        roles=roles,
        auth_type="session",
        principal_type="human",
        tenant_id=tenant_id,
        is_platform_admin=bool(getattr(analyst, "is_platform_admin", False)),
    )


def _extract_session_token(
    x_session_token: str | None,
    authorization: str | None,
) -> str | None:
    bearer_token: str | None = None
    if authorization:
        scheme, _, token = authorization.partition(" ")
        if scheme.lower() != "bearer" or not token.strip():
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Malformed Authorization header.",
            )
        bearer_token = token.strip()

    header_token = x_session_token.strip() if x_session_token and x_session_token.strip() else None
    if header_token and bearer_token and header_token != bearer_token:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Conflicting session credentials.",
        )

    return header_token or bearer_token


async def require_operator_identity(
    request: Request,
    db: AsyncSession = Depends(get_db),
    x_api_key: str | None = Header(default=None, alias="x-api-key"),
    x_session_token: str | None = Header(default=None, alias="x-session-token"),
    authorization: str | None = Header(default=None, alias="Authorization"),
) -> RoleContext:
    """Authenticate either a human operator session or a restricted machine API key."""
    client_host = request.client.host if request.client else "unknown"
    session_token = _extract_session_token(x_session_token, authorization)

    if session_token and x_api_key:
        runtime_metrics.increment("session_failures")
        log_event(
            logger,
            logging.WARNING,
            "conflicting_auth_credentials",
            client_host=client_host,
        )
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Conflicting credentials: cannot combine API key with operator session.",
        )

    if session_token:
        try:
            session_data = await redis_manager.validate_session(session_token)
        except SessionStoreUnavailableError as exc:
            runtime_metrics.increment("session_failures")
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail="Authentication session store temporarily unavailable.",
            ) from exc
        if session_data is None:
            runtime_metrics.increment("session_failures")
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid or expired operator session.",
            )

        if session_data.get("principal_type") not in (None, "human"):
            runtime_metrics.increment("session_failures")
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid session principal type.",
            )

        session_analyst_id = session_data.get("analyst_id")
        session_tenant_id = session_data.get("tenant_id")
        if not session_analyst_id or not session_tenant_id:
            runtime_metrics.increment("session_failures")
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid or expired operator session.",
            )

        await _bind_pg_tenant_context(db, str(session_tenant_id))
        session_created_at = session_data.get("created_at")
        try:
            identity = await _load_role_context_from_db(
                db,
                analyst_id=session_analyst_id,
                tenant_id=str(session_tenant_id),
                email=session_data.get("email"),
                session_created_at=float(session_created_at) if session_created_at is not None else None,
            )
        except TypeError:
            identity = await _load_role_context_from_db(
                db,
                analyst_id=session_analyst_id,
                tenant_id=str(session_tenant_id),
                email=session_data.get("email"),
            )
        if identity is None:
            runtime_metrics.increment("session_failures")
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Operator account or organization membership is inactive or missing.",
            )

        if session_analyst_id != identity.analyst_id or str(session_tenant_id) != str(identity.tenant_id):
            runtime_metrics.increment("session_failures")
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Session identity mismatch.",
            )

        if session_data.get("email") and str(session_data.get("email")).lower() != identity.email.lower():
            runtime_metrics.increment("session_failures")
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Session identity mismatch.",
            )

        identity.session_token = session_token
        request.state.identity = identity
        runtime_metrics.increment("session_validations")
        return identity

    if x_api_key:
        identity = await require_api_key(request=request, db=db, x_api_key=x_api_key)
        request.state.identity = identity
        return identity

    log_event(
        logger,
        logging.WARNING,
        "operator_auth_missing",
        client_host=client_host,
    )
    raise HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Missing operator credentials.",
    )


async def require_human_operator_identity(
    identity: RoleContext = Depends(require_operator_identity),
) -> RoleContext:
    """Require an authenticated human operator session (rejects machine API keys)."""
    if identity.principal_type != "human" or identity.auth_type != "session":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Human operator session required.",
        )
    return identity
