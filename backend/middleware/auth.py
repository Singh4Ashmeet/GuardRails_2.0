"""
Combined API key and session-based operator authentication.
"""
from __future__ import annotations

import logging

from fastapi import Depends, Header, HTTPException, Request, status
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from backend.core.logging_utils import log_event
from backend.core.metrics import runtime_metrics
from backend.db.database import get_db
from backend.db.models import AnalystUser, UserRole
from backend.middleware.rbac import RoleContext, build_role_context
from backend.security.auth import require_api_key
from backend.services.redis_manager import redis_manager

logger = logging.getLogger(__name__)


async def _load_role_context_from_db(
    db: AsyncSession,
    *,
    analyst_id: str | None = None,
    email: str | None = None,
) -> RoleContext | None:
    stmt = select(AnalystUser)
    if analyst_id:
        stmt = stmt.where(AnalystUser.id == analyst_id)
    elif email:
        stmt = stmt.where(AnalystUser.email == email)
    else:
        return None

    result = await db.execute(stmt)
    analyst = result.scalar_one_or_none()
    if analyst is None or not analyst.is_active:
        return None

    role_stmt = select(UserRole.role_name).where(UserRole.analyst_id == analyst.id)
    role_result = await db.execute(role_stmt)
    roles = [str(role).upper() for role in role_result.scalars().all()] or ["ANALYST"]
    return build_role_context(
        analyst_id=analyst.id,
        email=analyst.email,
        roles=roles,
        auth_type="session",
    )


async def require_operator_identity(
    request: Request,
    db: AsyncSession = Depends(get_db),
    x_api_key: str | None = Header(default=None, alias="x-api-key"),
    x_session_token: str | None = Header(default=None, alias="x-session-token"),
    authorization: str | None = Header(default=None, alias="Authorization"),
) -> RoleContext:
    """Allow either a validated session token or the existing machine API key."""
    client_host = request.client.host if request.client else "unknown"
    bearer_token: str | None = None
    if authorization:
        scheme, _, token = authorization.partition(" ")
        if scheme.lower() == "bearer" and token.strip():
            bearer_token = token.strip()

    session_token = x_session_token or bearer_token
    if session_token:
        session_data = await redis_manager.validate_session(session_token)
        if session_data is None:
            runtime_metrics.increment("session_failures")
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid or expired operator session.",
            )

        identity = await _load_role_context_from_db(
            db,
            analyst_id=session_data.get("analyst_id"),
            email=session_data.get("email"),
        )
        if identity is None:
            runtime_metrics.increment("session_failures")
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Operator account is inactive or missing.",
            )

        identity.session_token = session_token
        request.state.identity = identity
        runtime_metrics.increment("session_validations")
        return identity

    if x_api_key:
        await require_api_key(request=request, x_api_key=x_api_key)
        identity = build_role_context(
            analyst_id="system",
            email="system@guardaxis.local",
            roles=["ADMIN"],
            auth_type="api_key",
        )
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
