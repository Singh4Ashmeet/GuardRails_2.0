"""
Operator session endpoints for the Day 3 console.
"""
from __future__ import annotations

import logging
from datetime import datetime, timezone

from fastapi import APIRouter, Depends, Header, HTTPException, Request
from pydantic import BaseModel, Field
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from backend.core.logging_utils import log_event
from backend.db.database import get_db
from backend.db.models import AnalystUser, UserRole
from backend.middleware.auth import require_operator_identity
from backend.middleware.rbac import RoleContext
from backend.security.auth import require_api_key
from backend.services.redis_manager import redis_manager
from config.settings import settings

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/auth", tags=["auth"])
compat_router = APIRouter(tags=["auth"])


class LoginRequest(BaseModel):
    """Operator login request."""

    email: str = Field(..., max_length=255)
    password: str | None = Field(default=None, max_length=256)
    display_name: str | None = Field(default=None, max_length=128)
    requested_role: str | None = Field(default=None, max_length=32)


class LoginResponse(BaseModel):
    """Operator session response."""

    session_token: str
    analyst_id: str
    email: str
    roles: list[str]
    expires_in_seconds: int
    analyst: dict[str, object] | None = None


async def _ensure_operator(
    db: AsyncSession,
    *,
    email: str,
    display_name: str | None,
    requested_role: str | None,
) -> AnalystUser:
    stmt = select(AnalystUser).where(AnalystUser.email == email)
    result = await db.execute(stmt)
    analyst = result.scalar_one_or_none()
    if analyst is not None:
        return analyst

    if not settings.AUTO_BOOTSTRAP_ANALYSTS or not settings.is_local_env:
        raise HTTPException(status_code=404, detail="Operator account not found.")

    analyst_count_stmt = select(func.count()).select_from(AnalystUser)
    analyst_count = (await db.execute(analyst_count_stmt)).scalar_one() or 0
    bootstrap_role = (
        "ADMIN"
        if analyst_count == 0 or email == settings.DEFAULT_BOOTSTRAP_ADMIN_EMAIL
        else (requested_role or "ANALYST").upper()
    )
    analyst = AnalystUser(
        email=email,
        display_name=display_name or email.split("@", 1)[0].replace(".", " ").title(),
        team="guardaxis",
        status="active",
        is_active=True,
    )
    db.add(analyst)
    await db.flush()
    db.add(UserRole(analyst_id=analyst.id, role_name=bootstrap_role))
    await db.commit()
    await db.refresh(analyst)
    return analyst


@router.post("/login", response_model=LoginResponse, dependencies=[Depends(require_api_key)])
async def login_operator(
    payload: LoginRequest,
    request: Request,
    db: AsyncSession = Depends(get_db),
):
    """Create an operator session token for the console."""
    analyst = await _ensure_operator(
        db,
        email=payload.email.strip().lower(),
        display_name=payload.display_name,
        requested_role=payload.requested_role,
    )
    role_stmt = select(UserRole.role_name).where(UserRole.analyst_id == analyst.id)
    role_result = await db.execute(role_stmt)
    roles = [str(role).upper() for role in role_result.scalars().all()] or ["ANALYST"]
    analyst.last_login_at = datetime.now(timezone.utc)
    await db.commit()

    token = await redis_manager.create_session(
        analyst_id=analyst.id,
        email=analyst.email,
        roles=roles,
        ttl_seconds=settings.SESSION_TTL_SECONDS,
        ip_address=request.client.host if request.client else None,
        user_agent=request.headers.get("user-agent"),
    )
    log_event(logger, logging.INFO, "operator_login", analyst_id=analyst.id, email=analyst.email)
    return LoginResponse(
        session_token=token,
        analyst_id=analyst.id,
        email=analyst.email,
        roles=roles,
        expires_in_seconds=settings.SESSION_TTL_SECONDS,
        analyst={
            "id": analyst.id,
            "email": analyst.email,
            "display_name": analyst.display_name,
            "role": roles[0] if roles else "ANALYST",
            "roles": roles,
        },
    )


@router.get("/me")
async def get_current_operator(identity: RoleContext = Depends(require_operator_identity)):
    """Return the current operator identity."""
    return {
        "analyst_id": identity.analyst_id,
        "email": identity.email,
        "roles": identity.roles,
        "permissions": sorted(identity.permissions),
        "auth_type": identity.auth_type,
    }


@router.post("/logout")
async def logout_operator(
    identity: RoleContext = Depends(require_operator_identity),
    x_session_token: str | None = Header(default=None, alias="x-session-token"),
):
    """Revoke the current session token."""
    if identity.auth_type == "session" and identity.session_token:
        await redis_manager.revoke_session(identity.session_token)
    elif identity.auth_type == "session" and x_session_token:
        await redis_manager.revoke_session(x_session_token)
    return {"success": True}


@compat_router.post("/login", response_model=LoginResponse, dependencies=[Depends(require_api_key)])
async def login_operator_compat(
    payload: LoginRequest,
    request: Request,
    db: AsyncSession = Depends(get_db),
):
    """Compatibility alias for the Day 4 console contract: POST /api/login."""
    return await login_operator(payload=payload, request=request, db=db)


@compat_router.get("/me")
async def get_current_operator_compat(
    identity: RoleContext = Depends(require_operator_identity),
):
    """Compatibility alias for GET /api/me."""
    return await get_current_operator(identity=identity)


@compat_router.post("/logout")
async def logout_operator_compat(
    identity: RoleContext = Depends(require_operator_identity),
):
    """Compatibility alias for POST /api/logout."""
    return await logout_operator(identity=identity, x_session_token=None)
