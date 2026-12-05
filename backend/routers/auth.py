"""
Operator session endpoints for GuardAxis.
"""
from __future__ import annotations

import logging
from datetime import datetime, timezone

from fastapi import APIRouter, Depends, Header, HTTPException, Request, status
from pydantic import BaseModel, Field
from sqlalchemy import select, text
from sqlalchemy.ext.asyncio import AsyncSession

from backend.core.logging_utils import log_event
from backend.db.database import get_db
from backend.db.models import AnalystUser, Organization, OrganizationMembership, UserRole
from backend.middleware.auth import require_human_operator_identity
from backend.middleware.rbac import RoleContext, validate_roles
from backend.security.passwords import verify_dummy_password, verify_password
from backend.services.redis_manager import SessionStoreUnavailableError, redis_manager
from config.settings import settings

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/auth", tags=["auth"])
compat_router = APIRouter(tags=["auth"])


class LoginRequest(BaseModel):
    """Operator login request requiring organization_slug, email, and password."""

    organization_slug: str = Field(..., min_length=1, max_length=64)
    email: str = Field(..., min_length=3, max_length=255)
    password: str = Field(..., min_length=1, max_length=256)
    display_name: str | None = Field(default=None, max_length=128)
    requested_role: str | None = Field(default=None, max_length=32)


class LoginResponse(BaseModel):
    """Operator session response."""

    session_token: str
    analyst_id: str
    tenant_id: str
    organization_slug: str
    email: str
    roles: list[str]
    expires_in_seconds: int
    principal_type: str = "human"
    analyst: dict[str, object] | None = None


@router.post("/login", response_model=LoginResponse)
async def login_operator(
    payload: LoginRequest,
    request: Request,
    db: AsyncSession = Depends(get_db),
):
    """Authenticate a provisioned human operator within a specific organization."""
    if payload.requested_role is not None:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Role selection during login is not permitted.",
        )

    org_slug = payload.organization_slug.strip().lower()
    normalized_email = payload.email.strip().lower()
    if not org_slug or not normalized_email or not payload.password:
        verify_dummy_password(payload.password)
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid email or password.",
        )

    org = (
        await db.execute(
            select(Organization)
            .where(Organization.slug == org_slug)
            .where(Organization.status == "active")
        )
    ).scalar_one_or_none()
    if org is None:
        verify_dummy_password(payload.password)
        log_event(logger, logging.WARNING, "operator_login_failed", reason="invalid_credentials")
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid email or password.",
        )

    stmt = select(AnalystUser).where(AnalystUser.email == normalized_email)
    analyst = (await db.execute(stmt)).scalar_one_or_none()

    if analyst is None:
        verify_dummy_password(payload.password)
        log_event(logger, logging.WARNING, "operator_login_failed", reason="invalid_credentials")
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid email or password.",
        )

    if not analyst.is_active or getattr(analyst, "status", "active") != "active":
        verify_dummy_password(payload.password)
        log_event(
            logger,
            logging.WARNING,
            "operator_login_failed",
            analyst_id=analyst.id,
            reason="account_inactive",
        )
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid email or password.",
        )

    if not verify_password(payload.password, analyst.password_hash):
        log_event(
            logger,
            logging.WARNING,
            "operator_login_failed",
            analyst_id=analyst.id,
            reason="invalid_credentials",
        )
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid email or password.",
        )

    bind = db.get_bind() if hasattr(db, "get_bind") else None
    if bind is not None and bind.dialect.name == "postgresql":
        await db.execute(
            text("SELECT pg_catalog.set_config('app.current_tenant_id', :tenant_id, true)"),
            {"tenant_id": org.id},
        )

    membership = (
        await db.execute(
            select(OrganizationMembership)
            .where(OrganizationMembership.tenant_id == org.id)
            .where(OrganizationMembership.analyst_id == analyst.id)
            .where(OrganizationMembership.is_active.is_(True))
            .where(OrganizationMembership.status == "active")
        )
    ).scalar_one_or_none()
    if membership is None:
        log_event(
            logger,
            logging.WARNING,
            "operator_login_failed",
            analyst_id=analyst.id,
            reason="invalid_credentials",
        )
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid email or password.",
        )

    role_stmt = (
        select(UserRole.role_name)
        .where(UserRole.tenant_id == org.id)
        .where(UserRole.analyst_id == analyst.id)
    )
    raw_roles = [str(role) for role in (await db.execute(role_stmt)).scalars().all()]
    try:
        roles = validate_roles(raw_roles)
    except ValueError:
        log_event(logger, logging.ERROR, "operator_login_invalid_roles", analyst_id=analyst.id)
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid email or password.",
        )

    analyst.last_login_at = datetime.now(timezone.utc)
    await db.commit()

    try:
        token = await redis_manager.create_session(
            analyst_id=analyst.id,
            tenant_id=org.id,
            email=analyst.email,
            roles=roles,
            ttl_seconds=settings.SESSION_TTL_SECONDS,
            ip_address=request.client.host if request.client else None,
            user_agent=request.headers.get("user-agent"),
        )
    except SessionStoreUnavailableError as exc:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Authentication session store temporarily unavailable.",
        ) from exc
    log_event(logger, logging.INFO, "operator_login", analyst_id=analyst.id, tenant_id=org.id)
    return LoginResponse(
        session_token=token,
        analyst_id=analyst.id,
        tenant_id=org.id,
        organization_slug=org.slug,
        email=analyst.email,
        roles=roles,
        expires_in_seconds=settings.SESSION_TTL_SECONDS,
        principal_type="human",
        analyst={
            "id": analyst.id,
            "tenant_id": org.id,
            "organization_slug": org.slug,
            "email": analyst.email,
            "display_name": analyst.display_name,
            "role": roles[0],
            "roles": roles,
        },
    )


@router.get("/me")
async def get_current_operator(
    identity: RoleContext = Depends(require_human_operator_identity),
):
    """Return the current authenticated human operator identity."""
    return {
        "analyst_id": identity.analyst_id,
        "tenant_id": identity.tenant_id,
        "application_id": identity.application_id,
        "email": identity.email,
        "roles": identity.roles,
        "permissions": sorted(identity.permissions),
        "auth_type": identity.auth_type,
        "principal_type": identity.principal_type,
        "is_platform_admin": identity.is_platform_admin,
    }


@router.post("/logout")
async def logout_operator(
    identity: RoleContext = Depends(require_human_operator_identity),
    x_session_token: str | None = Header(default=None, alias="x-session-token"),
):
    """Revoke the current human operator session token."""
    token_to_revoke = identity.session_token or x_session_token
    if token_to_revoke:
        try:
            await redis_manager.revoke_session(token_to_revoke)
        except SessionStoreUnavailableError as exc:
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail="Authentication session store temporarily unavailable.",
            ) from exc
    return {"success": True}


@compat_router.post("/login", response_model=LoginResponse)
async def login_operator_compat(
    payload: LoginRequest,
    request: Request,
    db: AsyncSession = Depends(get_db),
):
    """Compatibility alias for the Day 4 console contract: POST /api/login."""
    return await login_operator(payload=payload, request=request, db=db)


@compat_router.get("/me")
async def get_current_operator_compat(
    identity: RoleContext = Depends(require_human_operator_identity),
):
    """Compatibility alias for GET /api/me."""
    return await get_current_operator(identity=identity)


@compat_router.post("/logout")
async def logout_operator_compat(
    identity: RoleContext = Depends(require_human_operator_identity),
    x_session_token: str | None = Header(default=None, alias="x-session-token"),
):
    """Compatibility alias for POST /api/logout."""
    return await logout_operator(identity=identity, x_session_token=x_session_token)
