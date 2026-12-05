"""
API key authentication for protected GuardAxis endpoints.
"""
from __future__ import annotations

import hashlib
import hmac
import logging
from datetime import datetime, timezone

from fastapi import Depends, Header, HTTPException, Request, status
from sqlalchemy import select, text
from sqlalchemy.ext.asyncio import AsyncSession

from backend.core.logging_utils import log_event
from backend.core.metrics import runtime_metrics
from backend.db.database import get_db
from backend.db.models import Application, ApplicationApiKey, Organization
from backend.middleware.rbac import RoleContext, build_machine_context
from config.settings import settings

logger = logging.getLogger(__name__)


def hash_api_key(raw_key: str) -> str:
    """Return SHA-256 hex digest of an application API key."""
    return hashlib.sha256(raw_key.encode("utf-8")).hexdigest()


def _is_valid_api_key(candidate: str | None, valid_keys: set[str]) -> bool:
    """Compare candidate API key against all configured keys in constant time."""
    if not isinstance(candidate, str) or not candidate or not valid_keys:
        return False
    candidate_bytes = candidate.encode("utf-8")
    matched = False
    for key in valid_keys:
        if hmac.compare_digest(candidate_bytes, key.encode("utf-8")):
            matched = True
    return matched


async def require_api_key(
    request: Request,
    db: AsyncSession | None = Depends(get_db),
    x_api_key: str | None = Header(default=None, alias="x-api-key"),
) -> RoleContext:
    """
    Enforce x-api-key authentication for protected machine routes.

    Resolves DB-backed application_api_keys bound to a single (tenant_id, application_id).
    Legacy env API_KEYS are restricted to local/development/test environments only.
    """
    client_host = request.client.host if request.client else "unknown"

    if settings.auth_bypass_enabled and client_host in {"127.0.0.1", "::1", "testclient"}:
        request.state.api_key_auth = "bypass"
        log_event(
            logger,
            logging.WARNING,
            "auth_bypass_enabled",
            client_host=client_host,
        )
        ctx = build_machine_context(machine_id="machine:bypass")
        request.state.identity = ctx
        return ctx

    if db is not None and isinstance(x_api_key, str) and x_api_key.strip():
        key_hash = hash_api_key(x_api_key.strip())
        bind = db.get_bind() if hasattr(db, "get_bind") else None
        if bind is not None and bind.dialect.name == "postgresql":
            fn_row = None
            try:
                fn_row = (
                    await db.execute(
                        text(
                            "SELECT tenant_id, application_id, key_is_active, expires_at, app_status, org_status "
                            "FROM public.fn_resolve_api_key_principal(:key_hash)"
                        ),
                        {"key_hash": key_hash},
                    )
                ).first()
            except Exception:
                fn_row = None
            if fn_row is not None:
                tenant_id, application_id, key_is_active, expires_at, app_status, org_status = fn_row
                now = datetime.now(timezone.utc)
                if expires_at is not None and expires_at.tzinfo is None:
                    expires_at = expires_at.replace(tzinfo=timezone.utc)
                if (
                    key_is_active
                    and app_status == "active"
                    and org_status == "active"
                    and (expires_at is None or expires_at > now)
                ):
                    await db.execute(
                        text("SELECT pg_catalog.set_config('app.current_tenant_id', :tenant_id, true)"),
                        {"tenant_id": tenant_id},
                    )
                    request.state.api_key_auth = "validated"
                    ctx = build_machine_context(
                        machine_id=f"app:{application_id}",
                        tenant_id=tenant_id,
                        application_id=application_id,
                    )
                    request.state.identity = ctx
                    return ctx

        stmt = (
            select(ApplicationApiKey, Application, Organization)
            .join(
                Application,
                (Application.tenant_id == ApplicationApiKey.tenant_id)
                & (Application.id == ApplicationApiKey.application_id),
            )
            .join(Organization, Organization.id == ApplicationApiKey.tenant_id)
            .where(ApplicationApiKey.key_hash == key_hash)
        )
        try:
            row = (await db.execute(stmt)).first()
        except Exception:
            if not settings.is_local_env:
                raise
            row = None
        if row is not None and len(row) == 3:
            api_key_obj, app_obj, org_obj = row
            now = datetime.now(timezone.utc)
            expires_at = getattr(api_key_obj, "expires_at", None)
            if expires_at is not None and expires_at.tzinfo is None:
                expires_at = expires_at.replace(tzinfo=timezone.utc)
            if (
                api_key_obj.is_active
                and app_obj.status == "active"
                and org_obj.status == "active"
                and (expires_at is None or expires_at > now)
            ):
                request.state.api_key_auth = "validated"
                ctx = build_machine_context(
                    machine_id=f"app:{api_key_obj.application_id}",
                    tenant_id=api_key_obj.tenant_id,
                    application_id=api_key_obj.application_id,
                )
                request.state.identity = ctx
                return ctx

    if settings.is_local_env and _is_valid_api_key(x_api_key, settings.effective_api_keys):
        request.state.api_key_auth = "validated"
        ctx = build_machine_context()
        request.state.identity = ctx
        return ctx

    runtime_metrics.increment("api_key_failures")
    log_event(
        logger,
        logging.WARNING,
        "api_key_auth_failed",
        client_host=client_host,
        has_key=bool(x_api_key),
    )
    raise HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Missing or invalid x-api-key header.",
    )
