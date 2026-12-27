"""Authenticated signed-policy retrieval for machine enforcement clients."""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy.ext.asyncio import AsyncSession

from backend.db.database import get_db
from backend.db.models import FailurePolicyBundle, FailurePolicyState
from backend.middleware.rbac import RoleContext
from backend.security.auth import require_api_key
from backend.services.failure_policy_registry import (
    FailurePolicyError,
    FailurePolicyRegistry,
    _parse_bundle_bytes,
)
from backend.services.failure_policy_tooling import parse_trusted_keys_env
from config.settings import settings

router = APIRouter(prefix="/policy", tags=["policy"])


def _authenticated_scope_matches(
    identity: RoleContext,
    requested_tenant_id: str | None,
    requested_application_id: str | None,
) -> None:
    """Reject caller-supplied scope unless it matches authenticated identity."""
    if not identity.tenant_id or not identity.application_id:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="A tenant-bound application API key is required for policy retrieval.",
        )
    if requested_tenant_id is not None and requested_tenant_id != identity.tenant_id:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Tenant scope mismatch.")
    if requested_application_id is not None and requested_application_id != identity.application_id:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Application scope mismatch.")


async def _load_current_bundle(
    *,
    identity: RoleContext,
    db: AsyncSession,
    requested_tenant_id: str | None,
    requested_application_id: str | None,
    bundle_id: str | None = None,
) -> dict[str, Any]:
    _authenticated_scope_matches(identity, requested_tenant_id, requested_application_id)

    state = await db.get(FailurePolicyState, DurableStateKey)
    if state is None or not state.active_bundle_id:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="No active policy is available.")
    selected_id = bundle_id or state.active_bundle_id
    if bundle_id is not None and bundle_id != state.active_bundle_id:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Policy bundle not available.")
    record = await db.get(FailurePolicyBundle, selected_id)
    if record is None or record.verification_status != "activated":
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Policy bundle not available.")

    try:
        bundle = _parse_bundle_bytes(bytes(record.bundle_bytes))
        trusted = parse_trusted_keys_env(settings.FAILURE_POLICY_TRUSTED_KEYS)
        revoked = {item.strip() for item in settings.FAILURE_POLICY_REVOKED_KEYS.split(",") if item.strip()}
        verifier = FailurePolicyRegistry(trusted, revoked_keys=revoked)
        verifier._validate_bundle(
            bundle,
            datetime.now(timezone.utc),
            expected_tenant_id=identity.tenant_id,
            expected_application_id=identity.application_id,
        )
    except (FailurePolicyError, ValueError, TypeError) as exc:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="The active policy failed local verification.",
        ) from exc

    return {
        "bundle": bundle,
        "bundle_id": record.bundle_id,
        "failure_policy_version": record.failure_policy_version,
        "bundle_digest": record.bundle_digest,
        "source": "guardaxis-control-plane",
    }


DurableStateKey = "failure_policy"


@router.get("/current")
async def get_current_policy(
    identity: RoleContext = Depends(require_api_key),
    db: AsyncSession = Depends(get_db),
    tenant_id: str | None = Query(default=None),
    application_id: str | None = Query(default=None),
) -> dict[str, Any]:
    """Return the active policy only to its authenticated application principal."""
    return await _load_current_bundle(
        identity=identity,
        db=db,
        requested_tenant_id=tenant_id,
        requested_application_id=application_id,
    )


@router.get("/bundles/{bundle_id}")
async def get_policy_bundle(
    bundle_id: str,
    identity: RoleContext = Depends(require_api_key),
    db: AsyncSession = Depends(get_db),
    tenant_id: str | None = Query(default=None),
    application_id: str | None = Query(default=None),
) -> dict[str, Any]:
    """Return only the currently active immutable bundle; no arbitrary history fetch."""
    return await _load_current_bundle(
        identity=identity,
        db=db,
        requested_tenant_id=tenant_id,
        requested_application_id=application_id,
        bundle_id=bundle_id,
    )
