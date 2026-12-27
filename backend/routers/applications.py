"""Tenant-scoped application and machine credential lifecycle APIs."""
from __future__ import annotations

import re
import secrets
from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel, Field, field_validator
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from backend.db.audit_events import append_tenant_audit_event
from backend.db.database import get_tenant_db
from backend.db.models import Application, ApplicationApiKey, AuditEvent, AuditLog
from backend.middleware.auth import require_operator_identity
from backend.middleware.rbac import RoleContext
from backend.security.auth import hash_api_key
from backend.services.policy_runtime import policy_runtime

router = APIRouter(prefix="/applications", tags=["applications"])
_SLUG_RE = re.compile(r"^[a-z0-9][a-z0-9-]{1,62}[a-z0-9]$|^[a-z0-9]{1,2}$")


class ApplicationCreateRequest(BaseModel):
    name: str = Field(..., min_length=1, max_length=255)
    slug: str = Field(..., min_length=2, max_length=64)

    @field_validator("name")
    @classmethod
    def normalize_name(cls, value: str) -> str:
        normalized = value.strip()
        if not normalized:
            raise ValueError("name must not be empty")
        return normalized

    @field_validator("slug")
    @classmethod
    def normalize_slug(cls, value: str) -> str:
        normalized = value.strip().lower()
        if not _SLUG_RE.fullmatch(normalized):
            raise ValueError("slug must contain lowercase letters, numbers, and hyphens")
        return normalized


class ApplicationUpdateRequest(BaseModel):
    name: str | None = Field(default=None, min_length=1, max_length=255)
    status: str | None = Field(default=None, pattern="^(active|suspended)$")

    @field_validator("name")
    @classmethod
    def normalize_name(cls, value: str | None) -> str | None:
        if value is None:
            return None
        normalized = value.strip()
        if not normalized:
            raise ValueError("name must not be empty")
        return normalized


class CredentialCreateRequest(BaseModel):
    name: str = Field(..., min_length=1, max_length=128)
    expires_at: datetime | None = None

    @field_validator("name")
    @classmethod
    def normalize_name(cls, value: str) -> str:
        normalized = value.strip()
        if not normalized:
            raise ValueError("credential name must not be empty")
        return normalized


async def require_application_admin(
    identity: RoleContext = Depends(require_operator_identity),
) -> RoleContext:
    if identity.principal_type != "human" or not identity.has_any_role("ADMIN"):
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="ADMIN role is required.")
    if not identity.tenant_id:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Tenant context is required.")
    return identity


def _serialize_application(application: Application, *, credential_count: int = 0) -> dict[str, object]:
    return {
        "id": application.id,
        "tenant_id": application.tenant_id,
        "name": application.name,
        "slug": application.slug,
        "status": application.status,
        "credential_count": credential_count,
        "created_at": application.created_at.isoformat() if application.created_at else None,
        "updated_at": application.updated_at.isoformat() if application.updated_at else None,
    }


async def _audit(db: AsyncSession, actor: RoleContext, event_type: str, details: dict[str, object]) -> None:
    await append_tenant_audit_event(
        db,
        tenant_id=actor.tenant_id or "",
        event_type=event_type,
        analyst_id=actor.analyst_id,
        conversation_id=None,
        details=details,
    )


@router.get("")
async def list_applications(
    actor: RoleContext = Depends(require_operator_identity),
    db: AsyncSession = Depends(get_tenant_db),
) -> list[dict[str, object]]:
    if not actor.tenant_id:
        raise HTTPException(status_code=403, detail="Tenant context is required.")
    applications = list(
        (await db.execute(select(Application).where(Application.tenant_id == actor.tenant_id).order_by(Application.name.asc())))
        .scalars()
        .all()
    )
    counts = dict(
        (await db.execute(
            select(ApplicationApiKey.application_id, func.count(ApplicationApiKey.id))
            .where(ApplicationApiKey.tenant_id == actor.tenant_id)
            .where(ApplicationApiKey.is_active.is_(True))
            .group_by(ApplicationApiKey.application_id)
        )).all()
    )
    return [_serialize_application(application, credential_count=int(counts.get(application.id, 0))) for application in applications]


@router.post("", status_code=status.HTTP_201_CREATED)
async def create_application(
    payload: ApplicationCreateRequest,
    actor: RoleContext = Depends(require_application_admin),
    db: AsyncSession = Depends(get_tenant_db),
) -> dict[str, object]:
    existing = (
        await db.execute(
            select(Application.id)
            .where(Application.tenant_id == actor.tenant_id)
            .where(Application.slug == payload.slug)
        )
    ).scalar_one_or_none()
    if existing:
        raise HTTPException(status_code=409, detail="Application slug already exists.")
    application = Application(
        tenant_id=actor.tenant_id,
        name=payload.name,
        slug=payload.slug,
        status="active",
    )
    db.add(application)
    await db.flush()
    await _audit(db, actor, "application_registered", {"application_id": application.id, "slug": application.slug})
    await db.commit()
    return _serialize_application(application)


async def _load_application(application_id: str, tenant_id: str | None, db: AsyncSession) -> Application:
    application = (
        await db.execute(
            select(Application)
            .where(Application.id == application_id)
            .where(Application.tenant_id == tenant_id)
        )
    ).scalar_one_or_none()
    if application is None:
        raise HTTPException(status_code=404, detail="Application not found.")
    return application


@router.get("/{application_id}/developer-status")
async def get_developer_status(
    application_id: str,
    actor: RoleContext = Depends(require_operator_identity),
    db: AsyncSession = Depends(get_tenant_db),
) -> dict[str, object]:
    """Return application-scoped onboarding status without exposing secrets."""
    application = await _load_application(application_id, actor.tenant_id, db)
    snapshot = policy_runtime.snapshot()
    return {
        "application": _serialize_application(application),
        "enforcement": {
            "status": "active" if snapshot.enforcement_available else "degraded",
            "available": snapshot.enforcement_available,
            "policy_version": snapshot.version,
            "policy_digest": snapshot.digest,
            "generation": snapshot.generation,
        },
        "credential_contract": "secrets are shown once at creation and never returned again",
    }


@router.get("/{application_id}/activity")
async def get_application_activity(
    application_id: str,
    actor: RoleContext = Depends(require_operator_identity),
    db: AsyncSession = Depends(get_tenant_db),
) -> dict[str, object]:
    """Return bounded, tenant/application-scoped inspection and audit activity."""
    application = await _load_application(application_id, actor.tenant_id, db)
    audit_rows = list(
        (
            await db.execute(
                select(AuditLog)
                .where(AuditLog.tenant_id == actor.tenant_id)
                .where(AuditLog.application_id == application.id)
                .order_by(AuditLog.created_at.desc())
                .limit(50)
            )
        )
        .scalars()
        .all()
    )
    event_rows = list(
        (
            await db.execute(
                select(AuditEvent)
                .where(AuditEvent.tenant_id == actor.tenant_id)
                .order_by(AuditEvent.created_at.desc())
                .limit(100)
            )
        )
        .scalars()
        .all()
    )
    activity: list[dict[str, object]] = [
        {
            "kind": "inspection",
            "id": row.audit_id,
            "event_type": "inspection",
            "decision": row.verdict,
            "score": row.score,
            "evidence_status": "durable",
            "created_at": row.created_at.isoformat() if row.created_at else None,
        }
        for row in audit_rows
    ]
    for row in event_rows:
        details = row.details if isinstance(row.details, dict) else {}
        if details.get("application_id") != application.id:
            continue
        activity.append(
            {
                "kind": "event",
                "id": row.id,
                "event_type": row.event_type,
                "decision": None,
                "score": None,
                "evidence_status": "durable",
                "created_at": row.created_at.isoformat() if row.created_at else None,
            }
        )
    activity.sort(key=lambda item: str(item.get("created_at") or ""), reverse=True)
    return {"application": _serialize_application(application), "activity": activity[:50]}


@router.get("/{application_id}/credentials")
async def list_application_credentials(
    application_id: str,
    actor: RoleContext = Depends(require_operator_identity),
    db: AsyncSession = Depends(get_tenant_db),
) -> list[dict[str, object]]:
    """List credential metadata only; stored secrets are never returned."""
    application = await _load_application(application_id, actor.tenant_id, db)
    rows = list(
        (
            await db.execute(
                select(ApplicationApiKey)
                .where(ApplicationApiKey.tenant_id == actor.tenant_id)
                .where(ApplicationApiKey.application_id == application.id)
                .order_by(ApplicationApiKey.created_at.desc())
                .limit(100)
            )
        )
        .scalars()
        .all()
    )
    return [
        {
            "id": row.id,
            "name": row.name,
            "key_prefix": row.key_prefix,
            "is_active": row.is_active,
            "expires_at": row.expires_at.isoformat() if row.expires_at else None,
            "created_at": row.created_at.isoformat() if row.created_at else None,
        }
        for row in rows
    ]


@router.get("/{application_id}")
async def get_application(
    application_id: str,
    actor: RoleContext = Depends(require_operator_identity),
    db: AsyncSession = Depends(get_tenant_db),
) -> dict[str, object]:
    application = await _load_application(application_id, actor.tenant_id, db)
    count = (
        await db.execute(
            select(func.count(ApplicationApiKey.id))
            .where(ApplicationApiKey.application_id == application.id)
            .where(ApplicationApiKey.tenant_id == actor.tenant_id)
            .where(ApplicationApiKey.is_active.is_(True))
        )
    ).scalar_one()
    return _serialize_application(application, credential_count=int(count or 0))


@router.patch("/{application_id}")
async def update_application(
    application_id: str,
    payload: ApplicationUpdateRequest,
    actor: RoleContext = Depends(require_application_admin),
    db: AsyncSession = Depends(get_tenant_db),
) -> dict[str, object]:
    application = await _load_application(application_id, actor.tenant_id, db)
    if payload.name is not None:
        application.name = payload.name
    if payload.status is not None:
        application.status = payload.status
    await _audit(db, actor, "application_updated", {"application_id": application.id, "status": application.status})
    await db.commit()
    return _serialize_application(application)


@router.post("/{application_id}/credentials", status_code=status.HTTP_201_CREATED)
async def create_application_credential(
    application_id: str,
    payload: CredentialCreateRequest,
    actor: RoleContext = Depends(require_application_admin),
    db: AsyncSession = Depends(get_tenant_db),
) -> dict[str, object]:
    application = await _load_application(application_id, actor.tenant_id, db)
    if application.status != "active":
        raise HTTPException(status_code=409, detail="Credentials cannot be created for a suspended application.")
    duplicate = (
        await db.execute(
            select(ApplicationApiKey.id)
            .where(ApplicationApiKey.tenant_id == actor.tenant_id)
            .where(ApplicationApiKey.application_id == application.id)
            .where(ApplicationApiKey.name == payload.name)
            .where(ApplicationApiKey.is_active.is_(True))
        )
    ).scalar_one_or_none()
    if duplicate:
        raise HTTPException(status_code=409, detail="Credential name already exists.")
    if payload.expires_at and payload.expires_at <= datetime.now(timezone.utc):
        raise HTTPException(status_code=422, detail="expires_at must be in the future.")
    raw_key = f"gx_{secrets.token_urlsafe(32)}"
    credential = ApplicationApiKey(
        tenant_id=actor.tenant_id,
        application_id=application.id,
        name=payload.name,
        key_prefix=raw_key[:16],
        key_hash=hash_api_key(raw_key),
        is_active=True,
        expires_at=payload.expires_at,
    )
    db.add(credential)
    await db.flush()
    await _audit(db, actor, "application_credential_created", {"application_id": application.id, "credential_id": credential.id, "key_prefix": credential.key_prefix})
    await db.commit()
    return {
        "id": credential.id,
        "name": credential.name,
        "key_prefix": credential.key_prefix,
        "secret": raw_key,
        "expires_at": credential.expires_at.isoformat() if credential.expires_at else None,
        "warning": "Store this secret now. GuardAxis will not display it again.",
    }


@router.delete("/{application_id}/credentials/{credential_id}")
async def revoke_application_credential(
    application_id: str,
    credential_id: str,
    actor: RoleContext = Depends(require_application_admin),
    db: AsyncSession = Depends(get_tenant_db),
) -> dict[str, object]:
    credential = (
        await db.execute(
            select(ApplicationApiKey)
            .where(ApplicationApiKey.id == credential_id)
            .where(ApplicationApiKey.application_id == application_id)
            .where(ApplicationApiKey.tenant_id == actor.tenant_id)
        )
    ).scalar_one_or_none()
    if credential is None:
        raise HTTPException(status_code=404, detail="Credential not found.")
    credential.is_active = False
    await _audit(db, actor, "application_credential_revoked", {"application_id": application_id, "credential_id": credential_id})
    await db.commit()
    return {"success": True, "credential_id": credential_id, "status": "revoked"}

