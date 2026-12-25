"""Authenticated SDK event ingestion into the tenant audit chain."""
from __future__ import annotations

import json
import re
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel, ConfigDict, Field, field_validator
from sqlalchemy.ext.asyncio import AsyncSession

from backend.db.audit_events import append_tenant_audit_event
from backend.db.database import get_tenant_db
from backend.middleware.rbac import RoleContext
from backend.security.auth import require_api_key

router = APIRouter(prefix="/events", tags=["events"])
_EVENT_TYPE_RE = re.compile(r"^[a-z0-9_.:-]{1,64}$")
_SENSITIVE_KEY_RE = re.compile(
    r"(?:password|secret|token|credential|private[_-]?key|api[_-]?key)",
    re.IGNORECASE,
)


class EventIngestRequest(BaseModel):
    """Bounded event envelope emitted by the embedded SDK."""

    model_config = ConfigDict(extra="ignore")

    event_id: str = Field(..., min_length=8, max_length=128)
    event_type: str = Field(..., min_length=1, max_length=64)
    occurred_at: str = Field(..., max_length=64)
    application_id: str = Field(..., min_length=1, max_length=128)
    conversation_id: str | None = Field(default=None, max_length=128)
    payload: dict[str, Any] = Field(default_factory=dict)

    @field_validator("event_id", "application_id", "conversation_id", mode="before")
    @classmethod
    def normalize_identifier(cls, value: object) -> str | None:
        if value is None:
            return None
        normalized = str(value).strip()
        if not normalized:
            raise ValueError("identifier must not be empty")
        return normalized

    @field_validator("event_type")
    @classmethod
    def validate_event_type(cls, value: str) -> str:
        normalized = value.strip().lower()
        if not _EVENT_TYPE_RE.fullmatch(normalized):
            raise ValueError("event_type contains unsupported characters")
        return normalized

    @field_validator("payload")
    @classmethod
    def bound_payload(cls, value: dict[str, Any]) -> dict[str, Any]:
        sanitized = _safe_payload(value)
        encoded = json.dumps(sanitized, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
        if len(encoded.encode("utf-8")) > 32_768:
            raise ValueError("payload exceeds the maximum size")
        return sanitized


class EventIngestResponse(BaseModel):
    accepted: bool
    event_id: str
    audit_event_id: str
    chain_seq: int | None = None
    content_hash: str


@router.post("", response_model=EventIngestResponse, status_code=status.HTTP_202_ACCEPTED)
async def ingest_sdk_event(
    request: EventIngestRequest,
    identity: RoleContext = Depends(require_api_key),
    db: AsyncSession = Depends(get_tenant_db),
) -> EventIngestResponse:
    """Persist an SDK event as a canonical tenant-scoped audit event."""
    tenant_id = identity.tenant_id
    if not tenant_id:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="A tenant-bound application API key is required for event ingestion.",
        )
    if identity.application_id and request.application_id != identity.application_id:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="application_id does not match the authenticated API key.",
        )

    try:
        event = await append_tenant_audit_event(
            db,
            tenant_id=tenant_id,
            event_type=f"sdk.{request.event_type}",
            analyst_id=None,
            conversation_id=request.conversation_id,
            details={
                "sdk_event_id": request.event_id,
                "occurred_at": request.occurred_at,
                "application_id": request.application_id,
                "payload": request.payload,
            },
        )
        await db.commit()
    except Exception as exc:
        await db.rollback()
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Event could not be persisted.",
        ) from exc

    return EventIngestResponse(
        accepted=True,
        event_id=request.event_id,
        audit_event_id=event.id,
        chain_seq=event.chain_seq,
        content_hash=event.content_hash,
    )


def _safe_payload(value: Any, *, depth: int = 0) -> Any:
    """Redact secrets and bound untrusted SDK payloads before hashing/persisting."""
    if depth > 5:
        return "[TRUNCATED]"
    if isinstance(value, dict):
        output: dict[str, Any] = {}
        for key, item in list(value.items())[:50]:
            name = str(key)[:128]
            output[name] = "[REDACTED]" if _SENSITIVE_KEY_RE.search(name) else _safe_payload(item, depth=depth + 1)
        return output
    if isinstance(value, list):
        return [_safe_payload(item, depth=depth + 1) for item in value[:50]]
    if isinstance(value, str):
        return value[:2_000]
    if value is None or isinstance(value, (bool, int, float)):
        return value
    return str(value)[:500]
