"""
Canonical AuditEvent serialization, hashing, and chain verification (Q2.1.3.4b).

Chain versions:
- chain_version = 1 (legacy): sha256(f"{prev_hash}{event_type}:{analyst_id}:{conversation_id}:{details}")
- chain_version = 2 (canonical): sha256(
      f"v2|{prev_hash}|{audit_scope}|{tenant_id or ''}|{event_type}|"
      f"{analyst_id or ''}|{conversation_id or ''}|{canonical_json(details)}"
  )
"""
from __future__ import annotations

import hashlib
import json
import uuid
from typing import Any

from sqlalchemy import select, text
from sqlalchemy.ext.asyncio import AsyncSession

from backend.db.models import AuditEvent

GENESIS_HASH = "0" * 64
ALLOWED_AUDIT_SCOPES: frozenset[str] = frozenset({"tenant", "platform"})

CONTROL_PLANE_EVENT_TYPES: frozenset[str] = frozenset(
    {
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
    }
)


async def append_platform_audit_event(
    db: AsyncSession,
    *,
    event_type: str,
    details: dict[str, Any] | None = None,
) -> AuditEvent:
    """Append a safe platform event using the existing canonical AuditEvent chain.

    Policy lifecycle events contain only identifiers, versions, digests, and safe
    reason categories. PostgreSQL advisory locking serializes the platform chain
    across processes; SQLite relies on its transaction writer serialization.
    """
    bind = db.get_bind()
    if getattr(getattr(bind, "dialect", None), "name", None) == "postgresql":
        await db.execute(
            text(
                "SELECT pg_catalog.pg_advisory_xact_lock(" \
                "pg_catalog.hashtextextended('audit_chain:platform', 0))"
            )
        )
    row = (
        await db.execute(
            select(AuditEvent.content_hash, AuditEvent.chain_seq)
            .where(AuditEvent.audit_scope == "platform")
            .where(AuditEvent.tenant_id.is_(None))
            .order_by(AuditEvent.chain_seq.desc().nullslast(), AuditEvent.created_at.desc(), AuditEvent.id.desc())
            .limit(1)
        )
    ).first()
    prev_hash = row[0] if row else GENESIS_HASH
    next_seq = (int(row[1]) + 1) if row and row[1] is not None else 1
    safe_details = dict(details or {})
    content_hash = compute_audit_event_hash_v2(
        prev_hash=prev_hash,
        audit_scope="platform",
        tenant_id=None,
        event_type=event_type,
        analyst_id=None,
        conversation_id=None,
        details=safe_details,
    )
    event = AuditEvent(
        id=uuid.uuid4().hex,
        audit_scope="platform",
        chain_version=2,
        chain_seq=next_seq,
        tenant_id=None,
        event_type=event_type,
        analyst_id=None,
        conversation_id=None,
        details=safe_details,
        prev_hash=prev_hash,
        content_hash=content_hash,
    )
    db.add(event)
    await db.flush()
    return event


def canonical_json(details: dict[str, Any] | None) -> str:
    """Serialize details to compact, UTF-8, lexicographically key-sorted JSON."""
    payload = details if details is not None else {}
    if not isinstance(payload, dict):
        raise ValueError("AuditEvent details must be a JSON object.")
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def compute_audit_event_hash_v1(
    *,
    prev_hash: str,
    event_type: str,
    analyst_id: str | None,
    conversation_id: str | None,
    details: dict[str, Any] | None,
) -> str:
    """Legacy v1 AuditEvent hash formula (read-only verification of historical records)."""
    payload = f"{event_type}:{analyst_id}:{conversation_id}:{details if details is not None else {}}"
    return hashlib.sha256(f"{prev_hash}{payload}".encode("utf-8")).hexdigest()


def compute_audit_event_hash_v2(
    *,
    prev_hash: str,
    audit_scope: str,
    tenant_id: str | None,
    event_type: str,
    analyst_id: str | None,
    conversation_id: str | None,
    details: dict[str, Any] | None,
) -> str:
    """Canonical v2 AuditEvent hash formula matching PostgreSQL fn_append_control_plane_audit_event."""
    if audit_scope not in ALLOWED_AUDIT_SCOPES:
        raise ValueError(f"Unsupported audit_scope: {audit_scope!r}")
    if audit_scope == "tenant" and not tenant_id:
        raise ValueError("tenant_id is required for tenant-scoped AuditEvent.")
    if audit_scope == "platform" and tenant_id is not None:
        raise ValueError("tenant_id must be NULL for platform-scoped AuditEvent.")

    canonical_details = canonical_json(details)
    preimage = (
        f"v2|{prev_hash}|{audit_scope}|{tenant_id or ''}|{event_type}|"
        f"{analyst_id or ''}|{conversation_id or ''}|{canonical_details}"
    )
    return hashlib.sha256(preimage.encode("utf-8")).hexdigest()


async def append_tenant_audit_event(
    db: AsyncSession,
    *,
    tenant_id: str,
    event_type: str,
    analyst_id: str | None,
    conversation_id: str | None,
    details: dict[str, Any] | None = None,
) -> AuditEvent:
    """Append a canonical v2 tenant-scoped AuditEvent using the caller's guardaxis_app session."""
    if not tenant_id:
        raise ValueError("tenant_id is required for tenant-scoped AuditEvent.")
    safe_details = dict(details or {})

    bind = db.get_bind()
    if getattr(getattr(bind, "dialect", None), "name", None) == "postgresql":
        # Tenant chains are independent. Serialize only this tenant's head
        # within the current transaction, matching the platform append path.
        await db.execute(
            text(
                "SELECT pg_catalog.pg_advisory_xact_lock("
                "pg_catalog.hashtextextended(:lock_key, 0))"
            ),
            {"lock_key": f"audit_chain:tenant:{tenant_id}"},
        )

    stmt = (
        select(AuditEvent.content_hash, AuditEvent.chain_seq)
        .where(AuditEvent.audit_scope == "tenant")
        .where(AuditEvent.tenant_id == tenant_id)
        .order_by(AuditEvent.chain_seq.desc().nullslast(), AuditEvent.created_at.desc(), AuditEvent.id.desc())
        .limit(1)
    )
    row = (await db.execute(stmt)).first()
    prev_hash = row[0] if row else GENESIS_HASH
    next_seq = (int(row[1]) + 1) if (row and row[1] is not None) else 1

    content_hash = compute_audit_event_hash_v2(
        prev_hash=prev_hash,
        audit_scope="tenant",
        tenant_id=tenant_id,
        event_type=event_type,
        analyst_id=analyst_id,
        conversation_id=conversation_id,
        details=safe_details,
    )
    event = AuditEvent(
        id=uuid.uuid4().hex,
        audit_scope="tenant",
        chain_version=2,
        chain_seq=next_seq,
        tenant_id=tenant_id,
        event_type=event_type,
        analyst_id=analyst_id,
        conversation_id=conversation_id,
        details=safe_details,
        prev_hash=prev_hash,
        content_hash=content_hash,
    )
    db.add(event)
    await db.flush()
    return event


def verify_audit_event_chain(events: list[AuditEvent]) -> tuple[bool, str | None]:
    """
    Verify an ordered list of AuditEvent rows within a single chain scope.

    Supports both historical chain_version=1 rows and canonical chain_version=2 rows.
    """
    expected_prev = GENESIS_HASH
    prev_seq: int | None = None

    for event in events:
        if event.prev_hash != expected_prev:
            return False, f"prev_hash mismatch on event {event.id}"

        version = getattr(event, "chain_version", 1) or 1
        if version == 1:
            expected_hash = compute_audit_event_hash_v1(
                prev_hash=event.prev_hash,
                event_type=event.event_type,
                analyst_id=event.analyst_id,
                conversation_id=event.conversation_id,
                details=event.details,
            )
        elif version == 2:
            if event.chain_seq is not None:
                if prev_seq is not None and event.chain_seq != prev_seq + 1:
                    return False, f"chain_seq gap on event {event.id}"
                prev_seq = event.chain_seq
            expected_hash = compute_audit_event_hash_v2(
                prev_hash=event.prev_hash,
                audit_scope=event.audit_scope,
                tenant_id=event.tenant_id,
                event_type=event.event_type,
                analyst_id=event.analyst_id,
                conversation_id=event.conversation_id,
                details=event.details,
            )
        else:
            return False, f"unsupported chain_version {version} on event {event.id}"

        if event.content_hash != expected_hash:
            return False, f"content_hash mismatch on event {event.id}"
        expected_prev = event.content_hash

    return True, None
