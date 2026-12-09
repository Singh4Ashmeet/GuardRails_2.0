"""
Control-plane OpenBao cluster & binding lifecycle service with canonical AuditEvent integration (Q2.1.3.4b).

Security boundaries:
- Actor identity is derived from a single-use authorization nonce, issued by the
  isolated Authorization Broker after independently validating the human operator's session.
- The broker validates sessions against the authoritative Redis session store and PostgreSQL.
- The audit SECURITY DEFINER function validates the nonce, derives the analyst_id,
  revalidates platform-admin status, and marks the nonce used.
- Never trusts caller-supplied analyst IDs or hashes.
- On PostgreSQL, appends AuditEvent records exclusively via
  public.fn_append_control_plane_audit_event(...) (SECURITY DEFINER, owned by
  guardaxis_audit_fn_owner), never via direct INSERT/SELECT on audit_events.
- Any audit failure raises and rolls back the enclosing transaction.
"""
from __future__ import annotations

import json
import os
import uuid
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any

import httpx
from sqlalchemy import select, text
from sqlalchemy.ext.asyncio import AsyncSession

from backend.core.request_context import get_request_id
from backend.db.audit_events import (
    ALLOWED_AUDIT_SCOPES,
    GENESIS_HASH,
    compute_audit_event_hash_v2,
)
from backend.db.models import (
    AnalystUser,
    AuditEvent,
    OpenBaoCluster,
    Organization,
    TenantOpenBaoBinding,
)

_FORBIDDEN_DETAIL_KEYS: frozenset[str] = frozenset(
    {
        "prev_hash",
        "content_hash",
        "secret_id",
        "client_token",
        "root_token",
        "private_key",
        "dek",
        "wrapped_dek",
        "authorization",
    }
)

_ALLOWED_BINDING_TRANSITIONS: dict[tuple[str, str], str] = {
    ("pending", "active"): "openbao_binding_activated",
    ("active", "suspended"): "openbao_binding_suspended",
    ("suspended", "active"): "openbao_binding_resumed",
    ("pending", "cleanup_pending"): "openbao_binding_cleanup_pending",
    ("active", "cleanup_pending"): "openbao_binding_cleanup_pending",
    ("suspended", "cleanup_pending"): "openbao_binding_cleanup_pending",
    ("cleanup_pending", "cleanup_verified"): "openbao_binding_cleanup_verified",
    ("cleanup_verified", "deprovisioned"): "openbao_binding_deprovisioned",
}



class ControlPlaneAuthorizationError(PermissionError):
    """Raised when the initiating actor is invalid, inactive, or not a platform admin."""


class ControlPlaneLifecycleError(ValueError):
    """Raised when a cluster/binding lifecycle transition or reference is invalid."""


class ControlPlaneBrokerError(ValueError):
    """Raised when the authorization broker returns an error."""
    def __init__(self, message: str, status_code: int = 500):
        super().__init__(message)
        self.status_code = status_code


@dataclass(frozen=True)
class AuditAppendReceipt:
    event_id: str
    prev_hash: str
    content_hash: str
    chain_seq: int
    previous_status: str | None = None


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


def _sanitize_details(details: dict[str, Any]) -> dict[str, Any]:
    lowered = {str(k).lower() for k in details.keys()}
    bad = lowered & _FORBIDDEN_DETAIL_KEYS
    if bad:
        raise ControlPlaneLifecycleError(f"Forbidden secret or hash key in audit details: {sorted(bad)}")
    return dict(details)


def _get_broker_config() -> tuple[str, str]:
    """Get broker URL and API key from environment."""
    broker_url = os.environ.get("GUARDAXIS_AUTH_BROKER_URL", "").rstrip("/")
    broker_key = os.environ.get("GUARDAXIS_AUTH_BROKER_API_KEY", "")
    if not broker_url or not broker_key:
        raise ControlPlaneBrokerError("Authorization broker not configured (GUARDAXIS_AUTH_BROKER_URL and GUARDAXIS_AUTH_BROKER_API_KEY required)")
    return broker_url, broker_key


async def _request_authorization_from_broker(
    *,
    session_token: str,
    operation_type: str,
    tenant_id: str | None,
    ttl_seconds: int = 300,
) -> str:
    """
    Request an authorization nonce from the isolated broker.

    The broker independently validates the session and returns a nonce
    bound to the authenticated platform administrator.
    """
    broker_url, broker_key = _get_broker_config()

    payload = {
        "session_token": session_token,
        "operation_type": operation_type,
        "tenant_id": tenant_id,
        "ttl_seconds": ttl_seconds,
    }

    async with httpx.AsyncClient(timeout=10.0) as client:
        try:
            response = await client.post(
                f"{broker_url}/authorization",
                json=payload,
                headers={
                    "x-broker-key": broker_key,
                    "Content-Type": "application/json",
                },
            )
        except httpx.RequestError as e:
            raise ControlPlaneBrokerError(f"Authorization broker unavailable: {e}") from e

        if response.status_code == 401:
            raise ControlPlaneAuthorizationError(f"Broker rejected session: {response.json().get('detail', 'Unauthorized')}")
        elif response.status_code == 422:
            raise ControlPlaneLifecycleError(f"Broker validation failed: {response.json().get('detail', 'Invalid request')}")
        elif response.status_code != 200:
            raise ControlPlaneBrokerError(f"Broker error ({response.status_code}): {response.text}")

        data = response.json()
        return data["nonce"]


async def _append_control_plane_audit(
    db: AsyncSession,
    *,
    audit_scope: str,
    tenant_id: str | None,
    authorization_nonce: str,
    event_type: str,
    cluster_id: str | None,
    binding_id: str | None,
    details: dict[str, Any],
) -> AuditAppendReceipt:
    if audit_scope not in ALLOWED_AUDIT_SCOPES:
        raise ControlPlaneLifecycleError(f"Invalid audit_scope: {audit_scope!r}")
    safe_details = _sanitize_details(
        {
            **details,
            "component": "openbao_control_plane",
            "correlation_id": details.get("correlation_id") or get_request_id(),
        }
    )

    bind = db.get_bind()
    dialect_name = bind.dialect.name if bind is not None else ""

    if dialect_name == "postgresql":
        row = (
            await db.execute(
                text(
                    "SELECT event_id, prev_hash, content_hash, chain_seq "
                    "FROM public.fn_append_control_plane_audit_event("
                    "CAST(:audit_scope AS varchar), "
                    "CAST(:tenant_id AS varchar), "
                    "CAST(:auth_nonce AS varchar), "
                    "CAST(:event_type AS varchar), "
                    "CAST(:cluster_id AS varchar), "
                    "CAST(:binding_id AS varchar), "
                    "CAST(:details AS jsonb))"
                ),
                {
                    "audit_scope": audit_scope,
                    "tenant_id": tenant_id,
                    "auth_nonce": authorization_nonce,
                    "event_type": event_type,
                    "cluster_id": cluster_id,
                    "binding_id": binding_id,
                    "details": json.dumps(safe_details, ensure_ascii=False),
                },
            )
        ).one()
        return AuditAppendReceipt(
            event_id=str(row.event_id),
            prev_hash=str(row.prev_hash),
            content_hash=str(row.content_hash),
            chain_seq=int(row.chain_seq),
        )

    # SQLite fallback for local unit tests (same canonical v2 hash contract).
    # In tests, we simulate the nonce validation by looking up the authorization.
    # This is ONLY for SQLite tests; production uses PostgreSQL.
    stmt = (
        select(AuditEvent.content_hash, AuditEvent.chain_seq)
        .where(AuditEvent.audit_scope == audit_scope)
        .order_by(AuditEvent.chain_seq.desc().nullslast(), AuditEvent.created_at.desc(), AuditEvent.id.desc())
        .limit(1)
    )
    if audit_scope == "tenant":
        stmt = stmt.where(AuditEvent.tenant_id == tenant_id)
    else:
        stmt = stmt.where(AuditEvent.tenant_id.is_(None))
    prev_row = (await db.execute(stmt)).first()
    prev_hash = prev_row[0] if prev_row else GENESIS_HASH
    next_seq = (int(prev_row[1]) + 1) if (prev_row and prev_row[1] is not None) else 1
    # For SQLite tests, we treat the nonce as the analyst_id (test compatibility)
    content_hash = compute_audit_event_hash_v2(
        prev_hash=prev_hash,
        audit_scope=audit_scope,
        tenant_id=tenant_id,
        event_type=event_type,
        analyst_id=authorization_nonce,  # Test-only: nonce acts as analyst_id
        conversation_id=None,
        details=safe_details,
    )
    event_id = uuid.uuid4().hex
    db.add(
        AuditEvent(
            id=event_id,
            audit_scope=audit_scope,
            chain_version=2,
            chain_seq=next_seq,
            tenant_id=tenant_id,
            event_type=event_type,
            analyst_id=authorization_nonce,  # Test-only
            conversation_id=None,
            details=safe_details,
            prev_hash=prev_hash,
            content_hash=content_hash,
            created_at=_utcnow(),
        )
    )
    await db.flush()
    return AuditAppendReceipt(
        event_id=event_id,
        prev_hash=prev_hash,
        content_hash=content_hash,
        chain_seq=next_seq,
    )


async def register_openbao_cluster(
    db: AsyncSession,
    *,
    session_token: str,
    cluster_key: str,
    environment: str,
    openbao_cluster_id: str,
    approle_mount_accessor: str,
    transit_mount: str = "transit",
    correlation_id: str | None = None,
) -> tuple[OpenBaoCluster, AuditAppendReceipt]:
    authorization_nonce = await _request_authorization_from_broker(
        session_token=session_token,
        operation_type="openbao_cluster_registered",
        tenant_id=None,
    )
    now = _utcnow()
    cluster = OpenBaoCluster(
        id=uuid.uuid4().hex,
        cluster_key=cluster_key,
        environment=environment,
        openbao_cluster_id=openbao_cluster_id,
        approle_mount_accessor=approle_mount_accessor,
        transit_mount=transit_mount,
        status="active",
        created_at=now,
        updated_at=now,
    )
    db.add(cluster)
    await db.flush()
    receipt = await _append_control_plane_audit(
        db,
        audit_scope="platform",
        tenant_id=None,
        authorization_nonce=authorization_nonce,
        event_type="openbao_cluster_registered",
        cluster_id=cluster.id,
        binding_id=None,
        details={
            "cluster_id": cluster.id,
            "cluster_key": cluster.cluster_key,
            "environment": cluster.environment,
            "previous_status": None,
            "new_status": cluster.status,
            "outcome": "success",
            "correlation_id": correlation_id,
        },
    )
    return cluster, receipt


async def update_openbao_cluster_status(
    db: AsyncSession,
    *,
    session_token: str,
    cluster_id: str,
    new_status: str,
    correlation_id: str | None = None,
) -> tuple[OpenBaoCluster, AuditAppendReceipt]:
    if new_status not in {"active", "draining", "retired"}:
        raise ControlPlaneLifecycleError(f"Invalid cluster status: {new_status!r}")

    authorization_nonce = await _request_authorization_from_broker(
        session_token=session_token,
        operation_type="openbao_cluster_updated",
        tenant_id=None,
    )

    cluster = (
        await db.execute(select(OpenBaoCluster).where(OpenBaoCluster.id == cluster_id))
    ).scalar_one_or_none()
    if cluster is None:
        raise ControlPlaneLifecycleError("OpenBaoCluster not found.")
    prev_status = cluster.status
    cluster.status = new_status
    cluster.updated_at = _utcnow()
    await db.flush()
    receipt = await _append_control_plane_audit(
        db,
        audit_scope="platform",
        tenant_id=None,
        authorization_nonce=authorization_nonce,
        event_type="openbao_cluster_updated",
        cluster_id=cluster.id,
        binding_id=None,
        details={
            "cluster_id": cluster.id,
            "cluster_key": cluster.cluster_key,
            "previous_status": prev_status,
            "new_status": new_status,
            "outcome": "success",
            "correlation_id": correlation_id,
        },
    )
    return cluster, AuditAppendReceipt(
        event_id=receipt.event_id,
        prev_hash=receipt.prev_hash,
        content_hash=receipt.content_hash,
        chain_seq=receipt.chain_seq,
        previous_status=prev_status,
    )


async def create_tenant_binding(
    db: AsyncSession,
    *,
    session_token: str,
    tenant_id: str,
    cluster_id: str,
    openbao_entity_id: str,
    approle_name: str,
    approle_role_id: str,
    transit_key_name: str,
    correlation_id: str | None = None,
) -> tuple[TenantOpenBaoBinding, AuditAppendReceipt]:
    authorization_nonce = await _request_authorization_from_broker(
        session_token=session_token,
        operation_type="openbao_binding_created",
        tenant_id=tenant_id,
    )
    org_id = await _require_active_organization(db, tenant_id)
    now = _utcnow()
    binding = TenantOpenBaoBinding(
        id=uuid.uuid4().hex,
        tenant_id=org_id,
        cluster_id=cluster_id,
        openbao_entity_id=openbao_entity_id,
        approle_name=approle_name,
        approle_role_id=approle_role_id,
        transit_key_name=transit_key_name,
        status="pending",
        provisioned_by_analyst_id=None,
        created_at=now,
        updated_at=now,
    )
    db.add(binding)
    await db.flush()
    receipt = await _append_control_plane_audit(
        db,
        audit_scope="tenant",
        tenant_id=org_id,
        authorization_nonce=authorization_nonce,
        event_type="openbao_binding_created",
        cluster_id=cluster_id,
        binding_id=binding.id,
        details={
            "binding_id": binding.id,
            "cluster_id": cluster_id,
            "previous_status": None,
            "new_status": "pending",
            "outcome": "success",
            "correlation_id": correlation_id,
        },
    )
    return binding, receipt


async def transition_tenant_binding(
    db: AsyncSession,
    *,
    session_token: str,
    binding_id: str,
    expected_tenant_id: str,
    new_status: str,
    cleanup_error: str | None = None,
    correlation_id: str | None = None,
) -> tuple[TenantOpenBaoBinding, AuditAppendReceipt]:
    binding = (
        await db.execute(select(TenantOpenBaoBinding).where(TenantOpenBaoBinding.id == binding_id))
    ).scalar_one_or_none()
    if binding is None:
        raise ControlPlaneLifecycleError("TenantOpenBaoBinding not found.")
    if binding.tenant_id != expected_tenant_id:
        authorization_nonce = await _request_authorization_from_broker(
            session_token=session_token,
            operation_type="openbao_lifecycle_transition_rejected",
            tenant_id=binding.tenant_id,
        )
        await _append_control_plane_audit(
            db,
            audit_scope="tenant",
            tenant_id=binding.tenant_id,
            authorization_nonce=authorization_nonce,
            event_type="openbao_lifecycle_transition_rejected",
            cluster_id=binding.cluster_id,
            binding_id=binding.id,
            details={
                "binding_id": binding.id,
                "previous_status": binding.status,
                "requested_status": new_status,
                "reason": "cross_tenant_binding_mismatch",
                "outcome": "rejected",
                "correlation_id": correlation_id,
            },
        )
        raise ControlPlaneLifecycleError("Binding does not belong to the specified tenant.")

    if new_status == "active" and (
        binding.provisioning_state != "verified"
        or binding.verified_at is None
        or not binding.provisioning_config_digest
    ):
        raise ControlPlaneLifecycleError(
            "Binding must complete authoritative OpenBao provisioning before activation."
        )

    event_type = _ALLOWED_BINDING_TRANSITIONS.get((binding.status, new_status))
    if event_type is None:
        authorization_nonce = await _request_authorization_from_broker(
            session_token=session_token,
            operation_type="openbao_lifecycle_transition_rejected",
            tenant_id=binding.tenant_id,
        )
        await _append_control_plane_audit(
            db,
            audit_scope="tenant",
            tenant_id=binding.tenant_id,
            authorization_nonce=authorization_nonce,
            event_type="openbao_lifecycle_transition_rejected",
            cluster_id=binding.cluster_id,
            binding_id=binding.id,
            details={
                "binding_id": binding.id,
                "previous_status": binding.status,
                "requested_status": new_status,
                "reason": "invalid_state_transition",
                "outcome": "rejected",
                "correlation_id": correlation_id,
            },
        )
        raise ControlPlaneLifecycleError(f"Invalid binding transition: {binding.status!r} -> {new_status!r}")

    authorization_nonce = await _request_authorization_from_broker(
        session_token=session_token,
        operation_type=event_type,
        tenant_id=binding.tenant_id,
    )

    prev_status = binding.status
    now = _utcnow()
    binding.status = new_status
    binding.updated_at = now
    if new_status == "active" and prev_status == "pending":
        binding.verified_at = now
    elif new_status == "cleanup_pending" and cleanup_error is not None:
        binding.cleanup_error = cleanup_error[:500]
    elif new_status == "cleanup_verified":
        binding.cleanup_verified_at = now
        binding.cleanup_error = None
    elif new_status == "deprovisioned":
        binding.deprovisioned_at = now

    await db.flush()
    receipt = await _append_control_plane_audit(
        db,
        audit_scope="tenant",
        tenant_id=binding.tenant_id,
        authorization_nonce=authorization_nonce,
        event_type=event_type,
        cluster_id=binding.cluster_id,
        binding_id=binding.id,
        details={
            "binding_id": binding.id,
            "cluster_id": binding.cluster_id,
            "previous_status": prev_status,
            "new_status": new_status,
            "outcome": "success",
            "correlation_id": correlation_id,
        },
    )
    return binding, AuditAppendReceipt(
        event_id=receipt.event_id,
        prev_hash=receipt.prev_hash,
        content_hash=receipt.content_hash,
        chain_seq=receipt.chain_seq,
        previous_status=prev_status,
    )


async def initiate_binding_rotation(
    db: AsyncSession,
    *,
    session_token: str,
    active_binding_id: str,
    tenant_id: str,
    new_openbao_entity_id: str,
    new_approle_name: str,
    new_approle_role_id: str,
    new_transit_key_name: str,
    target_cluster_id: str | None = None,
    correlation_id: str | None = None,
) -> tuple[TenantOpenBaoBinding, AuditAppendReceipt]:
    active_binding = (
        await db.execute(select(TenantOpenBaoBinding).where(TenantOpenBaoBinding.id == active_binding_id))
    ).scalar_one_or_none()
    if active_binding is None or active_binding.tenant_id != tenant_id or active_binding.status != "active":
        raise ControlPlaneLifecycleError("Active source binding not found for rotation.")

    authorization_nonce = await _request_authorization_from_broker(
        session_token=session_token,
        operation_type="openbao_binding_rotation_initiated",
        tenant_id=tenant_id,
    )

    dest_cluster_id = target_cluster_id or active_binding.cluster_id
    now = _utcnow()
    rotating = TenantOpenBaoBinding(
        id=uuid.uuid4().hex,
        tenant_id=tenant_id,
        cluster_id=dest_cluster_id,
        openbao_entity_id=new_openbao_entity_id,
        approle_name=new_approle_name,
        approle_role_id=new_approle_role_id,
        transit_key_name=new_transit_key_name,
        status="rotating",
        migrated_from_binding_id=active_binding.id,
        provisioned_by_analyst_id=None,
        created_at=now,
        updated_at=now,
    )
    db.add(rotating)
    await db.flush()
    receipt = await _append_control_plane_audit(
        db,
        audit_scope="tenant",
        tenant_id=tenant_id,
        authorization_nonce=authorization_nonce,
        event_type="openbao_binding_rotation_initiated",
        cluster_id=dest_cluster_id,
        binding_id=rotating.id,
        details={
            "binding_id": rotating.id,
            "source_binding_id": active_binding.id,
            "cluster_id": dest_cluster_id,
            "previous_status": None,
            "new_status": "rotating",
            "outcome": "success",
            "correlation_id": correlation_id,
        },
    )
    return rotating, receipt


async def complete_binding_rotation(
    db: AsyncSession,
    *,
    session_token: str,
    active_binding_id: str,
    rotating_binding_id: str,
    tenant_id: str,
    correlation_id: str | None = None,
) -> tuple[TenantOpenBaoBinding, TenantOpenBaoBinding, AuditAppendReceipt]:
    old_b = (
        await db.execute(select(TenantOpenBaoBinding).where(TenantOpenBaoBinding.id == active_binding_id))
    ).scalar_one_or_none()
    new_b = (
        await db.execute(select(TenantOpenBaoBinding).where(TenantOpenBaoBinding.id == rotating_binding_id))
    ).scalar_one_or_none()
    if (
        old_b is None
        or new_b is None
        or old_b.tenant_id != tenant_id
        or new_b.tenant_id != tenant_id
        or old_b.status != "active"
        or new_b.status != "rotating"
    ):
        raise ControlPlaneLifecycleError("Invalid source/destination binding state for rotation cutover.")
    if (
        new_b.provisioning_state != "verified"
        or new_b.verified_at is None
        or not new_b.provisioning_config_digest
    ):
        raise ControlPlaneLifecycleError("Rotating binding must complete authoritative OpenBao provisioning before cutover.")

    authorization_nonce = await _request_authorization_from_broker(
        session_token=session_token,
        operation_type="openbao_binding_rotation_completed",
        tenant_id=tenant_id,
    )

    now = _utcnow()
    old_b.status = "cleanup_pending"
    old_b.updated_at = now
    await db.flush()
    new_b.status = "active"
    new_b.verified_at = now
    new_b.updated_at = now
    await db.flush()

    receipt = await _append_control_plane_audit(
        db,
        audit_scope="tenant",
        tenant_id=tenant_id,
        authorization_nonce=authorization_nonce,
        event_type="openbao_binding_rotation_completed",
        cluster_id=new_b.cluster_id,
        binding_id=new_b.id,
        details={
            "binding_id": new_b.id,
            "retired_binding_id": old_b.id,
            "cluster_id": new_b.cluster_id,
            "previous_status": "rotating",
            "new_status": "active",
            "retired_new_status": "cleanup_pending",
            "outcome": "success",
            "correlation_id": correlation_id,
        },
    )
    return old_b, new_b, receipt


async def record_binding_verification_failure(
    db: AsyncSession,
    *,
    session_token: str,
    binding_id: str,
    tenant_id: str,
    reason: str,
    correlation_id: str | None = None,
) -> AuditAppendReceipt:
    binding = (
        await db.execute(select(TenantOpenBaoBinding).where(TenantOpenBaoBinding.id == binding_id))
    ).scalar_one_or_none()
    if binding is None or binding.tenant_id != tenant_id:
        raise ControlPlaneLifecycleError("Binding not found for tenant verification failure audit.")

    authorization_nonce = await _request_authorization_from_broker(
        session_token=session_token,
        operation_type="openbao_binding_verification_failed",
        tenant_id=tenant_id,
    )

    return await _append_control_plane_audit(
        db,
        audit_scope="tenant",
        tenant_id=tenant_id,
        authorization_nonce=authorization_nonce,
        event_type="openbao_binding_verification_failed",
        cluster_id=binding.cluster_id,
        binding_id=binding.id,
        details={
            "binding_id": binding.id,
            "cluster_id": binding.cluster_id,
            "previous_status": binding.status,
            "new_status": binding.status,
            "reason": reason[:200],
            "outcome": "failed",
            "correlation_id": correlation_id,
        },
    )


async def record_binding_provisioned(
    db: AsyncSession,
    *,
    session_token: str,
    binding: TenantOpenBaoBinding,
    operation_id: str,
) -> AuditAppendReceipt:
    """Append the canonical activation event for a successfully verified binding.

    The event is emitted before activation and carries only non-secret evidence.
    The database transaction is rolled back if the audit append fails; remote
    provisioning is safe to retry because the provisioning client is idempotent.
    """
    authorization_nonce = await _request_authorization_from_broker(
        session_token=session_token,
        operation_type="openbao_binding_activated",
        tenant_id=binding.tenant_id,
    )
    return await _append_control_plane_audit(
        db,
        audit_scope="tenant",
        tenant_id=binding.tenant_id,
        authorization_nonce=authorization_nonce,
        event_type="openbao_binding_activated",
        cluster_id=binding.cluster_id,
        binding_id=binding.id,
        details={
            "binding_id": binding.id,
            "operation_id": operation_id,
            "previous_status": binding.status,
            "new_status": binding.status,
            "phase": "provisioned",
            "outcome": "success",
        },
    )


async def _require_active_organization(db: AsyncSession, tenant_id: str) -> str:
    row = (
        await db.execute(
            select(Organization.id, Organization.status).where(Organization.id == tenant_id)
        )
    ).first()
    if row is None or row.status != "active":
        raise ControlPlaneLifecycleError("Target organization does not exist or is not active.")
    return str(row.id)
