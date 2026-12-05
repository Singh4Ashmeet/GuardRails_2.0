"""
Conversation retrieval endpoints for operator revisits and dashboards.
"""
from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from backend.db.audit import get_audit_trail
from backend.db.database import filter_supported_kwargs, get_tenant_db
from backend.db.history import fetch_conversation_history
from backend.db.models import AuditLog, ConversationAssignment
from backend.middleware.rbac import RoleContext, require_permission
from backend.routers.analyst import _ensure_assignment_access, _find_assignment_for_case

router = APIRouter(prefix="/conversation", tags=["conversation"])


@router.get("/{conv_id}")
async def get_conversation(
    conv_id: str,
    identity: RoleContext = Depends(require_permission("conversation:read")),
    db: AsyncSession = Depends(get_tenant_db),
):
    """Return conversation transcript, latest audit state, and assignment context."""
    tenant_id = identity.tenant_id
    history_kwargs = filter_supported_kwargs(fetch_conversation_history, tenant_id=tenant_id)
    history = await fetch_conversation_history(db, conv_id, **history_kwargs)
    audit_stmt = (
        select(AuditLog)
        .where(AuditLog.conv_id == conv_id)
    )
    if tenant_id is not None:
        audit_stmt = audit_stmt.where(AuditLog.tenant_id == tenant_id)
    audit_stmt = audit_stmt.order_by(AuditLog.created_at.desc()).limit(1)
    audit_row = (await db.execute(audit_stmt)).scalar_one_or_none()
    if audit_row is None and not history:
        raise HTTPException(status_code=404, detail="Conversation not found.")

    assignment = await _find_assignment_for_case(
        db,
        conv_id=conv_id,
        audit_id=audit_row.audit_id if audit_row is not None else None,
        tenant_id=tenant_id,
    )
    _ensure_assignment_access(identity, assignment)

    analysis_context = audit_row.analysis_context or {} if audit_row else {}
    return {
        "id": conv_id,
        "conv_id": conv_id,
        "messages": history,
        "risk_score": analysis_context.get("conversation_risk_score", getattr(audit_row, "score", 0) if audit_row else 0),
        "confidence": getattr(audit_row, "confidence", None) if audit_row else None,
        "rationale": getattr(audit_row, "rationale", None) if audit_row else None,
        "attack_stage": analysis_context.get("attack_stage", "RECON"),
        "domain_profile": analysis_context.get("domain_profile"),
        "policy_version": analysis_context.get("policy_version"),
        "signal_pack_version": analysis_context.get("signal_pack_version"),
        "risk_taxonomy_version": analysis_context.get("risk_taxonomy_version"),
        "taxonomy_categories": analysis_context.get("taxonomy_categories", []),
        "feedback_labels": analysis_context.get("feedback_labels", []),
        "output_action": analysis_context.get("output_action", "ALLOW"),
        "output_reasons": analysis_context.get("output_reasons", []),
        "guardrail_report": analysis_context.get("guardrail_report", {}),
        "audit": {
            "audit_id": getattr(audit_row, "audit_id", None) if audit_row else None,
            "verdict": getattr(audit_row, "verdict", None) if audit_row else None,
            "score": getattr(audit_row, "score", None) if audit_row else None,
            "signals_triggered": getattr(audit_row, "signals_triggered", []) if audit_row else [],
            "rules_fired": getattr(audit_row, "rules_fired", []) if audit_row else [],
            "rationale": getattr(audit_row, "rationale", None) if audit_row else None,
            "conversation_risk_score": analysis_context.get("conversation_risk_score", 0),
            "attack_stage": analysis_context.get("attack_stage", "RECON"),
            "reasoning_trace": analysis_context.get("reasoning_trace", []),
            "domain_profile": analysis_context.get("domain_profile"),
            "policy_version": analysis_context.get("policy_version"),
            "signal_pack_version": analysis_context.get("signal_pack_version"),
            "risk_taxonomy_version": analysis_context.get("risk_taxonomy_version"),
            "taxonomy_categories": analysis_context.get("taxonomy_categories", []),
            "feedback_labels": analysis_context.get("feedback_labels", []),
            "output_action": analysis_context.get("output_action", "ALLOW"),
            "output_reasons": analysis_context.get("output_reasons", []),
            "guardrail_report": analysis_context.get("guardrail_report", {}),
        },
        "assignment": {
            "assignment_id": assignment.id if assignment else None,
            "assigned_to": assignment.assigned_to if assignment else None,
            "status": assignment.status if assignment else None,
            "priority": assignment.priority if assignment else None,
        },
        "audit_trail": await get_audit_trail(
            db,
            conv_id,
            **filter_supported_kwargs(get_audit_trail, tenant_id=tenant_id),
        ),
    }
