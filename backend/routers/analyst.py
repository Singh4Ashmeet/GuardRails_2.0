"""
GuardAxis analyst workflow endpoints.
"""
from __future__ import annotations

import logging
from datetime import datetime, timezone
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from backend.db.audit import get_audit_trail
from backend.db.database import filter_supported_kwargs, get_tenant_db
from backend.db.history import fetch_conversation_history
from backend.db.models import AnalystAction, AuditLog, ConversationAssignment
from backend.middleware.auth import require_operator_identity
from backend.middleware.rbac import RoleContext, require_any_role, require_permission
from backend.pipeline.conversation_analyzer import ConversationAnalyzer
from backend.pipeline.rules_engine import PolicyEngine
from backend.pipeline.signal_extractor import SignalExtractor
from backend.services.assignment_queue import assignment_queue
from backend.services.metric_collector import metric_collector
from backend.services.redis_manager import redis_manager
from backend.services.siem_forwarder import SIEMEvent, siem_forwarder
from config.settings import settings

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/analyst", tags=["analyst"])

VALID_ACTIONS = {
    "ALLOW",
    "BLOCK",
    "ESCALATE_FURTHER",
    "CONFIRM_BLOCK",
    "OVERRIDE_ALLOW",
    "MONITOR",
}
SIGNAL_EXPLAINER = SignalExtractor()
RULE_EXPLAINER = PolicyEngine()
QUEUE_CONVERSATION_ANALYZER = ConversationAnalyzer(
    max_conversations=settings.CONVERSATION_STATE_MAX_CONVERSATIONS
)


class AnalystActionRequest(BaseModel):
    """Request body for analyst actions."""

    audit_id: str | None = Field(default=None, max_length=64)
    analyst_id: str | None = Field(default=None, max_length=64)
    assignment_id: str | None = Field(default=None, max_length=64)
    action: str | None = Field(default=None, max_length=32)
    verdict: str | None = Field(default=None, max_length=32)
    comment: str | None = Field(default=None, max_length=1000)
    note: str | None = Field(default=None, max_length=1000)
    is_false_positive: bool = False


class AnalystBulkActionRequest(BaseModel):
    """Bulk queue action request."""

    assignment_ids: list[str] = Field(default_factory=list, min_length=1)
    action: str = Field(..., max_length=32)
    comment: str = Field(..., min_length=1, max_length=1000)
    is_false_positive: bool = False


class AnalystActionResponse(BaseModel):
    """Response body for analyst actions."""

    success: bool
    audit_id: str
    action: str
    note: str | None = None
    assignment_id: str | None = None
    assignment_status: str | None = None


async def _enforce_operator_rate_limit(identity: RoleContext, action: str, *, write: bool) -> None:
    limit = (
        settings.ANALYST_WRITE_RATE_LIMIT_PER_MINUTE
        if write
        else settings.ANALYST_READ_RATE_LIMIT_PER_MINUTE
    )
    decision = await redis_manager.rate_limit_decision(
        identifier=f"tenant:{identity.tenant_id}:analyst:{identity.analyst_id}",
        action=action,
        max_per_minute=limit,
        window_seconds=60,
    )
    if decision.reason in {"redis_unavailable", "policy_unavailable"}:
        raise HTTPException(status_code=503, detail="Rate-limit dependency unavailable.")
    if not decision.allowed:
        raise HTTPException(status_code=429, detail="Operator rate limit exceeded.")


def _build_operator_context(
    audit_row: AuditLog,
    conversation_history: list[dict[str, Any]],
    assignment: ConversationAssignment | None = None,
) -> dict[str, Any]:
    """Enrich an audit row with Day 2 and Day 3 operator fields."""
    analysis_context = audit_row.analysis_context or {}
    conversation_result = QUEUE_CONVERSATION_ANALYZER.analyze(
        audit_row.conv_id,
        audit_row.signals_triggered or [],
        conversation_history,
        tenant_id=getattr(audit_row, "tenant_id", None),
    )

    conversation_risk_score = analysis_context.get(
        "conversation_risk_score",
        conversation_result.risk_score,
    )
    attack_stage = analysis_context.get("attack_stage", conversation_result.attack_stage)
    conversation_reasons = analysis_context.get("conversation_reasons", conversation_result.reasons)
    reasoning_trace = analysis_context.get("reasoning_trace", [])

    return {
        "audit_id": audit_row.audit_id,
        "conv_id": audit_row.conv_id,
        "turn": audit_row.turn,
        "verdict": audit_row.verdict,
        "score": audit_row.score,
        "confidence": audit_row.confidence,
        "signals_triggered": audit_row.signals_triggered or [],
        "rules_fired": audit_row.rules_fired or [],
        "rationale": audit_row.rationale,
        "tier_used": audit_row.tier_used,
        "latency_ms": audit_row.latency_ms,
        "created_at": audit_row.created_at.isoformat() if audit_row.created_at else None,
        "conversation_risk_score": conversation_risk_score,
        "attack_stage": attack_stage,
        "conversation_reasons": conversation_reasons,
        "decision_source": analysis_context.get("decision_source", "UNKNOWN"),
        "cache_hit": analysis_context.get("cache_hit", False),
        "llm_status": analysis_context.get("llm_status", "unknown"),
        "llm_provider": analysis_context.get("llm_provider", ""),
        "llm_model": analysis_context.get("llm_model", ""),
        "llm_transport": analysis_context.get("llm_transport", ""),
        "domain_profile": analysis_context.get("domain_profile", settings.DOMAIN_PACK),
        "policy_version": analysis_context.get("policy_version", settings.GUARDRAIL_POLICY_VERSION),
        "signal_pack_version": analysis_context.get("signal_pack_version", settings.SIGNAL_PACK_VERSION),
        "risk_taxonomy_version": analysis_context.get("risk_taxonomy_version", settings.RISK_TAXONOMY_VERSION),
        "taxonomy_categories": analysis_context.get("taxonomy_categories", []),
        "feedback_labels": analysis_context.get("feedback_labels", []),
        "output_action": analysis_context.get("output_action", "ALLOW"),
        "output_reasons": analysis_context.get("output_reasons", []),
        "user_message": analysis_context.get("user_message", ""),
        "user_message_redactions": analysis_context.get("user_message_redactions", []),
        "guardrail_report": analysis_context.get("guardrail_report", {}),
        "reasoning_trace": reasoning_trace,
        "signal_explanations": SIGNAL_EXPLAINER.explain(audit_row.signals_triggered or []),
        "rule_descriptions": RULE_EXPLAINER.explain(audit_row.rules_fired or []),
        "reasoning_summary": " | ".join(
            [*conversation_reasons[:2], *(reasoning_trace[:2] if reasoning_trace else [])]
        )[:500],
        "assignment_id": assignment.id if assignment else None,
        "assignment_status": assignment.status if assignment else None,
        "assigned_to": assignment.assigned_to if assignment else None,
        "assignment_priority": assignment.priority if assignment else None,
        "assignment_decision": assignment.decision if assignment else None,
        "is_false_positive": assignment.is_false_positive if assignment else False,
    }


async def _find_assignment_for_case(
    db: AsyncSession,
    *,
    conv_id: str | None = None,
    audit_id: str | None = None,
    tenant_id: str | None = None,
) -> ConversationAssignment | None:
    """Resolve the active/latest assignment for a conversation, falling back to audit_id."""
    if conv_id:
        conv_stmt = select(ConversationAssignment).where(
            ConversationAssignment.conv_id == conv_id
        )
        if tenant_id is not None:
            conv_stmt = conv_stmt.where(ConversationAssignment.tenant_id == tenant_id)
        conv_stmt = conv_stmt.order_by(ConversationAssignment.assigned_at.desc()).limit(1)
        assignment = (await db.execute(conv_stmt)).scalar_one_or_none()
        if assignment is not None:
            return assignment
    if audit_id:
        audit_stmt = select(ConversationAssignment).where(
            ConversationAssignment.audit_id == audit_id
        )
        if tenant_id is not None:
            audit_stmt = audit_stmt.where(ConversationAssignment.tenant_id == tenant_id)
        audit_stmt = audit_stmt.order_by(ConversationAssignment.assigned_at.desc()).limit(1)
        return (await db.execute(audit_stmt)).scalar_one_or_none()
    return None


def _effective_actor(identity: RoleContext, request: AnalystActionRequest) -> str:
    if identity.auth_type == "session":
        return identity.analyst_id
    return request.analyst_id or identity.analyst_id


def _ensure_assignment_access(identity: RoleContext, assignment: ConversationAssignment | None) -> None:
    """
    Enforce object-level ownership for ANALYST sessions.

    Explicit policy:
    - ADMIN and AUDITOR roles may access any case (including unassigned cases) per RBAC.
    - ANALYST sessions may only access cases explicitly assigned to themselves;
      missing or unassigned cases are denied (403).
    """
    if identity.auth_type != "session":
        return
    if identity.has_any_role("ADMIN", "AUDITOR"):
        return
    if assignment is None or not assignment.assigned_to:
        raise HTTPException(
            status_code=403,
            detail="Case is unassigned and cannot be accessed by this analyst.",
        )
    if assignment.assigned_to != identity.analyst_id:
        raise HTTPException(status_code=403, detail="Assignment is owned by another analyst.")


def _normalize_action(request: AnalystActionRequest) -> str:
    action = (request.action or request.verdict or "").strip().upper()
    return {
        "ESCALATE": "ESCALATE_FURTHER",
        "REVIEW": "ESCALATE_FURTHER",
        "CONFIRM": "CONFIRM_BLOCK",
    }.get(action, action)


@router.post("/action", response_model=AnalystActionResponse)
async def submit_analyst_action(
    request: AnalystActionRequest,
    identity: RoleContext = Depends(require_permission("decision:write")),
    db: AsyncSession = Depends(get_tenant_db),
):
    """Record an analyst action and optional notes for an escalated case."""
    await _enforce_operator_rate_limit(identity, "analyst_action", write=True)
    tenant_id = identity.tenant_id
    action = _normalize_action(request)
    if action not in VALID_ACTIONS:
        raise HTTPException(
            status_code=400,
            detail=f"Invalid action '{request.action or request.verdict}'. Must be one of: {sorted(VALID_ACTIONS)}",
        )

    assignment = None
    audit_entry = None
    if request.audit_id is not None:
        audit_id = request.audit_id
        stmt = select(AuditLog).where(AuditLog.audit_id == audit_id)
        if tenant_id is not None:
            stmt = stmt.where(AuditLog.tenant_id == tenant_id)
        audit_entry = (await db.execute(stmt)).scalar_one_or_none()
        if audit_entry is None:
            raise HTTPException(status_code=404, detail=f"Audit ID '{audit_id}' not found")
        if request.assignment_id:
            assignment_stmt = select(ConversationAssignment).where(
                ConversationAssignment.id == request.assignment_id
            )
            if tenant_id is not None:
                assignment_stmt = assignment_stmt.where(ConversationAssignment.tenant_id == tenant_id)
            assignment = (await db.execute(assignment_stmt)).scalar_one_or_none()
            if assignment is None:
                raise HTTPException(status_code=404, detail=f"Assignment ID '{request.assignment_id}' not found")
            if assignment.audit_id != request.audit_id:
                raise HTTPException(status_code=400, detail="assignment_id does not match audit_id.")
        else:
            assignment = await _find_assignment_for_case(
                db,
                conv_id=audit_entry.conv_id,
                audit_id=audit_id,
                tenant_id=tenant_id,
            )
    else:
        if not request.assignment_id:
            raise HTTPException(status_code=400, detail="Either audit_id or assignment_id is required.")
        assignment_stmt = select(ConversationAssignment).where(
            ConversationAssignment.id == request.assignment_id
        )
        if tenant_id is not None:
            assignment_stmt = assignment_stmt.where(ConversationAssignment.tenant_id == tenant_id)
        assignment = (await db.execute(assignment_stmt)).scalar_one_or_none()
        if assignment is None:
            raise HTTPException(status_code=404, detail=f"Assignment ID '{request.assignment_id}' not found")
        audit_id = assignment.audit_id
        stmt = select(AuditLog).where(AuditLog.audit_id == audit_id)
        if tenant_id is not None:
            stmt = stmt.where(AuditLog.tenant_id == tenant_id)
        audit_entry = (await db.execute(stmt)).scalar_one_or_none()
        if audit_entry is None:
            raise HTTPException(status_code=404, detail=f"Audit ID '{audit_id}' not found")

    _ensure_assignment_access(identity, assignment)
    note = request.comment or request.note
    if action not in {"ALLOW", "OVERRIDE_ALLOW"} and not note:
        raise HTTPException(status_code=400, detail="A comment is required for non-allow actions.")

    actor_id = _effective_actor(identity, request)
    resolution_ms = 0
    if assignment and assignment.assigned_at:
        resolution_ms = int((datetime.now(timezone.utc) - assignment.assigned_at).total_seconds() * 1000)
        assignment = await assignment_queue.mark_completed(
            db,
            assignment_id=assignment.id,
            analyst_id=actor_id,
            decision=action,
            comment=note or "",
            is_false_positive=request.is_false_positive,
            **filter_supported_kwargs(assignment_queue.mark_completed, tenant_id=tenant_id),
        )

    effective_tenant_id = tenant_id or getattr(audit_entry, "tenant_id", None)
    action = AnalystAction(
        tenant_id=effective_tenant_id,
        audit_id=audit_id,
        analyst_id=actor_id,
        action=action,
        comment=note,
        assignment_id=assignment.id if assignment else request.assignment_id,
        is_false_positive=request.is_false_positive,
        resolution_ms=resolution_ms,
    )
    db.add(action)
    audit_entry.analyst_id = actor_id
    if action.action in {"ALLOW", "OVERRIDE_ALLOW"} or request.is_false_positive:
        audit_entry.override_reason = note
    await siem_forwarder.enqueue_outbox_event(
        db,
        SIEMEvent(
            event_type="decision_logged",
            conversation_id=audit_entry.conv_id,
            risk_score=int(audit_entry.score),
            signals=audit_entry.signals_triggered or [],
            analyst_action=action.action.lower(),
            severity="medium",
            tenant_id=effective_tenant_id,
            application_id=getattr(audit_entry, "application_id", None),
            extra={"audit_id": audit_id, "assignment_id": assignment.id if assignment else None},
        ),
    )
    await db.commit()

    metric_collector.record_resolution(
        actor_id,
        resolution_ms=resolution_ms,
        is_false_positive=request.is_false_positive,
        is_override=action.action in {"ALLOW", "OVERRIDE_ALLOW"},
        tenant_id=effective_tenant_id,
    )

    return AnalystActionResponse(
        success=True,
        audit_id=audit_id,
        action=action.action,
        note=note,
        assignment_id=assignment.id if assignment else request.assignment_id,
        assignment_status=assignment.status if assignment else None,
    )


@router.post("/decision", response_model=AnalystActionResponse)
async def submit_decision(
    request: AnalystActionRequest,
    identity: RoleContext = Depends(require_permission("decision:write")),
    db: AsyncSession = Depends(get_tenant_db),
):
    """Alias for the richer Day 3 decision workflow."""
    return await submit_analyst_action(request=request, identity=identity, db=db)


@router.post("/bulk-action")
async def bulk_action(
    request: AnalystBulkActionRequest,
    identity: RoleContext = Depends(require_permission("decision:write")),
    db: AsyncSession = Depends(get_tenant_db),
):
    """Apply a single analyst action across multiple assignments."""
    await _enforce_operator_rate_limit(identity, "analyst_bulk_action", write=True)
    tenant_id = identity.tenant_id
    if request.action not in VALID_ACTIONS:
        raise HTTPException(status_code=400, detail="Invalid bulk action.")

    if not identity.has_any_role("ADMIN", "AUDITOR"):
        stmt = select(ConversationAssignment).where(
            ConversationAssignment.id.in_(request.assignment_ids)
        )
        if tenant_id is not None:
            stmt = stmt.where(ConversationAssignment.tenant_id == tenant_id)
        assignments = list((await db.execute(stmt)).scalars().all())
        found_ids = {assignment.id for assignment in assignments}
        missing_ids = [aid for aid in request.assignment_ids if aid not in found_ids]
        if missing_ids:
            raise HTTPException(
                status_code=403,
                detail="One or more assignments are missing or not owned by this analyst.",
            )
        for assignment in assignments:
            _ensure_assignment_access(identity, assignment)

    updated = await assignment_queue.bulk_update(
        db,
        assignment_ids=request.assignment_ids,
        analyst_id=identity.analyst_id,
        decision=request.action,
        comment=request.comment,
        is_false_positive=request.is_false_positive,
        **filter_supported_kwargs(assignment_queue.bulk_update, tenant_id=tenant_id),
    )
    for assignment in updated:
        db.add(
            AnalystAction(
                tenant_id=tenant_id or getattr(assignment, "tenant_id", None),
                audit_id=assignment.audit_id,
                analyst_id=identity.analyst_id,
                action=request.action,
                comment=request.comment,
                assignment_id=assignment.id,
                is_false_positive=request.is_false_positive,
            )
        )
    await db.commit()
    return {"success": True, "updated": len(updated)}


@router.post("/reassign/{assignment_id}")
async def reassign_case(
    assignment_id: str,
    new_analyst_id: str,
    identity: RoleContext = Depends(require_any_role("ADMIN")),
    db: AsyncSession = Depends(get_tenant_db),
):
    """Reassign a queued conversation to a different analyst."""
    assignment = await assignment_queue.reassign(
        db,
        assignment_id=assignment_id,
        new_analyst_id=new_analyst_id,
        tenant_id=identity.tenant_id,
    )
    if assignment is None:
        raise HTTPException(status_code=404, detail="Assignment not found.")
    await db.commit()
    return {"success": True, "assignment_id": assignment.id, "assigned_to": assignment.assigned_to}


@router.get("/queue")
async def get_analyst_queue(
    identity: RoleContext = Depends(require_permission("conversation:read")),
    db: AsyncSession = Depends(get_tenant_db),
    min_score: float = Query(default=0.0, ge=0.0),
    stage: str | None = Query(default=None),
    conv_id: str | None = Query(default=None),
    limit: int = Query(default=50, ge=1, le=200),
    status: str | None = Query(default=None),
    assigned_to: str | None = Query(default=None),
):
    """Return enriched pending analyst cases with optional filters."""
    await _enforce_operator_rate_limit(identity, "analyst_queue", write=False)
    tenant_id = identity.tenant_id

    assignment_stmt = select(ConversationAssignment).order_by(
        ConversationAssignment.priority.desc(),
        ConversationAssignment.assigned_at.asc(),
    )
    if tenant_id is not None:
        assignment_stmt = assignment_stmt.where(ConversationAssignment.tenant_id == tenant_id)
    if conv_id:
        assignment_stmt = assignment_stmt.where(ConversationAssignment.conv_id == conv_id)
    if status:
        assignment_stmt = assignment_stmt.where(ConversationAssignment.status == status)
    if assigned_to:
        if identity.auth_type == "session" and not identity.has_any_role("ADMIN", "AUDITOR") and assigned_to != identity.analyst_id:
            raise HTTPException(status_code=403, detail="Cannot query another analyst's queue.")
        assignment_stmt = assignment_stmt.where(ConversationAssignment.assigned_to == assigned_to)
    elif identity.auth_type == "session" and not identity.has_any_role("ADMIN", "AUDITOR"):
        assignment_stmt = assignment_stmt.where(ConversationAssignment.assigned_to == identity.analyst_id)
    assignment_stmt = assignment_stmt.limit(limit)

    assignment_result = await db.execute(assignment_stmt)
    rows = list(assignment_result.scalars().all())

    history_kwargs = filter_supported_kwargs(fetch_conversation_history, tenant_id=tenant_id)

    queue_items: list[dict[str, Any]] = []
    if rows and not hasattr(rows[0], "assigned_to"):
        for audit_row in rows:
            history = await fetch_conversation_history(db, audit_row.conv_id, **history_kwargs)
            item = _build_operator_context(audit_row, history)
            if item["score"] < min_score:
                continue
            if stage and item["attack_stage"] != stage:
                continue
            queue_items.append(item)
        return queue_items

    for assignment in rows:
        audit_stmt = select(AuditLog).where(AuditLog.audit_id == assignment.audit_id)
        if tenant_id is not None:
            audit_stmt = audit_stmt.where(AuditLog.tenant_id == tenant_id)
        audit_result = await db.execute(audit_stmt)
        audit_row = audit_result.scalar_one_or_none()
        if audit_row is None:
            continue
        history = await fetch_conversation_history(db, audit_row.conv_id, **history_kwargs)
        item = _build_operator_context(audit_row, history, assignment)
        if item["score"] < min_score:
            continue
        if stage and item["attack_stage"] != stage:
            continue
        queue_items.append(item)

    if queue_items or (identity.auth_type == "session" and not identity.has_any_role("ADMIN", "AUDITOR")):
        return queue_items

    actioned_subq = select(AnalystAction.audit_id).distinct()
    if tenant_id is not None:
        actioned_subq = actioned_subq.where(AnalystAction.tenant_id == tenant_id)
    actioned_subq = actioned_subq.subquery()
    fallback_stmt = (
        select(AuditLog)
        .where(AuditLog.verdict.in_(("ESCALATE", "BLOCK")))
        .where(AuditLog.audit_id.notin_(select(actioned_subq.c.audit_id)))
        .order_by(AuditLog.created_at.desc())
        .limit(limit)
    )
    if tenant_id is not None:
        fallback_stmt = fallback_stmt.where(AuditLog.tenant_id == tenant_id)
    if conv_id:
        fallback_stmt = fallback_stmt.where(AuditLog.conv_id == conv_id)
    fallback_result = await db.execute(fallback_stmt)
    for audit_row in fallback_result.scalars().all():
        history = await fetch_conversation_history(db, audit_row.conv_id, **history_kwargs)
        item = _build_operator_context(audit_row, history)
        if item["score"] < min_score:
            continue
        if stage and item["attack_stage"] != stage:
            continue
        queue_items.append(item)
    return queue_items


@router.get("/case/{audit_id}")
async def get_analyst_case(
    audit_id: str,
    identity: RoleContext = Depends(require_permission("conversation:read")),
    db: AsyncSession = Depends(get_tenant_db),
):
    """Fetch full analyst case context for a specific audit entry."""
    await _enforce_operator_rate_limit(identity, "analyst_case", write=False)
    tenant_id = identity.tenant_id
    stmt = select(AuditLog).where(AuditLog.audit_id == audit_id)
    if tenant_id is not None:
        stmt = stmt.where(AuditLog.tenant_id == tenant_id)
    result = await db.execute(stmt)
    audit_entry = result.scalar_one_or_none()
    if audit_entry is None:
        raise HTTPException(status_code=404, detail=f"Audit ID '{audit_id}' not found")

    assignment = await _find_assignment_for_case(
        db,
        conv_id=audit_entry.conv_id,
        audit_id=audit_id,
        tenant_id=tenant_id,
    )
    _ensure_assignment_access(identity, assignment)

    history = await fetch_conversation_history(
        db,
        audit_entry.conv_id,
        **filter_supported_kwargs(fetch_conversation_history, tenant_id=tenant_id),
    )
    operator_context = _build_operator_context(audit_entry, history, assignment)

    action_stmt = (
        select(AnalystAction)
        .where(AnalystAction.audit_id == audit_id)
        .order_by(AnalystAction.created_at.asc())
    )
    if tenant_id is not None:
        action_stmt = action_stmt.where(AnalystAction.tenant_id == tenant_id)
    action_result = await db.execute(action_stmt)
    actions = action_result.scalars().all()

    return {
        "audit": operator_context,
        "conversation": history,
        "audit_trail": await get_audit_trail(
            db,
            audit_entry.conv_id,
            **filter_supported_kwargs(get_audit_trail, tenant_id=tenant_id),
        ),
        "assignment": {
            "id": assignment.id if assignment else None,
            "assigned_to": assignment.assigned_to if assignment else None,
            "status": assignment.status if assignment else None,
            "priority": assignment.priority if assignment else None,
            "decision": assignment.decision if assignment else None,
        },
        "actions": [
            {
                "analyst_id": action.analyst_id,
                "action": action.action,
                "comment": action.comment,
                "is_false_positive": action.is_false_positive,
                "created_at": action.created_at.isoformat() if action.created_at else None,
            }
            for action in actions
        ],
    }
