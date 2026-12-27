"""
GuardAxis audit trail with a tamper-evident hash chain.
"""
from __future__ import annotations

import asyncio
import hashlib
import logging
import os
from datetime import datetime, timezone
from typing import Any

from sqlalchemy import select, text
from sqlalchemy.ext.asyncio import AsyncSession

from backend.core.logging_utils import log_event
from backend.core.metrics import runtime_metrics
from backend.db.models import AuditLog

logger = logging.getLogger(__name__)
AUDIT_WRITE_TIMEOUT_SECONDS = 0.5


def _generate_audit_id() -> str:
    """Generate a compact audit identifier."""
    ts = int(datetime.now(timezone.utc).timestamp())
    rand_hex = os.urandom(3).hex()
    return f"aud_{ts}_{rand_hex}"


def _compute_content_hash(prev_hash: str, audit_id: str, verdict: str, score: float) -> str:
    """Compute the next SHA-256 link in the audit chain."""
    payload = f"{prev_hash}{audit_id}{verdict}{score}"
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def verify_legacy_audit_chain(rows: list[AuditLog]) -> tuple[bool, str | None]:
    """Verify an ordered legacy ``AuditLog`` chain without mutating storage.

    Callers must provide rows ordered oldest-to-newest and filtered to one
    legacy chain scope: ``(tenant_id, conv_id)``. The legacy table has no
    sequence column, so scope filtering and ordering remain an explicit query
    responsibility.
    """
    expected_prev = "0" * 64
    for row in rows:
        if row.prev_hash != expected_prev:
            return False, f"prev_hash mismatch on audit {row.audit_id}"
        expected_hash = _compute_content_hash(
            row.prev_hash,
            row.audit_id,
            row.verdict,
            row.score,
        )
        if row.content_hash != expected_hash:
            return False, f"content_hash mismatch on audit {row.audit_id}"
        expected_prev = row.content_hash
    return True, None


def _build_analysis_context(verdict_result: Any) -> dict[str, Any]:
    """Persist the Day 2 explainability fields in one JSON payload."""
    return {
        "request_id": getattr(verdict_result, "request_id", ""),
        "decision_source": getattr(verdict_result, "decision_source", ""),
        "conversation_risk_score": getattr(verdict_result, "conversation_risk_score", 0),
        "attack_stage": getattr(verdict_result, "attack_stage", "RECON"),
        "conversation_reasons": getattr(verdict_result, "conversation_reasons", []),
        "reasoning_trace": getattr(verdict_result, "reasoning_trace", []),
        "cache_hit": getattr(verdict_result, "cache_hit", False),
        "llm_status": getattr(verdict_result, "llm_status", "unknown"),
        "llm_provider": getattr(verdict_result, "llm_provider", ""),
        "llm_model": getattr(verdict_result, "llm_model", ""),
        "llm_transport": getattr(verdict_result, "llm_transport", ""),
        "domain_profile": getattr(verdict_result, "domain_profile", ""),
        "policy_version": getattr(verdict_result, "policy_version", ""),
        "policy_digest": getattr(verdict_result, "policy_digest", ""),
        "policy_generation": getattr(verdict_result, "policy_generation", None),
        "signal_pack_version": getattr(verdict_result, "signal_pack_version", ""),
        "risk_taxonomy_version": getattr(verdict_result, "risk_taxonomy_version", ""),
        "taxonomy_categories": getattr(verdict_result, "taxonomy_categories", []),
        "feedback_labels": getattr(verdict_result, "feedback_labels", []),
        "output_action": getattr(verdict_result, "output_action", "ALLOW"),
        "output_reasons": getattr(verdict_result, "output_reasons", []),
        "user_message": getattr(verdict_result, "user_message", ""),
        "user_message_redactions": getattr(verdict_result, "user_message_redactions", []),
        "guardrail_report": getattr(verdict_result, "guardrail_report", {}),
        "evidence_status": getattr(verdict_result, "evidence_status", "DURABLE"),
        "failure_category": getattr(verdict_result, "failure_category", ""),
    }


async def write_audit_entry(
    session: AsyncSession,
    verdict_result: Any,
    request_data: Any,
    *,
    tenant_id: str | None = None,
    application_id: str | None = None,
) -> str:
    """
    Write an audit log entry and preserve the tamper-evident chain within the caller's transaction.
    """
    audit_id = _generate_audit_id()

    async def _persist() -> None:
        bind = session.get_bind() if hasattr(session, "get_bind") else None
        if getattr(getattr(bind, "dialect", None), "name", None) == "postgresql":
            # The legacy chain is partitioned by tenant and conversation. A
            # transaction-scoped advisory lock serializes workers without
            # blocking unrelated conversations or tenants.
            lock_key = f"audit_chain:legacy:{tenant_id or ''}:{request_data.conv_id}"
            await session.execute(
                text(
                    "SELECT pg_catalog.pg_advisory_xact_lock("
                    "pg_catalog.hashtextextended(:lock_key, 0))"
                ),
                {"lock_key": lock_key},
            )
        stmt = (
            select(AuditLog.content_hash)
            .where(AuditLog.conv_id == request_data.conv_id)
            .order_by(AuditLog.created_at.desc())
            .limit(1)
        )
        if tenant_id:
            stmt = stmt.where(AuditLog.tenant_id == tenant_id)
        result = await session.execute(stmt)
        previous_hash = result.scalar_one_or_none() or ("0" * 64)

        content_hash = _compute_content_hash(
            previous_hash,
            audit_id,
            verdict_result.verdict,
            verdict_result.score,
        )

        entry = AuditLog(
            tenant_id=tenant_id,
            application_id=application_id,
            audit_id=audit_id,
            conv_id=request_data.conv_id,
            turn=len(request_data.history) + 1,
            verdict=verdict_result.verdict,
            score=verdict_result.score,
            confidence=verdict_result.confidence,
            signals_triggered=verdict_result.signals_triggered,
            rules_fired=verdict_result.rules_fired,
            rationale=verdict_result.rationale,
            tier_used=verdict_result.tier_used,
            latency_ms=verdict_result.latency_ms,
            prev_hash=previous_hash,
            content_hash=content_hash,
            analysis_context=_build_analysis_context(verdict_result),
        )
        session.add(entry)
        await session.flush()

    try:
        await asyncio.wait_for(_persist(), timeout=AUDIT_WRITE_TIMEOUT_SECONDS)
    except asyncio.TimeoutError:
        runtime_metrics.increment("audit_failures")
        log_event(
            logger,
            logging.WARNING,
            "audit_write_timeout",
            audit_id=audit_id,
            timeout_ms=int(AUDIT_WRITE_TIMEOUT_SECONDS * 1000),
        )
        raise
    except Exception as exc:
        runtime_metrics.increment("audit_failures")
        log_event(
            logger,
            logging.WARNING,
            "audit_write_failed",
            audit_id=audit_id,
            error=type(exc).__name__,
        )
        raise

    log_event(
        logger,
        logging.INFO,
        "audit_entry_processed",
        audit_id=audit_id,
        verdict=verdict_result.verdict,
        score=verdict_result.score,
    )
    return audit_id


async def get_audit_trail(
    session: AsyncSession,
    conv_id: str,
    *,
    tenant_id: str | None = None,
) -> list[dict[str, Any]]:
    """Return the full audit trail for a conversation."""
    stmt = (
        select(AuditLog)
        .where(AuditLog.conv_id == conv_id)
        .order_by(AuditLog.created_at.asc())
    )
    if tenant_id:
        stmt = stmt.where(AuditLog.tenant_id == tenant_id)
    result = await session.execute(stmt)
    rows = result.scalars().all()

    return [
        {
            "audit_id": row.audit_id,
            "conv_id": row.conv_id,
            "turn": row.turn,
            "verdict": row.verdict,
            "score": row.score,
            "confidence": row.confidence,
            "signals_triggered": row.signals_triggered,
            "rules_fired": row.rules_fired,
            "rationale": row.rationale,
            "tier_used": row.tier_used,
            "latency_ms": row.latency_ms,
            "prev_hash": row.prev_hash,
            "content_hash": row.content_hash,
            "analysis_context": row.analysis_context or {},
            "created_at": row.created_at.isoformat() if row.created_at else None,
        }
        for row in rows
    ]
