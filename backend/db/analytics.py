"""
Audit-log derived analytics used by /metrics and operator tooling.
"""
from __future__ import annotations

import logging
from datetime import datetime, timezone
from math import ceil

from sqlalchemy import case, func, select

from backend.core.logging_utils import log_event
from backend.core.metrics import runtime_metrics
from backend.db.database import set_tenant_context
from backend.db.models import AnalystAction, AuditLog
from backend.services.metric_collector import metric_collector

logger = logging.getLogger(__name__)


def _percentile(sorted_values: list[int], percentile: float) -> int:
    """Return a simple nearest-rank percentile for a sorted list."""
    if not sorted_values:
        return 0
    rank = max(1, ceil(percentile * len(sorted_values)))
    return int(sorted_values[min(rank - 1, len(sorted_values) - 1)])


async def collect_metrics_payload(
    session_factory,
    *,
    tenant_id: str | None = None,
    application_id: str | None = None,
) -> dict[str, object]:
    """Build the richer Day 2 metrics payload."""
    runtime_snapshot = runtime_metrics.snapshot()
    today_start = datetime.now(timezone.utc).replace(
        hour=0,
        minute=0,
        second=0,
        microsecond=0,
    )

    payload: dict[str, object] = {
        "date": today_start.date().isoformat(),
        "total": 0,
        "pass_count": 0,
        "escalate_count": 0,
        "block_count": 0,
        "avg_latency_ms": 0.0,
        "block_rate": 0.0,
        "escalation_rate": 0.0,
        "latency_p50_ms": 0,
        "latency_p95_ms": 0,
        "latency_p99_ms": 0,
        "pending_analyst_cases": 0,
        "false_positive_rate": 0.0,
        "analyst_override_rate": 0.0,
        "avg_resolution_ms": 0.0,
        "runtime": runtime_snapshot,
        "guardrails": {
            "output_redactions": runtime_snapshot.get("output_redactions", 0),
            "output_replacements": runtime_snapshot.get("output_replacements", 0),
            "feedback_candidates": runtime_snapshot.get("feedback_candidates", 0),
            "llm_provider_calls": runtime_snapshot.get("llm_provider_calls", {}),
        },
        "dashboard": metric_collector.snapshot_dashboard(tenant_id=tenant_id),
        "timestamp": datetime.now(timezone.utc).isoformat(),
    }

    try:
        async with session_factory() as session:
            if tenant_id is not None:
                await set_tenant_context(session, tenant_id)
            stmt = select(
                func.count().label("total"),
                func.count(case((AuditLog.verdict == "PASS", 1))).label("pass_count"),
                func.count(case((AuditLog.verdict == "ESCALATE", 1))).label("escalate_count"),
                func.count(case((AuditLog.verdict == "BLOCK", 1))).label("block_count"),
                func.avg(AuditLog.latency_ms).label("avg_latency_ms"),
            ).where(AuditLog.created_at >= today_start)
            if tenant_id:
                stmt = stmt.where(AuditLog.tenant_id == tenant_id)
            if application_id:
                stmt = stmt.where(AuditLog.application_id == application_id)

            result = await session.execute(stmt)
            row = result.one()

            latency_stmt = select(AuditLog.latency_ms).where(AuditLog.created_at >= today_start)
            if tenant_id:
                latency_stmt = latency_stmt.where(AuditLog.tenant_id == tenant_id)
            if application_id:
                latency_stmt = latency_stmt.where(AuditLog.application_id == application_id)
            latency_result = await session.execute(latency_stmt)
            latencies = sorted(
                int(value)
                for value in latency_result.scalars().all()
                if value is not None
            )

            actioned_subq = select(AnalystAction.audit_id).distinct().subquery()
            pending_stmt = (
                select(func.count())
                .select_from(AuditLog)
                .where(AuditLog.verdict.in_(("ESCALATE", "BLOCK")))
                .where(AuditLog.audit_id.notin_(select(actioned_subq.c.audit_id)))
            )
            if tenant_id:
                pending_stmt = pending_stmt.where(AuditLog.tenant_id == tenant_id)
            if application_id:
                pending_stmt = pending_stmt.where(AuditLog.application_id == application_id)
            pending_result = await session.execute(pending_stmt)
            pending = pending_result.scalar_one() or 0

            analyst_stmt = select(
                func.count().label("total_actions"),
                func.count(case((AnalystAction.is_false_positive.is_(True), 1))).label(
                    "false_positive_count"
                ),
                func.count(case((AnalystAction.action.in_(("ALLOW", "OVERRIDE_ALLOW")), 1))).label(
                    "override_count"
                ),
                func.avg(AnalystAction.resolution_ms).label("avg_resolution_ms"),
            ).where(AnalystAction.created_at >= today_start)
            if tenant_id:
                analyst_stmt = analyst_stmt.where(AnalystAction.tenant_id == tenant_id)
            analyst_row = (await session.execute(analyst_stmt)).one()

            total = row.total or 0
            escalate_count = row.escalate_count or 0
            block_count = row.block_count or 0
            total_actions = analyst_row.total_actions or 0

            payload.update(
                {
                    "total": total,
                    "pass_count": row.pass_count or 0,
                    "escalate_count": escalate_count,
                    "block_count": block_count,
                    "avg_latency_ms": round(row.avg_latency_ms or 0, 1),
                    "block_rate": round(block_count / total, 4) if total else 0.0,
                    "escalation_rate": round(escalate_count / total, 4) if total else 0.0,
                    "latency_p50_ms": _percentile(latencies, 0.50),
                    "latency_p95_ms": _percentile(latencies, 0.95),
                    "latency_p99_ms": _percentile(latencies, 0.99),
                    "pending_analyst_cases": pending,
                    "false_positive_rate": round(
                        (analyst_row.false_positive_count or 0) / total_actions,
                        4,
                    )
                    if total_actions
                    else 0.0,
                    "analyst_override_rate": round(
                        (analyst_row.override_count or 0) / total_actions,
                        4,
                    )
                    if total_actions
                    else 0.0,
                    "avg_resolution_ms": round(analyst_row.avg_resolution_ms or 0, 1),
                    "dashboard": metric_collector.snapshot_dashboard(tenant_id=tenant_id),
                }
            )
    except Exception as exc:
        runtime_metrics.increment("db_failures")
        log_event(
            logger,
            logging.ERROR,
            "metrics_collection_failed",
            error=type(exc).__name__,
        )
        # The exception is already represented in structured server logs.
        # Never return driver, hostname, SQL, or credential-bearing details to
        # an authenticated metrics consumer.
        payload["error"] = "metrics_unavailable"

    return payload
