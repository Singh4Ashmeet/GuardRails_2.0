"""
Compliance report and evidence export helpers.
"""
from __future__ import annotations

import io
import json
import zipfile
from datetime import datetime, timezone

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from backend.core.security_envelope import SecurityEnvelope
from backend.db.audit import get_audit_trail
from backend.db.analytics import collect_metrics_payload
from backend.db.database import filter_supported_kwargs
from backend.db.history import fetch_conversation_history
from backend.db.models import (
    AnalystAction,
    AnalystUser,
    AuditEvent,
    AuditLog,
    Conversation,
    OrganizationMembership,
)
from config.settings import settings


def _escape_pdf_text(value: str) -> str:
    return value.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")


def _build_minimal_pdf(lines: list[str]) -> bytes:
    content_stream = "BT /F1 10 Tf 50 780 Td 12 TL\n"
    for line in lines[:80]:
        content_stream += f"({_escape_pdf_text(line[:110])}) Tj T*\n"
    content_stream += "ET"
    objects = [
        "1 0 obj << /Type /Catalog /Pages 2 0 R >> endobj",
        "2 0 obj << /Type /Pages /Kids [3 0 R] /Count 1 >> endobj",
        "3 0 obj << /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 4 0 R >> >> /Contents 5 0 R >> endobj",
        "4 0 obj << /Type /Font /Subtype /Type1 /BaseFont /Courier >> endobj",
        f"5 0 obj << /Length {len(content_stream.encode('utf-8'))} >> stream\n{content_stream}\nendstream endobj",
    ]
    output = io.StringIO()
    output.write("%PDF-1.4\n")
    offsets = [0]
    for obj in objects:
        offsets.append(output.tell())
        output.write(obj)
        output.write("\n")
    xref_position = output.tell()
    output.write(f"xref\n0 {len(objects) + 1}\n")
    output.write("0000000000 65535 f \n")
    for offset in offsets[1:]:
        output.write(f"{offset:010d} 00000 n \n")
    output.write(
        f"trailer << /Size {len(objects) + 1} /Root 1 0 R >>\nstartxref\n{xref_position}\n%%EOF"
    )
    return output.getvalue().encode("utf-8")


class _session_context:
    """Tiny context manager adapter for reusing an existing session."""

    def __init__(self, session: AsyncSession) -> None:
        self.session = session

    async def __aenter__(self) -> AsyncSession:
        return self.session

    async def __aexit__(self, exc_type, exc, tb) -> bool:
        return False


class ComplianceExporter:
    """Generate audit-friendly exports for pilot deployments."""

    @property
    def envelope(self) -> SecurityEnvelope:
        secret = settings.EXPORT_ENCRYPTION_SECRET
        if not settings.is_local_env and not secret.strip():
            raise ValueError("EXPORT_ENCRYPTION_SECRET must be configured in non-local environments.")
        return SecurityEnvelope(secret, purpose="compliance-export")

    async def generate_audit_report(
        self,
        session: AsyncSession,
        *,
        start_date: datetime,
        end_date: datetime,
        analyst_id: str | None = None,
        tenant_id: str | None = None,
    ) -> io.BytesIO:
        metrics = await collect_metrics_payload(
            lambda: _session_context(session),
            **filter_supported_kwargs(collect_metrics_payload, tenant_id=tenant_id),
        )
        stmt = (
            select(AuditLog)
            .where(AuditLog.created_at >= start_date)
            .where(AuditLog.created_at <= end_date)
            .order_by(AuditLog.created_at.desc())
        )
        if tenant_id is not None:
            stmt = stmt.where(AuditLog.tenant_id == tenant_id)
        if analyst_id:
            stmt = stmt.where(AuditLog.analyst_id == analyst_id)

        result = await session.execute(stmt)
        incidents = list(result.scalars().all())
        if tenant_id is not None:
            historical_actor_subq = (
                select(AuditLog.analyst_id)
                .where(AuditLog.tenant_id == tenant_id)
                .where(AuditLog.analyst_id.isnot(None))
            )
            analyst_stmt = (
                select(AnalystUser)
                .join(OrganizationMembership, OrganizationMembership.analyst_id == AnalystUser.id)
                .where(OrganizationMembership.tenant_id == tenant_id)
                .where(
                    (
                        OrganizationMembership.is_active.is_(True)
                        & (OrganizationMembership.status == "active")
                    )
                    | AnalystUser.id.in_(historical_actor_subq)
                )
                .order_by(AnalystUser.email.asc())
            )
        else:
            analyst_stmt = select(AnalystUser).order_by(AnalystUser.email.asc())
        analyst_result = await session.execute(analyst_stmt)
        analysts = list(analyst_result.scalars().all())

        lines = [
            "GuardAxis RBI Audit Report",
            f"Generated: {datetime.now(timezone.utc).isoformat()}",
            f"Window: {start_date.isoformat()} to {end_date.isoformat()}",
            "",
            f"Total decisions: {metrics.get('total', 0)}",
            f"PASS: {metrics.get('pass_count', 0)}",
            f"ESCALATE: {metrics.get('escalate_count', 0)}",
            f"BLOCK: {metrics.get('block_count', 0)}",
            f"Average latency: {metrics.get('avg_latency_ms', 0)} ms",
            "",
            "Incidents:",
        ]
        for incident in incidents[:25]:
            preview = (incident.rationale or "")[:80]
            lines.append(
                f"{incident.created_at.isoformat() if incident.created_at else 'n/a'} | {incident.conv_id} | {incident.verdict} | {preview}"
            )
        lines.extend(["", "Analyst Roster:"])
        for analyst in analysts:
            lines.append(f"{analyst.email} | {analyst.status} | active={analyst.is_active}")
        lines.extend(
            [
                "",
                "Compliance Checklist:",
                "RBI CSF 2023 - audit logging, analyst review, operator accountability",
                "PCI DSS - privileged access control, monitoring, retention",
                "ISO 27001 - event logging, incident handling, least privilege",
            ]
        )
        return io.BytesIO(_build_minimal_pdf(lines))

    async def export_conversation_evidence(
        self,
        session: AsyncSession,
        *,
        conversation_id: str,
        tenant_id: str | None = None,
    ) -> io.BytesIO:
        if tenant_id is not None:
            conv_exists = (
                await session.execute(
                    select(Conversation.id)
                    .where(Conversation.conv_id == conversation_id)
                    .where(Conversation.tenant_id == tenant_id)
                    .limit(1)
                )
            ).scalar_one_or_none()
            audit_exists = (
                await session.execute(
                    select(AuditLog.id)
                    .where(AuditLog.conv_id == conversation_id)
                    .where(AuditLog.tenant_id == tenant_id)
                    .limit(1)
                )
            ).scalar_one_or_none()
            if conv_exists is None and audit_exists is None:
                raise LookupError(f"Conversation '{conversation_id}' not found in tenant.")

        transcript = await fetch_conversation_history(
            session,
            conversation_id,
            **filter_supported_kwargs(fetch_conversation_history, tenant_id=tenant_id),
        )
        audit_trail = await get_audit_trail(
            session,
            conversation_id,
            **filter_supported_kwargs(get_audit_trail, tenant_id=tenant_id),
        )
        action_stmt = (
            select(AnalystAction)
            .join(AuditLog, AuditLog.audit_id == AnalystAction.audit_id)
            .where(AuditLog.conv_id == conversation_id)
            .order_by(AnalystAction.created_at.asc())
        )
        if tenant_id is not None:
            action_stmt = action_stmt.where(
                AnalystAction.tenant_id == tenant_id,
                AuditLog.tenant_id == tenant_id,
            )
        action_result = await session.execute(action_stmt)
        actions = list(action_result.scalars().all())
        event_stmt = (
            select(AuditEvent)
            .where(AuditEvent.conversation_id == conversation_id)
            .order_by(AuditEvent.created_at.asc())
        )
        if tenant_id is not None:
            event_stmt = event_stmt.where(AuditEvent.tenant_id == tenant_id)
        event_result = await session.execute(event_stmt)
        events = list(event_result.scalars().all())

        raw_zip = io.BytesIO()
        with zipfile.ZipFile(raw_zip, "w", compression=zipfile.ZIP_DEFLATED) as handle:
            handle.writestr("transcript.json", json.dumps(transcript, indent=2))
            handle.writestr("audit_trail.json", json.dumps(audit_trail, indent=2))
            handle.writestr(
                "analyst_actions.json",
                json.dumps(
                    [
                        {
                            "analyst_id": action.analyst_id,
                            "action": action.action,
                            "comment": action.comment,
                            "is_false_positive": action.is_false_positive,
                            "created_at": action.created_at.isoformat() if action.created_at else None,
                        }
                        for action in actions
                    ],
                    indent=2,
                ),
            )
            handle.writestr(
                "audit_events.json",
                json.dumps(
                    [
                        {
                            "event_type": event.event_type,
                            "analyst_id": event.analyst_id,
                            "conversation_id": event.conversation_id,
                            "details": event.details,
                            "content_hash": event.content_hash,
                            "created_at": event.created_at.isoformat() if event.created_at else None,
                        }
                        for event in events
                    ],
                    indent=2,
                ),
            )
        sealed = self.envelope.seal_bytes(raw_zip.getvalue(), aad={"conversation_id": conversation_id})
        return io.BytesIO(json.dumps(sealed, indent=2).encode("utf-8"))


compliance_exporter = ComplianceExporter()
