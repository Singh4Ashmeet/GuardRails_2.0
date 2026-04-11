"""
Conversation assignment helpers for multi-analyst workflows.
"""
from __future__ import annotations

import hashlib
from datetime import datetime, timezone

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from backend.db.models import AnalystUser, AuditEvent, ConversationAssignment, UserRole
from backend.services.metric_collector import metric_collector
from backend.services.redis_manager import redis_manager
from config.settings import settings


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


def _hash_audit_event(prev_hash: str, payload: str) -> str:
    return hashlib.sha256(f"{prev_hash}{payload}".encode("utf-8")).hexdigest()


class AssignmentQueue:
    """Assign and manage escalated conversations."""

    async def _get_active_analysts(self, db: AsyncSession) -> list[AnalystUser]:
        stmt = (
            select(AnalystUser)
            .join(UserRole, UserRole.analyst_id == AnalystUser.id)
            .where(AnalystUser.is_active.is_(True))
            .where(UserRole.role_name.in_(("ANALYST", "ADMIN")))
            .order_by(AnalystUser.created_at.asc())
        )
        result = await db.execute(stmt)
        return list(result.scalars().all())

    async def _get_assignment_loads(self, db: AsyncSession) -> dict[str, int]:
        stmt = (
            select(
                ConversationAssignment.assigned_to,
                func.count().label("count"),
            )
            .where(ConversationAssignment.status.in_(("pending", "in_progress")))
            .group_by(ConversationAssignment.assigned_to)
        )
        result = await db.execute(stmt)
        return {analyst_id: count for analyst_id, count in result.all() if analyst_id}

    async def _write_audit_event(
        self,
        db: AsyncSession,
        *,
        event_type: str,
        analyst_id: str | None,
        conversation_id: str,
        details: dict[str, object],
    ) -> None:
        stmt = select(AuditEvent.content_hash).order_by(AuditEvent.created_at.desc()).limit(1)
        result = await db.execute(stmt)
        previous_hash = result.scalar_one_or_none() or ("0" * 64)
        payload = f"{event_type}:{analyst_id}:{conversation_id}:{details}"
        content_hash = _hash_audit_event(previous_hash, payload)
        db.add(
            AuditEvent(
                event_type=event_type,
                analyst_id=analyst_id,
                conversation_id=conversation_id,
                details=details,
                prev_hash=previous_hash,
                content_hash=content_hash,
            )
        )

    async def assign_conversation(
        self,
        db: AsyncSession,
        *,
        conv_id: str,
        audit_id: str,
        priority: int = 0,
        reasoning_summary: str = "",
        method: str | None = None,
        manual_analyst_id: str | None = None,
    ) -> ConversationAssignment | None:
        """Assign a conversation to an available analyst."""
        existing_stmt = (
            select(ConversationAssignment)
            .where(ConversationAssignment.conv_id == conv_id)
            .where(ConversationAssignment.status.in_(("pending", "in_progress")))
            .order_by(ConversationAssignment.assigned_at.desc())
            .limit(1)
        )
        existing_result = await db.execute(existing_stmt)
        existing = existing_result.scalar_one_or_none()
        if existing is not None:
            return existing

        analysts = await self._get_active_analysts(db)
        if not analysts:
            assignment = ConversationAssignment(
                conv_id=conv_id,
                audit_id=audit_id,
                assigned_to=None,
                priority=priority,
                reasoning_summary=reasoning_summary,
                status="pending",
            )
            db.add(assignment)
            await self._write_audit_event(
                db,
                event_type="conversation_unassigned",
                analyst_id=None,
                conversation_id=conv_id,
                details={"audit_id": audit_id, "reason": "no_active_analysts"},
            )
            await db.commit()
            return assignment

        method = (method or settings.ASSIGNMENT_METHOD).lower()
        selected = None
        if method == "manual" and manual_analyst_id:
            selected = next((analyst for analyst in analysts if analyst.id == manual_analyst_id), None)
        elif method == "round_robin":
            cursor = await redis_manager.get_json("assignment:round_robin") or {"index": 0}
            index = int(cursor.get("index", 0)) % len(analysts)
            selected = analysts[index]
            await redis_manager.set_json(
                "assignment:round_robin",
                {"index": index + 1},
                ttl_seconds=86400,
            )
        else:
            loads = await self._get_assignment_loads(db)
            selected = min(
                analysts,
                key=lambda analyst: (loads.get(analyst.id, 0), analyst.created_at or _utcnow()),
            )

        assignment = ConversationAssignment(
            conv_id=conv_id,
            audit_id=audit_id,
            assigned_to=selected.id if selected else None,
            priority=priority,
            reasoning_summary=reasoning_summary,
            status="pending",
        )
        db.add(assignment)
        await self._write_audit_event(
            db,
            event_type="conversation_assigned",
            analyst_id=selected.id if selected else None,
            conversation_id=conv_id,
            details={
                "audit_id": audit_id,
                "assigned_to": selected.email if selected else None,
                "method": method,
                "priority": priority,
            },
        )
        await db.commit()
        if selected is not None:
            metric_collector.record_assignment(selected.id, status="pending")
        return assignment

    async def get_analyst_queue(self, db: AsyncSession, analyst_id: str) -> list[ConversationAssignment]:
        stmt = (
            select(ConversationAssignment)
            .where(ConversationAssignment.assigned_to == analyst_id)
            .where(ConversationAssignment.status.in_(("pending", "in_progress")))
            .order_by(ConversationAssignment.priority.desc(), ConversationAssignment.assigned_at.asc())
        )
        result = await db.execute(stmt)
        return list(result.scalars().all())

    async def mark_completed(
        self,
        db: AsyncSession,
        *,
        assignment_id: str,
        analyst_id: str,
        decision: str,
        comment: str,
        is_false_positive: bool,
    ) -> ConversationAssignment | None:
        stmt = select(ConversationAssignment).where(ConversationAssignment.id == assignment_id)
        result = await db.execute(stmt)
        assignment = result.scalar_one_or_none()
        if assignment is None:
            return None

        assignment.status = "completed"
        assignment.decision = decision
        assignment.decision_at = _utcnow()
        assignment.analyst_comment = comment
        assignment.is_false_positive = is_false_positive
        assignment.closed_at = _utcnow()
        assignment.last_updated_at = _utcnow()
        await self._write_audit_event(
            db,
            event_type="analyst_decision",
            analyst_id=analyst_id,
            conversation_id=assignment.conv_id,
            details={
                "assignment_id": assignment_id,
                "decision": decision,
                "comment": comment,
                "is_false_positive": is_false_positive,
            },
        )
        await db.commit()
        if assignment.assigned_to:
            metric_collector.record_assignment(assignment.assigned_to, status="completed")
        return assignment

    async def reassign(
        self,
        db: AsyncSession,
        *,
        assignment_id: str,
        new_analyst_id: str,
    ) -> ConversationAssignment | None:
        stmt = select(ConversationAssignment).where(ConversationAssignment.id == assignment_id)
        result = await db.execute(stmt)
        assignment = result.scalar_one_or_none()
        if assignment is None:
            return None

        old_analyst_id = assignment.assigned_to
        assignment.assigned_to = new_analyst_id
        assignment.last_updated_at = _utcnow()
        await self._write_audit_event(
            db,
            event_type="conversation_reassigned",
            analyst_id=new_analyst_id,
            conversation_id=assignment.conv_id,
            details={"assignment_id": assignment_id, "previous_assigned_to": old_analyst_id},
        )
        await db.commit()
        if old_analyst_id:
            metric_collector.record_assignment(old_analyst_id, status="completed")
        metric_collector.record_assignment(new_analyst_id, status="pending")
        return assignment

    async def bulk_update(
        self,
        db: AsyncSession,
        *,
        assignment_ids: list[str],
        analyst_id: str,
        decision: str,
        comment: str,
        is_false_positive: bool,
    ) -> list[ConversationAssignment]:
        updated: list[ConversationAssignment] = []
        for assignment_id in assignment_ids:
            assignment = await self.mark_completed(
                db,
                assignment_id=assignment_id,
                analyst_id=analyst_id,
                decision=decision,
                comment=comment,
                is_false_positive=is_false_positive,
            )
            if assignment is not None:
                updated.append(assignment)
        return updated


assignment_queue = AssignmentQueue()
