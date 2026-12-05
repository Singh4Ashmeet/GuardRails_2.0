"""
Durable PostgreSQL SIEM outbox and reliable delivery worker helpers.
"""
from __future__ import annotations

import hashlib
import json
import logging
import random
import socket
import uuid
from dataclasses import asdict, dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any, Awaitable, Callable

import httpx
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from backend.core.logging_utils import log_event
from backend.core.metrics import runtime_metrics
from backend.db.database import async_session_factory, tenant_session, validate_tenant_id
from backend.db.audit_events import append_tenant_audit_event
from backend.db.models import AuditEvent, Organization, SIEMOutbox
from backend.services.redis_manager import redis_manager
from config.settings import settings

logger = logging.getLogger(__name__)


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


def sanitize_siem_error(error: Exception | str) -> str:
    """Return a bounded, secret-free error summary for outbox diagnostics."""
    raw = f"{type(error).__name__}: {error}" if isinstance(error, Exception) else str(error)
    token = (settings.SIEM_SPLUNK_HEC_TOKEN or "").strip()
    if token:
        raw = raw.replace(token, "[REDACTED]")
    hec_url = (settings.SIEM_SPLUNK_HEC_URL or "").strip()
    if hec_url and "@" in hec_url:
        raw = raw.replace(hec_url, "[REDACTED_URL]")
    return raw[:500]


def compute_backoff_seconds(
    attempt_count: int,
    *,
    base_seconds: float | None = None,
    max_seconds: float | None = None,
) -> float:
    """Compute bounded exponential backoff with jitter."""
    base = settings.SIEM_BACKOFF_BASE_SECONDS if base_seconds is None else float(base_seconds)
    cap_max = settings.SIEM_BACKOFF_MAX_SECONDS if max_seconds is None else float(max_seconds)
    if base <= 0 or cap_max <= 0:
        return 0.0
    exp = min(cap_max, base * (2 ** max(0, int(attempt_count) - 1)))
    return random.uniform(exp * 0.5, exp)


@dataclass(slots=True)
class SIEMEvent:
    """Structured SIEM event payload with globally unique idempotency key."""

    event_type: str
    conversation_id: str
    risk_score: int
    signals: list[str] = field(default_factory=list)
    analyst_action: str | None = None
    severity: str = "medium"
    source: str = "guardaxis-day3"
    tenant_id: str | None = None
    application_id: str | None = None
    event_id: str = field(default_factory=lambda: uuid.uuid4().hex)
    timestamp: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    extra: dict[str, Any] = field(default_factory=dict)

    def payload(self) -> dict[str, Any]:
        return asdict(self)


class SIEMForwarder:
    """Persist SIEM events into PostgreSQL outbox and deliver with retries/leases."""

    def __init__(self) -> None:
        self.splunk_hec_endpoint = settings.SIEM_SPLUNK_HEC_URL
        self.api_token = settings.SIEM_SPLUNK_HEC_TOKEN
        self.syslog_host = settings.SIEM_SYSLOG_HOST
        self.syslog_port = settings.SIEM_SYSLOG_PORT
        self.enabled = settings.SIEM_ENABLED

    async def enqueue_outbox_event(
        self,
        db: AsyncSession,
        event: SIEMEvent,
        *,
        max_attempts: int | None = None,
    ) -> SIEMOutbox | None:
        """
        Insert a SIEMOutbox row inside the caller's active database transaction.

        Does NOT commit or roll back; atomicity is bound to the caller's transaction.
        """
        if event.tenant_id is None:
            bind = db.get_bind() if hasattr(db, "get_bind") else None
            if bind is not None and getattr(getattr(bind, "dialect", None), "name", None) == "postgresql":
                raise ValueError("tenant_id is required to enqueue a durable SIEM outbox event.")
            return None

        validated_tenant = validate_tenant_id(event.tenant_id)
        now = _utcnow()
        payload = event.payload()
        row = SIEMOutbox(
            event_id=event.event_id,
            tenant_id=validated_tenant,
            application_id=event.application_id,
            event_type=event.event_type,
            conversation_id=event.conversation_id,
            payload=payload,
            status="pending",
            attempt_count=0,
            max_attempts=int(max_attempts or settings.SIEM_MAX_ATTEMPTS),
            next_attempt_at=now,
            delivery_metadata={},
            created_at=now,
            updated_at=now,
        )
        db.add(row)
        if hasattr(db, "flush"):
            await db.flush()
        return row

    async def deliver_payload(
        self,
        *,
        event_id: str,
        payload: dict[str, Any],
    ) -> dict[str, Any]:
        """Deliver a single SIEM payload to configured destinations using event_id."""
        if not self.enabled:
            raise RuntimeError("SIEM delivery is disabled (SIEM_ENABLED=false).")

        destinations: list[str] = []
        errors: list[str] = []

        if self.splunk_hec_endpoint and self.api_token:
            try:
                body = {"event": {**payload, "event_id": event_id}, "event_id": event_id}
                async with httpx.AsyncClient(timeout=2.0, trust_env=False) as client:
                    response = await client.post(
                        self.splunk_hec_endpoint,
                        headers={
                            "Authorization": f"Splunk {self.api_token}",
                            "X-Idempotency-Key": event_id,
                        },
                        json=body,
                    )
                    response.raise_for_status()
                    destinations.append("splunk_hec")
            except Exception as exc:
                errors.append(sanitize_siem_error(exc))
                log_event(
                    logger,
                    logging.WARNING,
                    "siem_splunk_forward_failed",
                    event_id=event_id,
                    error=type(exc).__name__,
                )

        if self.syslog_host:
            try:
                message = json.dumps({**payload, "event_id": event_id}).encode("utf-8")
                with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
                    sock.sendto(message, (self.syslog_host, int(self.syslog_port)))
                destinations.append("syslog_udp")
            except Exception as exc:
                errors.append(sanitize_siem_error(exc))
                log_event(
                    logger,
                    logging.WARNING,
                    "siem_syslog_forward_failed",
                    event_id=event_id,
                    error=type(exc).__name__,
                )

        if not destinations:
            runtime_metrics.increment("siem_failed")
            raise RuntimeError(errors[0] if errors else "No SIEM destination configured.")

        runtime_metrics.increment("siem_forwarded")
        return {
            "destinations": destinations,
            "event_id": event_id,
            "delivered_at": _utcnow().isoformat(),
        }

    async def claim_outbox_batch(
        self,
        tenant_id: str,
        *,
        worker_id: str,
        batch_size: int | None = None,
        lease_seconds: int | None = None,
        base_backoff_seconds: float | None = None,
        max_backoff_seconds: float | None = None,
        session_factory=None,
    ) -> list[dict[str, Any]]:
        """
        Recover expired processing leases and claim eligible pending outbox rows.

        ``attempt_count`` tracks failed delivery attempts, including expired
        processing leases. Ordinary first claims do not increment ``attempt_count``.
        """
        validated_tenant = validate_tenant_id(tenant_id)
        limit = int(batch_size or settings.SIEM_BATCH_SIZE)
        lease_ttl = int(lease_seconds or settings.SIEM_LEASE_SECONDS)
        now = _utcnow()
        lease_until = now + timedelta(seconds=lease_ttl)

        async with tenant_session(validated_tenant, session_factory=session_factory) as session:
            # 1. Atomically recover expired processing leases using SKIP LOCKED so
            # concurrent workers cannot double-increment attempt_count.
            expired_stmt = (
                select(SIEMOutbox)
                .where(SIEMOutbox.tenant_id == validated_tenant)
                .where(SIEMOutbox.status == "processing")
                .where(SIEMOutbox.lease_expires_at.isnot(None))
                .where(SIEMOutbox.lease_expires_at <= now)
                .order_by(SIEMOutbox.lease_expires_at.asc(), SIEMOutbox.id.asc())
                .limit(limit)
                .with_for_update(skip_locked=True)
            )
            expired_rows = list((await session.execute(expired_stmt)).scalars().all())
            for row in expired_rows:
                previous_owner = row.lease_owner or "unknown"
                row.attempt_count += 1
                row.lease_owner = None
                row.lease_expires_at = None
                row.last_error = sanitize_siem_error(
                    f"LeaseExpiredError: worker lease expired (previous_owner={previous_owner})"
                )
                meta = dict(row.delivery_metadata or {})
                meta["lease_recoveries"] = int(meta.get("lease_recoveries", 0)) + 1
                meta["last_recovered_at"] = now.isoformat()
                row.delivery_metadata = meta
                row.updated_at = now
                if row.attempt_count >= row.max_attempts:
                    row.status = "dead_letter"
                    log_event(
                        logger,
                        logging.ERROR,
                        "siem_event_dead_lettered",
                        tenant_id=validated_tenant,
                        event_id=row.event_id,
                        attempt_count=row.attempt_count,
                        reason="lease_expired",
                    )
                else:
                    delay = compute_backoff_seconds(
                        row.attempt_count,
                        base_seconds=base_backoff_seconds,
                        max_seconds=max_backoff_seconds,
                    )
                    row.status = "pending"
                    row.next_attempt_at = now + timedelta(seconds=delay)
                    log_event(
                        logger,
                        logging.WARNING,
                        "siem_lease_recovered",
                        tenant_id=validated_tenant,
                        event_id=row.event_id,
                        attempt_count=row.attempt_count,
                        previous_owner=previous_owner,
                    )
            if expired_rows:
                await session.flush()

            # 2. Claim ready pending rows without incrementing attempt_count.
            stmt = (
                select(SIEMOutbox)
                .where(SIEMOutbox.tenant_id == validated_tenant)
                .where(SIEMOutbox.status == "pending")
                .where(SIEMOutbox.next_attempt_at <= now)
                .order_by(SIEMOutbox.created_at.asc(), SIEMOutbox.id.asc())
                .limit(limit)
                .with_for_update(skip_locked=True)
            )
            rows = list((await session.execute(stmt)).scalars().all())
            claimed: list[dict[str, Any]] = []
            for row in rows:
                row.status = "processing"
                row.lease_owner = worker_id
                row.lease_expires_at = lease_until
                row.updated_at = now
                claimed.append(
                    {
                        "id": row.id,
                        "event_id": row.event_id,
                        "tenant_id": row.tenant_id,
                        "application_id": row.application_id,
                        "event_type": row.event_type,
                        "payload": dict(row.payload or {}),
                        "attempt_count": row.attempt_count,
                        "max_attempts": row.max_attempts,
                    }
                )
            return claimed

    async def mark_delivered(
        self,
        tenant_id: str,
        *,
        outbox_id: str,
        worker_id: str,
        delivery_metadata: dict[str, Any],
        session_factory=None,
    ) -> bool:
        """Mark a leased outbox row delivered after downstream acknowledgment."""
        validated_tenant = validate_tenant_id(tenant_id)
        now = _utcnow()
        async with tenant_session(validated_tenant, session_factory=session_factory) as session:
            row = (
                await session.execute(
                    select(SIEMOutbox)
                    .where(SIEMOutbox.tenant_id == validated_tenant)
                    .where(SIEMOutbox.id == outbox_id)
                    .where(SIEMOutbox.status == "processing")
                    .where(SIEMOutbox.lease_owner == worker_id)
                    .with_for_update()
                )
            ).scalar_one_or_none()
            if row is None:
                return False
            row.status = "delivered"
            row.delivered_at = now
            row.lease_owner = None
            row.lease_expires_at = None
            row.last_error = None
            row.delivery_metadata = delivery_metadata
            row.updated_at = now
            return True

    async def mark_failed(
        self,
        tenant_id: str,
        *,
        outbox_id: str,
        worker_id: str,
        error: Exception | str,
        base_backoff_seconds: float | None = None,
        max_backoff_seconds: float | None = None,
        session_factory=None,
    ) -> str | None:
        """Record delivery failure, schedule exponential backoff, or move to dead_letter."""
        validated_tenant = validate_tenant_id(tenant_id)
        now = _utcnow()
        sanitized = sanitize_siem_error(error)
        async with tenant_session(validated_tenant, session_factory=session_factory) as session:
            row = (
                await session.execute(
                    select(SIEMOutbox)
                    .where(SIEMOutbox.tenant_id == validated_tenant)
                    .where(SIEMOutbox.id == outbox_id)
                    .where(SIEMOutbox.status == "processing")
                    .where(SIEMOutbox.lease_owner == worker_id)
                    .with_for_update()
                )
            ).scalar_one_or_none()
            if row is None:
                return None

            row.attempt_count += 1
            row.last_error = sanitized
            row.lease_owner = None
            row.lease_expires_at = None
            row.updated_at = now
            if row.attempt_count >= row.max_attempts:
                row.status = "dead_letter"
                log_event(
                    logger,
                    logging.ERROR,
                    "siem_event_dead_lettered",
                    tenant_id=validated_tenant,
                    event_id=row.event_id,
                    attempt_count=row.attempt_count,
                )
            else:
                delay = compute_backoff_seconds(
                    row.attempt_count,
                    base_seconds=base_backoff_seconds,
                    max_seconds=max_backoff_seconds,
                )
                row.status = "pending"
                row.next_attempt_at = now + timedelta(seconds=delay)
            return row.status

    async def replay_dead_letter_event(
        self,
        db: AsyncSession,
        *,
        tenant_id: str,
        event_id: str,
        actor_id: str,
        reason: str = "",
    ) -> SIEMOutbox | None:
        """Manually requeue a dead-letter SIEM event with audit trail logging."""
        validated_tenant = validate_tenant_id(tenant_id)
        now = _utcnow()
        row = (
            await db.execute(
                select(SIEMOutbox)
                .where(SIEMOutbox.tenant_id == validated_tenant)
                .where(SIEMOutbox.event_id == event_id)
                .where(SIEMOutbox.status == "dead_letter")
                .with_for_update()
            )
        ).scalar_one_or_none()
        if row is None:
            return None

        details = {
            "event_id": event_id,
            "previous_attempts": row.attempt_count,
            "reason": reason[:200],
        }

        row.status = "pending"
        row.attempt_count = 0
        row.next_attempt_at = now
        row.lease_owner = None
        row.lease_expires_at = None
        row.last_error = None
        row.updated_at = now
        row.delivery_metadata = {
            **dict(row.delivery_metadata or {}),
            "replayed_by": actor_id,
            "replayed_at": now.isoformat(),
            "replay_reason": reason[:200],
        }
        await append_tenant_audit_event(
            db,
            tenant_id=validated_tenant,
            event_type="siem_dead_letter_replayed",
            analyst_id=actor_id,
            conversation_id=row.conversation_id,
            details=details,
        )
        return row

    async def process_outbox_cycle(
        self,
        *,
        worker_id: str,
        session_factory=None,
        batch_size: int | None = None,
        lease_seconds: int | None = None,
        base_backoff_seconds: float | None = None,
        max_backoff_seconds: float | None = None,
        deliver_fn: Callable[[str, dict[str, Any]], Awaitable[dict[str, Any]]] | None = None,
    ) -> dict[str, int]:
        """
        Process one outbox polling cycle across all active organizations.

        Claims rows in short transactions, performs network delivery outside any
        database transaction, and updates status in a separate short transaction.
        """
        stats = {"claimed": 0, "delivered": 0, "retried": 0, "dead_lettered": 0}
        active_org_ids = await self._get_active_organization_ids(session_factory=session_factory)
        deliver = deliver_fn or (lambda eid, p: self.deliver_payload(event_id=eid, payload=p))

        for org_id in active_org_ids:
            try:
                batch = await self.claim_outbox_batch(
                    org_id,
                    worker_id=worker_id,
                    batch_size=batch_size,
                    lease_seconds=lease_seconds,
                    base_backoff_seconds=base_backoff_seconds,
                    max_backoff_seconds=max_backoff_seconds,
                    session_factory=session_factory,
                )
            except Exception as exc:
                log_event(
                    logger,
                    logging.ERROR,
                    "siem_outbox_claim_failed",
                    tenant_id=org_id,
                    error=type(exc).__name__,
                )
                continue

            stats["claimed"] += len(batch)
            for item in batch:
                try:
                    if not isinstance(item.get("payload"), dict):
                        raise ValueError("Malformed outbox payload: expected dict.")
                    metadata = await deliver(item["event_id"], item["payload"])
                    await self.mark_delivered(
                        org_id,
                        outbox_id=item["id"],
                        worker_id=worker_id,
                        delivery_metadata=metadata,
                        session_factory=session_factory,
                    )
                    stats["delivered"] += 1
                except Exception as exc:
                    resulting_status = await self.mark_failed(
                        org_id,
                        outbox_id=item["id"],
                        worker_id=worker_id,
                        error=exc,
                        base_backoff_seconds=base_backoff_seconds,
                        max_backoff_seconds=max_backoff_seconds,
                        session_factory=session_factory,
                    )
                    if resulting_status == "dead_letter":
                        stats["dead_lettered"] += 1
                    else:
                        stats["retried"] += 1

        return stats

    async def migrate_legacy_redis_events_to_outbox(
        self,
        *,
        session_factory=None,
    ) -> int:
        """Drain legacy Redis tenant queues into PostgreSQL siem_outbox without losing events."""
        migrated = 0
        active_org_ids = await self._get_active_organization_ids(session_factory=session_factory)
        for org_id in active_org_ids:
            raw = await redis_manager.drain_siem_events(settings.SIEM_BATCH_SIZE, tenant_id=org_id)
            if not raw:
                continue
            async with tenant_session(org_id, session_factory=session_factory) as session:
                for item in raw:
                    if not isinstance(item, dict):
                        continue
                    item_tenant = item.get("tenant_id")
                    if item_tenant not in {None, org_id}:
                        continue
                    event = SIEMEvent(
                        event_type=str(item.get("event_type", "legacy_event")),
                        conversation_id=str(item.get("conversation_id", "")),
                        risk_score=int(item.get("risk_score", 0)),
                        signals=list(item.get("signals") or []),
                        analyst_action=item.get("analyst_action"),
                        severity=str(item.get("severity", "medium")),
                        source=str(item.get("source", "guardaxis-legacy-redis")),
                        tenant_id=org_id,
                        application_id=item.get("application_id"),
                        event_id=str(item.get("event_id") or uuid.uuid4().hex),
                        timestamp=str(item.get("timestamp") or _utcnow().isoformat()),
                        extra=dict(item.get("extra") or {}),
                    )
                    await self.enqueue_outbox_event(session, event)
                    migrated += 1
        return migrated

    async def forward_event(self, event: SIEMEvent) -> None:
        """Legacy direct-forward helper retained for backwards compatibility in tests."""
        if event.tenant_id is not None:
            validate_tenant_id(event.tenant_id)
        payload = event.payload()
        if not self.enabled:
            if settings.is_local_env:
                await redis_manager.enqueue_siem_event(payload, tenant_id=event.tenant_id)
            return

        try:
            await self.deliver_payload(event_id=event.event_id, payload=payload)
        except Exception:
            if settings.is_local_env:
                await redis_manager.enqueue_siem_event(payload, tenant_id=event.tenant_id)

    async def _get_active_organization_ids(self, session_factory=None) -> list[str]:
        """Enumerate active organizations from trusted DB state (organizations is non-RLS)."""
        factory = session_factory or async_session_factory
        async with factory() as session:
            result = await session.execute(
                select(Organization.id)
                .where(Organization.status == "active")
                .order_by(Organization.id.asc())
            )
            return [str(org_id) for org_id in result.scalars().all()]

    async def _is_organization_active(self, tenant_id: str, session_factory=None) -> bool:
        """Verify that ``tenant_id`` corresponds to an active persisted organization."""
        factory = session_factory or async_session_factory
        async with factory() as session:
            row = (
                await session.execute(
                    select(Organization.id)
                    .where(Organization.id == tenant_id)
                    .where(Organization.status == "active")
                    .limit(1)
                )
            ).scalar_one_or_none()
            return row is not None

    async def _drain_tenant_queue(self, tenant_id: str) -> int:
        raw = await redis_manager.drain_siem_events(
            settings.SIEM_BATCH_SIZE,
            tenant_id=tenant_id,
        )
        sent = 0
        for item in raw:
            event = SIEMEvent(**item)
            if event.tenant_id not in {None, tenant_id}:
                continue
            event.tenant_id = tenant_id
            await self.forward_event(event)
            sent += 1
        return sent

    async def batch_forward_events(
        self,
        events: list[SIEMEvent] | None = None,
        *,
        tenant_id: str | None = None,
        session_factory=None,
    ) -> int:
        """Compatibility wrapper; prefer ``process_outbox_cycle`` for durable delivery."""
        if tenant_id is not None:
            validate_tenant_id(tenant_id)

        if events is not None:
            sent = 0
            for event in events:
                if tenant_id is not None and event.tenant_id not in {None, tenant_id}:
                    continue
                await self.forward_event(event)
                sent += 1
            return sent

        if tenant_id is not None:
            if not await self._is_organization_active(tenant_id, session_factory=session_factory):
                return 0
            return await self._drain_tenant_queue(tenant_id)

        sent = 0
        active_org_ids = await self._get_active_organization_ids(session_factory=session_factory)
        for org_id in active_org_ids:
            try:
                sent += await self._drain_tenant_queue(org_id)
            except Exception as exc:
                log_event(
                    logger,
                    logging.ERROR,
                    "siem_tenant_drain_failed",
                    tenant_id=org_id,
                    error=type(exc).__name__,
                )
        return sent


siem_forwarder = SIEMForwarder()
