"""
SIEM forwarding helpers for Splunk HEC and syslog with local buffering.
"""
from __future__ import annotations

import json
import logging
import socket
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from typing import Any

import httpx

from backend.core.logging_utils import log_event
from backend.core.metrics import runtime_metrics
from backend.services.redis_manager import redis_manager
from config.settings import settings

logger = logging.getLogger(__name__)


@dataclass(slots=True)
class SIEMEvent:
    """Structured SIEM event payload."""

    event_type: str
    conversation_id: str
    risk_score: int
    signals: list[str] = field(default_factory=list)
    analyst_action: str | None = None
    severity: str = "medium"
    source: str = "guardaxis-day3"
    timestamp: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    extra: dict[str, Any] = field(default_factory=dict)

    def payload(self) -> dict[str, Any]:
        return asdict(self)


class SIEMForwarder:
    """Forward or buffer GuardAxis security events."""

    def __init__(self) -> None:
        self.splunk_hec_endpoint = settings.SIEM_SPLUNK_HEC_URL
        self.api_token = settings.SIEM_SPLUNK_HEC_TOKEN
        self.syslog_host = settings.SIEM_SYSLOG_HOST
        self.syslog_port = settings.SIEM_SYSLOG_PORT
        self.enabled = settings.SIEM_ENABLED

    async def forward_event(self, event: SIEMEvent) -> None:
        payload = event.payload()
        if not self.enabled:
            await redis_manager.enqueue_siem_event(payload)
            return

        sent = False
        if self.splunk_hec_endpoint and self.api_token:
            try:
                async with httpx.AsyncClient(timeout=2.0, trust_env=False) as client:
                    response = await client.post(
                        self.splunk_hec_endpoint,
                        headers={"Authorization": f"Splunk {self.api_token}"},
                        json={"event": payload},
                    )
                    response.raise_for_status()
                    sent = True
            except Exception as exc:
                log_event(
                    logger,
                    logging.WARNING,
                    "siem_splunk_forward_failed",
                    error=type(exc).__name__,
                )

        if self.syslog_host:
            try:
                message = json.dumps(payload).encode("utf-8")
                with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
                    sock.sendto(message, (self.syslog_host, int(self.syslog_port)))
                sent = True
            except Exception as exc:
                log_event(
                    logger,
                    logging.WARNING,
                    "siem_syslog_forward_failed",
                    error=type(exc).__name__,
                )

        if sent:
            runtime_metrics.increment("siem_forwarded")
        else:
            runtime_metrics.increment("siem_failed")
            await redis_manager.enqueue_siem_event(payload)

    async def batch_forward_events(self, events: list[SIEMEvent] | None = None) -> int:
        batch = list(events or [])
        if not batch:
            raw = await redis_manager.drain_siem_events(settings.SIEM_BATCH_SIZE)
            batch = [SIEMEvent(**item) for item in raw]

        sent = 0
        for event in batch:
            await self.forward_event(event)
            sent += 1
        return sent


siem_forwarder = SIEMForwarder()
