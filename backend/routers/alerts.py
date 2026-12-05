"""
GuardAxis SSE alert stream.
"""
from __future__ import annotations

import asyncio
import json
import logging
from datetime import datetime, timezone

from fastapi import APIRouter, Depends, Request
from fastapi.responses import StreamingResponse

from backend.core.logging_utils import log_event
from backend.core.queue import alert_queue
from backend.middleware.auth import require_human_operator_identity
from backend.middleware.rbac import RoleContext, require_permission
from config.settings import settings

logger = logging.getLogger(__name__)

router = APIRouter(
    dependencies=[
        Depends(require_human_operator_identity),
        Depends(require_permission("conversation:read")),
    ]
)


def _is_alert_visible_to_operator(event: object, identity: RoleContext) -> bool:
    """Enforce tenant isolation on SSE alerts; ANALYST sees only alerts assigned to themselves."""
    if not isinstance(event, dict):
        return False
    if identity.tenant_id is not None and event.get("tenant_id") != identity.tenant_id:
        return False
    if identity.has_any_role("ADMIN", "AUDITOR"):
        return True
    return event.get("assigned_to") == identity.analyst_id


@router.get("/alerts/stream")
async def alerts_stream(
    request: Request,
    identity: RoleContext = Depends(require_human_operator_identity),
):
    """Server-Sent Events stream for enriched GuardAxis alerts."""
    headers = {
        "Cache-Control": "no-cache",
        "X-Accel-Buffering": "no",
        "Vary": "Origin",
    }
    origin = request.headers.get("origin")
    if origin and origin in settings.cors_origins:
        headers["Access-Control-Allow-Origin"] = origin
        headers["Access-Control-Allow-Credentials"] = "true"

    async def event_generator():
        log_event(logger, logging.INFO, "sse_client_connected", analyst_id=identity.analyst_id)
        try:
            while True:
                if await request.is_disconnected():
                    log_event(logger, logging.INFO, "sse_client_disconnected")
                    break

                try:
                    event = await asyncio.wait_for(
                        alert_queue.get(),
                        timeout=float(settings.ALERT_STREAM_HEARTBEAT_SECONDS),
                    )
                    if not _is_alert_visible_to_operator(event, identity):
                        continue
                    yield f"data: {json.dumps(event)}\n\n"
                except asyncio.TimeoutError:
                    heartbeat = {
                        "type": "heartbeat",
                        "ts": datetime.now(timezone.utc).isoformat(),
                    }
                    yield f"data: {json.dumps(heartbeat)}\n\n"
        except asyncio.CancelledError:
            log_event(logger, logging.INFO, "sse_stream_cancelled")
        except Exception as exc:
            log_event(
                logger,
                logging.ERROR,
                "sse_stream_error",
                error=type(exc).__name__,
            )

    return StreamingResponse(
        event_generator(),
        media_type="text/event-stream",
        headers=headers,
    )
