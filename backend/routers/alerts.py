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
from backend.middleware.auth import require_operator_identity
from config.settings import settings

logger = logging.getLogger(__name__)

router = APIRouter(dependencies=[Depends(require_operator_identity)])


@router.get("/alerts/stream")
async def alerts_stream(request: Request):
    """Server-Sent Events stream for enriched GuardAxis alerts."""

    async def event_generator():
        log_event(logger, logging.INFO, "sse_client_connected")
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
        headers={
            "Cache-Control": "no-cache",
            "X-Accel-Buffering": "no",
            "Access-Control-Allow-Origin": "*",
        },
    )
