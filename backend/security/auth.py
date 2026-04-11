"""
API key authentication for protected GuardAxis endpoints.
"""
from __future__ import annotations

import logging

from fastapi import Header, HTTPException, Request, status

from backend.core.logging_utils import log_event
from backend.core.metrics import runtime_metrics
from config.settings import settings

logger = logging.getLogger(__name__)


async def require_api_key(
    request: Request,
    x_api_key: str | None = Header(default=None, alias="x-api-key"),
) -> str:
    """
    Enforce x-api-key authentication for protected routes.

    Development remains easy by exposing a single explicit dev key when no
    production key set is configured. Auth bypass is only possible when a local
    test mode flag is explicitly enabled.
    """
    client_host = request.client.host if request.client else "unknown"

    if settings.auth_bypass_enabled and client_host in {"127.0.0.1", "::1", "testclient"}:
        request.state.api_key_auth = "bypass"
        log_event(
            logger,
            logging.WARNING,
            "auth_bypass_enabled",
            client_host=client_host,
        )
        return "BYPASS"

    valid_keys = settings.effective_api_keys
    if not valid_keys or x_api_key not in valid_keys:
        runtime_metrics.increment("api_key_failures")
        log_event(
            logger,
            logging.WARNING,
            "api_key_auth_failed",
            client_host=client_host,
            has_key=bool(x_api_key),
        )
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Missing or invalid x-api-key header.",
        )

    request.state.api_key_auth = "validated"
    return x_api_key
