"""
Structured logging helpers.
"""
from __future__ import annotations

import json
import logging
from datetime import datetime, timezone
from typing import Any

from backend.core.request_context import get_request_context


def _normalize_value(value: Any) -> Any:
    """Convert complex values into log-friendly primitives."""
    if isinstance(value, set):
        return sorted(value)
    if isinstance(value, tuple):
        return list(value)
    if isinstance(value, dict):
        return {str(key): _normalize_value(val) for key, val in value.items()}
    if isinstance(value, list):
        return [_normalize_value(item) for item in value]
    return value


def log_event(logger: logging.Logger, level: int, event: str, **fields: Any) -> None:
    """Emit a JSON log line while preserving the existing root logger format."""
    payload: dict[str, Any] = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "event": event,
    }
    payload.update(get_request_context())
    payload.update({key: _normalize_value(value) for key, value in fields.items()})
    logger.log(level, json.dumps(payload, default=str, ensure_ascii=True))
