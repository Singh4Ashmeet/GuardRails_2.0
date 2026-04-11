"""
Request-scoped context for correlation IDs and structured logging.
"""
from __future__ import annotations

from contextvars import ContextVar, Token
from typing import Any

_request_id: ContextVar[str] = ContextVar("request_id", default="-")
_route: ContextVar[str] = ContextVar("route", default="-")
_conv_id: ContextVar[str] = ContextVar("conv_id", default="-")
_user_id: ContextVar[str] = ContextVar("user_id", default="-")


def set_request_context(
    *,
    request_id: str,
    route: str = "-",
    conv_id: str = "-",
    user_id: str = "-",
) -> dict[str, Token[Any]]:
    """Bind request context and return reset tokens."""
    return {
        "request_id": _request_id.set(request_id),
        "route": _route.set(route),
        "conv_id": _conv_id.set(conv_id),
        "user_id": _user_id.set(user_id),
    }


def update_request_context(*, conv_id: str | None = None, user_id: str | None = None) -> None:
    """Update mutable request-scoped values after request parsing."""
    if conv_id is not None:
        _conv_id.set(conv_id)
    if user_id is not None:
        _user_id.set(user_id)


def reset_request_context(tokens: dict[str, Token[Any]]) -> None:
    """Restore the previous request context."""
    _request_id.reset(tokens["request_id"])
    _route.reset(tokens["route"])
    _conv_id.reset(tokens["conv_id"])
    _user_id.reset(tokens["user_id"])


def get_request_context() -> dict[str, str]:
    """Return the currently bound request metadata."""
    return {
        "request_id": _request_id.get(),
        "route": _route.get(),
        "conv_id": _conv_id.get(),
        "user_id": _user_id.get(),
    }


def get_request_id() -> str:
    """Return the active request correlation ID."""
    return _request_id.get()
