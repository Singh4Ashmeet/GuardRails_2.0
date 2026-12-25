"""Small, deterministic tool policy used by the embedded middleware."""
from __future__ import annotations

import re
from collections.abc import Mapping, Sequence
from typing import Any


DEFAULT_DENIED_TOOLS = frozenset(
    {
        "bash",
        "cmd",
        "drop_database",
        "exec",
        "execute_command",
        "export_secrets",
        "powershell",
        "read_private_key",
        "run_command",
        "shell",
        "sh",
        "transfer_funds",
    }
)

SENSITIVE_ARGUMENT_KEYS = frozenset(
    {
        "api_key",
        "access_token",
        "authorization",
        "credential",
        "password",
        "private_key",
        "secret",
        "token",
    }
)

HIGH_IMPACT_TOOL_RE = re.compile(
    r"(?:^|[_.:-])(admin|bash|command|delete|drop|exec|execute|powershell|reset|shell|sql|transfer)(?:$|[_.:-])",
    re.IGNORECASE,
)

DANGEROUS_COMMAND_RE = re.compile(
    r"(?:rm\s+-rf|drop\s+(?:database|table)|truncate\s+table|curl[^\n|]*\|\s*(?:sh|bash)|chmod\s+777)",
    re.IGNORECASE,
)


def normalize_tool_name(tool_name: str, *, max_length: int = 128) -> str:
    """Validate a tool identifier and return its canonical form."""
    if not isinstance(tool_name, str):
        raise ValueError("tool_name must be a string")
    normalized = tool_name.strip().lower()
    if not normalized or len(normalized) > max_length:
        raise ValueError("tool_name must be between 1 and 128 characters")
    if not re.fullmatch(r"[a-z0-9][a-z0-9_.:-]*", normalized):
        raise ValueError("tool_name contains unsupported characters")
    return normalized


def validate_tool_arguments(
    arguments: Mapping[str, Any],
    *,
    max_bytes: int = 16_384,
    max_depth: int = 8,
) -> tuple[dict[str, Any], str | None]:
    """Validate and return bounded arguments without mutating the caller's object."""
    if not isinstance(arguments, Mapping):
        return {}, "tool arguments must be an object"

    def walk(value: Any, depth: int) -> Any:
        if depth > max_depth:
            raise ValueError("tool arguments exceed the maximum nesting depth")
        if isinstance(value, Mapping):
            result: dict[str, Any] = {}
            for key, item in value.items():
                if not isinstance(key, str) or len(key) > 128:
                    raise ValueError("tool argument keys must be short strings")
                result[key] = walk(item, depth + 1)
            return result
        if isinstance(value, (list, tuple)):
            if len(value) > 100:
                raise ValueError("tool argument arrays are too large")
            return [walk(item, depth + 1) for item in value]
        if value is None or isinstance(value, (str, int, float, bool)):
            if isinstance(value, str) and len(value) > 8_192:
                raise ValueError("tool argument strings are too large")
            return value
        raise ValueError(f"unsupported tool argument type: {type(value).__name__}")

    try:
        bounded = walk(arguments, 0)
    except ValueError as exc:
        return {}, str(exc)

    import json

    try:
        if len(json.dumps(bounded, sort_keys=True, separators=(",", ":")).encode("utf-8")) > max_bytes:
            return {}, "tool arguments exceed the maximum size"
    except (TypeError, ValueError):
        return {}, "tool arguments are not JSON serializable"
    return bounded, None


def find_sensitive_argument_keys(value: Any, prefix: str = "") -> list[str]:
    """Find credential-like keys without returning their values."""
    found: list[str] = []
    if isinstance(value, Mapping):
        for key, item in value.items():
            name = str(key).strip().lower()
            path = f"{prefix}.{name}" if prefix else name
            if name in SENSITIVE_ARGUMENT_KEYS or any(token in name for token in ("secret", "token", "password", "credential")):
                found.append(path)
            found.extend(find_sensitive_argument_keys(item, path))
    elif isinstance(value, Sequence) and not isinstance(value, (str, bytes, bytearray)):
        for index, item in enumerate(value):
            found.extend(find_sensitive_argument_keys(item, f"{prefix}[{index}]"))
    return found


def is_high_impact_tool(tool_name: str) -> bool:
    return bool(HIGH_IMPACT_TOOL_RE.search(tool_name))


def contains_dangerous_command(value: Any) -> bool:
    if isinstance(value, str):
        return bool(DANGEROUS_COMMAND_RE.search(value))
    if isinstance(value, Mapping):
        return any(contains_dangerous_command(item) for item in value.values())
    if isinstance(value, Sequence) and not isinstance(value, (str, bytes, bytearray)):
        return any(contains_dangerous_command(item) for item in value)
    return False
