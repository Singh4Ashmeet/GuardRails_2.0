"""Optional PyO3 bridge for the low-level GuardAxis Rust core.

The public SDK evaluator is Python-authoritative. This bridge is retained for
signed policy verification, health, and direct low-level Rust consumers; its
availability is deliberately isolated and testable.
"""
from __future__ import annotations

import json
from typing import Any, Mapping

from .models import AuthorizationDecision, Decision, ToolDecision

try:  # pragma: no cover - availability depends on the local wheel
    import guardaxis_native as _native
except ImportError:  # pragma: no cover - exercised by the normal source checkout
    _native = None


def available() -> bool:
    return _native is not None


class NativeCore:
    def __init__(self, *, application_id: str, tenant_id: str = "local") -> None:
        if _native is None:
            raise RuntimeError("guardaxis_native is not installed")
        self._core = _native.Core(tenant_id, application_id)

    def health(self) -> dict[str, Any]:
        return _decode(self._core.health())

    def add_trusted_policy_key(self, key_id: str, public_key_b64: str, *, state: str = "active") -> None:
        self._core.add_trusted_policy_key(key_id, public_key_b64, state)

    def activate_failure_policy(self, bundle: Mapping[str, Any]) -> str:
        return self._core.activate_failure_policy(json.dumps(bundle, ensure_ascii=False, separators=(",", ":")))

    def activate_signed_application_policy(self, bundle: Mapping[str, Any]) -> str:
        """Verify and activate a signed application policy in the Rust core."""
        return self._core.activate_signed_application_policy(
            json.dumps(bundle, ensure_ascii=False, separators=(",", ":"))
        )

    def activate_signed_application_policy_at(self, bundle: Mapping[str, Any], now_rfc3339: str) -> str:
        return self._core.activate_signed_application_policy_at(
            json.dumps(bundle, ensure_ascii=False, separators=(",", ":")),
            now_rfc3339,
        )

    def inspect_input(self, message: str) -> Decision:
        decision = _decision(_decode(self._core.inspect_input(message)), source="rust-core")
        return _with_content(decision, message if decision.allowed else decision.sanitized_content)

    def inspect_output(self, message: str) -> Decision:
        decision = _decision(_decode(self._core.inspect_output(message)), source="rust-core")
        return _with_content(decision, decision.sanitized_content or (message if decision.allowed else None))

    def inspect_tool_call(self, tool_name: str, arguments: Mapping[str, Any]) -> ToolDecision:
        payload = _decode(self._core.inspect_tool_call(tool_name, json.dumps(arguments, sort_keys=True)))
        return ToolDecision(
            tool_name=tool_name,
            action=_sdk_action(payload["action"]),
            allowed=bool(payload["allowed"]),
            reason=str(payload["reason_code"]),
            request_id="",
            metadata={
                "native_core": True,
                "policy_version": payload.get("policy_version", 0),
                "canonical_sha256": payload.get("canonical_sha256", ""),
            },
        )

    def authorize_action(
        self,
        *,
        action: str,
        subject_id: str,
        resource: str,
        roles: list[str],
        required_evidence: list[str],
        evidence: Mapping[str, str] | None = None,
        explicit_denials: list[str] | None = None,
    ) -> AuthorizationDecision:
        pairs = [[str(key), str(value)] for key, value in (evidence or {}).items()]
        payload = _decode(
            self._core.authorize_action(
                action,
                subject_id,
                resource,
                roles,
                required_evidence,
                pairs,
                explicit_denials or [],
            )
        )
        return AuthorizationDecision(
            action=str(payload["action"]),
            allowed=bool(payload["allowed"]),
            reason=str(payload["reason_code"]),
        )


def _decode(raw: str) -> dict[str, Any]:
    value = json.loads(raw)
    if not isinstance(value, dict):
        raise RuntimeError("native core returned a non-object response")
    return value


def _sdk_action(action: str) -> str:
    # Preserve ERROR as a distinct non-authorizing result. The public SDK
    # evaluator is Python-authoritative, but direct NativeCore users must not
    # observe an evaluator error as an ordinary BLOCK or ALLOW.
    return {"DENY": "BLOCK"}.get(action, action)


def _decision(payload: dict[str, Any], *, source: str) -> Decision:
    action = _sdk_action(str(payload["action"]))
    reason = str(payload["reason_code"])
    signals = ("prompt_injection",) if reason == "PROMPT_INJECTION" else ()
    rules = ("baseline.prompt_injection",) if signals else ()
    return Decision(
        action=action,
        allowed=bool(payload["allowed"]),
        risk_score=0.0,
        confidence=1.0,
        reason=reason,
        signals=signals,
        rules=rules,
        sanitized_content=payload.get("sanitized_content"),
        source=source,
        metadata={
            "native_core": True,
            "policy_version": payload.get("policy_version", 0),
            "canonical_sha256": payload.get("canonical_sha256", ""),
        },
    )


def _with_content(decision: Decision, content: str | None) -> Decision:
    return Decision(
        action=decision.action,
        allowed=decision.allowed,
        risk_score=decision.risk_score,
        confidence=decision.confidence,
        reason=decision.reason,
        signals=decision.signals,
        rules=decision.rules,
        sanitized_content=content,
        request_id=decision.request_id,
        source=decision.source,
        metadata=decision.metadata,
    )

