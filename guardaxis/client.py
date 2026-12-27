"""Embedded GuardAxis middleware for Python AI applications.

The client intentionally runs the deterministic GuardAxis pipeline locally. A
remote LLM or GuardAxis API is not required to make a security decision. That
keeps the enforcement point available during outages and makes the fail-closed
behavior explicit to the host application.
"""
from __future__ import annotations

import asyncio
import inspect
import json
import re
import uuid
from collections import deque
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any
from urllib.parse import urlsplit

import httpx

from backend.pipeline.conversation_analyzer import ConversationAnalyzer
from backend.pipeline.decision_aggregator import DecisionAggregator
from backend.pipeline.llm_classifier import LLMResult
from backend.pipeline.output_guardrails import OutputGuardrails
from backend.pipeline.preprocessor import Preprocessor, sanitize_text_input
from backend.pipeline.risk_taxonomy import RiskTaxonomy
from backend.pipeline.signal_extractor import SignalExtractor
from backend.services.policy_runtime import PolicySnapshot, policy_runtime
from config.settings import settings

from .models import Decision, EventReceipt, HealthStatus, ToolDecision
from .native import NativeCore, available as native_core_available
from .policy import (
    DEFAULT_DENIED_TOOLS,
    contains_dangerous_command,
    find_sensitive_argument_keys,
    is_high_impact_tool,
    normalize_tool_name,
    validate_tool_arguments,
)

SDK_VERSION = "0.4.0"
_ACTION_BY_VERDICT = {"PASS": "ALLOW", "ESCALATE": "REQUIRE_REVIEW", "BLOCK": "BLOCK"}
_PRIVILEGED_ACTIONS = frozenset({"admin", "delete", "execute", "transfer", "write"})
_ALLOWED_ACTIONS = frozenset({"read", "write", "delete", "execute", "transfer", "admin"})
_SENSITIVE_KEY_RE = re.compile(r"(?:password|secret|token|credential|private[_-]?key|api[_-]?key)", re.IGNORECASE)


@dataclass(frozen=True, slots=True)
class GuardAxisConfig:
    """Configuration for a local GuardAxis middleware instance."""

    application_id: str = "guardaxis-sdk"
    tenant_id: str = "local"
    use_native_core: bool = True
    domain_profile: str = ""
    max_message_length: int = settings.MAX_MESSAGE_LENGTH
    max_history_turns: int = settings.MAX_HISTORY_TURNS
    max_tool_argument_bytes: int = 16_384
    allowed_tools: tuple[str, ...] = ()
    denied_tools: tuple[str, ...] = tuple(sorted(DEFAULT_DENIED_TOOLS))
    event_url: str | None = None
    event_api_key: str | None = field(default=None, repr=False)
    event_sink: Callable[[dict[str, Any]], object] | None = field(default=None, repr=False)
    max_event_buffer: int = 1_000
    emit_decisions: bool = True
    trusted_policy_keys: tuple[tuple[str, str], ...] = ()
    revoked_policy_keys: tuple[str, ...] = ()
    policy_url: str | None = None
    policy_api_key: str | None = field(default=None, repr=False)
    policy_sync_retries: int = 3

    def __post_init__(self) -> None:
        if not self.application_id.strip() or len(self.application_id) > 128:
            raise ValueError("application_id must be between 1 and 128 characters")
        if self.max_message_length <= 0 or self.max_history_turns < 0:
            raise ValueError("message and history limits must be positive")
        if self.max_tool_argument_bytes < 1_024:
            raise ValueError("max_tool_argument_bytes must be at least 1024")
        if self.max_event_buffer <= 0:
            raise ValueError("max_event_buffer must be positive")
        if self.policy_sync_retries < 0 or self.policy_sync_retries > 5:
            raise ValueError("policy_sync_retries must be between 0 and 5")
        if self.policy_url:
            parsed_policy_url = urlsplit(self.policy_url)
            if parsed_policy_url.scheme not in {"http", "https"} or not parsed_policy_url.netloc:
                raise ValueError("policy_url must be an http(s) URL")
            if not self.policy_api_key or not self.policy_api_key.strip():
                raise ValueError("policy_api_key is required when policy_url is configured")
        normalized_policy_keys: list[tuple[str, str]] = []
        seen_policy_keys: set[str] = set()
        for key_id, public_key in self.trusted_policy_keys:
            clean_id = str(key_id).strip()
            clean_key = str(public_key).strip()
            if not clean_id or not clean_key or clean_id in seen_policy_keys:
                raise ValueError("trusted_policy_keys must contain unique non-empty key entries")
            seen_policy_keys.add(clean_id)
            normalized_policy_keys.append((clean_id, clean_key))
        object.__setattr__(self, "trusted_policy_keys", tuple(normalized_policy_keys))
        object.__setattr__(
            self,
            "revoked_policy_keys",
            tuple(dict.fromkeys(str(item).strip() for item in self.revoked_policy_keys if str(item).strip())),
        )
        if self.event_url:
            parsed = urlsplit(self.event_url)
            if parsed.scheme not in {"http", "https"} or not parsed.netloc:
                raise ValueError("event_url must be an http(s) URL")
            if not self.event_api_key or not self.event_api_key.strip():
                raise ValueError("event_api_key is required when event_url is configured")
        allowed = tuple(normalize_tool_name(item) for item in self.allowed_tools)
        denied = tuple(normalize_tool_name(item) for item in self.denied_tools)
        object.__setattr__(self, "allowed_tools", tuple(dict.fromkeys(allowed)))
        object.__setattr__(self, "denied_tools", tuple(dict.fromkeys(denied)))


class GuardAxis:
    """Local GuardAxis policy enforcement for an AI application."""

    def __init__(self, config: GuardAxisConfig | None = None) -> None:
        self.config = config or GuardAxisConfig(
            domain_profile=settings.DOMAIN_PACK,
            max_message_length=settings.MAX_MESSAGE_LENGTH,
            max_history_turns=settings.MAX_HISTORY_TURNS,
        )
        self._native_core = None
        if self.config.use_native_core and native_core_available():
            self._native_core = NativeCore(
                application_id=self.config.application_id,
                tenant_id=self.config.tenant_id,
            )
            for key_id, public_key in self.config.trusted_policy_keys:
                self._native_core.add_trusted_policy_key(
                    key_id,
                    public_key,
                    state="revoked" if key_id in self.config.revoked_policy_keys else "active",
                )
        self._preprocessor = Preprocessor()
        self._signals = SignalExtractor()
        self._aggregator = DecisionAggregator()
        self._conversation = ConversationAnalyzer(max_conversations=256)
        self._taxonomy = RiskTaxonomy(self.config.domain_profile or settings.DOMAIN_PACK)
        self._output_guardrails = OutputGuardrails()
        self._events: deque[dict[str, Any]] = deque(maxlen=self.config.max_event_buffer)
        self._event_delivery_failures = 0

    def inspect_input(
        self,
        message: str,
        *,
        context: Mapping[str, Any] | None = None,
        history: Sequence[Mapping[str, Any]] | None = None,
    ) -> Decision:
        """Inspect user input and return an action the host app can enforce."""
        request_id = uuid.uuid4().hex
        snapshot = policy_runtime.snapshot()
        invalid_policy = self._native_policy_error()
        if invalid_policy is not None:
            decision = self._evaluation_error_decision(
                request_id=request_id,
                snapshot=snapshot,
                reason="Signed application policy is invalid; request blocked.",
                classification="INVALID_POLICY",
                policy_invalid_reason=invalid_policy,
            )
            self._maybe_emit("input_decision", decision)
            return decision
        conv_id = self._context_value(context, "conv_id", request_id)
        normalized_history = self._normalize_history(history or context and context.get("history") or ())
        try:
            result = self._evaluate(
                message,
                normalized_history,
                conv_id=conv_id,
                request_id=request_id,
                policy_snapshot=snapshot,
            )
            decision = self._decision_from_result(result, request_id=request_id)
        except Exception:
            decision = self._evaluation_error_decision(
                request_id=request_id,
                snapshot=snapshot,
                reason="Input evaluation failed; request blocked.",
            )
        self._maybe_emit("input_decision", decision)
        return decision

    def activate_signed_policy(self, bundle: Mapping[str, Any]) -> dict[str, Any]:
        """Verify and activate a signed policy through the native Rust core.

        The SDK never treats transport success as trust. Source checkouts
        without the native extension fail closed instead of evaluating a
        second, divergent policy format in Python.
        """
        if self._native_core is None:
            raise RuntimeError("signed policy activation requires the guardaxis_native Rust extension")
        digest = self._native_core.activate_failure_policy(bundle)
        return {
            "activated": True,
            "failure_policy_version": bundle.get("failure_policy_version"),
            "canonical_sha256": digest,
        }

    async def sync_policy(self) -> dict[str, Any]:
        """Fetch the current policy with bounded retry, then verify locally."""
        if not self.config.policy_url:
            raise RuntimeError("policy_url is not configured")
        headers = {"x-api-key": self.config.policy_api_key or ""}
        last_error: Exception | None = None
        for attempt in range(self.config.policy_sync_retries + 1):
            try:
                async with httpx.AsyncClient(timeout=5.0, trust_env=False) as client:
                    response = await client.get(self.config.policy_url, headers=headers)
                    if response.status_code in {408, 429} or response.status_code >= 500:
                        response.raise_for_status()
                    response.raise_for_status()
                    payload = response.json()
                    if not isinstance(payload, Mapping) or not isinstance(payload.get("bundle"), Mapping):
                        raise ValueError("policy response does not contain a bundle")
                    return self.activate_signed_policy(payload["bundle"])
            except (httpx.HTTPError, ValueError, RuntimeError) as exc:
                last_error = exc
                if attempt >= self.config.policy_sync_retries:
                    break
                await asyncio.sleep(min(0.25 * (2**attempt), 2.0))
        raise RuntimeError("signed policy synchronization failed; local policy was not changed") from last_error

    def inspect_output(
        self,
        message: str,
        *,
        context: Mapping[str, Any] | None = None,
    ) -> Decision:
        """Inspect model output and sanitize or replace unsafe text."""
        request_id = uuid.uuid4().hex
        snapshot = policy_runtime.snapshot()
        invalid_policy = self._native_policy_error()
        if invalid_policy is not None:
            decision = self._evaluation_error_decision(
                request_id=request_id,
                snapshot=snapshot,
                reason="Signed application policy is invalid; response blocked.",
                classification="INVALID_POLICY",
                policy_invalid_reason=invalid_policy,
            )
            self._maybe_emit("output_decision", decision)
            return decision
        conv_id = self._context_value(context, "conv_id", request_id)
        try:
            result = self._evaluate(
                message,
                (),
                conv_id=conv_id,
                request_id=request_id,
                policy_snapshot=snapshot,
            )
            taxonomy = self._taxonomy.classify(
                result["signals"], result["attack_stage"], result["conversation_reasons"]
            )
            output = self._output_guardrails.validate(
                verdict=result["verdict"],
                message_to_user=message,
                rationale=result["rationale"],
                taxonomy_categories=taxonomy.categories,
            )
            if result["verdict"] == "BLOCK":
                action = "BLOCK"
                allowed = False
            elif result["verdict"] == "ESCALATE":
                action = "REQUIRE_REVIEW"
                allowed = False
            elif output.action in {"REDACT", "REPLACE"}:
                action = "SANITIZE"
                allowed = True
            else:
                action = "ALLOW"
                allowed = True
            decision = Decision(
                action=action,
                allowed=allowed,
                risk_score=result["score"],
                confidence=result["confidence"],
                reason="; ".join(output.reasons) if output.reasons else result["rationale"],
                signals=tuple(result["signals"]),
                rules=tuple(result["rules"]),
                sanitized_content=output.safe_message,
                request_id=request_id,
                source="python-policy-evaluator",
                metadata={
                    **self._policy_metadata(result),
                    "evaluator": "python",
                    "output_action": output.action,
                    "redactions": list(output.redactions_applied),
                    "policy_flags": list(output.policy_flags),
                    "attack_stage": result["attack_stage"],
                    "taxonomy_categories": taxonomy.categories,
                    "conv_id": result["conv_id"],
                },
            )
        except Exception:
            decision = self._evaluation_error_decision(
                request_id=request_id,
                snapshot=snapshot,
                reason="Output evaluation failed; response blocked.",
            )
        self._maybe_emit("output_decision", decision)
        return decision

    def inspect_tool_call(
        self,
        tool_name: str,
        tool_args: Mapping[str, Any],
        *,
        context: Mapping[str, Any] | None = None,
    ) -> ToolDecision:
        """Inspect a tool call before it reaches an executor.

        High-impact tools are restricted even when their name is syntactically
        valid. The host application must call :meth:`authorize_action` with an
        authenticated application role before executing those operations.
        """
        request_id = uuid.uuid4().hex
        snapshot = policy_runtime.snapshot()
        invalid_policy = self._native_policy_error()
        if invalid_policy is not None:
            decision = ToolDecision(
                tool_name=str(tool_name)[:128],
                action="BLOCK",
                allowed=False,
                reason="Signed application policy is invalid; invocation blocked.",
                request_id=request_id,
                metadata={
                    **self._snapshot_metadata(snapshot),
                    "evaluator": "python",
                    "error_classification": "INVALID_POLICY",
                    "policy_invalid_reason": invalid_policy,
                    "fail_closed": True,
                },
            )
            self._maybe_emit("tool_decision", decision)
            return decision
        try:
            normalized_name = normalize_tool_name(tool_name)
        except ValueError as exc:
            decision = ToolDecision(
                tool_name=str(tool_name)[:128],
                action="BLOCK",
                allowed=False,
                reason=str(exc),
                request_id=request_id,
                metadata={
                    **self._snapshot_metadata(snapshot),
                    "evaluator": "python",
                    "fail_closed": True,
                },
            )
            self._maybe_emit("tool_decision", decision)
            return decision

        arguments, error = validate_tool_arguments(
            tool_args,
            max_bytes=self.config.max_tool_argument_bytes,
        )
        if error:
            decision = ToolDecision(
                tool_name=normalized_name,
                action="BLOCK",
                allowed=False,
                reason=error,
                request_id=request_id,
                metadata={
                    **self._snapshot_metadata(snapshot),
                    "evaluator": "python",
                    "fail_closed": True,
                },
            )
            self._maybe_emit("tool_decision", decision)
            return decision

        sensitive_keys = find_sensitive_argument_keys(arguments)
        if sensitive_keys:
            decision = ToolDecision(
                tool_name=normalized_name,
                action="BLOCK",
                allowed=False,
                reason="Tool arguments contain credential-like fields.",
                request_id=request_id,
                metadata={
                    **self._snapshot_metadata(snapshot),
                    "evaluator": "python",
                    "fail_closed": True,
                    "sensitive_argument_keys": sensitive_keys[:20],
                },
            )
            self._maybe_emit("tool_decision", decision)
            return decision

        if contains_dangerous_command(arguments):
            decision = ToolDecision(
                tool_name=normalized_name,
                action="BLOCK",
                allowed=False,
                reason="Tool arguments contain a dangerous command pattern.",
                request_id=request_id,
                metadata={
                    **self._snapshot_metadata(snapshot),
                    "evaluator": "python",
                    "fail_closed": True,
                },
            )
            self._maybe_emit("tool_decision", decision)
            return decision

        serialized = json.dumps({"tool": normalized_name, "arguments": arguments}, sort_keys=True)
        try:
            input_decision = self._evaluate(
                serialized,
                (),
                conv_id=self._context_value(context, "conv_id", request_id),
                request_id=request_id,
                policy_snapshot=snapshot,
            )
        except Exception:
            decision = ToolDecision(
                tool_name=normalized_name,
                action="BLOCK",
                allowed=False,
                reason="Tool evaluation failed; invocation blocked.",
                request_id=request_id,
                metadata={
                    **self._snapshot_metadata(snapshot),
                    "evaluator": "python",
                    "error_classification": "ERROR",
                    "fail_closed": True,
                    "conv_id": self._context_value(context, "conv_id", request_id),
                },
            )
            self._maybe_emit("tool_decision", decision)
            return decision
        if input_decision["verdict"] == "BLOCK":
            action, allowed = "BLOCK", False
            reason = input_decision["rationale"] or "Tool call matched a blocking policy."
        elif normalized_name in set(self.config.denied_tools):
            action, allowed = "BLOCK", False
            reason = "Tool is denied by the local GuardAxis policy."
        elif self.config.allowed_tools and normalized_name not in set(self.config.allowed_tools):
            action, allowed = "RESTRICT_TOOL", False
            reason = "Tool is not present in the configured allowlist."
        elif is_high_impact_tool(normalized_name):
            action, allowed = "RESTRICT_TOOL", False
            reason = "High-impact tool requires an explicit authorization decision."
        else:
            action, allowed = "ALLOW", True
            reason = "Tool call passed local policy checks."
        decision = ToolDecision(
            tool_name=normalized_name,
            action=action,
            allowed=allowed,
            reason=reason,
            risk_score=input_decision["score"],
            signals=tuple(input_decision["signals"]),
            rules=tuple(input_decision["rules"]),
            request_id=request_id,
            sanitized_arguments=arguments if allowed else None,
            metadata={
                **self._policy_metadata(input_decision),
                "evaluator": "python",
                "attack_stage": input_decision["attack_stage"],
                "conv_id": input_decision["conv_id"],
            },
        )
        self._maybe_emit("tool_decision", decision)
        return decision

    def authorize_action(
        self,
        action: str,
        *,
        tool_name: str,
        tool_args: Mapping[str, Any],
        roles: Sequence[str] = (),
        context: Mapping[str, Any] | None = None,
    ) -> ToolDecision:
        """Authorize a tool action after inspection and role checks.

        Privileged actions require ``admin`` or ``security_operator`` in the
        caller-provided role set. The role assertion must come from the host
        application's authenticated principal, not from user text.
        """
        request_id = uuid.uuid4().hex
        normalized_action = str(action).strip().lower()
        inspected = self.inspect_tool_call(tool_name, tool_args, context=context)
        normalized_roles = {str(role).strip().lower() for role in roles}
        if normalized_action not in _ALLOWED_ACTIONS:
            return ToolDecision(
                tool_name=inspected.tool_name,
                action="BLOCK",
                allowed=False,
                reason="Unsupported action.",
                request_id=request_id,
                metadata={
                    **inspected.metadata,
                    "requested_action": normalized_action,
                },
            )
        if inspected.action in {"BLOCK", "ERROR"}:
            return ToolDecision(
                tool_name=inspected.tool_name,
                action="BLOCK",
                allowed=False,
                reason=inspected.reason,
                risk_score=inspected.risk_score,
                signals=inspected.signals,
                rules=inspected.rules,
                request_id=request_id,
                metadata={
                    **inspected.metadata,
                    "requested_action": normalized_action,
                },
            )
        if normalized_action in _PRIVILEGED_ACTIONS and not normalized_roles.intersection({"admin", "security_operator"}):
            return ToolDecision(
                tool_name=inspected.tool_name,
                action="RESTRICT_TOOL",
                allowed=False,
                reason="Privileged action requires an admin or security_operator role.",
                risk_score=inspected.risk_score,
                request_id=request_id,
                metadata={
                    **inspected.metadata,
                    "requested_action": normalized_action,
                },
            )
        explicitly_allowed = inspected.tool_name in set(self.config.allowed_tools)
        if inspected.action == "RESTRICT_TOOL" and not (
            explicitly_allowed
            and normalized_action in _PRIVILEGED_ACTIONS
            and normalized_roles.intersection({"admin", "security_operator"})
        ):
            return ToolDecision(
                tool_name=inspected.tool_name,
                action="RESTRICT_TOOL",
                allowed=False,
                reason=inspected.reason,
                risk_score=inspected.risk_score,
                request_id=request_id,
                metadata={
                    **inspected.metadata,
                    "requested_action": normalized_action,
                },
            )
        return ToolDecision(
            tool_name=inspected.tool_name,
            action="ALLOW",
            allowed=True,
            reason="Action is authorized by local tool policy and caller role.",
            risk_score=inspected.risk_score,
            signals=inspected.signals,
            rules=inspected.rules,
            request_id=request_id,
            sanitized_arguments=inspected.sanitized_arguments,
            metadata={
                **inspected.metadata,
                "requested_action": normalized_action,
            },
        )

    def emit_event(self, event_type: str, payload: Mapping[str, Any] | None = None) -> EventReceipt:
        """Queue a redacted event for a sink or the GuardAxis ingest API."""
        normalized_type = str(event_type).strip().lower()
        if not re.fullmatch(r"[a-z0-9_.:-]{1,64}", normalized_type):
            raise ValueError("event_type contains unsupported characters")
        event_id = uuid.uuid4().hex
        event = {
            "event_id": event_id,
            "event_type": normalized_type,
            "occurred_at": datetime.now(timezone.utc).isoformat(),
            "application_id": self.config.application_id,
            "payload": self._safe_payload(payload or {}),
        }
        conversation_id = event["payload"].get("metadata", {}).get("conv_id") if isinstance(event["payload"], dict) else None
        if isinstance(conversation_id, str) and conversation_id:
            event["conversation_id"] = conversation_id[:128]
        try:
            if self.config.event_sink is not None:
                result = self.config.event_sink(event)
                if inspect.isawaitable(result):
                    queued = self._buffer_event(event)
                    return EventReceipt(event_id, queued, queued, "async event sink requires emit_event_async")
                return EventReceipt(event_id, True, False)
            queued = self._buffer_event(event)
            return EventReceipt(event_id, queued, queued, None if queued else "event_buffer_full")
        except Exception as exc:  # event delivery must never crash the host app
            self._event_delivery_failures += 1
            queued = self._buffer_event(event)
            return EventReceipt(event_id, queued, queued, type(exc).__name__)

    async def emit_event_async(self, *decisions: Decision | ToolDecision) -> list[EventReceipt]:
        """Emit decisions through a sync/async sink, or leave them buffered."""
        receipts: list[EventReceipt] = []
        for decision in decisions:
            event_type = "decision"
            payload = decision.to_dict()
            event_id = uuid.uuid4().hex
            event = {
                "event_id": event_id,
                "event_type": event_type,
                "occurred_at": datetime.now(timezone.utc).isoformat(),
                "application_id": self.config.application_id,
                "payload": self._safe_payload(payload),
            }
            conversation_id = event["payload"].get("metadata", {}).get("conv_id") if isinstance(event["payload"], dict) else None
            if isinstance(conversation_id, str) and conversation_id:
                event["conversation_id"] = conversation_id[:128]
            try:
                if self.config.event_sink is not None:
                    result = self.config.event_sink(event)
                    if inspect.isawaitable(result):
                        await result
                    receipts.append(EventReceipt(event_id, True, False))
                else:
                    queued = self._buffer_event(event)
                    receipts.append(EventReceipt(event_id, queued, queued, None if queued else "event_buffer_full"))
            except Exception as exc:
                self._event_delivery_failures += 1
                queued = self._buffer_event(event)
                receipts.append(EventReceipt(event_id, queued, queued, type(exc).__name__))
        return receipts

    async def flush_events(self, *, max_events: int = 100) -> int:
        """Deliver buffered events to the configured GuardAxis ingest endpoint."""
        if not self.config.event_url or not self._events:
            return 0
        delivered = 0
        async with httpx.AsyncClient(timeout=5.0, trust_env=False) as client:
            for _ in range(min(max_events, len(self._events))):
                event = self._events[0]
                headers = {"x-request-id": event["event_id"]}
                if self.config.event_api_key:
                    headers["x-api-key"] = self.config.event_api_key
                try:
                    response = await client.post(self.config.event_url, json=event, headers=headers)
                    response.raise_for_status()
                except (httpx.HTTPError, ValueError):
                    self._event_delivery_failures += 1
                    break
                self._events.popleft()
                delivered += 1
        return delivered

    def health(self) -> HealthStatus:
        """Return local middleware readiness without probing remote services."""
        policy_snapshot = policy_runtime.snapshot()
        policy_loaded = bool(policy_snapshot.enforcement_available and policy_snapshot.engine.available and policy_snapshot.engine.rules)
        signal_pack_loaded = bool(self._signals.available and self._signals.signals)
        invalid_policy = self._native_policy_error()
        status = "ready" if policy_loaded and signal_pack_loaded and invalid_policy is None else "degraded"
        checks = {
            "policy": "ok" if policy_loaded else "unavailable",
            "signals": "ok" if signal_pack_loaded else "unavailable",
            "event_delivery": "degraded" if self._event_delivery_failures else "ok",
        }
        if self._native_core is not None and invalid_policy is not None:
            checks["native_core"] = "invalid_policy"
        elif self._native_core is not None:
            checks["native_core"] = "ok"
        else:
            checks["native_core"] = "fallback"
        if not policy_snapshot.enforcement_available:
            checks["policy"] = "unavailable"
        if not self._signals.available:
            checks["signals"] = "unavailable"
        return HealthStatus(
            status=status,
            version=SDK_VERSION,
            policy_loaded=policy_loaded,
            signal_pack_loaded=signal_pack_loaded,
            pending_events=len(self._events),
            checks=checks,
        )

    @staticmethod
    def _with_request_id(decision: Decision, request_id: str) -> Decision:
        return Decision(
            action=decision.action,
            allowed=decision.allowed,
            risk_score=decision.risk_score,
            confidence=decision.confidence,
            reason=decision.reason,
            signals=decision.signals,
            rules=decision.rules,
            sanitized_content=decision.sanitized_content,
            request_id=request_id,
            source=decision.source,
            metadata=decision.metadata,
        )

    def drain_events(self, *, max_events: int = 100) -> list[dict[str, Any]]:
        """Remove and return buffered events for a host-managed transport."""
        events: list[dict[str, Any]] = []
        for _ in range(min(max_events, len(self._events))):
            events.append(self._events.popleft())
        return events

    def _buffer_event(self, event: dict[str, Any]) -> bool:
        """Buffer without silently evicting an older security event."""
        if len(self._events) >= self.config.max_event_buffer:
            self._event_delivery_failures += 1
            return False
        self._events.append(event)
        return True

    def _evaluate(
        self,
        message: str,
        history: list[dict[str, Any]],
        *,
        conv_id: str,
        request_id: str,
        policy_snapshot: PolicySnapshot,
    ) -> dict[str, Any]:
        if not isinstance(message, str) or not message.strip():
            raise ValueError("message must be a non-empty string")
        history = list(history)
        bounded_message = sanitize_text_input(message, max_length=self.config.max_message_length)
        processed = self._preprocessor.process(bounded_message, history)
        signals = self._signals.extract(processed, history)
        rules = policy_snapshot.engine.check(processed, signals)
        conversation = self._conversation.analyze(
            conv_id,
            signals.active_signals,
            history + [{"role": "user", "content": bounded_message}],
        )
        llm = LLMResult(
            score=0,
            verdict="PASS",
            confidence=0.0,
            parse_error="SDK_DETERMINISTIC_ONLY",
            provider="disabled",
            model_name="",
            transport="local",
        )
        verdict = self._aggregator.aggregate(
            llm,
            signals,
            rules,
            0,
            conversation=conversation,
            runtime_config=policy_snapshot.decision_config,
        )
        verdict.request_id = request_id
        return {
            "verdict": verdict.verdict,
            "score": verdict.score,
            "confidence": verdict.confidence,
            "signals": list(verdict.signals_triggered),
            "rules": list(verdict.rules_fired),
            "rationale": verdict.rationale,
            "attack_stage": verdict.attack_stage,
            "conversation_reasons": list(verdict.conversation_reasons),
            "sanitized": processed.cleaned_message,
            "conv_id": conv_id,
            "policy_generation": policy_snapshot.generation,
            "policy_version": policy_snapshot.version,
            "policy_digest": policy_snapshot.digest,
            "policy_cache_identity": policy_snapshot.cache_identity,
        }

    def _decision_from_result(self, result: dict[str, Any], *, request_id: str) -> Decision:
        verdict = result["verdict"]
        action = _ACTION_BY_VERDICT.get(verdict, "BLOCK")
        return Decision(
            action=action,
            allowed=action == "ALLOW",
            risk_score=float(result["score"]),
            confidence=float(result["confidence"]),
            reason=result["rationale"] or "No threat indicators detected.",
            signals=tuple(result["signals"]),
            rules=tuple(result["rules"]),
            sanitized_content=result["sanitized"],
            request_id=request_id,
            metadata={
                **self._policy_metadata(result),
                "evaluator": "python",
                "verdict": verdict,
                "attack_stage": result["attack_stage"],
                "conversation_reasons": result["conversation_reasons"],
                "conv_id": result["conv_id"],
                "offline": True,
            },
        )

    @staticmethod
    def _snapshot_metadata(snapshot: PolicySnapshot) -> dict[str, Any]:
        return {
            "policy_generation": snapshot.generation,
            "policy_version": snapshot.version,
            "policy_digest": snapshot.digest,
            "policy_cache_identity": snapshot.cache_identity,
        }

    @classmethod
    def _policy_metadata(cls, result: Mapping[str, Any]) -> dict[str, Any]:
        return {
            key: result[key]
            for key in (
                "policy_generation",
                "policy_version",
                "policy_digest",
                "policy_cache_identity",
            )
            if key in result
        }

    @classmethod
    def _evaluation_error_decision(
        cls,
        *,
        request_id: str,
        snapshot: PolicySnapshot,
        reason: str,
        classification: str = "ERROR",
        policy_invalid_reason: str | None = None,
    ) -> Decision:
        return Decision(
            action="BLOCK",
            allowed=False,
            risk_score=100.0,
            confidence=1.0,
            reason=reason,
            request_id=request_id,
            source="python-policy-evaluator",
            metadata={
                **cls._snapshot_metadata(snapshot),
                "evaluator": "python",
                "error_classification": classification,
                "policy_invalid_reason": policy_invalid_reason,
                "fail_closed": True,
            },
        )

    def _native_policy_error(self) -> str | None:
        """Return a local signed-policy lifecycle error, if one is active."""
        if self._native_core is None:
            return None
        health = getattr(self._native_core, "health", None)
        if health is None:
            return None
        try:
            payload = health()
        except Exception:
            return "native_policy_state_unavailable"
        if not isinstance(payload, Mapping) or "active_policy_valid" not in payload:
            return None
        if payload.get("active_policy_valid") is False:
            return str(payload.get("active_policy_error") or "active_policy_invalid")
        return None

    def _maybe_emit(self, event_type: str, decision: Decision | ToolDecision) -> None:
        if self.config.emit_decisions:
            self.emit_event(event_type, decision.to_dict())

    def _normalize_history(self, history: Sequence[Mapping[str, Any]] | None) -> list[dict[str, Any]]:
        normalized: list[dict[str, Any]] = []
        for index, turn in enumerate(list(history or ())[-self.config.max_history_turns :], start=1):
            if not isinstance(turn, Mapping):
                continue
            role = sanitize_text_input(str(turn.get("role", "user")), max_length=16).lower() or "user"
            content = sanitize_text_input(
                str(turn.get("content", "")),
                max_length=min(settings.MAX_HISTORY_MESSAGE_LENGTH, self.config.max_message_length),
            )
            if content:
                normalized.append({"role": role, "content": content, "turn": index})
        return normalized

    @staticmethod
    def _context_value(context: Mapping[str, Any] | None, key: str, fallback: str) -> str:
        value = context.get(key) if context else None
        if value is None:
            return fallback
        cleaned = sanitize_text_input(str(value), max_length=128)
        return cleaned or fallback

    @classmethod
    def _safe_payload(cls, value: Any, *, depth: int = 0) -> Any:
        if depth > 5:
            return "[TRUNCATED]"
        if isinstance(value, Mapping):
            output: dict[str, Any] = {}
            for key, item in list(value.items())[:50]:
                name = str(key)[:128]
                if _SENSITIVE_KEY_RE.search(name):
                    output[name] = "[REDACTED]"
                else:
                    output[name] = cls._safe_payload(item, depth=depth + 1)
            return output
        if isinstance(value, (list, tuple)):
            return [cls._safe_payload(item, depth=depth + 1) for item in list(value)[:50]]
        if isinstance(value, str):
            return value[:2_000]
        if value is None or isinstance(value, (bool, int, float)):
            return value
        return str(value)[:500]
