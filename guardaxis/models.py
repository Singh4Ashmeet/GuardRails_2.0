"""Public value objects returned by the GuardAxis Python middleware."""
from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any


@dataclass(frozen=True, slots=True)
class Decision:
    """A local, enforceable decision for an input or model output.

    ``allowed`` is deliberately separate from ``action`` so callers can use a
    simple boolean gate while still preserving the richer policy outcome.
    Content is never included unless it has been sanitized by GuardAxis.
    """

    action: str
    allowed: bool
    risk_score: float
    confidence: float
    reason: str
    signals: tuple[str, ...] = ()
    rules: tuple[str, ...] = ()
    sanitized_content: str | None = None
    request_id: str = ""
    source: str = "guardaxis-sdk"
    metadata: dict[str, Any] = field(default_factory=dict)

    @property
    def blocked(self) -> bool:
        """Return whether the caller must stop processing the interaction."""
        return not self.allowed

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-safe representation without raw user content."""
        payload = asdict(self)
        payload["signals"] = list(self.signals)
        payload["rules"] = list(self.rules)
        return payload


@dataclass(frozen=True, slots=True)
class ToolDecision:
    """Decision for a proposed tool invocation."""

    tool_name: str
    action: str
    allowed: bool
    reason: str
    risk_score: float = 0.0
    signals: tuple[str, ...] = ()
    rules: tuple[str, ...] = ()
    request_id: str = ""
    sanitized_arguments: dict[str, Any] | None = None
    metadata: dict[str, Any] = field(default_factory=dict)

    @property
    def blocked(self) -> bool:
        return not self.allowed

    def to_dict(self) -> dict[str, Any]:
        payload = asdict(self)
        payload["signals"] = list(self.signals)
        payload["rules"] = list(self.rules)
        return payload


@dataclass(frozen=True, slots=True)
class EventReceipt:
    """Result of accepting an event into the local delivery buffer."""

    event_id: str
    accepted: bool
    queued: bool
    error: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True, slots=True)
class HealthStatus:
    """Health of the embedded middleware, excluding remote dependencies."""

    status: str
    version: str
    policy_loaded: bool
    signal_pack_loaded: bool
    pending_events: int
    checks: dict[str, str] = field(default_factory=dict)

    @property
    def ready(self) -> bool:
        return self.status == "ready"

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True, slots=True)
class AuthorizationDecision:
    """Normalized authorization result returned by the local PDP boundary."""

    action: str
    allowed: bool
    reason: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True, slots=True)
class InspectionResult:
    """Typed result returned by the remote GuardAxis inspection API."""

    decision: str
    verdict: str
    allowed: bool
    score: float
    confidence: float
    reason: str
    audit_id: str
    request_id: str
    policy_version: str = ""
    policy_digest: str = ""
    raw: dict[str, Any] = field(default_factory=dict)

    @property
    def blocked(self) -> bool:
        return not self.allowed

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True, slots=True)
class PolicySyncResult:
    """Safe metadata returned after fetching a signed policy bundle."""

    bundle_id: str
    failure_policy_version: int | None
    bundle_digest: str
    source: str
    verified: bool = True


@dataclass(frozen=True, slots=True)
class RemoteHealth:
    """Public platform liveness information."""

    status: str
    version: str
    build_commit: str = ""

    @property
    def ready(self) -> bool:
        return self.status == "ok"
