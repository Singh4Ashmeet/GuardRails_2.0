"""GuardAxis embedded Python middleware."""

from .models import AuthorizationDecision, Decision, EventReceipt, HealthStatus, ToolDecision
from .remote import (
    AsyncGuardAxisClient,
    GuardAxisAuthError,
    GuardAxisClient,
    GuardAxisError,
    GuardAxisNetworkError,
    GuardAxisServerError,
    GuardAxisTimeoutError,
    InspectionResult,
    PolicySyncResult,
    RemoteHealth,
)

__all__ = [
    "Decision",
    "AuthorizationDecision",
    "EventReceipt",
    "GuardAxis",
    "GuardAxisConfig",
    "HealthStatus",
    "SDK_VERSION",
    "ToolDecision",
    "AsyncGuardAxisClient",
    "GuardAxisClient",
    "GuardAxisError",
    "GuardAxisAuthError",
    "GuardAxisNetworkError",
    "GuardAxisServerError",
    "GuardAxisTimeoutError",
    "InspectionResult",
    "PolicySyncResult",
    "RemoteHealth",
]


def __getattr__(name: str):
    """Load the embedded evaluator only when a caller asks for it.

    The remote platform client stays installable with its small HTTP-only
    dependency set; embedded middleware dependencies remain an opt-in path.
    """
    if name in {"GuardAxis", "GuardAxisConfig", "SDK_VERSION"}:
        from .client import GuardAxis, GuardAxisConfig, SDK_VERSION

        return {"GuardAxis": GuardAxis, "GuardAxisConfig": GuardAxisConfig, "SDK_VERSION": SDK_VERSION}[name]
    raise AttributeError(name)
