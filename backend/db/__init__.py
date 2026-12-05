from backend.db.database import get_db, init_db, engine, async_session_factory
from backend.db.models import (
    Base,
    Conversation,
    Message,
    AuditLog,
    AnalystAction,
    AnalystUser,
    UserRole,
    ConversationAssignment,
    AnalystSession,
    AuditEvent,
    ControlPlaneAuthorization,
)
from backend.db.audit import write_audit_entry, get_audit_trail
from backend.db.analytics import collect_metrics_payload
from backend.db.history import (
    build_history_fingerprint,
    fetch_conversation_history,
    merge_histories,
    persist_conversation_context,
)

__all__ = [
    "get_db", "init_db", "engine", "async_session_factory",
    "Base", "Conversation", "Message", "AuditLog", "AnalystAction",
    "AnalystUser", "UserRole", "ConversationAssignment", "AnalystSession", "AuditEvent",
    "ControlPlaneAuthorization",
    "write_audit_entry", "get_audit_trail",
    "collect_metrics_payload",
    "build_history_fingerprint",
    "fetch_conversation_history",
    "merge_histories",
    "persist_conversation_context",
]
