"""
GuardAxis ORM models for all database tables.
"""
import uuid
from datetime import datetime, timezone
from sqlalchemy import (
    Boolean, Column, String, Integer, Float, Text, DateTime, JSON, ForeignKey, Uuid
)
from backend.db.database import Base


def utcnow():
    """Return current UTC datetime."""
    return datetime.now(timezone.utc)


def uuid_str() -> str:
    """Return a compact UUID string for string-keyed tables."""
    return uuid.uuid4().hex


class Conversation(Base):
    __tablename__ = "conversations"

    id = Column(Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4)
    conv_id = Column(String(64), unique=True, index=True, nullable=False)
    user_id = Column(String(64), nullable=False)
    platform = Column(String(32), nullable=False, default="generic")
    created_at = Column(DateTime(timezone=True), default=utcnow)
    updated_at = Column(DateTime(timezone=True), default=utcnow, onupdate=utcnow)


class Message(Base):
    __tablename__ = "messages"

    id = Column(Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4)
    conv_id = Column(
        String(64),
        ForeignKey("conversations.conv_id"),
        index=True,
        nullable=False,
    )
    turn = Column(Integer, nullable=False)
    role = Column(String(16), nullable=False)  # "user" or "bot"
    content = Column(Text, nullable=False)
    created_at = Column(DateTime(timezone=True), default=utcnow)


class AuditLog(Base):
    __tablename__ = "audit_log"

    id = Column(Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4)
    audit_id = Column(String(64), unique=True, index=True, nullable=False)
    conv_id = Column(String(64), index=True, nullable=False)
    turn = Column(Integer, nullable=False, default=0)
    verdict = Column(String(16), nullable=False)
    score = Column(Float, nullable=False)
    confidence = Column(Float, nullable=False, default=0.0)
    signals_triggered = Column(JSON, default=list)
    rules_fired = Column(JSON, default=list)
    rationale = Column(Text, nullable=True)
    tier_used = Column(Integer, nullable=False, default=1)
    latency_ms = Column(Integer, nullable=False, default=0)
    prev_hash = Column(String(64), nullable=False)
    content_hash = Column(String(64), nullable=False)
    analysis_context = Column(JSON, default=dict)
    analyst_id = Column(String(64), nullable=True)
    override_reason = Column(Text, nullable=True)
    created_at = Column(DateTime(timezone=True), default=utcnow)


class AnalystAction(Base):
    __tablename__ = "analyst_actions"

    id = Column(Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4)
    audit_id = Column(String(64), index=True, nullable=False)
    analyst_id = Column(String(64), nullable=False)
    action = Column(String(32), nullable=False)  # CONFIRM_BLOCK, OVERRIDE_ALLOW, MONITOR
    comment = Column(Text, nullable=True)
    assignment_id = Column(String(64), nullable=True)
    is_false_positive = Column(Boolean, nullable=False, default=False)
    resolution_ms = Column(Integer, nullable=False, default=0)
    created_at = Column(DateTime(timezone=True), default=utcnow)


class AnalystUser(Base):
    __tablename__ = "analysts"

    id = Column(String(64), primary_key=True, default=uuid_str)
    email = Column(String(255), unique=True, index=True, nullable=False)
    display_name = Column(String(128), nullable=False)
    team = Column(String(64), nullable=False, default="guardaxis")
    status = Column(String(32), nullable=False, default="active")
    is_active = Column(Boolean, nullable=False, default=True)
    created_at = Column(DateTime(timezone=True), default=utcnow)
    last_login_at = Column(DateTime(timezone=True), nullable=True)


class UserRole(Base):
    __tablename__ = "user_roles"

    id = Column(String(64), primary_key=True, default=uuid_str)
    analyst_id = Column(String(64), ForeignKey("analysts.id"), nullable=False, index=True)
    role_name = Column(String(50), nullable=False)
    created_at = Column(DateTime(timezone=True), default=utcnow)


class ConversationAssignment(Base):
    __tablename__ = "conversation_assignments"

    id = Column(String(64), primary_key=True, default=uuid_str)
    conv_id = Column(
        String(64),
        ForeignKey("conversations.conv_id"),
        nullable=False,
        index=True,
    )
    audit_id = Column(String(64), nullable=False, index=True)
    assigned_to = Column(String(64), ForeignKey("analysts.id"), nullable=True, index=True)
    assigned_at = Column(DateTime(timezone=True), default=utcnow)
    status = Column(String(20), nullable=False, default="pending")
    priority = Column(Integer, nullable=False, default=0)
    decision = Column(String(20), nullable=True)
    decision_at = Column(DateTime(timezone=True), nullable=True)
    analyst_comment = Column(Text, nullable=True)
    is_false_positive = Column(Boolean, nullable=False, default=False)
    reasoning_summary = Column(Text, nullable=True)
    closed_at = Column(DateTime(timezone=True), nullable=True)
    last_updated_at = Column(DateTime(timezone=True), default=utcnow, onupdate=utcnow)


class AnalystSession(Base):
    __tablename__ = "analyst_sessions"

    id = Column(String(64), primary_key=True, default=uuid_str)
    analyst_id = Column(String(64), ForeignKey("analysts.id"), nullable=False, index=True)
    session_token = Column(String(255), unique=True, index=True, nullable=False)
    ip_address = Column(String(64), nullable=True)
    user_agent = Column(Text, nullable=True)
    created_at = Column(DateTime(timezone=True), default=utcnow)
    last_activity_at = Column(DateTime(timezone=True), default=utcnow)
    expires_at = Column(DateTime(timezone=True), nullable=True)
    is_active = Column(Boolean, nullable=False, default=True)


class AuditEvent(Base):
    __tablename__ = "audit_events"

    id = Column(String(64), primary_key=True, default=uuid_str)
    event_type = Column(String(100), nullable=False, index=True)
    analyst_id = Column(String(64), ForeignKey("analysts.id"), nullable=True, index=True)
    conversation_id = Column(String(64), nullable=True, index=True)
    details = Column(JSON, default=dict)
    prev_hash = Column(String(64), nullable=False, default=lambda: "0" * 64)
    content_hash = Column(String(64), nullable=False, default=lambda: "0" * 64)
    created_at = Column(DateTime(timezone=True), default=utcnow)
