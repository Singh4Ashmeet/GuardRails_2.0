"""Reconstructed Phase 0.1 baseline schema matching backend/db/models.py.

This is a newly reconstructed baseline revision (not a recovered historical migration).

Revision ID: 0001_baseline_schema
Revises: None
Create Date: 2026-12-04
"""
from __future__ import annotations

from alembic import op
import sqlalchemy as sa


revision = "0001_baseline_schema"
down_revision = None
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "conversations",
        sa.Column("id", sa.Uuid(as_uuid=True), primary_key=True),
        sa.Column("conv_id", sa.String(length=64), nullable=False),
        sa.Column("user_id", sa.String(length=64), nullable=False),
        sa.Column("platform", sa.String(length=32), nullable=False, server_default="generic"),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=True),
    )
    op.create_index("ix_conversations_conv_id", "conversations", ["conv_id"], unique=True)

    op.create_table(
        "messages",
        sa.Column("id", sa.Uuid(as_uuid=True), primary_key=True),
        sa.Column("conv_id", sa.String(length=64), sa.ForeignKey("conversations.conv_id"), nullable=False),
        sa.Column("turn", sa.Integer(), nullable=False),
        sa.Column("role", sa.String(length=16), nullable=False),
        sa.Column("content", sa.Text(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=True),
    )
    op.create_index("ix_messages_conv_id", "messages", ["conv_id"], unique=False)

    op.create_table(
        "audit_log",
        sa.Column("id", sa.Uuid(as_uuid=True), primary_key=True),
        sa.Column("audit_id", sa.String(length=64), nullable=False),
        sa.Column("conv_id", sa.String(length=64), nullable=False),
        sa.Column("turn", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("verdict", sa.String(length=16), nullable=False),
        sa.Column("score", sa.Float(), nullable=False),
        sa.Column("confidence", sa.Float(), nullable=False, server_default="0.0"),
        sa.Column("signals_triggered", sa.JSON(), nullable=True),
        sa.Column("rules_fired", sa.JSON(), nullable=True),
        sa.Column("rationale", sa.Text(), nullable=True),
        sa.Column("tier_used", sa.Integer(), nullable=False, server_default="1"),
        sa.Column("latency_ms", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("prev_hash", sa.String(length=64), nullable=False),
        sa.Column("content_hash", sa.String(length=64), nullable=False),
        sa.Column("analysis_context", sa.JSON(), nullable=True),
        sa.Column("analyst_id", sa.String(length=64), nullable=True),
        sa.Column("override_reason", sa.Text(), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=True),
    )
    op.create_index("ix_audit_log_audit_id", "audit_log", ["audit_id"], unique=True)
    op.create_index("ix_audit_log_conv_id", "audit_log", ["conv_id"], unique=False)

    op.create_table(
        "analyst_actions",
        sa.Column("id", sa.Uuid(as_uuid=True), primary_key=True),
        sa.Column("audit_id", sa.String(length=64), nullable=False),
        sa.Column("analyst_id", sa.String(length=64), nullable=False),
        sa.Column("action", sa.String(length=32), nullable=False),
        sa.Column("comment", sa.Text(), nullable=True),
        sa.Column("assignment_id", sa.String(length=64), nullable=True),
        sa.Column("is_false_positive", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column("resolution_ms", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=True),
    )
    op.create_index("ix_analyst_actions_audit_id", "analyst_actions", ["audit_id"], unique=False)

    op.create_table(
        "analysts",
        sa.Column("id", sa.String(length=64), primary_key=True),
        sa.Column("email", sa.String(length=255), nullable=False),
        sa.Column("display_name", sa.String(length=128), nullable=False),
        sa.Column("team", sa.String(length=64), nullable=False, server_default="guardaxis"),
        sa.Column("status", sa.String(length=32), nullable=False, server_default="active"),
        sa.Column("is_active", sa.Boolean(), nullable=False, server_default=sa.true()),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("last_login_at", sa.DateTime(timezone=True), nullable=True),
    )
    op.create_index("ix_analysts_email", "analysts", ["email"], unique=True)

    op.create_table(
        "user_roles",
        sa.Column("id", sa.String(length=64), primary_key=True),
        sa.Column("analyst_id", sa.String(length=64), sa.ForeignKey("analysts.id"), nullable=False),
        sa.Column("role_name", sa.String(length=50), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=True),
    )
    op.create_index("ix_user_roles_analyst_id", "user_roles", ["analyst_id"], unique=False)

    op.create_table(
        "conversation_assignments",
        sa.Column("id", sa.String(length=64), primary_key=True),
        sa.Column("conv_id", sa.String(length=64), sa.ForeignKey("conversations.conv_id"), nullable=False),
        sa.Column("audit_id", sa.String(length=64), nullable=False),
        sa.Column("assigned_to", sa.String(length=64), sa.ForeignKey("analysts.id"), nullable=True),
        sa.Column("assigned_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("status", sa.String(length=20), nullable=False, server_default="pending"),
        sa.Column("priority", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("decision", sa.String(length=20), nullable=True),
        sa.Column("decision_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("analyst_comment", sa.Text(), nullable=True),
        sa.Column("is_false_positive", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column("reasoning_summary", sa.Text(), nullable=True),
        sa.Column("closed_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("last_updated_at", sa.DateTime(timezone=True), nullable=True),
    )
    op.create_index("ix_conversation_assignments_conv_id", "conversation_assignments", ["conv_id"], unique=False)
    op.create_index("ix_conversation_assignments_audit_id", "conversation_assignments", ["audit_id"], unique=False)
    op.create_index("ix_conversation_assignments_assigned_to", "conversation_assignments", ["assigned_to"], unique=False)

    op.create_table(
        "analyst_sessions",
        sa.Column("id", sa.String(length=64), primary_key=True),
        sa.Column("analyst_id", sa.String(length=64), sa.ForeignKey("analysts.id"), nullable=False),
        sa.Column("session_token", sa.String(length=255), nullable=False),
        sa.Column("ip_address", sa.String(length=64), nullable=True),
        sa.Column("user_agent", sa.Text(), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("last_activity_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("is_active", sa.Boolean(), nullable=False, server_default=sa.true()),
    )
    op.create_index("ix_analyst_sessions_analyst_id", "analyst_sessions", ["analyst_id"], unique=False)
    op.create_index("ix_analyst_sessions_session_token", "analyst_sessions", ["session_token"], unique=True)

    op.create_table(
        "audit_events",
        sa.Column("id", sa.String(length=64), primary_key=True),
        sa.Column("event_type", sa.String(length=100), nullable=False),
        sa.Column("analyst_id", sa.String(length=64), sa.ForeignKey("analysts.id"), nullable=True),
        sa.Column("conversation_id", sa.String(length=64), nullable=True),
        sa.Column("details", sa.JSON(), nullable=True),
        sa.Column("prev_hash", sa.String(length=64), nullable=False),
        sa.Column("content_hash", sa.String(length=64), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=True),
    )
    op.create_index("ix_audit_events_event_type", "audit_events", ["event_type"], unique=False)
    op.create_index("ix_audit_events_analyst_id", "audit_events", ["analyst_id"], unique=False)
    op.create_index("ix_audit_events_conversation_id", "audit_events", ["conversation_id"], unique=False)


def downgrade() -> None:
    op.drop_index("ix_audit_events_conversation_id", table_name="audit_events")
    op.drop_index("ix_audit_events_analyst_id", table_name="audit_events")
    op.drop_index("ix_audit_events_event_type", table_name="audit_events")
    op.drop_table("audit_events")

    op.drop_index("ix_analyst_sessions_session_token", table_name="analyst_sessions")
    op.drop_index("ix_analyst_sessions_analyst_id", table_name="analyst_sessions")
    op.drop_table("analyst_sessions")

    op.drop_index("ix_conversation_assignments_assigned_to", table_name="conversation_assignments")
    op.drop_index("ix_conversation_assignments_audit_id", table_name="conversation_assignments")
    op.drop_index("ix_conversation_assignments_conv_id", table_name="conversation_assignments")
    op.drop_table("conversation_assignments")

    op.drop_index("ix_user_roles_analyst_id", table_name="user_roles")
    op.drop_table("user_roles")

    op.drop_index("ix_analysts_email", table_name="analysts")
    op.drop_table("analysts")

    op.drop_index("ix_analyst_actions_audit_id", table_name="analyst_actions")
    op.drop_table("analyst_actions")

    op.drop_index("ix_audit_log_conv_id", table_name="audit_log")
    op.drop_index("ix_audit_log_audit_id", table_name="audit_log")
    op.drop_table("audit_log")

    op.drop_index("ix_messages_conv_id", table_name="messages")
    op.drop_table("messages")

    op.drop_index("ix_conversations_conv_id", table_name="conversations")
    op.drop_table("conversations")
