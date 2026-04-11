"""Day 3 analyst workflow and audit schema.

Revision ID: 003_analyst_schema
Revises: 002_day2_upgrade
Create Date: 2026-04-11
"""
from __future__ import annotations

from alembic import op
import sqlalchemy as sa


revision = "003_analyst_schema"
down_revision = "002_day2_upgrade"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "analysts",
        sa.Column("id", sa.String(length=64), primary_key=True),
        sa.Column("email", sa.String(length=255), nullable=False, unique=True),
        sa.Column("display_name", sa.String(length=128), nullable=False),
        sa.Column("team", sa.String(length=64), nullable=False, server_default="guardaxis"),
        sa.Column("status", sa.String(length=32), nullable=False, server_default="active"),
        sa.Column("is_active", sa.Boolean(), nullable=False, server_default=sa.true()),
        sa.Column("created_at", sa.DateTime(timezone=True)),
        sa.Column("last_login_at", sa.DateTime(timezone=True)),
    )
    op.create_table(
        "user_roles",
        sa.Column("id", sa.String(length=64), primary_key=True),
        sa.Column("analyst_id", sa.String(length=64), sa.ForeignKey("analysts.id"), nullable=False),
        sa.Column("role_name", sa.String(length=50), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True)),
    )
    op.create_table(
        "conversation_assignments",
        sa.Column("id", sa.String(length=64), primary_key=True),
        sa.Column("conv_id", sa.String(length=64), sa.ForeignKey("conversations.conv_id"), nullable=False),
        sa.Column("audit_id", sa.String(length=64), nullable=False),
        sa.Column("assigned_to", sa.String(length=64), sa.ForeignKey("analysts.id")),
        sa.Column("assigned_at", sa.DateTime(timezone=True)),
        sa.Column("status", sa.String(length=20), nullable=False, server_default="pending"),
        sa.Column("priority", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("decision", sa.String(length=20)),
        sa.Column("decision_at", sa.DateTime(timezone=True)),
        sa.Column("analyst_comment", sa.Text()),
        sa.Column("is_false_positive", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column("reasoning_summary", sa.Text()),
        sa.Column("closed_at", sa.DateTime(timezone=True)),
        sa.Column("last_updated_at", sa.DateTime(timezone=True)),
    )
    op.create_table(
        "analyst_sessions",
        sa.Column("id", sa.String(length=64), primary_key=True),
        sa.Column("analyst_id", sa.String(length=64), sa.ForeignKey("analysts.id"), nullable=False),
        sa.Column("session_token", sa.String(length=255), nullable=False, unique=True),
        sa.Column("ip_address", sa.String(length=64)),
        sa.Column("user_agent", sa.Text()),
        sa.Column("created_at", sa.DateTime(timezone=True)),
        sa.Column("last_activity_at", sa.DateTime(timezone=True)),
        sa.Column("expires_at", sa.DateTime(timezone=True)),
        sa.Column("is_active", sa.Boolean(), nullable=False, server_default=sa.true()),
    )
    op.create_table(
        "audit_events",
        sa.Column("id", sa.String(length=64), primary_key=True),
        sa.Column("event_type", sa.String(length=100), nullable=False),
        sa.Column("analyst_id", sa.String(length=64), sa.ForeignKey("analysts.id")),
        sa.Column("conversation_id", sa.String(length=64)),
        sa.Column("details", sa.JSON()),
        sa.Column("prev_hash", sa.String(length=64), nullable=False),
        sa.Column("content_hash", sa.String(length=64), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True)),
    )
    op.add_column("audit_log", sa.Column("analyst_id", sa.String(length=64)))
    op.add_column("audit_log", sa.Column("override_reason", sa.Text()))
    op.add_column("analyst_actions", sa.Column("assignment_id", sa.String(length=64)))
    op.add_column("analyst_actions", sa.Column("is_false_positive", sa.Boolean(), server_default=sa.false()))
    op.add_column("analyst_actions", sa.Column("resolution_ms", sa.Integer(), server_default="0"))


def downgrade() -> None:
    op.drop_column("analyst_actions", "resolution_ms")
    op.drop_column("analyst_actions", "is_false_positive")
    op.drop_column("analyst_actions", "assignment_id")
    op.drop_column("audit_log", "override_reason")
    op.drop_column("audit_log", "analyst_id")
    op.drop_table("audit_events")
    op.drop_table("analyst_sessions")
    op.drop_table("conversation_assignments")
    op.drop_table("user_roles")
    op.drop_table("analysts")
