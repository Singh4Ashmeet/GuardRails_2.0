"""Phase 1.1: Add nullable password_hash and password_updated_at to analysts.

Revision ID: 0002_phase1_1_auth_hardening
Revises: 0001_baseline_schema
Create Date: 2026-12-04
"""
from __future__ import annotations

from alembic import op
import sqlalchemy as sa


revision = "0002_phase1_1_auth_hardening"
down_revision = "0001_baseline_schema"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("analysts", sa.Column("password_hash", sa.String(length=255), nullable=True))
    op.add_column(
        "analysts",
        sa.Column("password_updated_at", sa.DateTime(timezone=True), nullable=True),
    )


def downgrade() -> None:
    op.drop_column("analysts", "password_updated_at")
    op.drop_column("analysts", "password_hash")
