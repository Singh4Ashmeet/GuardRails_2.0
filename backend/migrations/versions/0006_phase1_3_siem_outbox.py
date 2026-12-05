"""Phase 1.3.5.4: Durable PostgreSQL SIEM outbox with ENABLE + FORCE RLS.

Revision ID: 0006_phase1_3_siem_outbox
Revises: 0005_phase1_3_postgres_rls
Create Date: 2026-12-04
"""
from __future__ import annotations

from alembic import op
import sqlalchemy as sa
from sqlalchemy import text


revision = "0006_phase1_3_siem_outbox"
down_revision = "0005_phase1_3_postgres_rls"
branch_labels = None
depends_on = None

_TENANT_PREDICATE = (
    "current_setting('app.current_tenant_id', true) ~ '^[A-Za-z0-9_-]{1,64}$' "
    "AND tenant_id = current_setting('app.current_tenant_id', true)::varchar(64)"
)


def upgrade() -> None:
    op.create_table(
        "siem_outbox",
        sa.Column("id", sa.String(length=64), nullable=False),
        sa.Column("event_id", sa.String(length=64), nullable=False),
        sa.Column("tenant_id", sa.String(length=64), nullable=False),
        sa.Column("application_id", sa.String(length=64), nullable=True),
        sa.Column("event_type", sa.String(length=64), nullable=False),
        sa.Column("conversation_id", sa.String(length=64), nullable=True),
        sa.Column("payload", sa.JSON(), nullable=False),
        sa.Column("status", sa.String(length=32), nullable=False, server_default="pending"),
        sa.Column("attempt_count", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("max_attempts", sa.Integer(), nullable=False, server_default="5"),
        sa.Column("next_attempt_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("lease_owner", sa.String(length=128), nullable=True),
        sa.Column("lease_expires_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("delivered_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("last_error", sa.String(length=500), nullable=True),
        sa.Column("delivery_metadata", sa.JSON(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["tenant_id"], ["organizations.id"]),
        sa.ForeignKeyConstraint(
            ["tenant_id", "application_id"],
            ["applications.tenant_id", "applications.id"],
            name="fk_siem_outbox_tenant_app",
        ),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("event_id"),
    )
    op.create_index("ix_siem_outbox_event_id", "siem_outbox", ["event_id"], unique=True)
    op.create_index("ix_siem_outbox_tenant_id", "siem_outbox", ["tenant_id"])
    op.create_index("ix_siem_outbox_application_id", "siem_outbox", ["application_id"])
    op.create_index("ix_siem_outbox_event_type", "siem_outbox", ["event_type"])
    op.create_index("ix_siem_outbox_conversation_id", "siem_outbox", ["conversation_id"])
    op.create_index("ix_siem_outbox_status", "siem_outbox", ["status"])
    op.create_index("ix_siem_outbox_next_attempt_at", "siem_outbox", ["next_attempt_at"])
    op.create_index("ix_siem_outbox_lease_expires_at", "siem_outbox", ["lease_expires_at"])
    op.create_index("ix_siem_outbox_created_at", "siem_outbox", ["created_at"])
    op.create_index(
        "ix_siem_outbox_tenant_status_next",
        "siem_outbox",
        ["tenant_id", "status", "next_attempt_at", "created_at"],
    )
    op.create_index(
        "ix_siem_outbox_lease",
        "siem_outbox",
        ["tenant_id", "status", "lease_expires_at"],
    )

    conn = op.get_bind()
    if conn.dialect.name != "postgresql":
        return

    conn.execute(text("REVOKE ALL ON TABLE public.siem_outbox FROM PUBLIC"))
    conn.execute(
        text(
            "GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE public.siem_outbox TO guardaxis_app"
        )
    )
    conn.execute(text("ALTER TABLE public.siem_outbox ENABLE ROW LEVEL SECURITY"))
    conn.execute(text("ALTER TABLE public.siem_outbox FORCE ROW LEVEL SECURITY"))
    conn.execute(text("DROP POLICY IF EXISTS tenant_isolation_siem_outbox ON public.siem_outbox"))
    conn.execute(
        text(
            f"""
            CREATE POLICY tenant_isolation_siem_outbox
            ON public.siem_outbox
            FOR ALL
            TO PUBLIC
            USING ({_TENANT_PREDICATE})
            WITH CHECK ({_TENANT_PREDICATE})
            """
        )
    )


def downgrade() -> None:
    conn = op.get_bind()
    if conn.dialect.name == "postgresql":
        conn.execute(
            text("DROP POLICY IF EXISTS tenant_isolation_siem_outbox ON public.siem_outbox")
        )
        conn.execute(text("ALTER TABLE public.siem_outbox NO FORCE ROW LEVEL SECURITY"))
        conn.execute(text("ALTER TABLE public.siem_outbox DISABLE ROW LEVEL SECURITY"))

    op.drop_index("ix_siem_outbox_lease", table_name="siem_outbox")
    op.drop_index("ix_siem_outbox_tenant_status_next", table_name="siem_outbox")
    op.drop_index("ix_siem_outbox_created_at", table_name="siem_outbox")
    op.drop_index("ix_siem_outbox_lease_expires_at", table_name="siem_outbox")
    op.drop_index("ix_siem_outbox_next_attempt_at", table_name="siem_outbox")
    op.drop_index("ix_siem_outbox_status", table_name="siem_outbox")
    op.drop_index("ix_siem_outbox_conversation_id", table_name="siem_outbox")
    op.drop_index("ix_siem_outbox_event_type", table_name="siem_outbox")
    op.drop_index("ix_siem_outbox_application_id", table_name="siem_outbox")
    op.drop_index("ix_siem_outbox_tenant_id", table_name="siem_outbox")
    op.drop_index("ix_siem_outbox_event_id", table_name="siem_outbox")
    op.drop_table("siem_outbox")
