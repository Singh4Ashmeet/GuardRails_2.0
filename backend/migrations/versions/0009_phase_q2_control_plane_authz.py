"""Phase Q2.1.3.4b Loop 1: Control-plane authorization nonces for actor authenticity.

Revision ID: 0009_phase_q2_cp_authz
Revises: 0008_phase_q2_cp_audit
Create Date: 2026-12-05

This migration introduces a single-use authorization nonce mechanism to bind
control-plane audit events to authenticated platform administrators.

The `control_plane_authorizations` table is written only by the authenticated
application layer (guardaxis_app) and read/validated by the SECURITY DEFINER
audit append function (owned by guardaxis_audit_fn_owner).

guardaxis_control_plane has NO privileges on this table — it can only consume
nonces via the audit function, preventing impersonation.
"""
from __future__ import annotations

from alembic import op
import sqlalchemy as sa
from sqlalchemy import text


revision = "0009_phase_q2_cp_authz"
down_revision = "0008_phase_q2_cp_audit"
branch_labels = None
depends_on = None


def upgrade() -> None:
    # Create the authorization nonce table (for all dialects including SQLite for tests)
    op.create_table(
        "control_plane_authorizations",
        sa.Column("id", sa.String(length=64), nullable=False),
        sa.Column("analyst_id", sa.String(length=64), nullable=False),
        sa.Column("operation_type", sa.String(length=100), nullable=False),
        sa.Column("tenant_id", sa.String(length=64), nullable=True),
        sa.Column("nonce", sa.String(length=64), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("used_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("nonce", name="uq_control_plane_authorizations_nonce"),
        sa.ForeignKeyConstraint(["analyst_id"], ["analysts.id"], ondelete="RESTRICT"),
        sa.ForeignKeyConstraint(["tenant_id"], ["organizations.id"], ondelete="RESTRICT"),
    )
    op.create_index(
        "ix_control_plane_authorizations_analyst_id",
        "control_plane_authorizations",
        ["analyst_id"],
    )
    op.create_index(
        "ix_control_plane_authorizations_expires_at",
        "control_plane_authorizations",
        ["expires_at"],
    )

    conn = op.get_bind()
    if conn.dialect.name != "postgresql":
        # For SQLite (tests), no RLS or special grants needed
        return

    # Enable RLS — only the audit function owner and guardaxis_app should access
    conn.execute(text("ALTER TABLE public.control_plane_authorizations ENABLE ROW LEVEL SECURITY"))
    conn.execute(text("ALTER TABLE public.control_plane_authorizations FORCE ROW LEVEL SECURITY"))

    # guardaxis_app: INSERT (create authorizations), SELECT (for validation/debug)
    conn.execute(text("GRANT INSERT, SELECT ON TABLE public.control_plane_authorizations TO guardaxis_app"))

    # guardaxis_audit_fn_owner: SELECT, UPDATE (validate and mark used)
    conn.execute(text("GRANT SELECT, UPDATE ON TABLE public.control_plane_authorizations TO guardaxis_audit_fn_owner"))

    # RLS policies
    conn.execute(text("DROP POLICY IF EXISTS control_plane_authz_app_write ON public.control_plane_authorizations"))
    conn.execute(text("DROP POLICY IF EXISTS control_plane_authz_fn_owner_rw ON public.control_plane_authorizations"))

    # guardaxis_app can INSERT and SELECT (for creating authorizations)
    conn.execute(text("""
        CREATE POLICY control_plane_authz_app_write
        ON public.control_plane_authorizations
        FOR INSERT
        TO guardaxis_app
        WITH CHECK (true)
    """))

    conn.execute(text("""
        CREATE POLICY control_plane_authz_app_select
        ON public.control_plane_authorizations
        FOR SELECT
        TO guardaxis_app
        USING (true)
    """))

    # guardaxis_audit_fn_owner can SELECT (validate) and UPDATE (mark used)
    conn.execute(text("""
        CREATE POLICY control_plane_authz_fn_owner_select
        ON public.control_plane_authorizations
        FOR SELECT
        TO guardaxis_audit_fn_owner
        USING (true)
    """))

    conn.execute(text("""
        CREATE POLICY control_plane_authz_fn_owner_update
        ON public.control_plane_authorizations
        FOR UPDATE
        TO guardaxis_audit_fn_owner
        USING (true)
        WITH CHECK (true)
    """))

    # Set table owner to guardaxis_migrator (consistent with other tables)
    conn.execute(text("ALTER TABLE public.control_plane_authorizations OWNER TO guardaxis_migrator"))
    conn.execute(text("REVOKE ALL ON TABLE public.control_plane_authorizations FROM PUBLIC"))


def downgrade() -> None:
    conn = op.get_bind()
    authz_count = int(
        conn.execute(text("SELECT COUNT(*) FROM control_plane_authorizations")).scalar_one() or 0
    )
    if authz_count > 0:
        raise RuntimeError(
            f"Cannot downgrade 0009_phase_q2_cp_authz safely: {authz_count} authorization record(s) exist."
        )
    if conn.dialect.name == "postgresql":
        conn.execute(text("DROP POLICY IF EXISTS control_plane_authz_fn_owner_update ON public.control_plane_authorizations"))
        conn.execute(text("DROP POLICY IF EXISTS control_plane_authz_fn_owner_select ON public.control_plane_authorizations"))
        conn.execute(text("DROP POLICY IF EXISTS control_plane_authz_app_select ON public.control_plane_authorizations"))
        conn.execute(text("DROP POLICY IF EXISTS control_plane_authz_app_write ON public.control_plane_authorizations"))
        conn.execute(text("REVOKE ALL ON TABLE public.control_plane_authorizations FROM guardaxis_audit_fn_owner"))
        conn.execute(text("REVOKE ALL ON TABLE public.control_plane_authorizations FROM guardaxis_app"))

    op.drop_index("ix_control_plane_authorizations_expires_at", table_name="control_plane_authorizations")
    op.drop_index("ix_control_plane_authorizations_analyst_id", table_name="control_plane_authorizations")
    op.drop_table("control_plane_authorizations")