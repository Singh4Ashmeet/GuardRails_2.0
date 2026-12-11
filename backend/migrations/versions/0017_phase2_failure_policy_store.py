"""Phase 2 Increment 2: durable signed Failure Policy and LKG state."""
from __future__ import annotations

from alembic import op
import sqlalchemy as sa
from sqlalchemy import text


revision = "0017_phase2_failure_policy_store"
down_revision = "0016_q2_binding_provisioning"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "failure_policy_bundles",
        sa.Column("bundle_id", sa.String(length=128), primary_key=True),
        sa.Column("bundle_bytes", sa.LargeBinary(), nullable=False),
        sa.Column("bundle_digest", sa.String(length=64), nullable=False),
        sa.Column("failure_policy_version", sa.Integer(), nullable=True),
        sa.Column("key_id", sa.String(length=128), nullable=True),
        sa.Column("expires_at", sa.String(length=64), nullable=True),
        sa.Column("verification_status", sa.String(length=16), nullable=False),
        sa.Column("verification_reason", sa.String(length=128), nullable=True),
        sa.Column("received_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("verified_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("activated_at", sa.DateTime(timezone=True), nullable=True),
        sa.CheckConstraint(
            "verification_status IN ('verified', 'activated', 'superseded', 'rejected')",
            name="ck_failure_policy_bundles_status",
        ),
        sa.CheckConstraint(
            "failure_policy_version IS NULL OR failure_policy_version >= 1",
            name="ck_failure_policy_bundles_version",
        ),
        sa.CheckConstraint(
            "length(bundle_digest) = 64",
            name="ck_failure_policy_bundles_digest",
        ),
    )
    op.create_index(
        "ix_failure_policy_bundles_version",
        "failure_policy_bundles",
        ["failure_policy_version"],
    )
    op.create_index(
        "ix_failure_policy_bundles_status",
        "failure_policy_bundles",
        ["verification_status"],
    )
    op.create_table(
        "failure_policy_state",
        sa.Column("state_key", sa.String(length=32), primary_key=True),
        sa.Column("active_bundle_id", sa.String(length=128), nullable=True),
        sa.Column("lkg_bundle_id", sa.String(length=128), nullable=True),
        sa.Column("active_version", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("lkg_version", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("highest_accepted_version", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(
            ["active_bundle_id"],
            ["failure_policy_bundles.bundle_id"],
            name="fk_failure_policy_state_active",
        ),
        sa.ForeignKeyConstraint(
            ["lkg_bundle_id"],
            ["failure_policy_bundles.bundle_id"],
            name="fk_failure_policy_state_lkg",
        ),
        sa.CheckConstraint("active_version >= 0", name="ck_failure_policy_state_active_version"),
        sa.CheckConstraint("lkg_version >= 0", name="ck_failure_policy_state_lkg_version"),
        sa.CheckConstraint(
            "highest_accepted_version >= active_version",
            name="ck_failure_policy_state_highest_version",
        ),
    )
    op.execute(
        text(
            "INSERT INTO failure_policy_state "
            "(state_key, active_version, lkg_version, highest_accepted_version, updated_at) "
            "VALUES ('failure_policy', 0, 0, 0, CURRENT_TIMESTAMP)"
        )
    )

    conn = op.get_bind()
    if conn.dialect.name != "postgresql":
        return

    conn.execute(
        text(
            "ALTER TABLE public.failure_policy_bundles ADD CONSTRAINT "
            "ck_failure_policy_bundles_digest_hex CHECK (bundle_digest ~ '^[0-9a-f]{64}$')"
        )
    )

    # These are platform-wide policy records, not tenant data. RLS still
    # prevents arbitrary principals from writing them: runtime app processes
    # may read, while only the control-plane role may distribute/activate.
    for table in ("failure_policy_bundles", "failure_policy_state"):
        conn.execute(text(f"ALTER TABLE public.{table} OWNER TO guardaxis_migrator"))
        conn.execute(text(f"REVOKE ALL ON TABLE public.{table} FROM PUBLIC"))
        conn.execute(text(f"ALTER TABLE public.{table} ENABLE ROW LEVEL SECURITY"))
        conn.execute(text(f"ALTER TABLE public.{table} FORCE ROW LEVEL SECURITY"))
        conn.execute(text(f"GRANT SELECT ON TABLE public.{table} TO guardaxis_app"))
        conn.execute(text(f"GRANT SELECT, INSERT, UPDATE ON TABLE public.{table} TO guardaxis_control_plane"))

    conn.execute(
        text(
            "CREATE POLICY failure_policy_app_read ON public.failure_policy_bundles "
            "FOR SELECT TO guardaxis_app USING (true)"
        )
    )
    conn.execute(
        text(
            "CREATE POLICY failure_policy_control_write ON public.failure_policy_bundles "
            "FOR ALL TO guardaxis_control_plane USING (true) WITH CHECK (true)"
        )
    )
    conn.execute(
        text(
            "CREATE POLICY failure_policy_state_app_read ON public.failure_policy_state "
            "FOR SELECT TO guardaxis_app USING (true)"
        )
    )
    conn.execute(
        text(
            "CREATE POLICY failure_policy_state_control_write ON public.failure_policy_state "
            "FOR ALL TO guardaxis_control_plane USING (true) WITH CHECK (true)"
        )
    )

    # Reuse the existing platform AuditEvent chain for lifecycle evidence.
    conn.execute(text("GRANT SELECT, INSERT ON TABLE public.audit_events TO guardaxis_control_plane"))
    conn.execute(
        text(
            "CREATE POLICY audit_events_policy_registry_platform ON public.audit_events "
            "FOR ALL TO guardaxis_control_plane "
            "USING (audit_scope = 'platform' AND tenant_id IS NULL) "
            "WITH CHECK (audit_scope = 'platform' AND tenant_id IS NULL)"
        )
    )


def downgrade() -> None:
    conn = op.get_bind()
    if conn.dialect.name == "postgresql":
        remaining = conn.execute(
            text("SELECT count(*) FROM failure_policy_bundles")
        ).scalar_one()
        if remaining:
            raise RuntimeError("Cannot downgrade durable Failure Policy storage while records exist.")
        conn.execute(text("DROP POLICY IF EXISTS audit_events_policy_registry_platform ON public.audit_events"))
        conn.execute(text("REVOKE SELECT, INSERT ON TABLE public.audit_events FROM guardaxis_control_plane"))
        for table in ("failure_policy_state", "failure_policy_bundles"):
            conn.execute(text(f"REVOKE ALL ON TABLE public.{table} FROM guardaxis_app, guardaxis_control_plane"))
            conn.execute(text(f"DROP POLICY IF EXISTS failure_policy_app_read ON public.{table}"))
            conn.execute(text(f"DROP POLICY IF EXISTS failure_policy_control_write ON public.{table}"))
            if table == "failure_policy_state":
                conn.execute(text("DROP POLICY IF EXISTS failure_policy_state_app_read ON public.failure_policy_state"))
                conn.execute(text("DROP POLICY IF EXISTS failure_policy_state_control_write ON public.failure_policy_state"))
    op.drop_table("failure_policy_state")
    op.drop_index("ix_failure_policy_bundles_status", table_name="failure_policy_bundles")
    op.drop_index("ix_failure_policy_bundles_version", table_name="failure_policy_bundles")
    op.drop_table("failure_policy_bundles")
