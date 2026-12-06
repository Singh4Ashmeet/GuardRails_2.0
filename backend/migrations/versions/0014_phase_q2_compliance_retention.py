"""Phase Q2.1.3.5 Loop 2.7: Compliance evidence retention data model, RLS, and immutability.

Revision ID: 0014_phase_q2_compliance_retention
Revises: 0013_phase_q2_reconcile
Create Date: 2026-12-06

Downgrade safety:
- Refuses to drop `compliance_exports`, `historical_key_references`, or `rewrap_operations`
  if any of those tables contain rows. An operator must explicitly export/archive and clear
  retention records before running a destructive downgrade.
"""
from __future__ import annotations

from alembic import op
import sqlalchemy as sa
from sqlalchemy import text


revision = "0014_phase_q2_compliance_retention"
down_revision = "0013_phase_q2_reconcile"
branch_labels = None
depends_on = None

_TENANT_PREDICATE = (
    "current_setting('app.current_tenant_id', true) ~ '^[A-Za-z0-9_-]{1,64}$' "
    "AND tenant_id = current_setting('app.current_tenant_id', true)::varchar(64)"
)


def upgrade() -> None:
    conn = op.get_bind()

    # 1. Additive composite unique constraints and binding-level legacy hold on tenant_openbao_bindings
    with op.batch_alter_table("tenant_openbao_bindings") as batch_op:
        batch_op.add_column(
            sa.Column(
                "legacy_untracked_hold",
                sa.Boolean(),
                nullable=False,
                server_default=sa.text("false"),
            )
        )
        batch_op.add_column(
            sa.Column("legacy_hold_released_at", sa.DateTime(timezone=True), nullable=True)
        )
        batch_op.create_unique_constraint(
            "uq_tenant_openbao_bindings_id_tenant",
            ["id", "tenant_id"],
        )
        batch_op.create_unique_constraint(
            "uq_tenant_openbao_bindings_id_tenant_cluster",
            ["id", "tenant_id", "cluster_id"],
        )

    # Mark all pre-existing bindings with a binding-level legacy untracked hold
    # (independent of Transit key version; never cleared automatically).
    conn.execute(text("UPDATE tenant_openbao_bindings SET legacy_untracked_hold = true"))

    # 2. compliance_exports
    op.create_table(
        "compliance_exports",
        sa.Column("id", sa.String(length=64), nullable=False),
        sa.Column("tenant_id", sa.String(length=64), nullable=False),
        sa.Column("conversation_id", sa.String(length=64), nullable=False),
        sa.Column("envelope_version", sa.Integer(), nullable=False, server_default="3"),
        sa.Column("binding_id", sa.String(length=64), nullable=False),
        sa.Column("cluster_id", sa.String(length=64), nullable=False),
        sa.Column("transit_key_name", sa.String(length=192), nullable=False),
        sa.Column("transit_key_version", sa.Integer(), nullable=False),
        sa.Column("purpose", sa.String(length=64), nullable=False, server_default="compliance-export"),
        sa.Column("content_digest", sa.String(length=64), nullable=False),
        sa.Column("delivery_mode", sa.String(length=32), nullable=False, server_default="streamed"),
        sa.Column("artifact_storage_reference", sa.String(length=512), nullable=True),
        sa.Column("retention_state", sa.String(length=32), nullable=False, server_default="active"),
        sa.Column("retention_until", sa.DateTime(timezone=True), nullable=False),
        sa.Column("rewrap_state", sa.String(length=32), nullable=False, server_default="none"),
        sa.Column("rewrapped_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("supersedes_export_id", sa.String(length=64), nullable=True),
        sa.Column("created_by_analyst_id", sa.String(length=64), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("id", "tenant_id", name="uq_compliance_exports_id_tenant"),
        sa.ForeignKeyConstraint(["tenant_id"], ["organizations.id"], ondelete="RESTRICT"),
        sa.ForeignKeyConstraint(["binding_id"], ["tenant_openbao_bindings.id"], ondelete="RESTRICT"),
        sa.ForeignKeyConstraint(["cluster_id"], ["openbao_clusters.id"], ondelete="RESTRICT"),
        sa.ForeignKeyConstraint(
            ["binding_id", "tenant_id", "cluster_id"],
            [
                "tenant_openbao_bindings.id",
                "tenant_openbao_bindings.tenant_id",
                "tenant_openbao_bindings.cluster_id",
            ],
            ondelete="RESTRICT",
            name="fk_compliance_exports_binding_tenant_cluster",
        ),
        sa.ForeignKeyConstraint(["supersedes_export_id"], ["compliance_exports.id"], ondelete="RESTRICT"),
        sa.ForeignKeyConstraint(["created_by_analyst_id"], ["analysts.id"], ondelete="RESTRICT"),
        sa.CheckConstraint("envelope_version = 3", name="ck_compliance_exports_envelope_version"),
        sa.CheckConstraint("transit_key_version >= 1", name="ck_compliance_exports_key_version"),
        sa.CheckConstraint(
            "delivery_mode IN ('streamed', 'server_retained')",
            name="ck_compliance_exports_delivery_mode",
        ),
        sa.CheckConstraint(
            "delivery_mode = 'streamed' AND artifact_storage_reference IS NULL",
            name="ck_compliance_exports_streamed_only_v27",
        ),
        sa.CheckConstraint(
            "retention_state IN ('active', 'retention_hold', 'expired', 'rewrapped', 'revoked')",
            name="ck_compliance_exports_retention_state",
        ),
        sa.CheckConstraint(
            "rewrap_state IN ('none', 'pending', 'completed', 'failed')",
            name="ck_compliance_exports_rewrap_state",
        ),
        sa.CheckConstraint(
            "(rewrap_state = 'completed' AND rewrapped_at IS NOT NULL) "
            "OR (rewrap_state IN ('none', 'pending', 'failed') AND rewrapped_at IS NULL)",
            name="ck_compliance_exports_rewrap_consistency",
        ),
        sa.CheckConstraint("length(content_digest) = 64", name="ck_compliance_exports_digest_len"),
        sa.CheckConstraint(
            "supersedes_export_id IS NULL OR supersedes_export_id <> id",
            name="ck_compliance_exports_no_self_supersede",
        ),
    )
    op.create_index("ix_compliance_exports_tenant_id", "compliance_exports", ["tenant_id"])
    op.create_index("ix_compliance_exports_conversation_id", "compliance_exports", ["conversation_id"])
    op.create_index("ix_compliance_exports_binding_id", "compliance_exports", ["binding_id"])
    op.create_index("ix_compliance_exports_cluster_id", "compliance_exports", ["cluster_id"])
    op.create_index(
        "ix_compliance_exports_tenant_binding_retention",
        "compliance_exports",
        ["tenant_id", "binding_id", "retention_state", "retention_until"],
    )
    op.create_index(
        "ix_compliance_exports_tenant_conversation",
        "compliance_exports",
        ["tenant_id", "conversation_id"],
    )

    # 3. historical_key_references
    op.create_table(
        "historical_key_references",
        sa.Column("id", sa.String(length=64), nullable=False),
        sa.Column("tenant_id", sa.String(length=64), nullable=False),
        sa.Column("binding_id", sa.String(length=64), nullable=False),
        sa.Column("cluster_id", sa.String(length=64), nullable=False),
        sa.Column("transit_key_name", sa.String(length=192), nullable=False),
        sa.Column("transit_key_version", sa.Integer(), nullable=False),
        sa.Column("active_export_count", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("max_retention_until", sa.DateTime(timezone=True), nullable=True),
        sa.Column("custody_state", sa.String(length=32), nullable=False, server_default="active_custody"),
        sa.Column(
            "legacy_untracked_hold",
            sa.Boolean(),
            nullable=False,
        ),
        sa.Column("last_reconciled_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint(
            "tenant_id",
            "binding_id",
            "transit_key_version",
            name="uq_hist_key_refs_tenant_binding_ver",
        ),
        sa.ForeignKeyConstraint(["tenant_id"], ["organizations.id"], ondelete="RESTRICT"),
        sa.ForeignKeyConstraint(["binding_id"], ["tenant_openbao_bindings.id"], ondelete="RESTRICT"),
        sa.ForeignKeyConstraint(["cluster_id"], ["openbao_clusters.id"], ondelete="RESTRICT"),
        sa.ForeignKeyConstraint(
            ["binding_id", "tenant_id", "cluster_id"],
            [
                "tenant_openbao_bindings.id",
                "tenant_openbao_bindings.tenant_id",
                "tenant_openbao_bindings.cluster_id",
            ],
            ondelete="RESTRICT",
            name="fk_hist_key_refs_binding_tenant_cluster",
        ),
        sa.CheckConstraint("transit_key_version >= 1", name="ck_hist_key_refs_key_version"),
        sa.CheckConstraint("active_export_count >= 0", name="ck_hist_key_refs_active_count"),
        sa.CheckConstraint(
            "custody_state IN ('active_custody', 'retention_hold', 'rewrap_pending', 'eligible_for_cleanup', 'key_destroyed')",
            name="ck_hist_key_refs_custody_state",
        ),
        sa.CheckConstraint(
            "(custody_state NOT IN ('eligible_for_cleanup', 'key_destroyed')) "
            "OR (active_export_count = 0 AND legacy_untracked_hold = false)",
            name="ck_hist_key_refs_cleanup_safety",
        ),
    )
    op.create_index("ix_historical_key_references_tenant_id", "historical_key_references", ["tenant_id"])
    op.create_index("ix_historical_key_references_binding_id", "historical_key_references", ["binding_id"])
    op.create_index("ix_historical_key_references_cluster_id", "historical_key_references", ["cluster_id"])
    op.create_index(
        "ix_hist_key_refs_tenant_binding",
        "historical_key_references",
        ["tenant_id", "binding_id"],
    )
    op.create_index(
        "ix_hist_key_refs_custody_state",
        "historical_key_references",
        ["custody_state", "last_reconciled_at"],
    )

    # 4. rewrap_operations
    op.create_table(
        "rewrap_operations",
        sa.Column("id", sa.String(length=64), nullable=False),
        sa.Column("tenant_id", sa.String(length=64), nullable=False),
        sa.Column("export_id", sa.String(length=64), nullable=False),
        sa.Column("source_binding_id", sa.String(length=64), nullable=False),
        sa.Column("target_binding_id", sa.String(length=64), nullable=False),
        sa.Column("status", sa.String(length=32), nullable=False, server_default="pending"),
        sa.Column("attempt_count", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("verification_digest", sa.String(length=64), nullable=True),
        sa.Column("failure_reason_code", sa.String(length=64), nullable=True),
        sa.Column("started_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("completed_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("id"),
        sa.ForeignKeyConstraint(["tenant_id"], ["organizations.id"], ondelete="RESTRICT"),
        sa.ForeignKeyConstraint(["export_id"], ["compliance_exports.id"], ondelete="RESTRICT"),
        sa.ForeignKeyConstraint(["source_binding_id"], ["tenant_openbao_bindings.id"], ondelete="RESTRICT"),
        sa.ForeignKeyConstraint(["target_binding_id"], ["tenant_openbao_bindings.id"], ondelete="RESTRICT"),
        sa.ForeignKeyConstraint(
            ["export_id", "tenant_id"],
            ["compliance_exports.id", "compliance_exports.tenant_id"],
            ondelete="RESTRICT",
            name="fk_rewrap_ops_export_tenant",
        ),
        sa.ForeignKeyConstraint(
            ["source_binding_id", "tenant_id"],
            ["tenant_openbao_bindings.id", "tenant_openbao_bindings.tenant_id"],
            ondelete="RESTRICT",
            name="fk_rewrap_ops_source_binding_tenant",
        ),
        sa.ForeignKeyConstraint(
            ["target_binding_id", "tenant_id"],
            ["tenant_openbao_bindings.id", "tenant_openbao_bindings.tenant_id"],
            ondelete="RESTRICT",
            name="fk_rewrap_ops_target_binding_tenant",
        ),
        sa.CheckConstraint(
            "status IN ('pending', 'in_progress', 'verified', 'failed')",
            name="ck_rewrap_ops_status",
        ),
        sa.CheckConstraint("attempt_count >= 0", name="ck_rewrap_ops_attempt_count"),
        sa.CheckConstraint("source_binding_id <> target_binding_id", name="ck_rewrap_ops_distinct_bindings"),
        sa.CheckConstraint(
            "(status <> 'verified') OR (verification_digest IS NOT NULL AND completed_at IS NOT NULL)",
            name="ck_rewrap_ops_verified_fields",
        ),
        sa.CheckConstraint(
            "(status <> 'failed') OR (failure_reason_code IS NOT NULL AND length(trim(failure_reason_code)) > 0)",
            name="ck_rewrap_ops_failed_reason",
        ),
    )
    op.create_index("ix_rewrap_operations_tenant_id", "rewrap_operations", ["tenant_id"])
    op.create_index("ix_rewrap_operations_export_id", "rewrap_operations", ["export_id"])
    op.create_index(
        "uq_rewrap_ops_active_export",
        "rewrap_operations",
        ["export_id"],
        unique=True,
        postgresql_where=sa.text("status IN ('pending', 'in_progress')"),
        sqlite_where=sa.text("status IN ('pending', 'in_progress')"),
    )
    op.create_index("ix_rewrap_ops_tenant_status", "rewrap_operations", ["tenant_id", "status"])

    if conn.dialect.name != "postgresql":
        return

    # 5. Strict SHA-256 hex check constraints on PostgreSQL
    conn.execute(
        text(
            "ALTER TABLE public.compliance_exports "
            "ADD CONSTRAINT ck_compliance_exports_digest_hex CHECK (content_digest ~ '^[0-9a-f]{64}$')"
        )
    )
    conn.execute(
        text(
            "ALTER TABLE public.rewrap_operations "
            "ADD CONSTRAINT ck_rewrap_ops_digest_hex "
            "CHECK (verification_digest IS NULL OR verification_digest ~ '^[0-9a-f]{64}$')"
        )
    )

    # 6. Provenance immutability trigger on compliance_exports
    conn.execute(
        text(
            """
            CREATE OR REPLACE FUNCTION public.fn_enforce_compliance_exports_immutability()
            RETURNS trigger
            LANGUAGE plpgsql
            AS $$
            BEGIN
                IF NEW.id IS DISTINCT FROM OLD.id
                    OR NEW.tenant_id IS DISTINCT FROM OLD.tenant_id
                    OR NEW.conversation_id IS DISTINCT FROM OLD.conversation_id
                    OR NEW.envelope_version IS DISTINCT FROM OLD.envelope_version
                    OR NEW.binding_id IS DISTINCT FROM OLD.binding_id
                    OR NEW.cluster_id IS DISTINCT FROM OLD.cluster_id
                    OR NEW.transit_key_name IS DISTINCT FROM OLD.transit_key_name
                    OR NEW.transit_key_version IS DISTINCT FROM OLD.transit_key_version
                    OR NEW.purpose IS DISTINCT FROM OLD.purpose
                    OR NEW.content_digest IS DISTINCT FROM OLD.content_digest
                    OR NEW.delivery_mode IS DISTINCT FROM OLD.delivery_mode
                    OR NEW.artifact_storage_reference IS DISTINCT FROM OLD.artifact_storage_reference
                    OR NEW.created_by_analyst_id IS DISTINCT FROM OLD.created_by_analyst_id
                    OR NEW.created_at IS DISTINCT FROM OLD.created_at
                    OR NEW.supersedes_export_id IS DISTINCT FROM OLD.supersedes_export_id
                THEN
                    RAISE EXCEPTION 'Provenance columns on compliance_exports are immutable.';
                END IF;
                RETURN NEW;
            END;
            $$;
            """
        )
    )
    conn.execute(
        text(
            """
            CREATE TRIGGER trg_compliance_exports_immutability
            BEFORE UPDATE ON public.compliance_exports
            FOR EACH ROW
            EXECUTE FUNCTION public.fn_enforce_compliance_exports_immutability();
            """
        )
    )

    # 7. Ownership, least-privilege grants, and ENABLE + FORCE RLS
    for tbl in ("compliance_exports", "historical_key_references", "rewrap_operations"):
        conn.execute(text(f"ALTER TABLE public.{tbl} OWNER TO guardaxis_migrator"))
        conn.execute(text(f"REVOKE ALL ON TABLE public.{tbl} FROM PUBLIC"))
        conn.execute(text(f"ALTER TABLE public.{tbl} ENABLE ROW LEVEL SECURITY"))
        conn.execute(text(f"ALTER TABLE public.{tbl} FORCE ROW LEVEL SECURITY"))

    conn.execute(text("GRANT SELECT, INSERT ON TABLE public.compliance_exports TO guardaxis_app"))
    conn.execute(text("GRANT SELECT, INSERT, UPDATE ON TABLE public.historical_key_references TO guardaxis_app"))
    conn.execute(text("GRANT SELECT ON TABLE public.rewrap_operations TO guardaxis_app"))

    conn.execute(
        text(
            "GRANT SELECT, UPDATE (retention_state, retention_until, rewrap_state, rewrapped_at) "
            "ON TABLE public.compliance_exports TO guardaxis_control_plane"
        )
    )
    conn.execute(
        text(
            "GRANT SELECT, INSERT, UPDATE ON TABLE public.historical_key_references TO guardaxis_control_plane"
        )
    )
    conn.execute(
        text("GRANT SELECT, INSERT, UPDATE ON TABLE public.rewrap_operations TO guardaxis_control_plane")
    )

    # 8. RLS Policies for guardaxis_app (tenant-isolated)
    conn.execute(
        text(
            f"""
            CREATE POLICY tenant_isolation_compliance_exports_app_select
            ON public.compliance_exports
            FOR SELECT
            TO guardaxis_app
            USING ({_TENANT_PREDICATE})
            """
        )
    )
    conn.execute(
        text(
            f"""
            CREATE POLICY tenant_isolation_compliance_exports_app_insert
            ON public.compliance_exports
            FOR INSERT
            TO guardaxis_app
            WITH CHECK ({_TENANT_PREDICATE})
            """
        )
    )

    conn.execute(
        text(
            f"""
            CREATE POLICY tenant_isolation_hist_key_refs_app_select
            ON public.historical_key_references
            FOR SELECT
            TO guardaxis_app
            USING ({_TENANT_PREDICATE})
            """
        )
    )
    conn.execute(
        text(
            f"""
            CREATE POLICY tenant_isolation_hist_key_refs_app_insert
            ON public.historical_key_references
            FOR INSERT
            TO guardaxis_app
            WITH CHECK ({_TENANT_PREDICATE})
            """
        )
    )
    conn.execute(
        text(
            f"""
            CREATE POLICY tenant_isolation_hist_key_refs_app_update
            ON public.historical_key_references
            FOR UPDATE
            TO guardaxis_app
            USING ({_TENANT_PREDICATE})
            WITH CHECK ({_TENANT_PREDICATE})
            """
        )
    )

    conn.execute(
        text(
            f"""
            CREATE POLICY tenant_isolation_rewrap_ops_app_select
            ON public.rewrap_operations
            FOR SELECT
            TO guardaxis_app
            USING ({_TENANT_PREDICATE})
            """
        )
    )

    # 9. RLS Policies for guardaxis_control_plane
    conn.execute(
        text(
            """
            CREATE POLICY control_plane_compliance_exports_rw
            ON public.compliance_exports
            FOR ALL
            TO guardaxis_control_plane
            USING (true)
            WITH CHECK (true)
            """
        )
    )
    conn.execute(
        text(
            """
            CREATE POLICY control_plane_hist_key_refs_rw
            ON public.historical_key_references
            FOR ALL
            TO guardaxis_control_plane
            USING (true)
            WITH CHECK (true)
            """
        )
    )
    conn.execute(
        text(
            """
            CREATE POLICY control_plane_rewrap_ops_rw
            ON public.rewrap_operations
            FOR ALL
            TO guardaxis_control_plane
            USING (true)
            WITH CHECK (true)
            """
        )
    )

    # 10. Binding-level legacy hold & upsert-preservation trigger on historical_key_references
    conn.execute(
        text(
            """
            CREATE OR REPLACE FUNCTION public.fn_enforce_hist_key_refs_legacy_hold()
            RETURNS trigger
            LANGUAGE plpgsql
            SECURITY DEFINER
            SET search_path = pg_catalog, public
            AS $$
            DECLARE
                v_binding_legacy_hold boolean;
            BEGIN
                SELECT b.legacy_untracked_hold
                INTO v_binding_legacy_hold
                FROM public.tenant_openbao_bindings b
                WHERE b.id = NEW.binding_id;

                IF COALESCE(v_binding_legacy_hold, false)
                    AND NEW.custody_state IN ('eligible_for_cleanup', 'key_destroyed')
                THEN
                    RAISE EXCEPTION
                        'Cannot transition historical_key_references to % while binding % has legacy_untracked_hold=true.',
                        NEW.custody_state,
                        NEW.binding_id;
                END IF;

                IF TG_OP = 'UPDATE' AND OLD.legacy_untracked_hold IS TRUE AND NEW.legacy_untracked_hold IS FALSE THEN
                    RAISE EXCEPTION
                        'Existing legacy_untracked_hold on historical_key_references cannot be cleared by update/upsert.';
                END IF;

                RETURN NEW;
            END;
            $$;
            """
        )
    )
    conn.execute(
        text(
            """
            CREATE TRIGGER trg_hist_key_refs_legacy_hold_guard
            BEFORE INSERT OR UPDATE ON public.historical_key_references
            FOR EACH ROW
            EXECUTE FUNCTION public.fn_enforce_hist_key_refs_legacy_hold();
            """
        )
    )


def downgrade() -> None:
    conn = op.get_bind()
    if conn.dialect.name == "postgresql":
        for tbl in ("compliance_exports", "historical_key_references", "rewrap_operations"):
            count = int(conn.execute(text(f"SELECT COUNT(*) FROM public.{tbl}")).scalar_one() or 0)
            if count > 0:
                raise RuntimeError(
                    f"Refusing destructive downgrade: public.{tbl} contains {count} row(s). "
                    "Archive and explicitly clear retention records before downgrading."
                )

        conn.execute(text("DROP TRIGGER IF EXISTS trg_hist_key_refs_legacy_hold_guard ON public.historical_key_references"))
        conn.execute(text("DROP FUNCTION IF EXISTS public.fn_enforce_hist_key_refs_legacy_hold()"))
        conn.execute(text("DROP TRIGGER IF EXISTS trg_compliance_exports_immutability ON public.compliance_exports"))
        conn.execute(text("DROP FUNCTION IF EXISTS public.fn_enforce_compliance_exports_immutability()"))

        for policy, tbl in (
            ("control_plane_rewrap_ops_rw", "rewrap_operations"),
            ("control_plane_hist_key_refs_rw", "historical_key_references"),
            ("control_plane_compliance_exports_rw", "compliance_exports"),
            ("tenant_isolation_rewrap_ops_app_select", "rewrap_operations"),
            ("tenant_isolation_hist_key_refs_app_update", "historical_key_references"),
            ("tenant_isolation_hist_key_refs_app_insert", "historical_key_references"),
            ("tenant_isolation_hist_key_refs_app_select", "historical_key_references"),
            ("tenant_isolation_compliance_exports_app_insert", "compliance_exports"),
            ("tenant_isolation_compliance_exports_app_select", "compliance_exports"),
        ):
            conn.execute(text(f"DROP POLICY IF EXISTS {policy} ON public.{tbl}"))

        for tbl in ("rewrap_operations", "historical_key_references", "compliance_exports"):
            conn.execute(text(f"REVOKE ALL ON TABLE public.{tbl} FROM guardaxis_app"))
            conn.execute(text(f"REVOKE ALL ON TABLE public.{tbl} FROM guardaxis_control_plane"))

    op.drop_index("ix_rewrap_ops_tenant_status", table_name="rewrap_operations")
    op.drop_index("uq_rewrap_ops_active_export", table_name="rewrap_operations")
    op.drop_index("ix_rewrap_operations_export_id", table_name="rewrap_operations")
    op.drop_index("ix_rewrap_operations_tenant_id", table_name="rewrap_operations")
    op.drop_table("rewrap_operations")

    op.drop_index("ix_hist_key_refs_custody_state", table_name="historical_key_references")
    op.drop_index("ix_hist_key_refs_tenant_binding", table_name="historical_key_references")
    op.drop_index("ix_historical_key_references_cluster_id", table_name="historical_key_references")
    op.drop_index("ix_historical_key_references_binding_id", table_name="historical_key_references")
    op.drop_index("ix_historical_key_references_tenant_id", table_name="historical_key_references")
    op.drop_table("historical_key_references")

    op.drop_index("ix_compliance_exports_tenant_conversation", table_name="compliance_exports")
    op.drop_index("ix_compliance_exports_tenant_binding_retention", table_name="compliance_exports")
    op.drop_index("ix_compliance_exports_cluster_id", table_name="compliance_exports")
    op.drop_index("ix_compliance_exports_binding_id", table_name="compliance_exports")
    op.drop_index("ix_compliance_exports_conversation_id", table_name="compliance_exports")
    op.drop_index("ix_compliance_exports_tenant_id", table_name="compliance_exports")
    op.drop_table("compliance_exports")

    with op.batch_alter_table("tenant_openbao_bindings") as batch_op:
        batch_op.drop_constraint("uq_tenant_openbao_bindings_id_tenant_cluster", type_="unique")
        batch_op.drop_constraint("uq_tenant_openbao_bindings_id_tenant", type_="unique")
        batch_op.drop_column("legacy_hold_released_at")
        batch_op.drop_column("legacy_untracked_hold")
