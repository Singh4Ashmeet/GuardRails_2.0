"""Phase Q2.1.3.4a: OpenBao cluster registry, tenant bindings, control-plane role, and RLS.

Revision ID: 0007_phase_q2_openbao_bindings
Revises: 0006_phase1_3_siem_outbox
Create Date: 2026-12-05

Downgrade note:
`downgrade()` revokes all schema/table/column privileges granted to `guardaxis_control_plane`
and drops `tenant_openbao_bindings` and `openbao_clusters` in reverse dependency order,
but intentionally leaves the cluster-level `guardaxis_control_plane` role in place so
external connection/database dependencies are not broken. To remove the role manually after
downgrade, revoke any remaining database-level grants and run:
`DROP ROLE IF EXISTS guardaxis_control_plane;`
"""
from __future__ import annotations

from alembic import op
import sqlalchemy as sa
from sqlalchemy import text


revision = "0007_phase_q2_openbao_bindings"
down_revision = "0006_phase1_3_siem_outbox"
branch_labels = None
depends_on = None

_TENANT_PREDICATE = (
    "current_setting('app.current_tenant_id', true) ~ '^[A-Za-z0-9_-]{1,64}$' "
    "AND tenant_id = current_setting('app.current_tenant_id', true)::varchar(64)"
)


def upgrade() -> None:
    op.create_table(
        "openbao_clusters",
        sa.Column("id", sa.String(length=64), nullable=False),
        sa.Column("cluster_key", sa.String(length=64), nullable=False),
        sa.Column("environment", sa.String(length=64), nullable=False),
        sa.Column("openbao_cluster_id", sa.String(length=64), nullable=False),
        sa.Column("approle_mount_accessor", sa.String(length=64), nullable=False),
        sa.Column("transit_mount", sa.String(length=64), nullable=False, server_default="transit"),
        sa.Column("status", sa.String(length=32), nullable=False, server_default="active"),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint(
            "status IN ('active', 'draining', 'retired')",
            name="ck_openbao_clusters_status",
        ),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("cluster_key"),
        sa.UniqueConstraint("openbao_cluster_id"),
    )
    op.create_index("ix_openbao_clusters_cluster_key", "openbao_clusters", ["cluster_key"], unique=True)
    op.create_index("ix_openbao_clusters_environment", "openbao_clusters", ["environment"])

    op.create_table(
        "tenant_openbao_bindings",
        sa.Column("id", sa.String(length=64), nullable=False),
        sa.Column("tenant_id", sa.String(length=64), nullable=False),
        sa.Column("cluster_id", sa.String(length=64), nullable=False),
        sa.Column("openbao_entity_id", sa.String(length=64), nullable=False),
        sa.Column("approle_name", sa.String(length=128), nullable=False),
        sa.Column("approle_role_id", sa.String(length=64), nullable=False),
        sa.Column("transit_key_name", sa.String(length=192), nullable=False),
        sa.Column("status", sa.String(length=32), nullable=False, server_default="pending"),
        sa.Column("migrated_from_binding_id", sa.String(length=64), nullable=True),
        sa.Column("cleanup_error", sa.String(length=500), nullable=True),
        sa.Column("provisioned_by_analyst_id", sa.String(length=64), nullable=True),
        sa.Column("verified_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("cleanup_verified_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("deprovisioned_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint(
            "status IN ('pending', 'active', 'suspended', 'rotating', 'cleanup_pending', 'cleanup_verified', 'deprovisioned')",
            name="ck_tenant_openbao_bindings_status",
        ),
        sa.ForeignKeyConstraint(["tenant_id"], ["organizations.id"], ondelete="RESTRICT"),
        sa.ForeignKeyConstraint(["cluster_id"], ["openbao_clusters.id"], ondelete="RESTRICT"),
        sa.ForeignKeyConstraint(["migrated_from_binding_id"], ["tenant_openbao_bindings.id"], ondelete="RESTRICT"),
        sa.ForeignKeyConstraint(["provisioned_by_analyst_id"], ["analysts.id"], ondelete="RESTRICT"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_tenant_openbao_bindings_tenant_id", "tenant_openbao_bindings", ["tenant_id"])
    op.create_index("ix_tenant_openbao_bindings_cluster_id", "tenant_openbao_bindings", ["cluster_id"])
    op.create_index("ix_tenant_openbao_bindings_status", "tenant_openbao_bindings", ["status"])

    op.create_index(
        "uq_tenant_openbao_binding_live",
        "tenant_openbao_bindings",
        ["tenant_id", "cluster_id"],
        unique=True,
        postgresql_where=sa.text("status IN ('pending', 'active', 'suspended')"),
        sqlite_where=sa.text("status IN ('pending', 'active', 'suspended')"),
    )
    op.create_index(
        "uq_tenant_openbao_binding_rotating",
        "tenant_openbao_bindings",
        ["tenant_id", "cluster_id"],
        unique=True,
        postgresql_where=sa.text("status = 'rotating'"),
        sqlite_where=sa.text("status = 'rotating'"),
    )
    op.create_index(
        "uq_openbao_binding_entity",
        "tenant_openbao_bindings",
        ["cluster_id", "openbao_entity_id"],
        unique=True,
        postgresql_where=sa.text("status <> 'deprovisioned'"),
        sqlite_where=sa.text("status <> 'deprovisioned'"),
    )
    op.create_index(
        "uq_openbao_binding_approle_role_id",
        "tenant_openbao_bindings",
        ["cluster_id", "approle_role_id"],
        unique=True,
        postgresql_where=sa.text("status <> 'deprovisioned'"),
        sqlite_where=sa.text("status <> 'deprovisioned'"),
    )
    op.create_index(
        "uq_openbao_binding_approle_name",
        "tenant_openbao_bindings",
        ["cluster_id", "approle_name"],
        unique=True,
        postgresql_where=sa.text("status <> 'deprovisioned'"),
        sqlite_where=sa.text("status <> 'deprovisioned'"),
    )

    conn = op.get_bind()
    if conn.dialect.name != "postgresql":
        return

    conn.execute(
        text(
            """
            DO $$
            DECLARE
                v_bad boolean;
            BEGIN
                IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'guardaxis_control_plane') THEN
                    CREATE ROLE guardaxis_control_plane WITH LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS;
                ELSE
                    SELECT (rolsuper OR rolbypassrls OR rolcreatedb OR rolcreaterole)
                    INTO v_bad
                    FROM pg_roles
                    WHERE rolname = 'guardaxis_control_plane';
                    IF v_bad THEN
                        RAISE EXCEPTION 'guardaxis_control_plane must not have SUPERUSER, BYPASSRLS, CREATEDB, or CREATEROLE privileges.';
                    END IF;
                END IF;
            END
            $$;
            """
        )
    )

    conn.execute(text("GRANT USAGE ON SCHEMA public TO guardaxis_control_plane"))

    conn.execute(text("ALTER TABLE public.openbao_clusters OWNER TO guardaxis_migrator"))
    conn.execute(text("ALTER TABLE public.tenant_openbao_bindings OWNER TO guardaxis_migrator"))

    conn.execute(text("REVOKE ALL ON TABLE public.openbao_clusters FROM PUBLIC"))
    conn.execute(text("REVOKE ALL ON TABLE public.tenant_openbao_bindings FROM PUBLIC"))

    conn.execute(text("GRANT SELECT ON TABLE public.openbao_clusters TO guardaxis_app"))
    conn.execute(text("GRANT SELECT ON TABLE public.tenant_openbao_bindings TO guardaxis_app"))

    conn.execute(text("GRANT SELECT, INSERT, UPDATE ON TABLE public.openbao_clusters TO guardaxis_control_plane"))
    conn.execute(text("GRANT SELECT, INSERT, UPDATE ON TABLE public.tenant_openbao_bindings TO guardaxis_control_plane"))

    conn.execute(text("GRANT SELECT (id, status) ON TABLE public.organizations TO guardaxis_control_plane"))
    conn.execute(
        text(
            "GRANT SELECT (id, is_active, status, is_platform_admin) "
            "ON TABLE public.analysts TO guardaxis_control_plane"
        )
    )

    conn.execute(text("ALTER TABLE public.tenant_openbao_bindings ENABLE ROW LEVEL SECURITY"))
    conn.execute(text("ALTER TABLE public.tenant_openbao_bindings FORCE ROW LEVEL SECURITY"))

    conn.execute(
        text("DROP POLICY IF EXISTS tenant_isolation_tenant_openbao_bindings_app ON public.tenant_openbao_bindings")
    )
    conn.execute(
        text(
            f"""
            CREATE POLICY tenant_isolation_tenant_openbao_bindings_app
            ON public.tenant_openbao_bindings
            FOR SELECT
            TO guardaxis_app
            USING ({_TENANT_PREDICATE})
            """
        )
    )

    conn.execute(
        text("DROP POLICY IF EXISTS control_plane_tenant_openbao_bindings_rw ON public.tenant_openbao_bindings")
    )
    conn.execute(
        text(
            """
            CREATE POLICY control_plane_tenant_openbao_bindings_rw
            ON public.tenant_openbao_bindings
            FOR ALL
            TO guardaxis_control_plane
            USING (true)
            WITH CHECK (true)
            """
        )
    )


def downgrade() -> None:
    conn = op.get_bind()
    if conn.dialect.name == "postgresql":
        conn.execute(
            text("DROP POLICY IF EXISTS control_plane_tenant_openbao_bindings_rw ON public.tenant_openbao_bindings")
        )
        conn.execute(
            text("DROP POLICY IF EXISTS tenant_isolation_tenant_openbao_bindings_app ON public.tenant_openbao_bindings")
        )
        conn.execute(
            text(
                """
                DO $$
                BEGIN
                    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'guardaxis_control_plane') THEN
                        REVOKE ALL ON TABLE public.tenant_openbao_bindings FROM guardaxis_control_plane;
                        REVOKE ALL ON TABLE public.openbao_clusters FROM guardaxis_control_plane;
                        REVOKE ALL ON TABLE public.organizations FROM guardaxis_control_plane;
                        REVOKE ALL ON TABLE public.analysts FROM guardaxis_control_plane;
                        REVOKE USAGE ON SCHEMA public FROM guardaxis_control_plane;
                    END IF;
                END
                $$;
                """
            )
        )

    op.drop_index("uq_openbao_binding_approle_name", table_name="tenant_openbao_bindings")
    op.drop_index("uq_openbao_binding_approle_role_id", table_name="tenant_openbao_bindings")
    op.drop_index("uq_openbao_binding_entity", table_name="tenant_openbao_bindings")
    op.drop_index("uq_tenant_openbao_binding_rotating", table_name="tenant_openbao_bindings")
    op.drop_index("uq_tenant_openbao_binding_live", table_name="tenant_openbao_bindings")
    op.drop_index("ix_tenant_openbao_bindings_status", table_name="tenant_openbao_bindings")
    op.drop_index("ix_tenant_openbao_bindings_cluster_id", table_name="tenant_openbao_bindings")
    op.drop_index("ix_tenant_openbao_bindings_tenant_id", table_name="tenant_openbao_bindings")
    op.drop_table("tenant_openbao_bindings")

    op.drop_index("ix_openbao_clusters_environment", table_name="openbao_clusters")
    op.drop_index("ix_openbao_clusters_cluster_key", table_name="openbao_clusters")
    op.drop_table("openbao_clusters")
