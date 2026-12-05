"""Phase 1.3.1: Tenant identity and nullable multi-tenant schema foundation.

Revision ID: 0003_phase1_3_tenant_schema
Revises: 0002_phase1_1_auth_hardening
Create Date: 2026-12-04
"""
from __future__ import annotations

from alembic import op
import sqlalchemy as sa


revision = "0003_phase1_3_tenant_schema"
down_revision = "0002_phase1_1_auth_hardening"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "organizations",
        sa.Column("id", sa.String(length=64), primary_key=True),
        sa.Column("slug", sa.String(length=64), nullable=False),
        sa.Column("name", sa.String(length=255), nullable=False),
        sa.Column("status", sa.String(length=32), nullable=False, server_default="active"),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=True),
    )
    op.create_index("ix_organizations_slug", "organizations", ["slug"], unique=True)

    op.create_table(
        "applications",
        sa.Column("id", sa.String(length=64), primary_key=True),
        sa.Column("tenant_id", sa.String(length=64), sa.ForeignKey("organizations.id"), nullable=False),
        sa.Column("name", sa.String(length=255), nullable=False),
        sa.Column("slug", sa.String(length=64), nullable=False),
        sa.Column("status", sa.String(length=32), nullable=False, server_default="active"),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=True),
        sa.UniqueConstraint("tenant_id", "id", name="uq_applications_tenant_id"),
        sa.UniqueConstraint("tenant_id", "slug", name="uq_applications_tenant_slug"),
    )
    op.create_index("ix_applications_tenant_id", "applications", ["tenant_id"], unique=False)

    op.create_table(
        "application_api_keys",
        sa.Column("id", sa.String(length=64), primary_key=True),
        sa.Column("tenant_id", sa.String(length=64), sa.ForeignKey("organizations.id"), nullable=False),
        sa.Column("application_id", sa.String(length=64), nullable=False),
        sa.Column("name", sa.String(length=128), nullable=False),
        sa.Column("key_prefix", sa.String(length=16), nullable=False),
        sa.Column("key_hash", sa.String(length=64), nullable=False),
        sa.Column("is_active", sa.Boolean(), nullable=False, server_default=sa.true()),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("last_used_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=True),
        sa.ForeignKeyConstraint(
            ["tenant_id", "application_id"],
            ["applications.tenant_id", "applications.id"],
            name="fk_app_api_keys_tenant_app",
        ),
        sa.UniqueConstraint(
            "tenant_id",
            "application_id",
            "name",
            name="uq_app_api_keys_tenant_app_name",
        ),
    )
    op.create_index("ix_application_api_keys_tenant_id", "application_api_keys", ["tenant_id"], unique=False)
    op.create_index("ix_application_api_keys_application_id", "application_api_keys", ["application_id"], unique=False)
    op.create_index("ix_application_api_keys_key_hash", "application_api_keys", ["key_hash"], unique=True)

    op.create_table(
        "organization_memberships",
        sa.Column("id", sa.String(length=64), primary_key=True),
        sa.Column("tenant_id", sa.String(length=64), sa.ForeignKey("organizations.id"), nullable=False),
        sa.Column("analyst_id", sa.String(length=64), sa.ForeignKey("analysts.id"), nullable=False),
        sa.Column("status", sa.String(length=32), nullable=False, server_default="active"),
        sa.Column("is_active", sa.Boolean(), nullable=False, server_default=sa.true()),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=True),
        sa.UniqueConstraint("tenant_id", "analyst_id", name="uq_org_memberships_tenant_analyst"),
    )
    op.create_index("ix_organization_memberships_tenant_id", "organization_memberships", ["tenant_id"], unique=False)
    op.create_index("ix_organization_memberships_analyst_id", "organization_memberships", ["analyst_id"], unique=False)

    op.add_column(
        "analysts",
        sa.Column("is_platform_admin", sa.Boolean(), nullable=False, server_default=sa.false()),
    )

    with op.batch_alter_table("conversations") as batch_op:
        batch_op.add_column(sa.Column("tenant_id", sa.String(length=64), nullable=True))
        batch_op.add_column(sa.Column("application_id", sa.String(length=64), nullable=True))
        batch_op.create_index("ix_conversations_tenant_id", ["tenant_id"], unique=False)
        batch_op.create_index("ix_conversations_application_id", ["application_id"], unique=False)
        batch_op.create_foreign_key(
            "fk_conversations_tenant_org",
            "organizations",
            ["tenant_id"],
            ["id"],
        )
        batch_op.create_foreign_key(
            "fk_conversations_tenant_app",
            "applications",
            ["tenant_id", "application_id"],
            ["tenant_id", "id"],
        )
        batch_op.create_unique_constraint("uq_conversations_tenant_conv", ["tenant_id", "conv_id"])

    with op.batch_alter_table("messages") as batch_op:
        batch_op.add_column(sa.Column("tenant_id", sa.String(length=64), nullable=True))
        batch_op.create_index("ix_messages_tenant_id", ["tenant_id"], unique=False)
        batch_op.create_foreign_key(
            "fk_messages_tenant_org",
            "organizations",
            ["tenant_id"],
            ["id"],
        )
        batch_op.create_foreign_key(
            "fk_messages_tenant_conv",
            "conversations",
            ["tenant_id", "conv_id"],
            ["tenant_id", "conv_id"],
        )

    with op.batch_alter_table("audit_log") as batch_op:
        batch_op.add_column(sa.Column("tenant_id", sa.String(length=64), nullable=True))
        batch_op.add_column(sa.Column("application_id", sa.String(length=64), nullable=True))
        batch_op.create_index("ix_audit_log_tenant_id", ["tenant_id"], unique=False)
        batch_op.create_index("ix_audit_log_application_id", ["application_id"], unique=False)
        batch_op.create_foreign_key(
            "fk_audit_log_tenant_org",
            "organizations",
            ["tenant_id"],
            ["id"],
        )
        batch_op.create_foreign_key(
            "fk_audit_log_tenant_app",
            "applications",
            ["tenant_id", "application_id"],
            ["tenant_id", "id"],
        )
        batch_op.create_unique_constraint("uq_audit_log_tenant_audit", ["tenant_id", "audit_id"])

    with op.batch_alter_table("analyst_actions") as batch_op:
        batch_op.add_column(sa.Column("tenant_id", sa.String(length=64), nullable=True))
        batch_op.create_index("ix_analyst_actions_tenant_id", ["tenant_id"], unique=False)
        batch_op.create_foreign_key(
            "fk_analyst_actions_tenant_org",
            "organizations",
            ["tenant_id"],
            ["id"],
        )

    with op.batch_alter_table("user_roles") as batch_op:
        batch_op.add_column(sa.Column("tenant_id", sa.String(length=64), nullable=True))
        batch_op.create_index("ix_user_roles_tenant_id", ["tenant_id"], unique=False)
        batch_op.create_foreign_key(
            "fk_user_roles_tenant_org",
            "organizations",
            ["tenant_id"],
            ["id"],
        )
        batch_op.create_foreign_key(
            "fk_user_roles_tenant_membership",
            "organization_memberships",
            ["tenant_id", "analyst_id"],
            ["tenant_id", "analyst_id"],
        )
        batch_op.create_unique_constraint(
            "uq_user_roles_tenant_analyst_role",
            ["tenant_id", "analyst_id", "role_name"],
        )

    with op.batch_alter_table("conversation_assignments") as batch_op:
        batch_op.add_column(sa.Column("tenant_id", sa.String(length=64), nullable=True))
        batch_op.create_index("ix_conversation_assignments_tenant_id", ["tenant_id"], unique=False)
        batch_op.create_foreign_key(
            "fk_conv_assignments_tenant_org",
            "organizations",
            ["tenant_id"],
            ["id"],
        )
        batch_op.create_foreign_key(
            "fk_conv_assignments_tenant_conv",
            "conversations",
            ["tenant_id", "conv_id"],
            ["tenant_id", "conv_id"],
        )

    with op.batch_alter_table("analyst_sessions") as batch_op:
        batch_op.add_column(sa.Column("tenant_id", sa.String(length=64), nullable=True))
        batch_op.create_index("ix_analyst_sessions_tenant_id", ["tenant_id"], unique=False)
        batch_op.create_foreign_key(
            "fk_analyst_sessions_tenant_org",
            "organizations",
            ["tenant_id"],
            ["id"],
        )

    with op.batch_alter_table("audit_events") as batch_op:
        batch_op.add_column(sa.Column("tenant_id", sa.String(length=64), nullable=True))
        batch_op.create_index("ix_audit_events_tenant_id", ["tenant_id"], unique=False)
        batch_op.create_foreign_key(
            "fk_audit_events_tenant_org",
            "organizations",
            ["tenant_id"],
            ["id"],
        )


def downgrade() -> None:
    with op.batch_alter_table("audit_events") as batch_op:
        batch_op.drop_constraint("fk_audit_events_tenant_org", type_="foreignkey")
        batch_op.drop_index("ix_audit_events_tenant_id")
        batch_op.drop_column("tenant_id")

    with op.batch_alter_table("analyst_sessions") as batch_op:
        batch_op.drop_constraint("fk_analyst_sessions_tenant_org", type_="foreignkey")
        batch_op.drop_index("ix_analyst_sessions_tenant_id")
        batch_op.drop_column("tenant_id")

    with op.batch_alter_table("conversation_assignments") as batch_op:
        batch_op.drop_constraint("fk_conv_assignments_tenant_conv", type_="foreignkey")
        batch_op.drop_constraint("fk_conv_assignments_tenant_org", type_="foreignkey")
        batch_op.drop_index("ix_conversation_assignments_tenant_id")
        batch_op.drop_column("tenant_id")

    with op.batch_alter_table("user_roles") as batch_op:
        batch_op.drop_constraint("uq_user_roles_tenant_analyst_role", type_="unique")
        batch_op.drop_constraint("fk_user_roles_tenant_membership", type_="foreignkey")
        batch_op.drop_constraint("fk_user_roles_tenant_org", type_="foreignkey")
        batch_op.drop_index("ix_user_roles_tenant_id")
        batch_op.drop_column("tenant_id")

    with op.batch_alter_table("analyst_actions") as batch_op:
        batch_op.drop_constraint("fk_analyst_actions_tenant_org", type_="foreignkey")
        batch_op.drop_index("ix_analyst_actions_tenant_id")
        batch_op.drop_column("tenant_id")

    with op.batch_alter_table("audit_log") as batch_op:
        batch_op.drop_constraint("uq_audit_log_tenant_audit", type_="unique")
        batch_op.drop_constraint("fk_audit_log_tenant_app", type_="foreignkey")
        batch_op.drop_constraint("fk_audit_log_tenant_org", type_="foreignkey")
        batch_op.drop_index("ix_audit_log_application_id")
        batch_op.drop_index("ix_audit_log_tenant_id")
        batch_op.drop_column("application_id")
        batch_op.drop_column("tenant_id")

    with op.batch_alter_table("messages") as batch_op:
        batch_op.drop_constraint("fk_messages_tenant_conv", type_="foreignkey")
        batch_op.drop_constraint("fk_messages_tenant_org", type_="foreignkey")
        batch_op.drop_index("ix_messages_tenant_id")
        batch_op.drop_column("tenant_id")

    with op.batch_alter_table("conversations") as batch_op:
        batch_op.drop_constraint("uq_conversations_tenant_conv", type_="unique")
        batch_op.drop_constraint("fk_conversations_tenant_app", type_="foreignkey")
        batch_op.drop_constraint("fk_conversations_tenant_org", type_="foreignkey")
        batch_op.drop_index("ix_conversations_application_id")
        batch_op.drop_index("ix_conversations_tenant_id")
        batch_op.drop_column("application_id")
        batch_op.drop_column("tenant_id")

    op.drop_column("analysts", "is_platform_admin")

    op.drop_index("ix_organization_memberships_analyst_id", table_name="organization_memberships")
    op.drop_index("ix_organization_memberships_tenant_id", table_name="organization_memberships")
    op.drop_table("organization_memberships")

    op.drop_index("ix_application_api_keys_key_hash", table_name="application_api_keys")
    op.drop_index("ix_application_api_keys_application_id", table_name="application_api_keys")
    op.drop_index("ix_application_api_keys_tenant_id", table_name="application_api_keys")
    op.drop_table("application_api_keys")

    op.drop_index("ix_applications_tenant_id", table_name="applications")
    op.drop_table("applications")

    op.drop_index("ix_organizations_slug", table_name="organizations")
    op.drop_table("organizations")
