"""Q2.1.3.6A: authoritative OpenBao binding provisioning evidence."""
from __future__ import annotations

from alembic import op
import sqlalchemy as sa


revision = "0016_q2_binding_provisioning"
down_revision = "0015_q2_binding_lock_helper"
branch_labels = None
depends_on = None


def upgrade() -> None:
    columns = (
        ("provisioning_state", sa.String(length=32), False, "unverified"),
        ("provisioning_operation_id", sa.String(length=64), True, None),
        ("provisioning_attempts", sa.Integer(), False, "0"),
        ("provisioning_last_error", sa.String(length=500), True, None),
        ("provisioning_config_digest", sa.String(length=64), True, None),
        ("remote_cluster_identity", sa.String(length=128), True, None),
        ("remote_entity_alias_id", sa.String(length=128), True, None),
        ("remote_key_fingerprint", sa.String(length=128), True, None),
        ("secret_id_accessor", sa.String(length=128), True, None),
        ("secret_id_expires_at", sa.DateTime(timezone=True), True, None),
        ("secret_id_num_uses", sa.Integer(), True, None),
    )
    with op.batch_alter_table("tenant_openbao_bindings") as batch:
        for name, typ, nullable, default in columns:
            kwargs = {"nullable": nullable}
            if default is not None:
                kwargs["server_default"] = default
            batch.add_column(sa.Column(name, typ, **kwargs))
        batch.create_index("ix_tenant_openbao_bindings_provisioning_operation_id", ["provisioning_operation_id"])
    op.execute(
        "UPDATE tenant_openbao_bindings "
        "SET provisioning_state = 'legacy_unverified' "
        "WHERE status = 'active' AND provisioning_state = 'unverified'"
    )


def downgrade() -> None:
    with op.batch_alter_table("tenant_openbao_bindings") as batch:
        batch.drop_index("ix_tenant_openbao_bindings_provisioning_operation_id")
        for name in (
            "secret_id_num_uses", "secret_id_expires_at", "secret_id_accessor",
            "remote_key_fingerprint", "remote_entity_alias_id", "remote_cluster_identity",
            "provisioning_config_digest", "provisioning_last_error", "provisioning_attempts",
            "provisioning_operation_id", "provisioning_state",
        ):
            batch.drop_column(name)
