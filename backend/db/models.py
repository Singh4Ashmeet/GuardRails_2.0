"""
GuardAxis ORM models for all database tables.
"""
import re
import uuid
from datetime import datetime, timezone
from sqlalchemy import (
    BigInteger,
    Boolean,
    CheckConstraint,
    Column,
    DateTime,
    Float,
    ForeignKey,
    ForeignKeyConstraint,
    Index,
    Integer,
    JSON,
    LargeBinary,
    String,
    Text,
    UniqueConstraint,
    Uuid,
    text,
)
from sqlalchemy.orm import relationship, validates
from backend.db.database import Base


def utcnow():
    """Return current UTC datetime."""
    return datetime.now(timezone.utc)


def uuid_str() -> str:
    """Return a compact UUID string for string-keyed tables."""
    return uuid.uuid4().hex


class Organization(Base):
    __tablename__ = "organizations"

    id = Column(String(64), primary_key=True, default=uuid_str)
    slug = Column(String(64), unique=True, index=True, nullable=False)
    name = Column(String(255), nullable=False)
    status = Column(String(32), nullable=False, default="active")
    created_at = Column(DateTime(timezone=True), default=utcnow)
    updated_at = Column(DateTime(timezone=True), default=utcnow, onupdate=utcnow)

    applications = relationship("Application", back_populates="organization", cascade="all, delete-orphan")
    memberships = relationship("OrganizationMembership", back_populates="organization", cascade="all, delete-orphan")


class Application(Base):
    __tablename__ = "applications"
    __table_args__ = (
        UniqueConstraint("tenant_id", "id", name="uq_applications_tenant_id"),
        UniqueConstraint("tenant_id", "slug", name="uq_applications_tenant_slug"),
    )

    id = Column(String(64), primary_key=True, default=uuid_str)
    tenant_id = Column(String(64), ForeignKey("organizations.id"), nullable=False, index=True)
    name = Column(String(255), nullable=False)
    slug = Column(String(64), nullable=False)
    status = Column(String(32), nullable=False, default="active")
    created_at = Column(DateTime(timezone=True), default=utcnow)
    updated_at = Column(DateTime(timezone=True), default=utcnow, onupdate=utcnow)

    organization = relationship("Organization", back_populates="applications")
    api_keys = relationship("ApplicationApiKey", back_populates="application", cascade="all, delete-orphan")


class ApplicationApiKey(Base):
    __tablename__ = "application_api_keys"
    __table_args__ = (
        ForeignKeyConstraint(
            ["tenant_id", "application_id"],
            ["applications.tenant_id", "applications.id"],
            name="fk_app_api_keys_tenant_app",
        ),
        UniqueConstraint(
            "tenant_id",
            "application_id",
            "name",
            name="uq_app_api_keys_tenant_app_name",
        ),
    )

    id = Column(String(64), primary_key=True, default=uuid_str)
    tenant_id = Column(String(64), ForeignKey("organizations.id"), nullable=False, index=True)
    application_id = Column(String(64), nullable=False, index=True)
    name = Column(String(128), nullable=False)
    key_prefix = Column(String(16), nullable=False)
    key_hash = Column(String(64), unique=True, nullable=False, index=True)
    is_active = Column(Boolean, nullable=False, default=True)
    expires_at = Column(DateTime(timezone=True), nullable=True)
    last_used_at = Column(DateTime(timezone=True), nullable=True)
    created_at = Column(DateTime(timezone=True), default=utcnow)

    application = relationship(
        "Application",
        back_populates="api_keys",
        foreign_keys=[tenant_id, application_id],
    )


class OrganizationMembership(Base):
    __tablename__ = "organization_memberships"
    __table_args__ = (
        UniqueConstraint(
            "tenant_id",
            "analyst_id",
            name="uq_org_memberships_tenant_analyst",
        ),
    )

    id = Column(String(64), primary_key=True, default=uuid_str)
    tenant_id = Column(String(64), ForeignKey("organizations.id"), nullable=False, index=True)
    analyst_id = Column(String(64), ForeignKey("analysts.id"), nullable=False, index=True)
    status = Column(String(32), nullable=False, default="active")
    is_active = Column(Boolean, nullable=False, default=True)
    created_at = Column(DateTime(timezone=True), default=utcnow)
    updated_at = Column(DateTime(timezone=True), default=utcnow, onupdate=utcnow)

    organization = relationship("Organization", back_populates="memberships")
    analyst = relationship("AnalystUser", back_populates="memberships")


class Conversation(Base):
    __tablename__ = "conversations"
    __table_args__ = (
        UniqueConstraint("tenant_id", "conv_id", name="uq_conversations_tenant_conv"),
        ForeignKeyConstraint(
            ["tenant_id", "application_id"],
            ["applications.tenant_id", "applications.id"],
            name="fk_conversations_tenant_app",
        ),
    )

    id = Column(Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4)
    tenant_id = Column(String(64), ForeignKey("organizations.id"), nullable=False, index=True)
    application_id = Column(String(64), nullable=False, index=True)
    conv_id = Column(String(64), index=True, nullable=False)
    user_id = Column(String(64), nullable=False)
    platform = Column(String(32), nullable=False, default="generic")
    created_at = Column(DateTime(timezone=True), default=utcnow)
    updated_at = Column(DateTime(timezone=True), default=utcnow, onupdate=utcnow)


class Message(Base):
    __tablename__ = "messages"
    __table_args__ = (
        ForeignKeyConstraint(
            ["tenant_id", "conv_id"],
            ["conversations.tenant_id", "conversations.conv_id"],
            name="fk_messages_tenant_conv",
        ),
    )

    id = Column(Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4)
    tenant_id = Column(String(64), ForeignKey("organizations.id"), nullable=False, index=True)
    conv_id = Column(String(64), index=True, nullable=False)
    turn = Column(Integer, nullable=False)
    role = Column(String(16), nullable=False)  # "user" or "bot"
    content = Column(Text, nullable=False)
    created_at = Column(DateTime(timezone=True), default=utcnow)


class AuditLog(Base):
    __tablename__ = "audit_log"
    __table_args__ = (
        UniqueConstraint("tenant_id", "audit_id", name="uq_audit_log_tenant_audit"),
        ForeignKeyConstraint(
            ["tenant_id", "application_id"],
            ["applications.tenant_id", "applications.id"],
            name="fk_audit_log_tenant_app",
        ),
    )

    id = Column(Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4)
    tenant_id = Column(String(64), ForeignKey("organizations.id"), nullable=False, index=True)
    application_id = Column(String(64), nullable=False, index=True)
    audit_id = Column(String(64), index=True, nullable=False)
    conv_id = Column(String(64), index=True, nullable=False)
    turn = Column(Integer, nullable=False, default=0)
    verdict = Column(String(16), nullable=False)
    score = Column(Float, nullable=False)
    confidence = Column(Float, nullable=False, default=0.0)
    signals_triggered = Column(JSON, default=list)
    rules_fired = Column(JSON, default=list)
    rationale = Column(Text, nullable=True)
    tier_used = Column(Integer, nullable=False, default=1)
    latency_ms = Column(Integer, nullable=False, default=0)
    prev_hash = Column(String(64), nullable=False)
    content_hash = Column(String(64), nullable=False)
    analysis_context = Column(JSON, default=dict)
    analyst_id = Column(String(64), nullable=True)
    override_reason = Column(Text, nullable=True)
    created_at = Column(DateTime(timezone=True), default=utcnow)


class AnalystAction(Base):
    __tablename__ = "analyst_actions"

    id = Column(Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4)
    tenant_id = Column(String(64), ForeignKey("organizations.id"), nullable=False, index=True)
    audit_id = Column(String(64), index=True, nullable=False)
    analyst_id = Column(String(64), nullable=False)
    action = Column(String(32), nullable=False)  # CONFIRM_BLOCK, OVERRIDE_ALLOW, MONITOR
    comment = Column(Text, nullable=True)
    assignment_id = Column(String(64), nullable=True)
    is_false_positive = Column(Boolean, nullable=False, default=False)
    resolution_ms = Column(Integer, nullable=False, default=0)
    created_at = Column(DateTime(timezone=True), default=utcnow)


class AnalystUser(Base):
    __tablename__ = "analysts"

    id = Column(String(64), primary_key=True, default=uuid_str)
    email = Column(String(255), unique=True, index=True, nullable=False)
    display_name = Column(String(128), nullable=False)
    password_hash = Column(String(255), nullable=True)
    password_updated_at = Column(DateTime(timezone=True), nullable=True)
    team = Column(String(64), nullable=False, default="guardaxis")
    status = Column(String(32), nullable=False, default="active")
    is_active = Column(Boolean, nullable=False, default=True)
    is_platform_admin = Column(Boolean, nullable=False, default=False)
    created_at = Column(DateTime(timezone=True), default=utcnow)
    last_login_at = Column(DateTime(timezone=True), nullable=True)

    memberships = relationship("OrganizationMembership", back_populates="analyst", cascade="all, delete-orphan")


class UserRole(Base):
    __tablename__ = "user_roles"
    __table_args__ = (
        UniqueConstraint(
            "tenant_id",
            "analyst_id",
            "role_name",
            name="uq_user_roles_tenant_analyst_role",
        ),
        ForeignKeyConstraint(
            ["tenant_id", "analyst_id"],
            ["organization_memberships.tenant_id", "organization_memberships.analyst_id"],
            name="fk_user_roles_tenant_membership",
        ),
    )

    id = Column(String(64), primary_key=True, default=uuid_str)
    tenant_id = Column(String(64), ForeignKey("organizations.id"), nullable=False, index=True)
    analyst_id = Column(String(64), ForeignKey("analysts.id"), nullable=False, index=True)
    role_name = Column(String(50), nullable=False)
    created_at = Column(DateTime(timezone=True), default=utcnow)


class ConversationAssignment(Base):
    __tablename__ = "conversation_assignments"
    __table_args__ = (
        ForeignKeyConstraint(
            ["tenant_id", "conv_id"],
            ["conversations.tenant_id", "conversations.conv_id"],
            name="fk_assignments_tenant_conv",
        ),
    )

    id = Column(String(64), primary_key=True, default=uuid_str)
    tenant_id = Column(String(64), ForeignKey("organizations.id"), nullable=False, index=True)
    conv_id = Column(String(64), nullable=False, index=True)
    audit_id = Column(String(64), nullable=False, index=True)
    assigned_to = Column(String(64), ForeignKey("analysts.id"), nullable=True, index=True)
    assigned_at = Column(DateTime(timezone=True), default=utcnow)
    status = Column(String(20), nullable=False, default="pending")
    priority = Column(Integer, nullable=False, default=0)
    decision = Column(String(20), nullable=True)
    decision_at = Column(DateTime(timezone=True), nullable=True)
    analyst_comment = Column(Text, nullable=True)
    is_false_positive = Column(Boolean, nullable=False, default=False)
    reasoning_summary = Column(Text, nullable=True)
    closed_at = Column(DateTime(timezone=True), nullable=True)
    last_updated_at = Column(DateTime(timezone=True), default=utcnow, onupdate=utcnow)


class AnalystSession(Base):
    __tablename__ = "analyst_sessions"

    id = Column(String(64), primary_key=True, default=uuid_str)
    tenant_id = Column(String(64), ForeignKey("organizations.id"), nullable=False, index=True)
    analyst_id = Column(String(64), ForeignKey("analysts.id"), nullable=False, index=True)
    session_token = Column(String(255), unique=True, index=True, nullable=False)
    ip_address = Column(String(64), nullable=True)
    user_agent = Column(Text, nullable=True)
    created_at = Column(DateTime(timezone=True), default=utcnow)
    last_activity_at = Column(DateTime(timezone=True), default=utcnow)
    expires_at = Column(DateTime(timezone=True), nullable=True)
    is_active = Column(Boolean, nullable=False, default=True)


class AuditEvent(Base):
    __tablename__ = "audit_events"
    __table_args__ = (
        CheckConstraint(
            "audit_scope IN ('tenant', 'platform')",
            name="ck_audit_events_scope",
        ),
        CheckConstraint(
            "(audit_scope = 'tenant' AND tenant_id IS NOT NULL) OR "
            "(audit_scope = 'platform' AND tenant_id IS NULL)",
            name="ck_audit_events_scope_tenant",
        ),
        CheckConstraint(
            "chain_version >= 1",
            name="ck_audit_events_chain_version",
        ),
        Index(
            "uq_audit_events_tenant_chain_seq",
            "tenant_id",
            "chain_seq",
            unique=True,
            postgresql_where=text("audit_scope = 'tenant' AND chain_seq IS NOT NULL"),
            sqlite_where=text("audit_scope = 'tenant' AND chain_seq IS NOT NULL"),
        ),
        Index(
            "uq_audit_events_platform_chain_seq",
            "chain_seq",
            unique=True,
            postgresql_where=text("audit_scope = 'platform' AND chain_seq IS NOT NULL"),
            sqlite_where=text("audit_scope = 'platform' AND chain_seq IS NOT NULL"),
        ),
    )

    id = Column(String(64), primary_key=True, default=uuid_str)
    audit_scope = Column(String(16), nullable=False, default="tenant", index=True)
    chain_version = Column(Integer, nullable=False, default=1)
    chain_seq = Column(BigInteger, nullable=True)
    tenant_id = Column(String(64), ForeignKey("organizations.id"), nullable=True, index=True)
    event_type = Column(String(100), nullable=False, index=True)
    analyst_id = Column(String(64), ForeignKey("analysts.id"), nullable=True, index=True)
    conversation_id = Column(String(64), nullable=True, index=True)
    details = Column(JSON, default=dict)
    prev_hash = Column(String(64), nullable=False, default=lambda: "0" * 64)
    content_hash = Column(String(64), nullable=False, default=lambda: "0" * 64)
    created_at = Column(DateTime(timezone=True), default=utcnow)


class FailurePolicyBundle(Base):
    """Durable signed Failure Policy artifacts and verification metadata."""

    __tablename__ = "failure_policy_bundles"
    __table_args__ = (
        CheckConstraint(
            "verification_status IN ('verified', 'activated', 'superseded', 'rejected')",
            name="ck_failure_policy_bundles_status",
        ),
        CheckConstraint(
            "failure_policy_version IS NULL OR failure_policy_version >= 1",
            name="ck_failure_policy_bundles_version",
        ),
        CheckConstraint(
            "length(bundle_digest) = 64",
            name="ck_failure_policy_bundles_digest",
        ),
        Index("ix_failure_policy_bundles_version", "failure_policy_version"),
        Index("ix_failure_policy_bundles_status", "verification_status"),
    )

    bundle_id = Column(String(128), primary_key=True)
    bundle_bytes = Column(LargeBinary, nullable=False)
    bundle_digest = Column(String(64), nullable=False)
    failure_policy_version = Column(Integer, nullable=True)
    key_id = Column(String(128), nullable=True)
    expires_at = Column(String(64), nullable=True)
    verification_status = Column(String(16), nullable=False, default="rejected")
    verification_reason = Column(String(128), nullable=True)
    received_at = Column(DateTime(timezone=True), nullable=False, default=utcnow)
    verified_at = Column(DateTime(timezone=True), nullable=True)
    activated_at = Column(DateTime(timezone=True), nullable=True)


class FailurePolicyState(Base):
    """Singleton durable active/LKG pointers serialized with row locking."""

    __tablename__ = "failure_policy_state"
    __table_args__ = (
        CheckConstraint("active_version >= 0", name="ck_failure_policy_state_active_version"),
        CheckConstraint("lkg_version >= 0", name="ck_failure_policy_state_lkg_version"),
        CheckConstraint(
            "highest_accepted_version >= active_version",
            name="ck_failure_policy_state_highest_version",
        ),
        ForeignKeyConstraint(
            ["active_bundle_id"],
            ["failure_policy_bundles.bundle_id"],
            name="fk_failure_policy_state_active",
        ),
        ForeignKeyConstraint(
            ["lkg_bundle_id"],
            ["failure_policy_bundles.bundle_id"],
            name="fk_failure_policy_state_lkg",
        ),
    )

    state_key = Column(String(32), primary_key=True)
    active_bundle_id = Column(String(128), nullable=True)
    lkg_bundle_id = Column(String(128), nullable=True)
    active_version = Column(Integer, nullable=False, default=0)
    lkg_version = Column(Integer, nullable=False, default=0)
    highest_accepted_version = Column(Integer, nullable=False, default=0)
    updated_at = Column(DateTime(timezone=True), nullable=False, default=utcnow, onupdate=utcnow)


class SIEMOutbox(Base):
    __tablename__ = "siem_outbox"
    __table_args__ = (
        ForeignKeyConstraint(
            ["tenant_id", "application_id"],
            ["applications.tenant_id", "applications.id"],
            name="fk_siem_outbox_tenant_app",
        ),
        Index(
            "ix_siem_outbox_tenant_status_next",
            "tenant_id",
            "status",
            "next_attempt_at",
            "created_at",
        ),
        Index(
            "ix_siem_outbox_lease",
            "tenant_id",
            "status",
            "lease_expires_at",
        ),
    )

    id = Column(String(64), primary_key=True, default=uuid_str)
    event_id = Column(String(64), unique=True, nullable=False, index=True, default=uuid_str)
    tenant_id = Column(String(64), ForeignKey("organizations.id"), nullable=False, index=True)
    application_id = Column(String(64), nullable=True, index=True)
    event_type = Column(String(64), nullable=False, index=True)
    conversation_id = Column(String(64), nullable=True, index=True)
    # Versioned AES-256-GCM envelope.  The JSON type preserves the envelope
    # metadata while keeping the event body out of plaintext PostgreSQL rows.
    payload = Column(JSON, nullable=False)
    status = Column(String(32), nullable=False, default="pending", index=True)
    attempt_count = Column(Integer, nullable=False, default=0)
    max_attempts = Column(Integer, nullable=False, default=5)
    next_attempt_at = Column(DateTime(timezone=True), nullable=False, default=utcnow, index=True)
    lease_owner = Column(String(128), nullable=True)
    lease_expires_at = Column(DateTime(timezone=True), nullable=True, index=True)
    delivered_at = Column(DateTime(timezone=True), nullable=True)
    last_error = Column(String(500), nullable=True)
    delivery_metadata = Column(JSON, nullable=False, default=dict)
    created_at = Column(DateTime(timezone=True), nullable=False, default=utcnow, index=True)
    updated_at = Column(DateTime(timezone=True), nullable=False, default=utcnow, onupdate=utcnow)


class OpenBaoCluster(Base):
    __tablename__ = "openbao_clusters"
    __table_args__ = (
        CheckConstraint(
            "status IN ('active', 'draining', 'retired')",
            name="ck_openbao_clusters_status",
        ),
    )

    id = Column(String(64), primary_key=True, default=uuid_str)
    cluster_key = Column(String(64), unique=True, nullable=False, index=True)
    environment = Column(String(64), nullable=False, index=True)
    openbao_cluster_id = Column(String(64), unique=True, nullable=False)
    approle_mount_accessor = Column(String(64), nullable=False)
    transit_mount = Column(String(64), nullable=False, default="transit")
    status = Column(String(32), nullable=False, default="active")
    created_at = Column(DateTime(timezone=True), nullable=False, default=utcnow)
    updated_at = Column(DateTime(timezone=True), nullable=False, default=utcnow, onupdate=utcnow)

    bindings = relationship("TenantOpenBaoBinding", back_populates="cluster")


class TenantOpenBaoBinding(Base):
    __tablename__ = "tenant_openbao_bindings"
    __table_args__ = (
        CheckConstraint(
            "status IN ('pending', 'active', 'suspended', 'rotating', 'cleanup_pending', 'cleanup_verified', 'deprovisioned')",
            name="ck_tenant_openbao_bindings_status",
        ),
        Index(
            "uq_tenant_openbao_binding_live",
            "tenant_id",
            "cluster_id",
            unique=True,
            postgresql_where=text("status IN ('pending', 'active', 'suspended')"),
            sqlite_where=text("status IN ('pending', 'active', 'suspended')"),
        ),
        Index(
            "uq_tenant_openbao_binding_rotating",
            "tenant_id",
            "cluster_id",
            unique=True,
            postgresql_where=text("status = 'rotating'"),
            sqlite_where=text("status = 'rotating'"),
        ),
        Index(
            "uq_openbao_binding_entity",
            "cluster_id",
            "openbao_entity_id",
            unique=True,
            postgresql_where=text("status <> 'deprovisioned'"),
            sqlite_where=text("status <> 'deprovisioned'"),
        ),
        Index(
            "uq_openbao_binding_approle_role_id",
            "cluster_id",
            "approle_role_id",
            unique=True,
            postgresql_where=text("status <> 'deprovisioned'"),
            sqlite_where=text("status <> 'deprovisioned'"),
        ),
        Index(
            "uq_openbao_binding_approle_name",
            "cluster_id",
            "approle_name",
            unique=True,
            postgresql_where=text("status <> 'deprovisioned'"),
            sqlite_where=text("status <> 'deprovisioned'"),
        ),
        UniqueConstraint("id", "tenant_id", name="uq_tenant_openbao_bindings_id_tenant"),
        UniqueConstraint("id", "tenant_id", "cluster_id", name="uq_tenant_openbao_bindings_id_tenant_cluster"),
    )

    id = Column(String(64), primary_key=True, default=uuid_str)
    tenant_id = Column(
        String(64),
        ForeignKey("organizations.id", ondelete="RESTRICT"),
        nullable=False,
        index=True,
    )
    cluster_id = Column(
        String(64),
        ForeignKey("openbao_clusters.id", ondelete="RESTRICT"),
        nullable=False,
        index=True,
    )
    openbao_entity_id = Column(String(64), nullable=False)
    approle_name = Column(String(128), nullable=False)
    approle_role_id = Column(String(64), nullable=False)
    transit_key_name = Column(String(192), nullable=False)
    status = Column(String(32), nullable=False, default="pending", index=True)
    migrated_from_binding_id = Column(
        String(64),
        ForeignKey("tenant_openbao_bindings.id", ondelete="RESTRICT"),
        nullable=True,
    )
    cleanup_error = Column(String(500), nullable=True)
    legacy_untracked_hold = Column(Boolean, nullable=False, default=False, server_default=text("false"))
    legacy_hold_released_at = Column(DateTime(timezone=True), nullable=True)
    provisioned_by_analyst_id = Column(
        String(64),
        ForeignKey("analysts.id", ondelete="RESTRICT"),
        nullable=True,
    )
    verified_at = Column(DateTime(timezone=True), nullable=True)
    provisioning_state = Column(String(32), nullable=False, default="unverified", server_default="unverified")
    provisioning_operation_id = Column(String(64), nullable=True, index=True)
    provisioning_attempts = Column(Integer, nullable=False, default=0, server_default="0")
    provisioning_last_error = Column(String(500), nullable=True)
    provisioning_config_digest = Column(String(64), nullable=True)
    remote_cluster_identity = Column(String(128), nullable=True)
    remote_entity_alias_id = Column(String(128), nullable=True)
    remote_key_fingerprint = Column(String(128), nullable=True)
    secret_id_accessor = Column(String(128), nullable=True)
    secret_id_expires_at = Column(DateTime(timezone=True), nullable=True)
    secret_id_num_uses = Column(Integer, nullable=True)
    cleanup_verified_at = Column(DateTime(timezone=True), nullable=True)
    deprovisioned_at = Column(DateTime(timezone=True), nullable=True)
    created_at = Column(DateTime(timezone=True), nullable=False, default=utcnow)
    updated_at = Column(DateTime(timezone=True), nullable=False, default=utcnow, onupdate=utcnow)

    cluster = relationship("OpenBaoCluster", back_populates="bindings")


class ControlPlaneAuthorization(Base):
    __tablename__ = "control_plane_authorizations"

    id = Column(String(64), primary_key=True, default=uuid_str)
    analyst_id = Column(
        String(64),
        ForeignKey("analysts.id", ondelete="RESTRICT"),
        nullable=False,
        index=True,
    )
    operation_type = Column(String(100), nullable=False)
    tenant_id = Column(
        String(64),
        ForeignKey("organizations.id", ondelete="RESTRICT"),
        nullable=True,
        index=True,
    )
    nonce_hash = Column(String(64), unique=True, nullable=False, index=True)
    expires_at = Column(DateTime(timezone=True), nullable=False, index=True)
    used_at = Column(DateTime(timezone=True), nullable=True)
    created_at = Column(DateTime(timezone=True), nullable=False, default=utcnow)


_SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")


class ComplianceExport(Base):
    """Authoritative manifest for v3 tenant-encrypted compliance evidence exports."""

    __tablename__ = "compliance_exports"
    __table_args__ = (
        CheckConstraint("envelope_version = 3", name="ck_compliance_exports_envelope_version"),
        CheckConstraint("transit_key_version >= 1", name="ck_compliance_exports_key_version"),
        CheckConstraint(
            "delivery_mode IN ('streamed', 'server_retained')",
            name="ck_compliance_exports_delivery_mode",
        ),
        CheckConstraint(
            "delivery_mode = 'streamed' AND artifact_storage_reference IS NULL",
            name="ck_compliance_exports_streamed_only_v27",
        ),
        CheckConstraint(
            "retention_state IN ('active', 'retention_hold', 'expired', 'rewrapped', 'revoked')",
            name="ck_compliance_exports_retention_state",
        ),
        CheckConstraint(
            "rewrap_state IN ('none', 'pending', 'completed', 'failed')",
            name="ck_compliance_exports_rewrap_state",
        ),
        CheckConstraint(
            "(rewrap_state = 'completed' AND rewrapped_at IS NOT NULL) "
            "OR (rewrap_state IN ('none', 'pending', 'failed') AND rewrapped_at IS NULL)",
            name="ck_compliance_exports_rewrap_consistency",
        ),
        CheckConstraint(
            "length(content_digest) = 64",
            name="ck_compliance_exports_digest_len",
        ),
        CheckConstraint(
            "supersedes_export_id IS NULL OR supersedes_export_id <> id",
            name="ck_compliance_exports_no_self_supersede",
        ),
        UniqueConstraint("id", "tenant_id", name="uq_compliance_exports_id_tenant"),
        ForeignKeyConstraint(
            ["binding_id", "tenant_id", "cluster_id"],
            [
                "tenant_openbao_bindings.id",
                "tenant_openbao_bindings.tenant_id",
                "tenant_openbao_bindings.cluster_id",
            ],
            ondelete="RESTRICT",
            name="fk_compliance_exports_binding_tenant_cluster",
        ),
        Index(
            "ix_compliance_exports_tenant_binding_retention",
            "tenant_id",
            "binding_id",
            "retention_state",
            "retention_until",
        ),
        Index(
            "ix_compliance_exports_tenant_conversation",
            "tenant_id",
            "conversation_id",
        ),
    )

    id = Column(String(64), primary_key=True, default=uuid_str)
    tenant_id = Column(
        String(64),
        ForeignKey("organizations.id", ondelete="RESTRICT"),
        nullable=False,
        index=True,
    )
    conversation_id = Column(String(64), nullable=False, index=True)
    envelope_version = Column(Integer, nullable=False, default=3)
    binding_id = Column(
        String(64),
        ForeignKey("tenant_openbao_bindings.id", ondelete="RESTRICT"),
        nullable=False,
        index=True,
    )
    cluster_id = Column(
        String(64),
        ForeignKey("openbao_clusters.id", ondelete="RESTRICT"),
        nullable=False,
        index=True,
    )
    transit_key_name = Column(String(192), nullable=False)
    transit_key_version = Column(Integer, nullable=False)
    purpose = Column(String(64), nullable=False, default="compliance-export")
    content_digest = Column(String(64), nullable=False)
    delivery_mode = Column(String(32), nullable=False, default="streamed")
    artifact_storage_reference = Column(String(512), nullable=True)
    retention_state = Column(String(32), nullable=False, default="active")
    retention_until = Column(DateTime(timezone=True), nullable=False)
    rewrap_state = Column(String(32), nullable=False, default="none")
    rewrapped_at = Column(DateTime(timezone=True), nullable=True)
    supersedes_export_id = Column(
        String(64),
        ForeignKey("compliance_exports.id", ondelete="RESTRICT"),
        nullable=True,
    )
    created_by_analyst_id = Column(
        String(64),
        ForeignKey("analysts.id", ondelete="RESTRICT"),
        nullable=False,
    )
    created_at = Column(DateTime(timezone=True), nullable=False, default=utcnow)

    @validates("content_digest")
    def _validate_content_digest(self, _key: str, value: str) -> str:
        if not isinstance(value, str) or not _SHA256_HEX_RE.match(value):
            raise ValueError("content_digest must be a 64-character lowercase SHA-256 hex string.")
        return value


class HistoricalKeyReference(Base):
    """Per-binding retention aggregate for efficient locking and reconciliation."""

    __tablename__ = "historical_key_references"
    __table_args__ = (
        CheckConstraint("transit_key_version >= 1", name="ck_hist_key_refs_key_version"),
        CheckConstraint("active_export_count >= 0", name="ck_hist_key_refs_active_count"),
        CheckConstraint(
            "custody_state IN ('active_custody', 'retention_hold', 'rewrap_pending', 'eligible_for_cleanup', 'key_destroyed')",
            name="ck_hist_key_refs_custody_state",
        ),
        CheckConstraint(
            "(custody_state NOT IN ('eligible_for_cleanup', 'key_destroyed')) "
            "OR (active_export_count = 0 AND legacy_untracked_hold = false)",
            name="ck_hist_key_refs_cleanup_safety",
        ),
        UniqueConstraint(
            "tenant_id",
            "binding_id",
            "transit_key_version",
            name="uq_hist_key_refs_tenant_binding_ver",
        ),
        ForeignKeyConstraint(
            ["binding_id", "tenant_id", "cluster_id"],
            [
                "tenant_openbao_bindings.id",
                "tenant_openbao_bindings.tenant_id",
                "tenant_openbao_bindings.cluster_id",
            ],
            ondelete="RESTRICT",
            name="fk_hist_key_refs_binding_tenant_cluster",
        ),
        Index("ix_hist_key_refs_tenant_binding", "tenant_id", "binding_id"),
        Index("ix_hist_key_refs_custody_state", "custody_state", "last_reconciled_at"),
    )

    id = Column(String(64), primary_key=True, default=uuid_str)
    tenant_id = Column(
        String(64),
        ForeignKey("organizations.id", ondelete="RESTRICT"),
        nullable=False,
        index=True,
    )
    binding_id = Column(
        String(64),
        ForeignKey("tenant_openbao_bindings.id", ondelete="RESTRICT"),
        nullable=False,
        index=True,
    )
    cluster_id = Column(
        String(64),
        ForeignKey("openbao_clusters.id", ondelete="RESTRICT"),
        nullable=False,
        index=True,
    )
    transit_key_name = Column(String(192), nullable=False)
    transit_key_version = Column(Integer, nullable=False)
    active_export_count = Column(Integer, nullable=False, default=0)
    max_retention_until = Column(DateTime(timezone=True), nullable=True)
    custody_state = Column(String(32), nullable=False, default="active_custody")
    legacy_untracked_hold = Column(Boolean, nullable=False)
    last_reconciled_at = Column(DateTime(timezone=True), nullable=True)
    created_at = Column(DateTime(timezone=True), nullable=False, default=utcnow)
    updated_at = Column(DateTime(timezone=True), nullable=False, default=utcnow, onupdate=utcnow)


class RewrapOperation(Base):
    """Future-compatible durable ledger for DEK rewrap operations (no worker in Loop 2.7)."""

    __tablename__ = "rewrap_operations"
    __table_args__ = (
        CheckConstraint(
            "status IN ('pending', 'in_progress', 'verified', 'failed')",
            name="ck_rewrap_ops_status",
        ),
        CheckConstraint("attempt_count >= 0", name="ck_rewrap_ops_attempt_count"),
        CheckConstraint("source_binding_id <> target_binding_id", name="ck_rewrap_ops_distinct_bindings"),
        CheckConstraint(
            "(status <> 'verified') OR (verification_digest IS NOT NULL AND completed_at IS NOT NULL)",
            name="ck_rewrap_ops_verified_fields",
        ),
        CheckConstraint(
            "(status <> 'failed') OR (failure_reason_code IS NOT NULL AND length(trim(failure_reason_code)) > 0)",
            name="ck_rewrap_ops_failed_reason",
        ),
        ForeignKeyConstraint(
            ["export_id", "tenant_id"],
            ["compliance_exports.id", "compliance_exports.tenant_id"],
            ondelete="RESTRICT",
            name="fk_rewrap_ops_export_tenant",
        ),
        ForeignKeyConstraint(
            ["source_binding_id", "tenant_id"],
            ["tenant_openbao_bindings.id", "tenant_openbao_bindings.tenant_id"],
            ondelete="RESTRICT",
            name="fk_rewrap_ops_source_binding_tenant",
        ),
        ForeignKeyConstraint(
            ["target_binding_id", "tenant_id"],
            ["tenant_openbao_bindings.id", "tenant_openbao_bindings.tenant_id"],
            ondelete="RESTRICT",
            name="fk_rewrap_ops_target_binding_tenant",
        ),
        Index(
            "uq_rewrap_ops_active_export",
            "export_id",
            unique=True,
            postgresql_where=text("status IN ('pending', 'in_progress')"),
            sqlite_where=text("status IN ('pending', 'in_progress')"),
        ),
        Index("ix_rewrap_ops_tenant_status", "tenant_id", "status"),
    )

    id = Column(String(64), primary_key=True, default=uuid_str)
    tenant_id = Column(
        String(64),
        ForeignKey("organizations.id", ondelete="RESTRICT"),
        nullable=False,
        index=True,
    )
    export_id = Column(
        String(64),
        ForeignKey("compliance_exports.id", ondelete="RESTRICT"),
        nullable=False,
        index=True,
    )
    source_binding_id = Column(
        String(64),
        ForeignKey("tenant_openbao_bindings.id", ondelete="RESTRICT"),
        nullable=False,
    )
    target_binding_id = Column(
        String(64),
        ForeignKey("tenant_openbao_bindings.id", ondelete="RESTRICT"),
        nullable=False,
    )
    status = Column(String(32), nullable=False, default="pending")
    attempt_count = Column(Integer, nullable=False, default=0)
    verification_digest = Column(String(64), nullable=True)
    failure_reason_code = Column(String(64), nullable=True)
    started_at = Column(DateTime(timezone=True), nullable=True)
    completed_at = Column(DateTime(timezone=True), nullable=True)
    created_at = Column(DateTime(timezone=True), nullable=False, default=utcnow)
    updated_at = Column(DateTime(timezone=True), nullable=False, default=utcnow, onupdate=utcnow)

    @validates("verification_digest")
    def _validate_verification_digest(self, _key: str, value: str | None) -> str | None:
        if value is not None and (not isinstance(value, str) or not _SHA256_HEX_RE.match(value)):
            raise ValueError("verification_digest must be a 64-character lowercase SHA-256 hex string.")
        return value
