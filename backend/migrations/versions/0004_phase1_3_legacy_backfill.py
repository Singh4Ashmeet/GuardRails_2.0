"""Phase 1.3.2: Explicit, auditable legacy data backfill to organization and application.

Revision ID: 0004_phase1_3_legacy_backfill
Revises: 0003_phase1_3_tenant_schema
Create Date: 2026-12-04
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import uuid
from datetime import datetime, timezone

from alembic import op
import sqlalchemy as sa
from sqlalchemy import text


revision = "0004_phase1_3_legacy_backfill"
down_revision = "0003_phase1_3_tenant_schema"
branch_labels = None
depends_on = None

_IDENTIFIER_RE = re.compile(r"^[A-Za-z0-9_-]{1,64}$")
_ORG_SLUG_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,62}[a-z0-9]$|^[a-z0-9]$")
_VALID_ROLES = frozenset({"ADMIN", "ANALYST", "AUDITOR"})

_TENANT_TABLES = (
    "conversations",
    "messages",
    "audit_log",
    "analyst_actions",
    "user_roles",
    "conversation_assignments",
    "analyst_sessions",
    "audit_events",
)


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


def _validate_bootstrap_config() -> tuple[str, str]:
    org_slug = os.environ.get("GUARDAXIS_BOOTSTRAP_ORG_SLUG", "").strip().lower()
    app_id = os.environ.get("GUARDAXIS_BOOTSTRAP_APP_ID", "").strip()
    if not org_slug or not app_id:
        raise RuntimeError(
            "Non-empty legacy database requires explicit GUARDAXIS_BOOTSTRAP_ORG_SLUG "
            "and GUARDAXIS_BOOTSTRAP_APP_ID; aborting without modifying records."
        )
    if not _ORG_SLUG_RE.match(org_slug):
        raise RuntimeError(
            f"Malformed GUARDAXIS_BOOTSTRAP_ORG_SLUG: {org_slug!r}. "
            "Must be 1-64 lowercase alphanumeric, '-' or '_' characters."
        )
    if not _IDENTIFIER_RE.match(app_id):
        raise RuntimeError(
            f"Malformed GUARDAXIS_BOOTSTRAP_APP_ID: {app_id!r}. "
            "Must be 1-64 alphanumeric, '-' or '_' characters."
        )
    return org_slug, app_id


def _audit_unattributed_data(conn) -> dict[str, int]:
    unattributed: dict[str, int] = {}
    for table in _TENANT_TABLES:
        count = conn.execute(
            text(f"SELECT COUNT(*) FROM {table} WHERE tenant_id IS NULL")
        ).scalar_one()
        unattributed[table] = int(count or 0)
    # Also check analysts with no organization_memberships when no other tenant rows exist
    orphan_analysts = conn.execute(
        text(
            "SELECT COUNT(*) FROM analysts a "
            "WHERE NOT EXISTS ("
            "  SELECT 1 FROM organization_memberships m WHERE m.analyst_id = a.id"
            ")"
        )
    ).scalar_one()
    unattributed["unaffiliated_analysts"] = int(orphan_analysts or 0)
    return unattributed


def _check_referential_integrity(conn) -> None:
    orphan_msgs = conn.execute(
        text(
            "SELECT COUNT(*) FROM messages m "
            "WHERE m.tenant_id IS NULL AND NOT EXISTS ("
            "  SELECT 1 FROM conversations c WHERE c.conv_id = m.conv_id"
            ")"
        )
    ).scalar_one()
    if orphan_msgs:
        raise RuntimeError(f"Aborting backfill: {orphan_msgs} orphaned message(s) without a conversation.")

    orphan_asg_conv = conn.execute(
        text(
            "SELECT COUNT(*) FROM conversation_assignments ca "
            "WHERE ca.tenant_id IS NULL AND NOT EXISTS ("
            "  SELECT 1 FROM conversations c WHERE c.conv_id = ca.conv_id"
            ")"
        )
    ).scalar_one()
    if orphan_asg_conv:
        raise RuntimeError(
            f"Aborting backfill: {orphan_asg_conv} orphaned conversation_assignment(s) without a conversation."
        )

    orphan_asg_analyst = conn.execute(
        text(
            "SELECT COUNT(*) FROM conversation_assignments ca "
            "WHERE ca.tenant_id IS NULL AND ca.assigned_to IS NOT NULL AND NOT EXISTS ("
            "  SELECT 1 FROM analysts a WHERE a.id = ca.assigned_to"
            ")"
        )
    ).scalar_one()
    if orphan_asg_analyst:
        raise RuntimeError(
            f"Aborting backfill: {orphan_asg_analyst} conversation_assignment(s) reference missing analyst(s)."
        )

    orphan_actions = conn.execute(
        text(
            "SELECT COUNT(*) FROM analyst_actions aa "
            "WHERE aa.tenant_id IS NULL AND NOT EXISTS ("
            "  SELECT 1 FROM audit_log al WHERE al.audit_id = aa.audit_id"
            ")"
        )
    ).scalar_one()
    if orphan_actions:
        raise RuntimeError(
            f"Aborting backfill: {orphan_actions} orphaned analyst_action(s) without an audit_log entry."
        )

    orphan_sessions = conn.execute(
        text(
            "SELECT COUNT(*) FROM analyst_sessions s "
            "WHERE s.tenant_id IS NULL AND NOT EXISTS ("
            "  SELECT 1 FROM analysts a WHERE a.id = s.analyst_id"
            ")"
        )
    ).scalar_one()
    if orphan_sessions:
        raise RuntimeError(
            f"Aborting backfill: {orphan_sessions} orphaned analyst_session(s) without an analyst."
        )

    bad_roles = conn.execute(
        text(
            "SELECT ur.id, ur.analyst_id, ur.role_name FROM user_roles ur "
            "LEFT JOIN analysts a ON a.id = ur.analyst_id "
            "WHERE ur.tenant_id IS NULL AND (a.id IS NULL OR UPPER(ur.role_name) NOT IN ('ADMIN', 'ANALYST', 'AUDITOR'))"
        )
    ).fetchall()
    if bad_roles:
        summary = ", ".join(f"(role_id={r[0]}, analyst_id={r[1]}, role={r[2]})" for r in bad_roles[:10])
        raise RuntimeError(
            f"Aborting backfill: invalid or orphaned legacy role record(s): {summary}"
        )


def upgrade() -> None:
    conn = op.get_bind()
    unattributed = _audit_unattributed_data(conn)
    if sum(unattributed.values()) == 0:
        # Empty or already-attributed database: do not create synthetic org/app records.
        return

    org_slug, app_id = _validate_bootstrap_config()
    _check_referential_integrity(conn)

    # Reject ambiguous existing organization/application state before writing
    existing_org_count = int(conn.execute(text("SELECT COUNT(*) FROM organizations")).scalar_one() or 0)
    org_row = conn.execute(
        text("SELECT id FROM organizations WHERE slug = :slug"),
        {"slug": org_slug},
    ).fetchone()
    if existing_org_count > 0 and org_row is None:
        raise RuntimeError(
            f"Bootstrap ambiguity: organizations table already has {existing_org_count} row(s), "
            f"and GUARDAXIS_BOOTSTRAP_ORG_SLUG={org_slug!r} does not match any existing organization."
        )

    now = _utcnow()
    if org_row is None:
        org_id = uuid.uuid4().hex
        org_name = os.environ.get("GUARDAXIS_BOOTSTRAP_ORG_NAME", "").strip() or org_slug
        conn.execute(
            text(
                "INSERT INTO organizations (id, slug, name, status, created_at, updated_at) "
                "VALUES (:id, :slug, :name, 'active', :created_at, :updated_at)"
            ),
            {
                "id": org_id,
                "slug": org_slug,
                "name": org_name,
                "created_at": now,
                "updated_at": now,
            },
        )
    else:
        org_id = str(org_row[0])

    app_row = conn.execute(
        text("SELECT id, tenant_id FROM applications WHERE id = :app_id"),
        {"app_id": app_id},
    ).fetchone()
    if app_row is not None:
        if str(app_row[1]) != org_id:
            raise RuntimeError(
                f"Bootstrap conflict: application {app_id!r} already belongs to tenant {app_row[1]!r}, "
                f"not {org_id!r}."
            )
    else:
        app_slug = os.environ.get("GUARDAXIS_BOOTSTRAP_APP_SLUG", "").strip().lower() or app_id.lower()
        app_name = os.environ.get("GUARDAXIS_BOOTSTRAP_APP_NAME", "").strip() or app_id
        conn.execute(
            text(
                "INSERT INTO applications (id, tenant_id, name, slug, status, created_at, updated_at) "
                "VALUES (:id, :tenant_id, :name, :slug, 'active', :created_at, :updated_at)"
            ),
            {
                "id": app_id,
                "tenant_id": org_id,
                "name": app_name,
                "slug": app_slug,
                "created_at": now,
                "updated_at": now,
            },
        )

    # Create organization memberships for unaffiliated analysts before attributing user_roles (FK target)
    analyst_rows = conn.execute(
        text(
            "SELECT a.id, a.status, a.is_active FROM analysts a "
            "WHERE NOT EXISTS ("
            "  SELECT 1 FROM organization_memberships m "
            "  WHERE m.tenant_id = :org_id AND m.analyst_id = a.id"
            ")"
        ),
        {"org_id": org_id},
    ).fetchall()
    for analyst_id, status_val, is_active_val in analyst_rows:
        conn.execute(
            text(
                "INSERT INTO organization_memberships "
                "(id, tenant_id, analyst_id, status, is_active, created_at, updated_at) "
                "VALUES (:id, :tenant_id, :analyst_id, :status, :is_active, :created_at, :updated_at)"
            ),
            {
                "id": uuid.uuid4().hex,
                "tenant_id": org_id,
                "analyst_id": analyst_id,
                "status": status_val or "active",
                "is_active": bool(is_active_val),
                "created_at": now,
                "updated_at": now,
            },
        )

    # Backfill tenant_id (and application_id where applicable) only for NULL rows
    conn.execute(
        text(
            "UPDATE conversations SET tenant_id = :org_id, "
            "application_id = COALESCE(application_id, :app_id) "
            "WHERE tenant_id IS NULL"
        ),
        {"org_id": org_id, "app_id": app_id},
    )
    conn.execute(
        text(
            "UPDATE audit_log SET tenant_id = :org_id, "
            "application_id = COALESCE(application_id, :app_id) "
            "WHERE tenant_id IS NULL"
        ),
        {"org_id": org_id, "app_id": app_id},
    )
    for table in (
        "messages",
        "analyst_actions",
        "user_roles",
        "conversation_assignments",
        "analyst_sessions",
        "audit_events",
    ):
        conn.execute(
            text(f"UPDATE {table} SET tenant_id = :org_id WHERE tenant_id IS NULL"),
            {"org_id": org_id},
        )

    # Post-backfill completeness verification
    for table in _TENANT_TABLES:
        remaining = int(
            conn.execute(text(f"SELECT COUNT(*) FROM {table} WHERE tenant_id IS NULL")).scalar_one() or 0
        )
        if remaining != 0:
            raise RuntimeError(f"Backfill verification failed: {remaining} NULL tenant_id rows remain in {table}.")

    for app_table in ("conversations", "audit_log"):
        remaining_app = int(
            conn.execute(text(f"SELECT COUNT(*) FROM {app_table} WHERE application_id IS NULL")).scalar_one() or 0
        )
        if remaining_app != 0:
            raise RuntimeError(
                f"Backfill verification failed: {remaining_app} NULL application_id rows remain in {app_table}."
            )

    # Record auditable attribution event
    prev_hash = (
        conn.execute(
            text("SELECT content_hash FROM audit_events ORDER BY created_at DESC LIMIT 1")
        ).scalar_one_or_none()
        or ("0" * 64)
    )
    details = {
        "bootstrap_org_slug": org_slug,
        "bootstrap_app_id": app_id,
        "attributed_counts": unattributed,
    }
    content_hash = hashlib.sha256(
        f"{prev_hash}:legacy_tenant_backfill:{org_id}:{json.dumps(details, sort_keys=True)}".encode("utf-8")
    ).hexdigest()
    conn.execute(
        text(
            "INSERT INTO audit_events "
            "(id, tenant_id, event_type, analyst_id, conversation_id, details, prev_hash, content_hash, created_at) "
            "VALUES (:id, :tenant_id, 'legacy_tenant_backfill', NULL, NULL, :details, :prev_hash, :content_hash, :created_at)"
        ),
        {
            "id": uuid.uuid4().hex,
            "tenant_id": org_id,
            "details": json.dumps(details),
            "prev_hash": prev_hash,
            "content_hash": content_hash,
            "created_at": now,
        },
    )


def downgrade() -> None:
    conn = op.get_bind()
    # Delete backfill audit marker(s) if present
    conn.execute(text("DELETE FROM audit_events WHERE event_type = 'legacy_tenant_backfill'"))
    # Clear tenant/application attribution on legacy tables
    for table in (
        "audit_events",
        "analyst_sessions",
        "conversation_assignments",
        "user_roles",
        "analyst_actions",
        "messages",
    ):
        conn.execute(text(f"UPDATE {table} SET tenant_id = NULL"))
    for app_table in ("audit_log", "conversations"):
        conn.execute(text(f"UPDATE {app_table} SET tenant_id = NULL, application_id = NULL"))
    conn.execute(text("DELETE FROM organization_memberships"))
    conn.execute(text("DELETE FROM application_api_keys"))
    conn.execute(text("DELETE FROM applications"))
    conn.execute(text("DELETE FROM organizations"))
