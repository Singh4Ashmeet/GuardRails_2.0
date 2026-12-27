"""
Admin and compliance endpoints for Day 3 operations.
"""
from __future__ import annotations

import asyncio
import logging
import csv
import io
import re
from contextlib import asynccontextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path

import yaml
from fastapi import APIRouter, Depends, HTTPException, Query, Response
from pydantic import BaseModel, Field, ValidationError, model_validator
from sqlalchemy import delete, func, select, text
from sqlalchemy.ext.asyncio import AsyncSession

from backend.core.cache import analysis_cache
from backend.core.logging_utils import log_event
from backend.db.database import get_db, get_tenant_db
from backend.db.models import (
    AnalystUser,
    AuditLog,
    Message,
    OrganizationMembership,
    SIEMOutbox,
    UserRole,
)
from backend.middleware.auth import require_operator_identity
from backend.middleware.rbac import RoleContext, require_any_role, validate_role, validate_roles
from backend.routers.control_plane import require_platform_admin
from backend.security.passwords import hash_password
from backend.services.compliance_export import compliance_exporter
from backend.services.openbao_client import OpenBaoError
from backend.services.circuit_breaker import llm_circuit_breaker
from backend.services.metric_collector import metric_collector
from backend.services.policy_runtime import PolicyConflictError, policy_runtime
from backend.services.redis_manager import SessionStoreUnavailableError, redis_manager
from backend.services.siem_forwarder import (
    QueueSaturatedError,
    ReplayRejectedError,
    siem_forwarder,
)
from config.settings import settings

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/admin", tags=["admin"])

_ADMIN_ADVISORY_LOCK_KEY = 72839104
_SQLITE_ADMIN_MUTATION_LOCK = asyncio.Lock()
_MAX_EXPORT_WINDOW = timedelta(days=366)
_MAX_USER_LIST_SIZE = 1000
_MAX_AUDIT_EXPORT_ROWS = 10000


def _parse_export_datetime(raw: str | None, *, field_name: str, default: datetime) -> datetime:
    if raw is None:
        return default
    try:
        parsed = datetime.fromisoformat(raw)
    except (TypeError, ValueError) as exc:
        raise HTTPException(status_code=422, detail=f"{field_name} must be a valid ISO-8601 timestamp.") from exc
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def _validate_export_window(start: datetime, end: datetime) -> tuple[datetime, datetime]:
    if end < start:
        raise HTTPException(status_code=422, detail="end_date must be after start_date.")
    if end - start > _MAX_EXPORT_WINDOW:
        raise HTTPException(status_code=422, detail="Export window must not exceed 366 days.")
    return start, end


@asynccontextmanager
async def _serialize_admin_mutation(db: AsyncSession):
    """
    Serialize admin-removal/deactivation operations across concurrent requests.

    - PostgreSQL: transaction-scoped advisory lock (`pg_advisory_xact_lock`)
      serializes across all processes and workers without row-lock gaps.
    - SQLite: process-local asyncio lock serializes concurrent async mutations
      against the file database before reading the active ADMIN count.
    """
    bind = db.get_bind()
    dialect_name = bind.dialect.name if bind is not None else ""
    if dialect_name == "postgresql":
        await db.execute(text("SELECT pg_advisory_xact_lock(:key)"), {"key": _ADMIN_ADVISORY_LOCK_KEY})
        yield
        return
    if dialect_name == "sqlite":
        async with _SQLITE_ADMIN_MUTATION_LOCK:
            yield
        return
    yield


async def _count_active_admins(db: AsyncSession, *, tenant_id: str | None = None) -> int:
    stmt = (
        select(func.count(func.distinct(AnalystUser.id)))
        .select_from(AnalystUser)
        .join(UserRole, UserRole.analyst_id == AnalystUser.id)
        .where(AnalystUser.is_active.is_(True))
        .where(AnalystUser.status == "active")
        .where(UserRole.role_name == "ADMIN")
    )
    if tenant_id:
        stmt = (
            stmt.join(
                OrganizationMembership,
                OrganizationMembership.analyst_id == AnalystUser.id,
            )
            .where(OrganizationMembership.tenant_id == tenant_id)
            .where(OrganizationMembership.is_active.is_(True))
            .where(OrganizationMembership.status == "active")
            .where(UserRole.tenant_id == tenant_id)
        )
    return int((await db.execute(stmt)).scalar_one() or 0)


async def _is_active_admin(
    db: AsyncSession,
    analyst: AnalystUser,
    *,
    tenant_id: str | None = None,
) -> bool:
    """
    Return True iff ``analyst`` can currently act as an ADMIN in ``tenant_id``.

    Authentication requires active global ``AnalystUser``, active
    ``OrganizationMembership`` in ``tenant_id``, and tenant-scoped ``ADMIN`` role.
    """
    if not analyst.is_active or getattr(analyst, "status", "active") != "active":
        return False
    stmt = (
        select(UserRole.role_name)
        .where(UserRole.analyst_id == analyst.id)
        .where(UserRole.role_name == "ADMIN")
    )
    if tenant_id:
        stmt = stmt.where(UserRole.tenant_id == tenant_id)
        mem = (
            await db.execute(
                select(OrganizationMembership.id)
                .where(OrganizationMembership.tenant_id == tenant_id)
                .where(OrganizationMembership.analyst_id == analyst.id)
                .where(OrganizationMembership.is_active.is_(True))
                .where(OrganizationMembership.status == "active")
            )
        ).scalar_one_or_none()
        if mem is None:
            return False
    return (await db.execute(stmt)).scalar_one_or_none() is not None


class AdminUserRequest(BaseModel):
    """Create or update an operator user."""

    email: str = Field(..., min_length=3, max_length=255)
    display_name: str = Field(..., min_length=1, max_length=128)
    role: str = Field(..., max_length=32)
    team: str = Field(default="guardaxis", max_length=64)
    is_active: bool = True
    password: str | None = Field(default=None, min_length=8, max_length=256)


class AdminUserUpdateRequest(BaseModel):
    """Update an operator user with optional role replacement and password reset."""

    email: str | None = Field(default=None, min_length=3, max_length=255)
    display_name: str | None = Field(default=None, min_length=1, max_length=128)
    role: str | None = Field(default=None, max_length=32)
    roles: list[str] | None = None
    team: str | None = Field(default=None, max_length=64)
    is_active: bool | None = None
    password: str | None = Field(default=None, min_length=8, max_length=256)

    @model_validator(mode="after")
    def _reject_conflicting_role_fields(self) -> "AdminUserUpdateRequest":
        if self.role is not None and self.roles is not None:
            raise ValueError("Specify either 'role' or 'roles', not both.")
        return self


class AdminPasswordResetRequest(BaseModel):
    """Set or reset an operator's password."""

    password: str = Field(..., min_length=8, max_length=256)


class RuleUpdateRequest(BaseModel):
    """Update the policy rules YAML."""

    yaml_text: str = Field(..., min_length=1)
    expected_policy_generation: int | None = Field(default=None, ge=1)


class ConfigUpdateRequest(BaseModel):
    """Runtime-safe demo configuration updates."""

    llm_timeout_seconds: float | None = Field(default=None, gt=0)
    pass_threshold: int | None = Field(default=None, ge=0, le=100)
    escalate_threshold: int | None = Field(default=None, ge=0, le=100)
    block_threshold: int | None = Field(default=None, ge=0, le=100)
    siem_enabled: bool | None = None
    siem_splunk_hec_url: str | None = Field(default=None, max_length=500)
    expected_policy_generation: int | None = Field(default=None, ge=1)


async def _require_tenant_analyst_for_mutation(
    db: AsyncSession,
    *,
    tenant_id: str | None,
    analyst_id: str,
    require_active_membership: bool = False,
) -> tuple[AnalystUser, OrganizationMembership | None]:
    """
    Verify target analyst belongs to ``tenant_id`` inside the active transaction.

    Locks the OrganizationMembership row (FOR UPDATE) so concurrent membership
    revocation cannot race with the mutation. Returns a uniform 404 when the
    target is missing or outside the actor's organization.
    """
    membership: OrganizationMembership | None = None
    if tenant_id is not None:
        mem_stmt = (
            select(OrganizationMembership)
            .where(OrganizationMembership.tenant_id == tenant_id)
            .where(OrganizationMembership.analyst_id == analyst_id)
            .with_for_update()
        )
        membership = (await db.execute(mem_stmt)).scalar_one_or_none()
        if membership is None:
            raise HTTPException(status_code=404, detail="User not found.")
        if require_active_membership and (
            not membership.is_active or membership.status != "active"
        ):
            raise HTTPException(status_code=404, detail="User not found.")

    analyst = (
        await db.execute(select(AnalystUser).where(AnalystUser.id == analyst_id))
    ).scalar_one_or_none()
    if analyst is None:
        raise HTTPException(status_code=404, detail="User not found.")
    return analyst, membership


@router.get("/users")
async def list_users(
    limit: int = Query(default=200, ge=1, le=_MAX_USER_LIST_SIZE),
    actor: RoleContext = Depends(require_any_role("ADMIN")),
    db: AsyncSession = Depends(get_tenant_db),
):
    if not actor.tenant_id:
        raise HTTPException(status_code=403, detail="Tenant context is required.")
    stmt = (
        select(AnalystUser)
        .join(OrganizationMembership, OrganizationMembership.analyst_id == AnalystUser.id)
        .where(OrganizationMembership.tenant_id == actor.tenant_id)
        .order_by(AnalystUser.email.asc())
        .limit(limit)
    )
    result = await db.execute(stmt)
    users = result.scalars().all()
    response: list[dict[str, object]] = []
    for user in users:
        role_stmt = (
            select(UserRole.role_name)
            .where(UserRole.analyst_id == user.id)
            .where(UserRole.tenant_id == actor.tenant_id)
        )
        role_result = await db.execute(role_stmt)
        roles = [str(role).upper() for role in role_result.scalars().all()] or ["ANALYST"]
        response.append(
            {
                "id": user.id,
                "email": user.email,
                "display_name": user.display_name,
                "team": user.team,
                "status": user.status,
                "is_active": user.is_active,
                "roles": roles,
                "last_login_at": user.last_login_at.isoformat() if user.last_login_at else None,
            }
        )
    return response


@router.post("/users")
async def create_user(
    payload: AdminUserRequest,
    actor: RoleContext = Depends(require_any_role("ADMIN")),
    db: AsyncSession = Depends(get_tenant_db),
):
    """
    Reject global identity creation and cross-tenant attachment via tenant-admin HTTP routes.

    Global AnalystUser creation and cross-tenant membership provisioning must use
    the explicit operator provisioning workflow (`backend.security.provisioning`).
    """
    if not actor.tenant_id:
        raise HTTPException(status_code=403, detail="Tenant context is required.")
    raise HTTPException(
        status_code=403,
        detail=(
            "Tenant administrators cannot create global analyst identities or attach "
            "external identities; use operator provisioning."
        ),
    )


@router.patch("/users/{analyst_id}")
async def update_user(
    analyst_id: str,
    payload: AdminUserUpdateRequest,
    actor: RoleContext = Depends(require_any_role("ADMIN")),
    db: AsyncSession = Depends(get_tenant_db),
):
    if not actor.tenant_id:
        raise HTTPException(status_code=403, detail="Tenant context is required.")
    new_roles: list[str] | None = None
    if payload.roles is not None or payload.role is not None:
        raw_roles = payload.roles if payload.roles is not None else [payload.role or ""]
        try:
            new_roles = validate_roles(raw_roles)
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc

    async with _serialize_admin_mutation(db):
        analyst, membership = await _require_tenant_analyst_for_mutation(
            db,
            tenant_id=actor.tenant_id,
            analyst_id=analyst_id,
        )
        if any(
            field is not None
            for field in (payload.email, payload.display_name, payload.team, payload.password)
        ):
            raise HTTPException(
                status_code=403,
                detail="Tenant administrators cannot modify global analyst identity attributes or credentials.",
            )

        target_is_active_admin = await _is_active_admin(db, analyst, tenant_id=actor.tenant_id)
        removes_admin_role = new_roles is not None and "ADMIN" not in new_roles
        deactivating = payload.is_active is False
        if target_is_active_admin and (removes_admin_role or deactivating):
            active_admins = await _count_active_admins(db, tenant_id=actor.tenant_id)
            if active_admins <= 1:
                raise HTTPException(
                    status_code=409,
                    detail="Cannot remove or deactivate the last active administrator.",
                )

        if actor.analyst_id == analyst_id:
            if deactivating:
                raise HTTPException(status_code=400, detail="Cannot deactivate your own account.")
            if removes_admin_role:
                raise HTTPException(status_code=400, detail="Cannot remove your own ADMIN role.")

        deactivated = False
        if payload.is_active is not None:
            assert membership is not None
            if membership.is_active and not payload.is_active:
                deactivated = True
            membership.is_active = payload.is_active
            membership.status = "active" if payload.is_active else "inactive"

        old_roles: list[str] = []
        if new_roles is not None:
            existing_role_stmt = (
                select(UserRole.role_name)
                .where(UserRole.analyst_id == analyst_id)
                .where(UserRole.tenant_id == actor.tenant_id)
            )
            delete_stmt = (
                delete(UserRole)
                .where(UserRole.analyst_id == analyst_id)
                .where(UserRole.tenant_id == actor.tenant_id)
            )
            old_roles = [str(r).upper() for r in (await db.execute(existing_role_stmt)).scalars().all()]
            await db.execute(delete_stmt)
            for role_name in new_roles:
                db.add(UserRole(tenant_id=actor.tenant_id, analyst_id=analyst_id, role_name=role_name))

        try:
            await db.commit()
        except Exception:
            await db.rollback()
            raise

    if deactivated or (new_roles is not None and set(old_roles) - set(new_roles)):
        try:
            await redis_manager.revoke_user_tenant_sessions(analyst_id, actor.tenant_id)
        except SessionStoreUnavailableError as exc:
            raise HTTPException(
                status_code=503,
                detail="Authentication session store temporarily unavailable.",
            ) from exc

    if new_roles is not None:
        log_event(
            logger,
            logging.INFO,
            "admin_user_roles_updated",
            actor_id=actor.analyst_id,
            target_id=analyst_id,
            old_roles=old_roles,
            new_roles=new_roles,
        )
    log_event(
        logger,
        logging.INFO,
        "admin_user_updated",
        actor_id=actor.analyst_id,
        target_id=analyst_id,
        password_changed=False,
    )
    return {"success": True}


@router.post("/users/{analyst_id}/password")
async def set_user_password(
    analyst_id: str,
    payload: AdminPasswordResetRequest,
    actor: RoleContext = Depends(require_any_role("ADMIN")),
    db: AsyncSession = Depends(get_tenant_db),
):
    """Reject global credential resets through tenant-admin endpoints."""
    if not actor.tenant_id:
        raise HTTPException(status_code=403, detail="Tenant context is required.")
    async with _serialize_admin_mutation(db):
        await _require_tenant_analyst_for_mutation(
            db,
            tenant_id=actor.tenant_id,
            analyst_id=analyst_id,
            require_active_membership=True,
        )
        raise HTTPException(
            status_code=403,
            detail="Tenant administrators cannot reset global analyst credentials.",
        )


@router.delete("/users/{analyst_id}")
async def deactivate_user(
    analyst_id: str,
    actor: RoleContext = Depends(require_any_role("ADMIN")),
    db: AsyncSession = Depends(get_tenant_db),
):
    if not actor.tenant_id:
        raise HTTPException(status_code=403, detail="Tenant context is required.")
    async with _serialize_admin_mutation(db):
        analyst, mem = await _require_tenant_analyst_for_mutation(
            db,
            tenant_id=actor.tenant_id,
            analyst_id=analyst_id,
        )
        assert mem is not None
        if await _is_active_admin(db, analyst, tenant_id=actor.tenant_id):
            if await _count_active_admins(db, tenant_id=actor.tenant_id) <= 1:
                raise HTTPException(
                    status_code=409,
                    detail="Cannot remove or deactivate the last active administrator.",
                )
        if actor.analyst_id == analyst_id:
            raise HTTPException(status_code=400, detail="Cannot deactivate your own account.")
        mem.is_active = False
        mem.status = "inactive"
        await db.commit()
    try:
        await redis_manager.revoke_user_tenant_sessions(analyst_id, actor.tenant_id)
    except SessionStoreUnavailableError as exc:
        raise HTTPException(
            status_code=503,
            detail="Authentication session store temporarily unavailable.",
        ) from exc
    return {"success": True}


@router.get("/roles")
async def list_roles(_: RoleContext = Depends(require_any_role("ADMIN"))):
    return {
        "roles": [
            {
                "name": "ADMIN",
                "description": "Full access to analyst, admin, export, and system controls.",
            },
            {
                "name": "ANALYST",
                "description": "Can review assigned conversations and submit decisions.",
            },
            {
                "name": "AUDITOR",
                "description": "Read-only access to cases, metrics, and compliance exports.",
            },
        ]
    }


@router.get("/config")
async def get_config(_: RoleContext = Depends(require_any_role("ADMIN"))):
    snapshot = policy_runtime.snapshot()
    return {
        "app_version": settings.APP_VERSION,
        "domain_pack": settings.DOMAIN_PACK,
        "guardrail_policy_version": snapshot.version,
        "guardrail_policy_digest": snapshot.digest,
        "policy_generation": snapshot.generation,
        "signal_pack_version": settings.SIGNAL_PACK_VERSION,
        "risk_taxonomy_version": settings.RISK_TAXONOMY_VERSION,
        "llm_provider": settings.LLM_PROVIDER,
        "llm_model": settings.OLLAMA_MODEL,
        "llm_timeout_seconds": settings.LLM_TIMEOUT_SECONDS,
        "pass_threshold": settings.PASS_THRESHOLD,
        "escalate_threshold": settings.ESCALATE_THRESHOLD,
        "block_threshold": settings.BLOCK_THRESHOLD,
        "siem_enabled": settings.SIEM_ENABLED,
        "siem_splunk_hec_url": settings.SIEM_SPLUNK_HEC_URL,
        "redis_dsn_configured": bool(settings.REDIS_DSN),
        "response_encryption_enabled": settings.ENABLE_RESPONSE_ENCRYPTION,
    }


@router.put("/config")
async def update_config(
    payload: ConfigUpdateRequest,
    identity: RoleContext = Depends(require_platform_admin),
):
    updates: dict[str, object] = {}
    mapping = {
        "llm_timeout_seconds": "LLM_TIMEOUT_SECONDS",
        "pass_threshold": "PASS_THRESHOLD",
        "escalate_threshold": "ESCALATE_THRESHOLD",
        "block_threshold": "BLOCK_THRESHOLD",
        "siem_enabled": "SIEM_ENABLED",
        "siem_splunk_hec_url": "SIEM_SPLUNK_HEC_URL",
    }
    for source, setting_name in mapping.items():
        value = getattr(payload, source)
        if value is not None:
            updates[setting_name] = value

    try:
        snapshot = policy_runtime.activate_config(
            updates=updates,
            expected_generation=payload.expected_policy_generation,
        )
    except PolicyConflictError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    except (ValidationError, ValueError) as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc

    log_event(
        logger,
        logging.WARNING,
        "runtime_config_updated",
        analyst_id=identity.analyst_id,
        updates=updates,
        policy_generation=snapshot.generation,
        policy_digest=snapshot.digest,
    )
    return {
        "success": True,
        "updates": updates,
        "policy_generation": snapshot.generation,
        "policy_version": snapshot.version,
        "policy_digest": snapshot.digest,
    }


@router.get("/rules")
async def get_rules(_: RoleContext = Depends(require_any_role("ADMIN"))):
    rules_path = Path("config/rules.yaml")
    return {"path": str(rules_path), "yaml_text": rules_path.read_text(encoding="utf-8")}


_ALLOWED_RULE_VERDICTS = frozenset({"BLOCK", "ESCALATE"})
_ALLOWED_RULE_MATCH_TYPES = frozenset({"signal", "signal_combo", "regex"})
_MAX_REGEX_PATTERN_LENGTH = 512
# Detect unbounded quantifiers (*, +, {m,}) applied to groups containing inner quantifiers or alternations.
_REDOS_NESTED_QUANTIFIER_RE = re.compile(
    r"\((?:[^()\\]|\\.)*(?:[+*]|\{\d+,\s*\})(?:[^()\\]|\\.)*\)\s*(?:[+*]|\{\d+,\s*\})"
)
_REDOS_REPEATED_ALT_RE = re.compile(
    r"\((?:[^()\\]|\\.)*\|(?:[^()\\]|\\.)*\)\s*(?:[+*]|\{\d+,\s*\})"
)


def _validate_regex_safety(pattern: str, rule_id: str) -> None:
    """Validate regex syntax and reject pathological backtracking patterns."""
    if len(pattern) > _MAX_REGEX_PATTERN_LENGTH:
        raise HTTPException(
            status_code=422,
            detail=f"Rule '{rule_id}' regex exceeds maximum length ({_MAX_REGEX_PATTERN_LENGTH}).",
        )
    try:
        re.compile(pattern)
    except re.error as exc:
        raise HTTPException(status_code=422, detail=f"Rule '{rule_id}' has invalid regex: {exc}") from exc

    if _REDOS_NESTED_QUANTIFIER_RE.search(pattern) or _REDOS_REPEATED_ALT_RE.search(pattern):
        raise HTTPException(
            status_code=422,
            detail=f"Rule '{rule_id}' contains a potentially catastrophic backtracking regex pattern.",
        )


def _validate_rules_payload(yaml_text: str) -> list[dict[str, object]]:
    """Validate rules YAML against the PolicyEngine schema before persisting."""
    try:
        parsed = yaml.safe_load(yaml_text)
    except yaml.YAMLError as exc:
        raise HTTPException(status_code=422, detail=f"Invalid YAML syntax: {exc}") from exc

    if not isinstance(parsed, dict) or not isinstance(parsed.get("rules"), list) or not parsed["rules"]:
        raise HTTPException(status_code=422, detail="Rules YAML must contain a non-empty 'rules' list.")

    seen_ids: set[str] = set()
    validated: list[dict[str, object]] = []
    for idx, rule in enumerate(parsed["rules"]):
        if not isinstance(rule, dict):
            raise HTTPException(status_code=422, detail=f"Rule at index {idx} must be a mapping.")
        rule_id = rule.get("id")
        name = rule.get("name")
        verdict = rule.get("verdict")
        priority = rule.get("priority")
        match_type = rule.get("match_type")
        conditions = rule.get("conditions")
        if not isinstance(rule_id, str) or not rule_id.strip():
            raise HTTPException(status_code=422, detail=f"Rule at index {idx} requires a non-empty string 'id'.")
        if rule_id in seen_ids:
            raise HTTPException(status_code=422, detail=f"Duplicate rule id: {rule_id}")
        seen_ids.add(rule_id)
        if not isinstance(name, str) or not name.strip():
            raise HTTPException(status_code=422, detail=f"Rule '{rule_id}' requires a non-empty string 'name'.")
        if verdict not in _ALLOWED_RULE_VERDICTS:
            raise HTTPException(status_code=422, detail=f"Rule '{rule_id}' has invalid verdict: {verdict!r}")
        if isinstance(priority, bool) or not isinstance(priority, int) or priority < 1:
            raise HTTPException(status_code=422, detail=f"Rule '{rule_id}' requires a positive integer 'priority'.")
        if match_type not in _ALLOWED_RULE_MATCH_TYPES:
            raise HTTPException(status_code=422, detail=f"Rule '{rule_id}' has invalid match_type: {match_type!r}")
        if not isinstance(conditions, list) or not conditions or not all(isinstance(c, str) and c.strip() for c in conditions):
            raise HTTPException(status_code=422, detail=f"Rule '{rule_id}' requires a non-empty string list 'conditions'.")
        if match_type == "regex":
            for pattern in conditions:
                _validate_regex_safety(pattern, rule_id)
        validated.append(rule)
    return validated


@router.put("/rules")
async def update_rules(
    payload: RuleUpdateRequest,
    actor: RoleContext = Depends(require_platform_admin),
):
    validated_rules = _validate_rules_payload(payload.yaml_text)
    try:
        snapshot = policy_runtime.activate_rules(
            yaml_text=payload.yaml_text,
            rule_definitions=validated_rules,
            path=Path("config/rules.yaml"),
            expected_generation=payload.expected_policy_generation,
        )
    except PolicyConflictError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    except OSError as exc:
        raise HTTPException(
            status_code=503,
            detail="Policy persistence failed; the active policy was unchanged.",
        ) from exc
    log_event(
        logger,
        logging.WARNING,
        "rules_updated",
        analyst_id=actor.analyst_id,
        rule_count=len(validated_rules),
        policy_generation=snapshot.generation,
        policy_digest=snapshot.digest,
    )
    return {
        "success": True,
        "rule_count": len(validated_rules),
        "policy_generation": snapshot.generation,
        "policy_version": snapshot.version,
        "policy_digest": snapshot.digest,
    }


@router.get("/system/status")
async def system_status(_: RoleContext = Depends(require_any_role("ADMIN"))):
    snapshot = policy_runtime.snapshot()
    return {
        "domain_pack": settings.DOMAIN_PACK,
        "versions": {
            "app": settings.APP_VERSION,
            "policy": snapshot.version,
            "policy_digest": snapshot.digest,
            "policy_generation": snapshot.generation,
            "signals": settings.SIGNAL_PACK_VERSION,
            "taxonomy": settings.RISK_TAXONOMY_VERSION,
        },
        "llm": {
            "provider": settings.LLM_PROVIDER,
            "model": settings.OLLAMA_MODEL,
        },
        "redis_available": redis_manager.is_redis_available,
        "circuit_breaker": {
            "state": llm_circuit_breaker.state,
            "failure_count": llm_circuit_breaker.failure_count,
            "consecutive_slow": llm_circuit_breaker.consecutive_slow,
        },
        "dashboard": metric_collector.snapshot_dashboard(),
        "cache_entries": len(getattr(analysis_cache, "_entries", {})),
    }


@router.post("/cache/clear")
async def clear_cache(identity: RoleContext = Depends(require_any_role("ADMIN"))):
    if identity.tenant_id:
        cleared = analysis_cache.clear_tenant(identity.tenant_id)
        return {"success": True, "scope": "tenant", "tenant_id": identity.tenant_id, "cleared": cleared}
    if identity.is_platform_admin or settings.is_local_env:
        analysis_cache.clear()
        return {"success": True, "scope": "global"}
    raise HTTPException(
        status_code=403,
        detail="Tenant context or platform administrator authority is required to clear cache.",
    )


@router.get("/export/audit-report")
async def export_audit_report(
    start_date: str | None = Query(default=None),
    end_date: str | None = Query(default=None),
    analyst_id: str | None = Query(default=None),
    limit: int = Query(default=5000, ge=1, le=_MAX_AUDIT_EXPORT_ROWS),
    identity: RoleContext = Depends(require_any_role("ADMIN", "AUDITOR")),
    db: AsyncSession = Depends(get_tenant_db),
):
    now = datetime.now(timezone.utc)
    start, end = _validate_export_window(
        _parse_export_datetime(start_date, field_name="start_date", default=now - timedelta(days=1)),
        _parse_export_datetime(end_date, field_name="end_date", default=now),
    )
    pdf = await compliance_exporter.generate_audit_report(
        db,
        start_date=start,
        end_date=end,
        analyst_id=analyst_id,
        tenant_id=identity.tenant_id,
    )
    return Response(
        content=pdf.getvalue(),
        media_type="application/pdf",
        headers={"Content-Disposition": "attachment; filename=guardaxis-audit-report.pdf"},
    )


@router.get("/export/evidence/{conv_id}")
async def export_evidence(
    conv_id: str,
    retention_until: str | None = Query(default=None),
    identity: RoleContext = Depends(require_any_role("ADMIN", "AUDITOR")),
    db: AsyncSession = Depends(get_tenant_db),
):
    resolved_retention = _parse_export_datetime(
        retention_until,
        field_name="retention_until",
        default=datetime.now(timezone.utc) + timedelta(days=365),
    )
    try:
        artifact = await compliance_exporter.export_conversation_evidence(
            db,
            conversation_id=conv_id,
            tenant_id=identity.tenant_id,
            created_by_analyst_id=identity.analyst_id,
            retention_until=resolved_retention,
        )
    except LookupError as exc:
        raise HTTPException(status_code=404, detail="Conversation not found.") from exc
    except OpenBaoError as exc:
        raise HTTPException(
            status_code=503,
            detail="Tenant encryption service unavailable.",
        ) from exc
    return Response(
        content=artifact.getvalue(),
        media_type="application/json",
        headers={"Content-Disposition": f"attachment; filename={conv_id}-evidence.zip.sealed.json"},
    )


@router.post("/export/evidence/{conv_id}")
async def export_evidence_post(
    conv_id: str,
    retention_until: str | None = Query(default=None),
    identity: RoleContext = Depends(require_any_role("ADMIN", "AUDITOR")),
    db: AsyncSession = Depends(get_tenant_db),
):
    return await export_evidence(
        conv_id=conv_id,
        retention_until=retention_until,
        identity=identity,
        db=db,
    )


@router.post("/audit-log/export")
async def export_audit_log_csv(
    start_date: str | None = Query(default=None),
    end_date: str | None = Query(default=None),
    analyst_id: str | None = Query(default=None),
    conv_id: str | None = Query(default=None),
    limit: int = Query(default=5000, ge=1, le=_MAX_AUDIT_EXPORT_ROWS),
    identity: RoleContext = Depends(require_any_role("ADMIN", "AUDITOR")),
    db: AsyncSession = Depends(get_tenant_db),
):
    now = datetime.now(timezone.utc)
    start, end = _validate_export_window(
        _parse_export_datetime(start_date, field_name="start_date", default=now - timedelta(days=1)),
        _parse_export_datetime(end_date, field_name="end_date", default=now),
    )
    stmt = (
        select(AuditLog)
        .where(AuditLog.created_at >= start)
        .where(AuditLog.created_at <= end)
        .order_by(AuditLog.created_at.desc())
        .limit(limit)
    )
    if identity.tenant_id is not None:
        stmt = stmt.where(AuditLog.tenant_id == identity.tenant_id)
    if analyst_id:
        stmt = stmt.where(AuditLog.analyst_id == analyst_id)
    if conv_id:
        stmt = stmt.where(AuditLog.conv_id == conv_id)

    result = await db.execute(stmt)
    rows = list(result.scalars().all())
    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow(
        [
            "audit_id",
            "conv_id",
            "verdict",
            "score",
            "analyst_id",
            "override_reason",
            "content_hash",
            "created_at",
        ]
    )
    for row in rows:
        writer.writerow(
            [
                row.audit_id,
                row.conv_id,
                row.verdict,
                row.score,
                row.analyst_id or "",
                row.override_reason or "",
                row.content_hash,
                row.created_at.isoformat() if row.created_at else "",
            ]
        )
    return Response(
        content=output.getvalue(),
        media_type="text/csv",
        headers={"Content-Disposition": "attachment; filename=guardaxis-audit-log.csv"},
    )


@router.delete("/conversations/{conv_id}")
async def delete_conversation_content(
    conv_id: str,
    identity: RoleContext = Depends(require_any_role("ADMIN")),
    db: AsyncSession = Depends(get_tenant_db),
):
    stmt = select(Message).where(Message.conv_id == conv_id)
    if identity.tenant_id is not None:
        stmt = stmt.where(Message.tenant_id == identity.tenant_id)
    result = await db.execute(stmt)
    messages = list(result.scalars().all())
    for message in messages:
        message.content = "[deleted by operator retention workflow]"
    await db.commit()
    log_event(
        logger,
        logging.WARNING,
        "conversation_redacted",
        conv_id=conv_id,
        analyst_id=identity.analyst_id,
    )
    return {"success": True, "redacted_messages": len(messages)}


@router.get("/siem/dead-letter")
async def list_siem_dead_letter_events(
    limit: int = Query(default=50, ge=1, le=200),
    identity: RoleContext = Depends(require_any_role("ADMIN", "AUDITOR")),
    db: AsyncSession = Depends(get_tenant_db),
):
    stmt = (
        select(SIEMOutbox)
        .where(SIEMOutbox.status == "dead_letter")
        .order_by(SIEMOutbox.updated_at.desc())
        .limit(limit)
    )
    if identity.tenant_id is not None:
        stmt = stmt.where(SIEMOutbox.tenant_id == identity.tenant_id)
    rows = list((await db.execute(stmt)).scalars().all())
    return {
        "items": [
            {
                "event_id": row.event_id,
                "event_type": row.event_type,
                "conversation_id": row.conversation_id,
                "attempt_count": row.attempt_count,
                "max_attempts": row.max_attempts,
                "last_error": row.last_error,
                "created_at": row.created_at.isoformat() if row.created_at else None,
                "updated_at": row.updated_at.isoformat() if row.updated_at else None,
            }
            for row in rows
        ]
    }


@router.post("/siem/dead-letter/{event_id}/replay")
async def replay_siem_dead_letter_event(
    event_id: str,
    reason: str = Query(default="operator_replay"),
    identity: RoleContext = Depends(require_any_role("ADMIN")),
    db: AsyncSession = Depends(get_tenant_db),
):
    if not identity.tenant_id:
        raise HTTPException(status_code=403, detail="Tenant context is required for dead-letter replay.")
    rate_decision = await redis_manager.rate_limit_decision(
        identifier=f"tenant:{identity.tenant_id}:analyst:{identity.analyst_id}",
        action="dlq_replay",
        max_per_minute=settings.ANALYST_WRITE_RATE_LIMIT_PER_MINUTE,
        window_seconds=60,
    )
    if rate_decision.reason in {"redis_unavailable", "policy_unavailable"}:
        raise HTTPException(status_code=503, detail="Rate-limit dependency unavailable.")
    if not rate_decision.allowed:
        raise HTTPException(status_code=429, detail="Replay rate limit exceeded.")
    try:
        row = await siem_forwarder.replay_dead_letter_event(
            db,
            tenant_id=identity.tenant_id,
            event_id=event_id,
            actor_id=identity.analyst_id,
            reason=reason,
        )
    except QueueSaturatedError as exc:
        await db.rollback()
        raise HTTPException(status_code=503, detail="SIEM delivery queue is temporarily saturated.") from exc
    except ReplayRejectedError as exc:
        await db.rollback()
        raise HTTPException(
            status_code=503 if exc.retryable else 409,
            detail="Dead-letter replay rejected by current security controls.",
        ) from exc
    if row is None:
        raise HTTPException(status_code=404, detail="Dead-letter SIEM event not found.")
    await db.commit()
    return {"success": True, "event_id": row.event_id, "status": row.status}
