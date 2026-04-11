"""
Admin and compliance endpoints for Day 3 operations.
"""
from __future__ import annotations

import logging
import csv
import io
from datetime import datetime, timedelta, timezone
from pathlib import Path

import yaml
from fastapi import APIRouter, Depends, HTTPException, Query, Response
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from backend.core.cache import analysis_cache
from backend.core.logging_utils import log_event
from backend.db.database import get_db
from backend.db.models import AnalystUser, AuditLog, Message, UserRole
from backend.middleware.auth import require_operator_identity
from backend.middleware.rbac import RoleContext, require_any_role
from backend.services.compliance_export import compliance_exporter
from backend.services.circuit_breaker import llm_circuit_breaker
from backend.services.metric_collector import metric_collector
from backend.services.redis_manager import redis_manager
from config.settings import settings

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/admin", tags=["admin"])


class AdminUserRequest(BaseModel):
    """Create or update an operator user."""

    email: str = Field(..., max_length=255)
    display_name: str = Field(..., max_length=128)
    role: str = Field(..., max_length=32)
    team: str = Field(default="guardaxis", max_length=64)
    is_active: bool = True


class RuleUpdateRequest(BaseModel):
    """Update the policy rules YAML."""

    yaml_text: str = Field(..., min_length=1)


class ConfigUpdateRequest(BaseModel):
    """Runtime-safe demo configuration updates."""

    llm_timeout_seconds: float | None = Field(default=None, gt=0)
    pass_threshold: int | None = Field(default=None, ge=0, le=100)
    escalate_threshold: int | None = Field(default=None, ge=0, le=100)
    block_threshold: int | None = Field(default=None, ge=0, le=100)
    siem_enabled: bool | None = None
    siem_splunk_hec_url: str | None = Field(default=None, max_length=500)


@router.get("/users")
async def list_users(
    db: AsyncSession = Depends(get_db),
    _: RoleContext = Depends(require_any_role("ADMIN")),
):
    stmt = select(AnalystUser).order_by(AnalystUser.email.asc())
    result = await db.execute(stmt)
    users = result.scalars().all()
    response: list[dict[str, object]] = []
    for user in users:
        role_stmt = select(UserRole.role_name).where(UserRole.analyst_id == user.id)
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
    db: AsyncSession = Depends(get_db),
    _: RoleContext = Depends(require_any_role("ADMIN")),
):
    existing_stmt = select(AnalystUser).where(AnalystUser.email == payload.email.strip().lower())
    existing = (await db.execute(existing_stmt)).scalar_one_or_none()
    if existing is not None:
        raise HTTPException(status_code=409, detail="User already exists.")

    analyst = AnalystUser(
        email=payload.email.strip().lower(),
        display_name=payload.display_name,
        team=payload.team,
        status="active" if payload.is_active else "inactive",
        is_active=payload.is_active,
    )
    db.add(analyst)
    await db.flush()
    db.add(UserRole(analyst_id=analyst.id, role_name=payload.role.upper()))
    await db.commit()
    return {"success": True, "id": analyst.id}


@router.patch("/users/{analyst_id}")
async def update_user(
    analyst_id: str,
    payload: AdminUserRequest,
    db: AsyncSession = Depends(get_db),
    _: RoleContext = Depends(require_any_role("ADMIN")),
):
    stmt = select(AnalystUser).where(AnalystUser.id == analyst_id)
    analyst = (await db.execute(stmt)).scalar_one_or_none()
    if analyst is None:
        raise HTTPException(status_code=404, detail="User not found.")

    analyst.email = payload.email.strip().lower()
    analyst.display_name = payload.display_name
    analyst.team = payload.team
    analyst.is_active = payload.is_active
    analyst.status = "active" if payload.is_active else "inactive"

    role_stmt = select(UserRole).where(UserRole.analyst_id == analyst_id)
    roles = list((await db.execute(role_stmt)).scalars().all())
    if roles:
        roles[0].role_name = payload.role.upper()
    else:
        db.add(UserRole(analyst_id=analyst_id, role_name=payload.role.upper()))
    await db.commit()
    return {"success": True}


@router.delete("/users/{analyst_id}")
async def deactivate_user(
    analyst_id: str,
    db: AsyncSession = Depends(get_db),
    _: RoleContext = Depends(require_any_role("ADMIN")),
):
    stmt = select(AnalystUser).where(AnalystUser.id == analyst_id)
    analyst = (await db.execute(stmt)).scalar_one_or_none()
    if analyst is None:
        raise HTTPException(status_code=404, detail="User not found.")
    analyst.is_active = False
    analyst.status = "inactive"
    await db.commit()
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
    return {
        "app_version": settings.APP_VERSION,
        "domain_pack": settings.DOMAIN_PACK,
        "guardrail_policy_version": settings.GUARDRAIL_POLICY_VERSION,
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
    identity: RoleContext = Depends(require_any_role("ADMIN")),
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
            setattr(settings, setting_name, value)
            updates[setting_name] = value
    log_event(
        logger,
        logging.WARNING,
        "runtime_config_updated",
        analyst_id=identity.analyst_id,
        updates=updates,
    )
    return {"success": True, "updates": updates}


@router.get("/rules")
async def get_rules(_: RoleContext = Depends(require_any_role("ADMIN"))):
    rules_path = Path("config/rules.yaml")
    return {"path": str(rules_path), "yaml_text": rules_path.read_text(encoding="utf-8")}


@router.put("/rules")
async def update_rules(
    payload: RuleUpdateRequest,
    _: RoleContext = Depends(require_any_role("ADMIN")),
):
    parsed = yaml.safe_load(payload.yaml_text)
    if not isinstance(parsed, dict):
        raise HTTPException(status_code=400, detail="Rules YAML must contain a mapping.")
    Path("config/rules.yaml").write_text(payload.yaml_text, encoding="utf-8")
    return {"success": True, "rule_count": len(parsed)}


@router.get("/system/status")
async def system_status(_: RoleContext = Depends(require_any_role("ADMIN"))):
    return {
        "domain_pack": settings.DOMAIN_PACK,
        "versions": {
            "app": settings.APP_VERSION,
            "policy": settings.GUARDRAIL_POLICY_VERSION,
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
async def clear_cache(_: RoleContext = Depends(require_any_role("ADMIN"))):
    analysis_cache.clear()
    return {"success": True}


@router.get("/export/audit-report")
async def export_audit_report(
    start_date: str | None = Query(default=None),
    end_date: str | None = Query(default=None),
    analyst_id: str | None = Query(default=None),
    db: AsyncSession = Depends(get_db),
    _: RoleContext = Depends(require_any_role("ADMIN", "AUDITOR")),
):
    start = datetime.fromisoformat(start_date) if start_date else datetime.now(timezone.utc) - timedelta(days=1)
    end = datetime.fromisoformat(end_date) if end_date else datetime.now(timezone.utc)
    pdf = await compliance_exporter.generate_audit_report(
        db,
        start_date=start,
        end_date=end,
        analyst_id=analyst_id,
    )
    return Response(
        content=pdf.getvalue(),
        media_type="application/pdf",
        headers={"Content-Disposition": "attachment; filename=guardaxis-audit-report.pdf"},
    )


@router.get("/export/evidence/{conv_id}")
async def export_evidence(
    conv_id: str,
    db: AsyncSession = Depends(get_db),
    _: RoleContext = Depends(require_any_role("ADMIN", "AUDITOR")),
):
    artifact = await compliance_exporter.export_conversation_evidence(db, conversation_id=conv_id)
    return Response(
        content=artifact.getvalue(),
        media_type="application/json",
        headers={"Content-Disposition": f"attachment; filename={conv_id}-evidence.zip.sealed.json"},
    )


@router.post("/export/evidence/{conv_id}")
async def export_evidence_post(
    conv_id: str,
    db: AsyncSession = Depends(get_db),
    _: RoleContext = Depends(require_any_role("ADMIN", "AUDITOR")),
):
    return await export_evidence(conv_id=conv_id, db=db, _=_)


@router.post("/audit-log/export")
async def export_audit_log_csv(
    start_date: str | None = Query(default=None),
    end_date: str | None = Query(default=None),
    analyst_id: str | None = Query(default=None),
    conv_id: str | None = Query(default=None),
    db: AsyncSession = Depends(get_db),
    _: RoleContext = Depends(require_any_role("ADMIN", "AUDITOR")),
):
    start = datetime.fromisoformat(start_date) if start_date else datetime.now(timezone.utc) - timedelta(days=1)
    end = datetime.fromisoformat(end_date) if end_date else datetime.now(timezone.utc)
    stmt = (
        select(AuditLog)
        .where(AuditLog.created_at >= start)
        .where(AuditLog.created_at <= end)
        .order_by(AuditLog.created_at.desc())
    )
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
    db: AsyncSession = Depends(get_db),
    identity: RoleContext = Depends(require_any_role("ADMIN")),
):
    stmt = select(Message).where(Message.conv_id == conv_id)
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
