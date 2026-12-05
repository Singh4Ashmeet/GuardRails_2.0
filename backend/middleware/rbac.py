"""
Role-based access control helpers for GuardAxis operator workflows.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

import yaml
from fastapi import Depends, HTTPException, status

from config.settings import settings

ALLOWED_HUMAN_ROLES: frozenset[str] = frozenset({"ADMIN", "ANALYST", "AUDITOR"})
MACHINE_PERMISSIONS: frozenset[str] = frozenset({"metrics:read"})

DEFAULT_ROLE_RULES: dict[str, list[str]] = {
    "ADMIN": ["*"],
    "ANALYST": [
        "conversation:read",
        "assignment:read",
        "decision:write",
        "metrics:read",
        "session:read",
    ],
    "AUDITOR": [
        "conversation:read",
        "assignment:read",
        "audit:read",
        "metrics:read",
        "export:request",
    ],
}


def validate_role(role_name: str) -> str:
    """Validate and normalize a single human operator role against the allowlist."""
    if not isinstance(role_name, str):
        raise ValueError("Role name must be a string.")
    normalized = role_name.strip().upper()
    if normalized not in ALLOWED_HUMAN_ROLES:
        raise ValueError(f"Unsupported role: {role_name!r}")
    return normalized


def validate_roles(roles: list[str]) -> list[str]:
    """Validate and deduplicate a list of human operator roles."""
    normalized: list[str] = []
    seen: set[str] = set()
    for role in roles:
        valid = validate_role(role)
        if valid not in seen:
            seen.add(valid)
            normalized.append(valid)
    if not normalized:
        raise ValueError("At least one valid human role is required.")
    return normalized


def _load_role_rules() -> dict[str, list[str]]:
    rules_path = Path(settings.RBAC_RULES_PATH)
    if not rules_path.exists():
        return DEFAULT_ROLE_RULES

    with open(rules_path, "r", encoding="utf-8") as handle:
        data = yaml.safe_load(handle) or {}

    roles = data.get("roles")
    if not isinstance(roles, dict):
        return DEFAULT_ROLE_RULES

    parsed: dict[str, list[str]] = {}
    for role_name, permissions in roles.items():
        if isinstance(permissions, list):
            parsed[str(role_name).upper()] = [str(permission) for permission in permissions]
    return parsed or DEFAULT_ROLE_RULES


ROLE_PERMISSIONS = _load_role_rules()


@dataclass(slots=True)
class RoleContext:
    """Resolved operator or machine identity and permissions."""

    analyst_id: str
    email: str
    roles: list[str]
    permissions: set[str] = field(default_factory=set)
    auth_type: str = "session"
    principal_type: str = "human"
    session_token: str | None = None
    tenant_id: str | None = None
    application_id: str | None = None
    is_platform_admin: bool = False

    def has_permission(self, permission: str) -> bool:
        return "*" in self.permissions or permission in self.permissions

    def has_any_role(self, *role_names: str) -> bool:
        if self.principal_type != "human":
            return False
        requested = {role.upper() for role in role_names}
        return any(role.upper() in requested for role in self.roles)


def permissions_for_roles(roles: list[str]) -> set[str]:
    """Resolve the union of permissions for the given validated human roles."""
    permissions: set[str] = set()
    for role in roles:
        valid = validate_role(role)
        permissions.update(ROLE_PERMISSIONS.get(valid, []))
    return permissions


def build_role_context(
    *,
    analyst_id: str,
    email: str,
    roles: list[str],
    auth_type: str,
    principal_type: str = "human",
    session_token: str | None = None,
    tenant_id: str | None = None,
    is_platform_admin: bool = False,
) -> RoleContext:
    """Create a permission-bearing human role context."""
    if principal_type != "human":
        raise ValueError("Use build_machine_context for machine principals.")
    normalized_roles = validate_roles(roles)
    return RoleContext(
        analyst_id=analyst_id,
        email=email,
        roles=normalized_roles,
        permissions=permissions_for_roles(normalized_roles),
        auth_type=auth_type,
        principal_type="human",
        session_token=session_token,
        tenant_id=tenant_id,
        is_platform_admin=is_platform_admin,
    )


def build_machine_context(
    *,
    machine_id: str = "machine:api_key",
    tenant_id: str | None = None,
    application_id: str | None = None,
) -> RoleContext:
    """Create a restricted machine principal for API-key clients (never ADMIN)."""
    return RoleContext(
        analyst_id=machine_id,
        email="",
        roles=[],
        permissions=set(MACHINE_PERMISSIONS),
        auth_type="api_key",
        principal_type="machine",
        session_token=None,
        tenant_id=tenant_id,
        application_id=application_id,
        is_platform_admin=False,
    )


def require_permission(permission: str):
    """Dependency factory enforcing a named permission."""
    from backend.middleware.auth import require_operator_identity

    async def _dependency(identity: RoleContext = Depends(require_operator_identity)) -> RoleContext:
        if not identity.has_permission(permission):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Missing permission: {permission}",
            )
        return identity

    return _dependency


def require_any_role(*roles: str):
    """Dependency factory enforcing one of the provided roles."""
    from backend.middleware.auth import require_operator_identity

    async def _dependency(identity: RoleContext = Depends(require_operator_identity)) -> RoleContext:
        if not identity.has_any_role(*roles):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"One of these roles is required: {', '.join(roles)}",
            )
        return identity

    return _dependency


class RBACMiddleware:
    """Small callable permission checker used in tests and helpers."""

    def __call__(self, permission: str, identity: RoleContext) -> bool:
        return identity.has_permission(permission)
