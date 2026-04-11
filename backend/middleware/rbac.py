"""
Role-based access control helpers for GuardAxis operator workflows.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

import yaml
from fastapi import Depends, HTTPException, status

from config.settings import settings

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
    """Resolved operator identity and permissions."""

    analyst_id: str
    email: str
    roles: list[str]
    permissions: set[str] = field(default_factory=set)
    auth_type: str = "session"
    session_token: str | None = None

    def has_permission(self, permission: str) -> bool:
        return "*" in self.permissions or permission in self.permissions

    def has_any_role(self, *role_names: str) -> bool:
        requested = {role.upper() for role in role_names}
        return any(role.upper() in requested for role in self.roles)


def permissions_for_roles(roles: list[str]) -> set[str]:
    """Resolve the union of permissions for the given roles."""
    permissions: set[str] = set()
    for role in roles:
        permissions.update(ROLE_PERMISSIONS.get(role.upper(), []))
    return permissions


def build_role_context(
    *,
    analyst_id: str,
    email: str,
    roles: list[str],
    auth_type: str,
    session_token: str | None = None,
) -> RoleContext:
    """Create a permission-bearing role context."""
    normalized_roles = [role.upper() for role in roles] or ["ANALYST"]
    return RoleContext(
        analyst_id=analyst_id,
        email=email,
        roles=normalized_roles,
        permissions=permissions_for_roles(normalized_roles),
        auth_type=auth_type,
        session_token=session_token,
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
