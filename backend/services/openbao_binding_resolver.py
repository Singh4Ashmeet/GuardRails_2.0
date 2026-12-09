"""
Runtime Tenant OpenBao Binding Resolver & Secret-File Credential Provider (Q2.1.3.5 Loop 1).

Security invariants:
- Queries TenantOpenBaoBinding + OpenBaoCluster through the caller's RLS-enforced
  AsyncSession (guardaxis_app); never bypasses PostgreSQL RLS.
- Never stores or persists AppRole secret_id in PostgreSQL.
- Never exposes secret_id in __repr__, exceptions, logs, or API responses.
- Does not cache secret_id indefinitely in memory; reads fresh from the secret file
  so credential replacement and rotation take effect immediately.
- Rejects symlinks and non-regular files via is_symlink()/lstat()/O_NOFOLLOW+fstat().
- Windows operational prerequisite: NTFS ACLs are NOT programmatically verified;
  Windows deployments must disable ACL inheritance, remove Users/Everyone, and grant
  read access solely to the service account running GuardAxis.
- Delegates OpenBao authentication and identity/policy verification to OpenBaoTransitClient.
"""
from __future__ import annotations

import json
import os
import stat
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from sqlalchemy import select, text
from sqlalchemy.ext.asyncio import AsyncSession

from backend.db.models import OpenBaoCluster, TenantOpenBaoBinding
from backend.services.openbao_client import (
    AppRoleCredential,
    AuthenticatedTenantContext,
    OpenBaoAuthenticationError,
    OpenBaoAuthorizationError,
    OpenBaoConfigError,
    OpenBaoTransitClient,
    OpenBaoValidationError,
    TenantCredentialProvider,
    build_transit_key_name,
)


@dataclass(frozen=True)
class ResolvedTenantBinding:
    """Validated active tenant-to-OpenBao binding metadata (contains no secret_id)."""

    binding_id: str
    tenant_id: str
    cluster_id: str
    cluster_key: str
    environment: str
    openbao_cluster_id: str
    transit_mount: str
    openbao_entity_id: str
    approle_name: str
    approle_role_id: str
    transit_key_name: str

    def __repr__(self) -> str:
        return (
            f"ResolvedTenantBinding(binding_id={self.binding_id!r}, tenant_id={self.tenant_id!r}, "
            f"cluster_id={self.cluster_id!r}, environment={self.environment!r})"
        )


class SecretFileCredentialProvider:
    """
    Out-of-band file-based AppRole secret_id provider.

    Expected JSON formats:
    - {"bindings": {"<binding_id>": "<secret_id>"}}
    - {"<binding_id>": "<secret_id>"}
    """

    def __init__(self, secret_file_path: str | Path) -> None:
        if not isinstance(secret_file_path, (str, Path)) or not str(secret_file_path).strip():
            raise OpenBaoConfigError("OpenBao AppRole secret file path is required.")
        self._path = Path(str(secret_file_path).strip())

    def __repr__(self) -> str:
        return f"SecretFileCredentialProvider(path={str(self._path)!r})"

    def _load_bindings_map(self) -> dict[str, str]:
        try:
            if self._path.is_symlink():
                raise OpenBaoAuthenticationError(
                    "OpenBao AppRole secret file must not be a symbolic link."
                )
            lst = self._path.lstat()
        except OpenBaoAuthenticationError:
            raise
        except OSError as exc:
            raise OpenBaoAuthenticationError(
                "Configured OpenBao AppRole secret file is missing or inaccessible."
            ) from exc

        if not stat.S_ISREG(lst.st_mode):
            raise OpenBaoAuthenticationError(
                "Configured OpenBao AppRole secret file must be a regular file."
            )

        try:
            if os.name != "nt" and hasattr(os, "O_NOFOLLOW"):
                fd = os.open(self._path, os.O_RDONLY | os.O_NOFOLLOW)
                try:
                    fst = os.fstat(fd)
                    if not stat.S_ISREG(fst.st_mode):
                        raise OpenBaoAuthenticationError(
                            "Configured OpenBao AppRole secret file must be a regular file."
                        )
                    if (fst.st_mode & (stat.S_IRWXG | stat.S_IRWXO)) != 0:
                        raise OpenBaoAuthenticationError(
                            "OpenBao AppRole secret file has overly permissive group/world permissions."
                        )
                    with os.fdopen(fd, "r", encoding="utf-8") as handle:
                        fd = -1
                        raw_text = handle.read()
                finally:
                    if fd >= 0:
                        os.close(fd)
            else:
                if os.name != "nt" and (lst.st_mode & (stat.S_IRWXG | stat.S_IRWXO)) != 0:
                    raise OpenBaoAuthenticationError(
                        "OpenBao AppRole secret file has overly permissive group/world permissions."
                    )
                with open(self._path, "r", encoding="utf-8") as handle:
                    fst = os.fstat(handle.fileno())
                    if not stat.S_ISREG(fst.st_mode):
                        raise OpenBaoAuthenticationError(
                            "Configured OpenBao AppRole secret file must be a regular file."
                        )
                    raw_text = handle.read()
            payload: Any = json.loads(raw_text)
        except OpenBaoAuthenticationError:
            raise
        except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise OpenBaoAuthenticationError("Failed to read or parse OpenBao AppRole secret file.") from exc

        if not isinstance(payload, dict):
            raise OpenBaoAuthenticationError("OpenBao AppRole secret file must contain a JSON object.")

        if "root_token" in payload:
            raise OpenBaoAuthenticationError("Forbidden root_token field in runtime OpenBao secret file.")

        raw_map: Any = payload.get("bindings") if "bindings" in payload else payload
        if not isinstance(raw_map, dict):
            raise OpenBaoAuthenticationError("OpenBao AppRole secret file bindings must be a JSON object.")

        cleaned: dict[str, str] = {}
        for key, val in raw_map.items():
            if not isinstance(key, str) or not key.strip():
                raise OpenBaoAuthenticationError("Invalid binding key in OpenBao AppRole secret file.")
            if not isinstance(val, str) or not val.strip():
                raise OpenBaoAuthenticationError(
                    f"Invalid secret_id entry for binding {key!r} in OpenBao AppRole secret file."
                )
            cleaned[key.strip()] = val.strip()
        return cleaned

    def get_secret_id(self, binding_id: str) -> str:
        """Read and return the current AppRole secret_id for the given binding_id."""
        if not isinstance(binding_id, str) or not binding_id.strip():
            raise OpenBaoValidationError("binding_id is required to resolve AppRole secret_id.")
        bindings_map = self._load_bindings_map()
        secret_id = bindings_map.get(binding_id.strip())
        if not secret_id:
            raise OpenBaoAuthenticationError(
                f"No AppRole secret_id configured for binding {binding_id!r}."
            )
        return secret_id


class _BindingScopedCredentialProvider:
    """TenantCredentialProvider bound to a single validated ResolvedTenantBinding."""

    def __init__(
        self,
        binding: ResolvedTenantBinding,
        secret_provider: SecretFileCredentialProvider,
    ) -> None:
        self._binding = binding
        self._secret_provider = secret_provider

    def __repr__(self) -> str:
        return f"_BindingScopedCredentialProvider(binding_id={self._binding.binding_id!r})"

    def get_credentials(self, context: AuthenticatedTenantContext) -> AppRoleCredential:
        if not isinstance(context, AuthenticatedTenantContext):
            raise OpenBaoValidationError("AuthenticatedTenantContext is required.")
        if context.tenant_id != self._binding.tenant_id or context.environment != self._binding.environment:
            raise OpenBaoAuthorizationError("Tenant context does not match resolved OpenBao binding.")
        secret_id = self._secret_provider.get_secret_id(self._binding.binding_id)
        return AppRoleCredential(
            role_id=self._binding.approle_role_id,
            secret_id=secret_id,
            expected_entity_id=self._binding.openbao_entity_id,
        )


class DatabaseTenantBindingResolver:
    """
    Resolve an active tenant OpenBao binding under PostgreSQL RLS and pair it
    with out-of-band AppRole secret_id credentials.
    """

    def __init__(self, secret_provider: SecretFileCredentialProvider) -> None:
        self._secret_provider = secret_provider

    async def resolve_active_binding(
        self,
        db: AsyncSession,
        context: AuthenticatedTenantContext,
        *,
        lock_for_share: bool = False,
    ) -> ResolvedTenantBinding:
        if not isinstance(context, AuthenticatedTenantContext):
            raise OpenBaoValidationError("AuthenticatedTenantContext is required.")

        stmt = (
            select(TenantOpenBaoBinding, OpenBaoCluster)
            .join(OpenBaoCluster, TenantOpenBaoBinding.cluster_id == OpenBaoCluster.id)
            .where(TenantOpenBaoBinding.tenant_id == context.tenant_id)
            .where(OpenBaoCluster.environment == context.environment)
            .where(TenantOpenBaoBinding.status == "active")
            .where(TenantOpenBaoBinding.provisioning_state == "verified")
            .where(OpenBaoCluster.status == "active")
        )
        rows = (await db.execute(stmt)).all()

        if not rows:
            raise OpenBaoAuthorizationError(
                "No active OpenBao binding on an active cluster for authenticated tenant."
            )
        if len(rows) > 1:
            raise OpenBaoAuthorizationError(
                "Multiple active OpenBao bindings found for authenticated tenant."
            )

        binding, cluster = rows[0]
        if binding.tenant_id != context.tenant_id or cluster.environment != context.environment:
            raise OpenBaoAuthorizationError("Resolved OpenBao binding failed tenant/environment verification.")
        if (
            binding.status != "active"
            or binding.provisioning_state != "verified"
            or binding.verified_at is None
            or not binding.provisioning_config_digest
            or cluster.status != "active"
        ):
            raise OpenBaoAuthorizationError("OpenBao binding or cluster is not active.")

        if lock_for_share:
            bind = db.get_bind() if hasattr(db, "get_bind") else None
            if bind is not None and bind.dialect.name == "postgresql":
                locked = (
                    await db.execute(
                        text(
                            "SELECT public.fn_lock_active_binding_for_share("
                            "CAST(:tenant_id AS varchar), CAST(:binding_id AS varchar))"
                        ),
                        {"tenant_id": context.tenant_id, "binding_id": binding.id},
                    )
                ).scalar_one()
                if not locked:
                    raise OpenBaoAuthorizationError(
                        "OpenBao binding is no longer active for export."
                    )

        expected_key_name = build_transit_key_name(context)
        if binding.transit_key_name != expected_key_name:
            raise OpenBaoAuthorizationError("Resolved OpenBao binding transit_key_name mismatch.")
        if not binding.approle_role_id or not binding.approle_role_id.strip():
            raise OpenBaoAuthorizationError("Resolved OpenBao binding missing approle_role_id.")
        if not binding.openbao_entity_id or not binding.openbao_entity_id.strip():
            raise OpenBaoAuthorizationError("Resolved OpenBao binding missing openbao_entity_id.")

        return ResolvedTenantBinding(
            binding_id=binding.id,
            tenant_id=binding.tenant_id,
            cluster_id=cluster.id,
            cluster_key=cluster.cluster_key,
            environment=cluster.environment,
            openbao_cluster_id=cluster.openbao_cluster_id,
            transit_mount=cluster.transit_mount,
            openbao_entity_id=binding.openbao_entity_id,
            approle_name=binding.approle_name,
            approle_role_id=binding.approle_role_id,
            transit_key_name=binding.transit_key_name,
        )

    async def resolve_binding_for_decrypt(
        self,
        db: AsyncSession,
        context: AuthenticatedTenantContext,
        *,
        binding_id: str,
        cluster_id: str,
        transit_key_name: str,
    ) -> ResolvedTenantBinding:
        """
        Resolve a tenant binding strictly for decrypt-only operations.

        Allowed binding statuses:
        - 'active' on an 'active' cluster.
        - 'cleanup_pending' on an 'active' or 'draining' cluster ONLY when a
          non-deprovisioned rotation successor exists (migrated_from_binding_id == binding.id).

        Explicitly rejected: 'pending', 'rotating', 'suspended', 'cleanup_verified',
        'deprovisioned', non-rotated 'cleanup_pending', and 'retired' clusters.
        """
        if not isinstance(context, AuthenticatedTenantContext):
            raise OpenBaoValidationError("AuthenticatedTenantContext is required.")
        if not isinstance(binding_id, str) or not binding_id.strip():
            raise OpenBaoValidationError("binding_id is required for historical decryption.")
        if not isinstance(cluster_id, str) or not cluster_id.strip():
            raise OpenBaoValidationError("cluster_id is required for historical decryption.")
        if not isinstance(transit_key_name, str) or not transit_key_name.strip():
            raise OpenBaoValidationError("transit_key_name is required for historical decryption.")

        stmt = (
            select(TenantOpenBaoBinding, OpenBaoCluster)
            .join(OpenBaoCluster, TenantOpenBaoBinding.cluster_id == OpenBaoCluster.id)
            .where(TenantOpenBaoBinding.id == binding_id.strip())
            .where(TenantOpenBaoBinding.tenant_id == context.tenant_id)
            .where(OpenBaoCluster.id == cluster_id.strip())
            .where(OpenBaoCluster.environment == context.environment)
        )
        rows = (await db.execute(stmt)).all()
        if not rows:
            raise OpenBaoAuthorizationError(
                "Referenced OpenBao binding not found for authenticated tenant."
            )
        if len(rows) > 1:
            raise OpenBaoAuthorizationError("Ambiguous OpenBao binding lookup.")

        binding, cluster = rows[0]
        if binding.tenant_id != context.tenant_id or cluster.environment != context.environment:
            raise OpenBaoAuthorizationError("Resolved OpenBao binding failed tenant/environment verification.")

        if binding.status == "active":
            if cluster.status != "active":
                raise OpenBaoAuthorizationError("OpenBao cluster is not active.")
        elif binding.status == "cleanup_pending":
            if cluster.status not in ("active", "draining"):
                raise OpenBaoAuthorizationError("Historical OpenBao cluster is retired.")
            successor_stmt = (
                select(TenantOpenBaoBinding.id)
                .where(TenantOpenBaoBinding.tenant_id == context.tenant_id)
                .where(TenantOpenBaoBinding.migrated_from_binding_id == binding.id)
                .where(TenantOpenBaoBinding.status.in_(("active", "cleanup_pending")))
                .limit(1)
            )
            successor = (await db.execute(successor_stmt)).scalar_one_or_none()
            if successor is None:
                raise OpenBaoAuthorizationError(
                    "Historical OpenBao binding is not a retained rotation predecessor."
                )
        else:
            raise OpenBaoAuthorizationError(
                f"OpenBao binding status {binding.status!r} is not permitted for decryption."
            )

        expected_key_name = build_transit_key_name(context)
        if binding.transit_key_name != expected_key_name or transit_key_name.strip() != expected_key_name:
            raise OpenBaoAuthorizationError("Resolved OpenBao binding transit_key_name mismatch.")
        if not binding.approle_role_id or not binding.approle_role_id.strip():
            raise OpenBaoAuthorizationError("Resolved OpenBao binding missing approle_role_id.")
        if not binding.openbao_entity_id or not binding.openbao_entity_id.strip():
            raise OpenBaoAuthorizationError("Resolved OpenBao binding missing openbao_entity_id.")

        return ResolvedTenantBinding(
            binding_id=binding.id,
            tenant_id=binding.tenant_id,
            cluster_id=cluster.id,
            cluster_key=cluster.cluster_key,
            environment=cluster.environment,
            openbao_cluster_id=cluster.openbao_cluster_id,
            transit_mount=cluster.transit_mount,
            openbao_entity_id=binding.openbao_entity_id,
            approle_name=binding.approle_name,
            approle_role_id=binding.approle_role_id,
            transit_key_name=binding.transit_key_name,
        )

    def build_credential_provider(self, binding: ResolvedTenantBinding) -> TenantCredentialProvider:
        """Create a binding-scoped TenantCredentialProvider using the out-of-band secret file."""
        return _BindingScopedCredentialProvider(binding, self._secret_provider)

    def verify_runtime_identity(
        self,
        client: OpenBaoTransitClient,
        context: AuthenticatedTenantContext,
    ) -> None:
        """Authenticate and verify remote OpenBao Entity ID and runtime policies."""
        client.verify_runtime_identity(context)
