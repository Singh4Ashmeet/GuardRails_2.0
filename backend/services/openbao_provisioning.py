"""Authoritative OpenBao binding provisioning and verification.

This module deliberately uses a provisioning token supplied out of band.  It is
never used by the runtime AppRole resolver and no Secret ID or OpenBao token is
returned from this module or persisted in PostgreSQL.
"""
from __future__ import annotations

import hashlib
import json
import os
import stat
import uuid
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Protocol

import httpx
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from backend.db.models import OpenBaoCluster, TenantOpenBaoBinding
from backend.services.openbao_client import OpenBaoError


class OpenBaoProvisioningError(OpenBaoError):
    """Provisioning failed or the remote configuration did not verify."""


class OpenBaoProvisioningUnavailable(OpenBaoProvisioningError):
    """OpenBao could not be reached or is not ready."""


class SecretIdDelivery(Protocol):
    def deliver(self, binding_id: str, secret_id: str) -> None:
        """Deliver a fresh Secret ID out of band; never return or persist it in PostgreSQL."""


class JsonSecretFileDelivery:
    """Small local-harness delivery sink compatible with the runtime resolver."""

    def __init__(self, path: str | Path) -> None:
        self.path = Path(path)

    def deliver(self, binding_id: str, secret_id: str) -> None:
        if not binding_id or not secret_id:
            raise OpenBaoProvisioningError("Secret ID delivery requires non-empty values.")
        if self.path.exists() and self.path.is_symlink():
            raise OpenBaoProvisioningError("Secret ID file must not be a symbolic link.")
        payload: dict[str, Any] = {}
        if self.path.exists():
            try:
                raw = json.loads(self.path.read_text(encoding="utf-8"))
                payload = raw.get("bindings", raw) if isinstance(raw, dict) else {}
                if not isinstance(payload, dict):
                    payload = {}
            except (OSError, ValueError) as exc:
                raise OpenBaoProvisioningError("Existing Secret ID file is unreadable.") from exc
        payload[binding_id] = secret_id
        self.path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.path.with_name(f".{self.path.name}.{uuid.uuid4().hex}.tmp")
        try:
            tmp.write_text(json.dumps({"bindings": payload}, separators=(",", ":")), encoding="utf-8")
            try:
                os.chmod(tmp, stat.S_IRUSR | stat.S_IWUSR)
            except OSError:
                pass
            os.replace(tmp, self.path)
        finally:
            if tmp.exists():
                tmp.unlink(missing_ok=True)


@dataclass(frozen=True)
class ProvisioningEvidence:
    operation_id: str
    cluster_identity: str
    auth_mount_accessor: str
    entity_id: str
    alias_id: str
    role_id: str
    transit_key_fingerprint: str
    secret_id_accessor: str
    secret_id_expires_at: datetime
    secret_id_num_uses: int
    config_digest: str


@dataclass(frozen=True)
class ProvisioningConfig:
    base_url: str
    provisioning_token: str
    environment: str = ""
    auth_mount: str = "approle"
    transit_mount: str = "transit"
    runtime_policy: str = "tenant-runtime-minimal"
    entity_policy: str = "tenant-transit-self"
    ca_cert_path: str | Path | None = None
    secret_id_ttl_seconds: int = 86400
    secret_id_num_uses: int = 1
    token_ttl_seconds: int = 900

    def __post_init__(self) -> None:
        if not self.base_url.lower().startswith("https://"):
            raise OpenBaoProvisioningError("Provisioning OpenBao URL must use HTTPS.")
        if not self.provisioning_token.strip():
            raise OpenBaoProvisioningError("Dedicated OpenBao provisioning identity is not configured.")
        if self.secret_id_ttl_seconds <= 0 or self.secret_id_num_uses <= 0:
            raise OpenBaoProvisioningError("Secret ID constraints must be positive.")


class OpenBaoProvisioningClient:
    """Least-privilege OpenBao control client; distinct from the runtime client."""

    def __init__(self, config: ProvisioningConfig, *, http: httpx.Client | None = None) -> None:
        self.config = config
        verify: bool | str = True
        if config.ca_cert_path is not None:
            verify = str(config.ca_cert_path)
        self._http = http or httpx.Client(
            base_url=config.base_url.rstrip("/"),
            verify=verify,
            timeout=httpx.Timeout(5.0, connect=3.0),
            follow_redirects=False,
            headers={"X-Vault-Token": config.provisioning_token},
        )
        self._owns_http = http is None

    def close(self) -> None:
        if self._owns_http:
            self._http.close()

    def _request(self, method: str, path: str, *, json_body: dict[str, Any] | None = None) -> dict[str, Any]:
        try:
            response = self._http.request(method, path, json=json_body)
        except httpx.TransportError as exc:
            raise OpenBaoProvisioningUnavailable("OpenBao provisioning request failed.") from exc
        if response.status_code in {502, 503, 504}:
            raise OpenBaoProvisioningUnavailable("OpenBao is unavailable for provisioning.")
        if response.status_code not in {200, 204}:
            if response.status_code == 404:
                raise OpenBaoProvisioningError(f"OpenBao resource not found at {path}.")
            if response.status_code == 403:
                raise OpenBaoProvisioningError("Provisioning identity was denied by OpenBao.")
            raise OpenBaoProvisioningError(f"OpenBao provisioning request returned {response.status_code}.")
        if response.status_code == 204:
            return {}
        try:
            body = response.json()
        except ValueError as exc:
            raise OpenBaoProvisioningError("OpenBao returned malformed provisioning JSON.") from exc
        if not isinstance(body, dict):
            raise OpenBaoProvisioningError("OpenBao returned an invalid provisioning response.")
        return body

    def _get(self, path: str) -> dict[str, Any]:
        return self._request("GET", path)

    def _write(self, path: str, body: dict[str, Any]) -> dict[str, Any]:
        return self._request("POST", path, json_body=body)

    def _put(self, path: str, body: dict[str, Any]) -> dict[str, Any]:
        return self._request("PUT", path, json_body=body)

    def _ensure_policy(self, name: str, policy: str) -> None:
        try:
            current = self._get(f"/v1/sys/policies/acl/{name}").get("data", {})
            remote = current.get("policy") if isinstance(current, dict) else None
            if not isinstance(remote, str) or _policy_digest(remote) != _policy_digest(policy):
                raise OpenBaoProvisioningError(f"OpenBao policy {name!r} does not match the approved policy.")
        except OpenBaoProvisioningError as exc:
            if "not found" not in str(exc):
                raise
            self._put(f"/v1/sys/policies/acl/{name}", {"policy": policy})

    def provision_and_verify(
        self,
        binding: TenantOpenBaoBinding,
        cluster: OpenBaoCluster,
        delivery: SecretIdDelivery,
        *,
        operation_id: str | None = None,
    ) -> ProvisioningEvidence:
        op_id = operation_id or uuid.uuid4().hex
        if self.config.environment and cluster.environment != self.config.environment:
            raise OpenBaoProvisioningError("Registered cluster environment does not match provisioning configuration.")
        expected_key = f"{cluster.environment}--{binding.tenant_id}--kek"
        if binding.transit_key_name != expected_key:
            raise OpenBaoProvisioningError("Binding Transit key name is not the server-derived tenant key.")
        if binding.approle_name != binding.tenant_id and not binding.approle_name.startswith(f"{binding.tenant_id}_"):
            raise OpenBaoProvisioningError("Binding AppRole name is not tenant-scoped.")
        if cluster.transit_mount != self.config.transit_mount:
            raise OpenBaoProvisioningError("Binding Transit mount is not the configured server mount.")
        health = self._get("/v1/sys/health")
        health_data = health.get("data", health)
        cluster_identity = health_data.get("cluster_id") if isinstance(health_data, dict) else None
        if not isinstance(cluster_identity, str) or not cluster_identity:
            raise OpenBaoProvisioningError("OpenBao health response did not provide a cluster identity.")
        if cluster.openbao_cluster_id != cluster_identity:
            raise OpenBaoProvisioningError("OpenBao cluster identity does not match the registered cluster.")
        if health_data.get("sealed") is True:
            raise OpenBaoProvisioningUnavailable("OpenBao is sealed.")

        mounts = self._get("/v1/sys/auth").get("data", {})
        mount_path = self.config.auth_mount.rstrip("/") + "/"
        mount = mounts.get(mount_path) if isinstance(mounts, dict) else None
        if not isinstance(mount, dict) or mount.get("type") != "approle":
            raise OpenBaoProvisioningError("Configured OpenBao auth mount is not an AppRole mount.")
        accessor = mount.get("accessor")
        if not isinstance(accessor, str) or accessor != cluster.approle_mount_accessor:
            raise OpenBaoProvisioningError("OpenBao AppRole mount accessor mismatch.")

        role_path = f"/v1/auth/{self.config.auth_mount}/role/{binding.approle_name}"
        created_role = False
        try:
            role_body = self._get(role_path)
        except OpenBaoProvisioningError as exc:
            if "not found" not in str(exc):
                raise
            self._write(role_path, {
                "policies": self.config.runtime_policy,
                "bind_secret_id": True,
                "secret_id_ttl": f"{self.config.secret_id_ttl_seconds}s",
                "secret_id_num_uses": self.config.secret_id_num_uses,
                "token_ttl": f"{self.config.token_ttl_seconds}s",
                "token_max_ttl": f"{self.config.token_ttl_seconds}s",
                "token_num_uses": 0,
            })
            role_body = self._get(role_path)
            created_role = True
        role_id_body = self._get(f"{role_path}/role-id")
        remote_role_id = role_id_body.get("data", {}).get("role_id")
        if not isinstance(remote_role_id, str) or not remote_role_id:
            raise OpenBaoProvisioningError("OpenBao AppRole did not return a Role ID.")
        if not created_role and remote_role_id != binding.approle_role_id:
            raise OpenBaoProvisioningError("OpenBao AppRole Role ID mismatch.")
        if created_role:
            binding.approle_role_id = remote_role_id
        role_data = role_body.get("data", {})
        if role_data.get("bind_secret_id") is False:
            raise OpenBaoProvisioningError("OpenBao AppRole must require a Secret ID.")
        policies = role_data.get("token_policies", role_data.get("policies", []))
        if isinstance(policies, str):
            policies = [item.strip() for item in policies.split(",") if item.strip()]
        if self.config.runtime_policy not in policies or "default" in policies:
            raise OpenBaoProvisioningError("OpenBao AppRole runtime policy set is invalid.")

        created_entity = False
        try:
            entity_body = self._get(f"/v1/identity/entity/id/{binding.openbao_entity_id}")
        except OpenBaoProvisioningError as exc:
            if "not found" not in str(exc):
                raise
            entity_body = self._write("/v1/identity/entity", {"name": binding.tenant_id})
            entity_data = entity_body.get("data", {})
            actual_entity_id = entity_data.get("id")
            if not isinstance(actual_entity_id, str) or not actual_entity_id:
                raise OpenBaoProvisioningError("OpenBao did not return a created Entity ID.")
            binding.openbao_entity_id = actual_entity_id
            entity_body = self._get(f"/v1/identity/entity/id/{actual_entity_id}")
            created_entity = True
        entity_data = entity_body.get("data", {})
        if entity_data.get("id") not in {None, binding.openbao_entity_id}:
            raise OpenBaoProvisioningError("OpenBao Entity ID mismatch.")
        entity_metadata = entity_data.get("metadata", {})
        entity_name = entity_data.get("name")
        if not (
            entity_name == binding.tenant_id
            or (isinstance(entity_metadata, dict) and entity_metadata.get("tenant_id") == binding.tenant_id)
        ):
            raise OpenBaoProvisioningError("OpenBao Entity is not owned by the binding tenant.")
        aliases = entity_data.get("aliases", {})
        alias_id = None
        if isinstance(aliases, dict):
            alias_candidates = aliases.items()
        elif isinstance(aliases, list):
            alias_candidates = ((alias.get("id", ""), alias) for alias in aliases if isinstance(alias, dict))
        else:
            alias_candidates = ()
        for candidate_id, alias in alias_candidates:
            if isinstance(alias, dict) and alias.get("mount_accessor") == accessor:
                if alias.get("name") != binding.approle_role_id or alias.get("canonical_id") != binding.openbao_entity_id:
                    raise OpenBaoProvisioningError("OpenBao Entity alias does not match the binding.")
                alias_id = str(candidate_id)
        if alias_id is None:
            alias_body = self._write("/v1/identity/entity-alias", {
                "name": binding.approle_role_id,
                "mount_accessor": accessor,
                "canonical_id": binding.openbao_entity_id,
            })
            alias_id = str(alias_body.get("data", {}).get("id", ""))
            if not alias_id:
                raise OpenBaoProvisioningError("OpenBao did not return an Entity alias ID.")

        key_name = binding.transit_key_name
        transit_mount = cluster.transit_mount.rstrip("/") + "/"
        transit_mounts = self._get("/v1/sys/mounts").get("data", {})
        transit = transit_mounts.get(transit_mount) if isinstance(transit_mounts, dict) else None
        if not isinstance(transit, dict) or transit.get("type") != "transit":
            raise OpenBaoProvisioningError("Configured OpenBao Transit mount is invalid.")
        try:
            key_body = self._get(f"/v1/{cluster.transit_mount}/keys/{key_name}")
        except OpenBaoProvisioningError as exc:
            if "not found" not in str(exc):
                raise
            self._write(f"/v1/{cluster.transit_mount}/keys/{key_name}", {"type": "aes256-gcm96"})
            key_body = self._get(f"/v1/{cluster.transit_mount}/keys/{key_name}")
        key_data = key_body.get("data", {})
        keys = key_data.get("keys", {}) if isinstance(key_data, dict) else {}
        if not isinstance(keys, dict) or not keys:
            raise OpenBaoProvisioningError("OpenBao Transit key metadata is missing.")
        key_fingerprint = _policy_digest(json.dumps(key_data, sort_keys=True, separators=(",", ":")))

        verification_policy = _runtime_policy(cluster.transit_mount, key_name)
        entity_policy = _entity_policy(cluster.transit_mount, key_name)
        self._ensure_policy(self.config.runtime_policy, verification_policy)
        self._ensure_policy(self.config.entity_policy, entity_policy)
        entity_policies = entity_data.get("policies", [])
        if isinstance(entity_policies, str):
            entity_policies = [item.strip() for item in entity_policies.split(",") if item.strip()]
        if self.config.entity_policy not in entity_policies:
            entity_policies = list(entity_policies) if isinstance(entity_policies, list) else []
            entity_policies.append(self.config.entity_policy)
            self._write(
                f"/v1/identity/entity/id/{binding.openbao_entity_id}",
                {"policies": entity_policies},
            )

        verification_secret = self._write(f"{role_path}/secret-id", {
            "ttl": "300s", "num_uses": 1,
        }).get("data", {})
        self._verify_login(binding, verification_secret)
        delivered = self._write(f"{role_path}/secret-id", {
            "ttl": f"{self.config.secret_id_ttl_seconds}s",
            "num_uses": self.config.secret_id_num_uses,
        }).get("data", {})
        secret_id = delivered.get("secret_id")
        secret_accessor = delivered.get("secret_id_accessor")
        if not isinstance(secret_id, str) or not isinstance(secret_accessor, str):
            raise OpenBaoProvisioningError("OpenBao did not return a valid Secret ID delivery.")
        try:
            delivery.deliver(binding.id, secret_id)
        except Exception as exc:
            try:
                self._write(
                    f"/v1/auth/{self.config.auth_mount}/role/{binding.approle_name}/secret-id-accessor/destroy",
                    {"secret_id_accessor": secret_accessor},
                )
            except OpenBaoProvisioningError:
                pass
            raise OpenBaoProvisioningError("Runtime Secret ID delivery failed and was revoked where possible.") from exc
        expires = datetime.now(timezone.utc) + timedelta(seconds=self.config.secret_id_ttl_seconds)
        digest = _config_digest(cluster_identity, accessor, binding, alias_id, key_fingerprint)
        return ProvisioningEvidence(
            operation_id=op_id,
            cluster_identity=cluster_identity,
            auth_mount_accessor=accessor,
            entity_id=binding.openbao_entity_id,
            alias_id=alias_id,
            role_id=binding.approle_role_id,
            transit_key_fingerprint=key_fingerprint,
            secret_id_accessor=secret_accessor,
            secret_id_expires_at=expires,
            secret_id_num_uses=self.config.secret_id_num_uses,
            config_digest=digest,
        )

    def _verify_login(self, binding: TenantOpenBaoBinding, secret: dict[str, Any]) -> None:
        role_id = binding.approle_role_id
        secret_id = secret.get("secret_id")
        if not isinstance(secret_id, str):
            raise OpenBaoProvisioningError("OpenBao verification Secret ID was malformed.")
        body = self._write(f"/v1/auth/{self.config.auth_mount}/login", {"role_id": role_id, "secret_id": secret_id})
        auth = body.get("auth", {})
        token = auth.get("client_token")
        entity_id = auth.get("entity_id")
        policies = auth.get("policies", [])
        if not isinstance(token, str) or not token or entity_id != binding.openbao_entity_id:
            raise OpenBaoProvisioningError("OpenBao AppRole login Entity verification failed.")
        if self.config.runtime_policy not in policies or "default" in policies:
            raise OpenBaoProvisioningError("OpenBao runtime token policy verification failed.")
        try:
            lookup = self._http.get(
                "/v1/auth/token/lookup-self",
                headers={"X-Vault-Token": token},
            )
        except httpx.TransportError as exc:
            raise OpenBaoProvisioningUnavailable("OpenBao token verification failed.") from exc
        if lookup.status_code != 200:
            raise OpenBaoProvisioningError("OpenBao token lookup-self verification failed.")
        try:
            lookup_data = lookup.json().get("data", {})
        except ValueError as exc:
            raise OpenBaoProvisioningError("OpenBao token verification response was malformed.") from exc
        if (
            lookup_data.get("entity_id") != binding.openbao_entity_id
            or self.config.runtime_policy not in lookup_data.get("policies", [])
            or self.config.entity_policy not in lookup_data.get("identity_policies", [])
            or "default" in lookup_data.get("policies", [])
            or not isinstance(lookup_data.get("ttl"), int)
            or lookup_data.get("ttl", 0) <= 0
        ):
            raise OpenBaoProvisioningError("OpenBao token identity or policy verification failed.")

    def provision_binding(self, db: AsyncSession, binding_id: str, delivery: SecretIdDelivery) -> ProvisioningEvidence:
        raise RuntimeError("Use provision_binding() async function with an injected client.")


async def provision_binding(
    db: AsyncSession,
    binding_id: str,
    *,
    client: OpenBaoProvisioningClient,
    delivery: SecretIdDelivery,
) -> ProvisioningEvidence:
    row = (await db.execute(
        select(TenantOpenBaoBinding, OpenBaoCluster)
        .join(OpenBaoCluster, TenantOpenBaoBinding.cluster_id == OpenBaoCluster.id)
        .where(TenantOpenBaoBinding.id == binding_id)
        .with_for_update()
    )).one_or_none()
    if row is None:
        raise OpenBaoProvisioningError("Tenant OpenBao binding was not found.")
    binding, cluster = row
    if binding.status in {"active", "deprovisioned"}:
        raise OpenBaoProvisioningError("Only an unverified binding may be provisioned.")
    if (
        binding.provisioning_state == "verified"
        and binding.verified_at is not None
        and binding.provisioning_config_digest
        and binding.remote_cluster_identity
        and binding.remote_entity_alias_id
        and binding.remote_key_fingerprint
        and binding.secret_id_accessor
        and binding.secret_id_expires_at is not None
    ):
        return ProvisioningEvidence(
            operation_id=binding.provisioning_operation_id or "",
            cluster_identity=binding.remote_cluster_identity,
            auth_mount_accessor=cluster.approle_mount_accessor,
            entity_id=binding.openbao_entity_id,
            alias_id=binding.remote_entity_alias_id,
            role_id=binding.approle_role_id,
            transit_key_fingerprint=binding.remote_key_fingerprint,
            secret_id_accessor=binding.secret_id_accessor,
            secret_id_expires_at=binding.secret_id_expires_at,
            secret_id_num_uses=int(binding.secret_id_num_uses or 0),
            config_digest=binding.provisioning_config_digest,
        )
    if binding.provisioning_state == "provisioning":
        raise OpenBaoProvisioningError("Binding provisioning is already in progress.")
    binding.provisioning_state = "provisioning"
    binding.provisioning_attempts = int(binding.provisioning_attempts or 0) + 1
    binding.provisioning_operation_id = uuid.uuid4().hex
    await db.flush()
    # Commit the lease before contacting OpenBao so a second worker cannot
    # concurrently perform the same remote mutations.
    await db.commit()
    try:
        evidence = client.provision_and_verify(binding, cluster, delivery, operation_id=binding.provisioning_operation_id)
    except Exception as exc:
        binding.provisioning_state = "failed"
        binding.provisioning_last_error = str(exc)[:500]
        await db.flush()
        await db.commit()
        raise
    binding.provisioning_state = "verified"
    binding.provisioning_last_error = None
    binding.verified_at = datetime.now(timezone.utc)
    binding.provisioning_config_digest = evidence.config_digest
    binding.remote_cluster_identity = evidence.cluster_identity
    binding.remote_entity_alias_id = evidence.alias_id
    binding.remote_key_fingerprint = evidence.transit_key_fingerprint
    binding.secret_id_accessor = evidence.secret_id_accessor
    binding.secret_id_expires_at = evidence.secret_id_expires_at
    binding.secret_id_num_uses = evidence.secret_id_num_uses
    await db.flush()
    return evidence


def _policy_digest(policy: str) -> str:
    return hashlib.sha256(" ".join(policy.split()).encode()).hexdigest()


def _runtime_policy(mount: str, key: str) -> str:
    return f'''path "{mount}/encrypt/{key}" {{ capabilities = ["update"] }}\npath "{mount}/decrypt/{key}" {{ capabilities = ["update"] }}\npath "auth/token/lookup-self" {{ capabilities = ["read"] }}'''


def _entity_policy(mount: str, key: str) -> str:
    return f'''path "{mount}/encrypt/{key}" {{ capabilities = ["update"] }}\npath "{mount}/decrypt/{key}" {{ capabilities = ["update"] }}'''


def _config_digest(cluster: str, accessor: str, binding: TenantOpenBaoBinding, alias: str, key: str) -> str:
    material = "|".join((cluster, accessor, binding.openbao_entity_id, alias, binding.approle_role_id, binding.transit_key_name, key))
    return hashlib.sha256(material.encode()).hexdigest()
