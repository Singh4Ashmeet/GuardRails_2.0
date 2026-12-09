from __future__ import annotations

import json

import httpx
import pytest

from backend.db.models import OpenBaoCluster, TenantOpenBaoBinding
from backend.services.openbao_provisioning import (
    OpenBaoProvisioningClient,
    OpenBaoProvisioningError,
    ProvisioningConfig,
)


class _Sink:
    def __init__(self) -> None:
        self.values: dict[str, str] = {}

    def deliver(self, binding_id: str, secret_id: str) -> None:
        self.values[binding_id] = secret_id


def _objects() -> tuple[TenantOpenBaoBinding, OpenBaoCluster]:
    cluster = OpenBaoCluster(
        id="cluster-1", cluster_key="cluster", environment="test",
        openbao_cluster_id="cluster-identity", approle_mount_accessor="auth_approle_1",
        transit_mount="transit", status="active",
    )
    binding = TenantOpenBaoBinding(
        id="binding-1", tenant_id="tenant-1", cluster_id="cluster-1",
        openbao_entity_id="entity-1", approle_name="tenant-1",
        approle_role_id="role-1", transit_key_name="test--tenant-1--kek", status="pending",
    )
    return binding, cluster


def _client(handler):
    cfg = ProvisioningConfig(
        base_url="https://openbao.test", provisioning_token="provisioning-token",
        auth_mount="approle", transit_mount="transit",
    )
    http = httpx.Client(base_url=cfg.base_url, transport=httpx.MockTransport(handler))
    return OpenBaoProvisioningClient(cfg, http=http)


def test_provisioning_verifies_remote_identity_and_delivers_secret_id_without_returning_it() -> None:
    binding, cluster = _objects()
    sink = _Sink()
    cfg = ProvisioningConfig(
        base_url="https://openbao.test", provisioning_token="provisioning-token",
        auth_mount="approle", transit_mount="transit",
    )
    runtime_policy = 'path "transit/encrypt/test--tenant-1--kek" { capabilities = ["update"] }\npath "transit/decrypt/test--tenant-1--kek" { capabilities = ["update"] }\npath "auth/token/lookup-self" { capabilities = ["read"] }'
    entity_policy = 'path "transit/encrypt/test--tenant-1--kek" { capabilities = ["update"] }\npath "transit/decrypt/test--tenant-1--kek" { capabilities = ["update"] }'
    calls: list[tuple[str, str]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append((request.method, request.url.path))
        path = request.url.path
        if path == "/v1/sys/health":
            return httpx.Response(200, json={"data": {"cluster_id": "cluster-identity", "sealed": False}})
        if path == "/v1/sys/auth":
            return httpx.Response(200, json={"data": {"approle/": {"type": "approle", "accessor": "auth_approle_1"}}})
        if path.endswith("/role/tenant-1") and request.method == "GET":
            return httpx.Response(200, json={"data": {"token_policies": ["tenant-runtime-minimal"], "bind_secret_id": True}})
        if path.endswith("/role/tenant-1/role-id"):
            return httpx.Response(200, json={"data": {"role_id": "role-1"}})
        if path == "/v1/identity/entity/id/entity-1":
            return httpx.Response(200, json={"data": {"id": "entity-1", "name": "tenant-1", "policies": ["tenant-transit-self"], "aliases": {"alias-1": {"name": "role-1", "mount_accessor": "auth_approle_1", "canonical_id": "entity-1"}}}})
        if path == "/v1/sys/mounts":
            return httpx.Response(200, json={"data": {"transit/": {"type": "transit"}}})
        if path == "/v1/transit/keys/test--tenant-1--kek":
            return httpx.Response(200, json={"data": {"keys": {"1": {"key_type": "aes256-gcm96"}}}})
        if path == "/v1/sys/policies/acl/tenant-runtime-minimal":
            return httpx.Response(200, json={"data": {"policy": runtime_policy}})
        if path == "/v1/sys/policies/acl/tenant-transit-self":
            return httpx.Response(200, json={"data": {"policy": entity_policy}})
        if path.endswith("/role/tenant-1/secret-id"):
            if len([p for m, p in calls if p.endswith("/secret-id")]) == 1:
                return httpx.Response(200, json={"data": {"secret_id": "verify-only", "secret_id_accessor": "sid-verify"}})
            return httpx.Response(200, json={"data": {"secret_id": "runtime-secret", "secret_id_accessor": "sid-runtime"}})
        if path == "/v1/auth/approle/login":
            return httpx.Response(200, json={"auth": {"client_token": "ephemeral", "entity_id": "entity-1", "policies": ["tenant-runtime-minimal"]}})
        if path == "/v1/auth/token/lookup-self":
            return httpx.Response(200, json={"data": {"entity_id": "entity-1", "policies": ["tenant-runtime-minimal"], "identity_policies": ["tenant-transit-self"], "ttl": 600}})
        raise AssertionError(f"unexpected {request.method} {path}")

    client = _client(handler)
    # Replace the client config with the same policy names used by the fixture.
    client.config = cfg
    evidence = client.provision_and_verify(binding, cluster, sink)
    assert evidence.entity_id == "entity-1"
    assert evidence.auth_mount_accessor == "auth_approle_1"
    assert evidence.alias_id == "alias-1"
    assert evidence.secret_id_accessor == "sid-runtime"
    assert sink.values == {"binding-1": "runtime-secret"}
    assert "runtime-secret" not in json.dumps(evidence.__dict__, default=str)
    client.close()


@pytest.mark.parametrize("field,value", [("approle_mount_accessor", "wrong-accessor"), ("approle_role_id", "wrong-role")])
def test_provisioning_rejects_authority_mismatches(field: str, value: str) -> None:
    binding, cluster = _objects()
    if field == "approle_mount_accessor":
        cluster.approle_mount_accessor = value
    else:
        binding.approle_role_id = value

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/v1/sys/health":
            return httpx.Response(200, json={"data": {"cluster_id": "cluster-identity", "sealed": False}})
        if request.url.path == "/v1/sys/auth":
            return httpx.Response(200, json={"data": {"approle/": {"type": "approle", "accessor": "auth_approle_1"}}})
        if request.url.path.endswith("/role/tenant-1"):
            return httpx.Response(200, json={"data": {"token_policies": ["tenant-runtime-minimal"], "bind_secret_id": True}})
        if request.url.path.endswith("/role/tenant-1/role-id"):
            return httpx.Response(200, json={"data": {"role_id": "role-1"}})
        raise AssertionError("verification should stop before resource mutation")

    client = _client(handler)
    with pytest.raises(OpenBaoProvisioningError):
        client.provision_and_verify(binding, cluster, _Sink())
    client.close()


def test_provisioning_rejects_client_supplied_transit_key_substitution() -> None:
    binding, cluster = _objects()
    binding.transit_key_name = "test--other-tenant--kek"
    client = _client(lambda request: (_ for _ in ()).throw(AssertionError("remote mutation must not start")))
    with pytest.raises(OpenBaoProvisioningError, match="server-derived tenant key"):
        client.provision_and_verify(binding, cluster, _Sink())
    client.close()
