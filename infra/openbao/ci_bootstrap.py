"""Initialize the disposable OpenBao CI node without logging credentials."""
from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import time
from pathlib import Path

import httpx


CONTAINER = os.environ.get("GUARDAXIS_OPENBAO_CONTAINER", "guardaxis-openbao-local")
BASE_URL = os.environ.get("GUARDAXIS_OPENBAO_URL", "https://127.0.0.1:8200").rstrip("/")
CA_CERT = Path(os.environ.get("GUARDAXIS_OPENBAO_CA_CERT", "infra/openbao/tls/ca.crt"))
ENV_FILE = Path(
    os.environ.get(
        "GUARDAXIS_OPENBAO_ENV_FILE",
        str(Path(tempfile.gettempdir()) / "guardaxis-openbao-ci.env"),
    )
)


def docker(*args: str, stdin: str | None = None) -> str:
    proc = subprocess.run(
        ["docker", "exec", "-i", CONTAINER, *args],
        input=stdin,
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode:
        raise RuntimeError("OpenBao container command failed")
    return proc.stdout.strip()


def cli(token: str, *args: str, stdin: str | None = None) -> str:
    return docker(
        "sh",
        "-lc",
        "BAO_ADDR=https://127.0.0.1:8200 BAO_CACERT=/openbao/tls/ca.crt "
        f"BAO_TOKEN={token} bao " + " ".join(args),
        stdin=stdin,
    )


def request(client: httpx.Client, token: str, method: str, path: str, body: dict | None = None) -> dict:
    response = client.request(method, path, headers={"X-Vault-Token": token}, json=body)
    if response.status_code not in {200, 204}:
        raise RuntimeError(f"OpenBao API failed: {method} {path} ({response.status_code})")
    return response.json() if response.content else {}


def main() -> int:
    deadline = time.monotonic() + 90
    client = httpx.Client(verify=str(CA_CERT), base_url=BASE_URL, timeout=5.0)
    while time.monotonic() < deadline:
        try:
            health = client.get("/v1/sys/health")
            if health.status_code in {200, 501, 503}:
                break
        except httpx.HTTPError:
            pass
        time.sleep(1)
    else:
        raise RuntimeError("OpenBao health check timed out")

    init = json.loads(
        docker(
            "sh",
            "-lc",
            "BAO_ADDR=https://127.0.0.1:8200 BAO_CACERT=/openbao/tls/ca.crt "
            "bao operator init -key-shares=5 -key-threshold=3 -format=json",
        )
    )
    root = init["root_token"]
    for share in init["unseal_keys_b64"][:3]:
        cli("", "operator", "unseal", share)

    for command in (("auth", "enable", "approle"), ("secrets", "enable", "transit")):
        try:
            cli(root, *command)
        except RuntimeError:
            # A rerun against the same disposable node may already have mounts.
            pass

    mounts = request(client, root, "GET", "/v1/sys/auth")["data"]
    accessor = mounts["approle/"]["accessor"]
    runtime_policy = (
        'path "transit/encrypt/local-dev--{{identity.entity.metadata.tenant_id}}--kek" '
        '{ capabilities = ["update"] }\n'
        'path "transit/decrypt/local-dev--{{identity.entity.metadata.tenant_id}}--kek" '
        '{ capabilities = ["update"] }\n'
        'path "auth/token/lookup-self" { capabilities = ["read"] }\n'
    )
    entity_policy = (
        'path "transit/encrypt/local-dev--{{identity.entity.metadata.tenant_id}}--kek" '
        '{ capabilities = ["update"] }\n'
        'path "transit/decrypt/local-dev--{{identity.entity.metadata.tenant_id}}--kek" '
        '{ capabilities = ["update"] }\n'
    )
    provisioner_policy = (
        'path "sys/health" { capabilities = ["read"] }\n'
        'path "sys/auth" { capabilities = ["read"] }\n'
        'path "sys/mounts" { capabilities = ["read"] }\n'
        'path "identity/entity/name/*" { capabilities = ["read"] }\n'
        'path "auth/approle/role/+/role-id" { capabilities = ["read"] }\n'
        'path "auth/approle/role/+/secret-id" { capabilities = ["create", "update"] }\n'
        'path "auth/approle/role/+/secret-id-accessor/destroy" { capabilities = ["update"] }\n'
        'path "auth/token/lookup-self" { capabilities = ["read"] }\n'
        'path "auth/token/revoke-accessor" { capabilities = ["update"] }\n'
    )
    for name, policy in (
        ("tenant-runtime-minimal", runtime_policy),
        ("tenant-transit-self", entity_policy),
        ("guardaxis-provisioner", provisioner_policy),
    ):
        request(client, root, "PUT", f"/v1/sys/policies/acl/{name}", {"policy": policy})

    for tenant in ("alpha", "beta"):
        role = f"tenant-{tenant}"
        key = f"local-dev--tenant-{tenant}--kek"
        request(client, root, "POST", f"/v1/transit/keys/{key}", {"type": "aes256-gcm96"})
        request(
            client,
            root,
            "POST",
            f"/v1/auth/approle/role/{role}",
            {
                "token_policies": "tenant-runtime-minimal",
                "token_no_default_policy": True,
                "bind_secret_id": True,
                "secret_id_ttl": "86400s",
                "secret_id_num_uses": 1,
                "token_ttl": "900s",
                "token_max_ttl": "900s",
            },
        )
        entity = request(
            client,
            root,
            "POST",
            "/v1/identity/entity",
            {"name": role, "metadata": {"tenant_id": f"tenant-{tenant}"}, "policies": ["tenant-transit-self"]},
        )["data"]["id"]
        role_id = request(client, root, "GET", f"/v1/auth/approle/role/{role}/role-id")["data"]["role_id"]
        request(
            client,
            root,
            "POST",
            "/v1/identity/entity-alias",
            {"name": role_id, "mount_accessor": accessor, "canonical_id": entity},
        )

    provisioner_role = "guardaxis-provisioner"
    request(
        client,
        root,
        "POST",
        f"/v1/auth/approle/role/{provisioner_role}",
        {
            "token_policies": "guardaxis-provisioner",
            "token_no_default_policy": True,
            "bind_secret_id": True,
            "secret_id_num_uses": 1,
            "secret_id_ttl": "300s",
        },
    )
    provisioner_role_id = request(client, root, "GET", f"/v1/auth/approle/role/{provisioner_role}/role-id")["data"]["role_id"]
    provisioner_secret = request(client, root, "POST", f"/v1/auth/approle/role/{provisioner_role}/secret-id", {})["data"]["secret_id"]
    provisioner_token = request(
        client,
        "",
        "POST",
        "/v1/auth/approle/login",
        {"role_id": provisioner_role_id, "secret_id": provisioner_secret},
    )["auth"]["client_token"]
    provisioner_denied = client.post(
        "/v1/transit/encrypt/local-dev--tenant-alpha--kek",
        headers={"X-Vault-Token": provisioner_token},
        json={"plaintext": "Z3VhcmRheGlzLWNpLXRlc3Q="},
    )
    if provisioner_denied.status_code != 403:
        raise RuntimeError("OpenBao provisioning identity has runtime transit privileges")
    # Exercise the runtime AppRole policies before handing the provisioning
    # identity to pytest.  Cross-tenant access must fail closed.
    runtime_tokens: dict[str, str] = {}
    for tenant in ("alpha", "beta"):
        role = f"tenant-{tenant}"
        role_id = request(client, root, "GET", f"/v1/auth/approle/role/{role}/role-id")["data"]["role_id"]
        secret_id = request(client, root, "POST", f"/v1/auth/approle/role/{role}/secret-id", {})["data"]["secret_id"]
        runtime_tokens[tenant] = request(
            client,
            "",
            "POST",
            "/v1/auth/approle/login",
            {"role_id": role_id, "secret_id": secret_id},
        )["auth"]["client_token"]
        lookup = request(client, runtime_tokens[tenant], "GET", "/v1/auth/token/lookup-self")["data"]
        if lookup.get("policies") != ["tenant-runtime-minimal"] or lookup.get("identity_policies") != ["tenant-transit-self"]:
            raise RuntimeError(
                "OpenBao runtime policy identity verification failed: "
                f"policies={lookup.get('policies')!r} identity_policies={lookup.get('identity_policies')!r}"
            )
        own = client.post(
            f"/v1/transit/encrypt/local-dev--tenant-{tenant}--kek",
            headers={"X-Vault-Token": runtime_tokens[tenant]},
            json={"plaintext": "Z3VhcmRheGlzLWNpLXRlc3Q="},
        )
        other = "beta" if tenant == "alpha" else "alpha"
        cross = client.post(
            f"/v1/transit/encrypt/local-dev--tenant-{other}--kek",
            headers={"X-Vault-Token": runtime_tokens[tenant]},
            json={"plaintext": "Z3VhcmRheGlzLWNpLXRlc3Q="},
        )
        if own.status_code != 200 or cross.status_code != 403:
            raise RuntimeError("OpenBao tenant policy isolation verification failed")
    ENV_FILE.write_text(f"GUARDAXIS_TEST_OPENBAO_TOKEN={provisioner_token}\n", encoding="utf-8")
    try:
        os.chmod(ENV_FILE, 0o600)
    except OSError:
        pass
    print("OpenBao CI bootstrap complete: version=2.7.3, TLS=enabled, tenants=2")
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except Exception as exc:
        print(f"OpenBao CI bootstrap failed: {exc}", file=sys.stderr)
        raise SystemExit(1)
