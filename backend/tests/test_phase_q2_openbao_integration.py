"""Live OpenBao 2.7.3 integration tests for backend.services.openbao_client (Q2.1.3)."""
from __future__ import annotations

import base64
import json
import os
import ssl
import subprocess
import sys
from pathlib import Path

import httpx
import pytest

from backend.services.openbao_client import (
    AppRoleCredential,
    AuthenticatedTenantContext,
    OpenBaoAuthenticationError,
    OpenBaoAuthorizationError,
    OpenBaoConfig,
    OpenBaoTransitClient,
    OpenBaoTransportError,
)

CA_CERT_PATH = Path(os.environ.get("GUARDAXIS_OPENBAO_CA_CERT", "infra/openbao/tls/ca.crt"))
OPENBAO_BASE_URL = os.environ.get("GUARDAXIS_OPENBAO_URL", "https://127.0.0.1:8200")
DPAPI_CRED_PATH = Path(os.environ.get("LOCALAPPDATA", "")) / "GuardAxis" / "openbao-local-init.dpapi"


def _load_local_root_token_for_test_control_plane() -> str | None:
    """Load the disposable CI provisioning token or local DPAPI token in-memory."""
    ci_token = os.environ.get("GUARDAXIS_TEST_OPENBAO_TOKEN", "").strip()
    if ci_token:
        return ci_token
    if sys.platform != "win32" or not DPAPI_CRED_PATH.is_file() or not CA_CERT_PATH.is_file():
        return None
    ps = (
        "Add-Type -AssemblyName System.Security; "
        f"$b=[System.IO.File]::ReadAllBytes('{DPAPI_CRED_PATH}'); "
        "$d=[System.Security.Cryptography.ProtectedData]::Unprotect($b,$null,"
        "[System.Security.Cryptography.DataProtectionScope]::CurrentUser); "
        "$j=[System.Text.Encoding]::UTF8.GetString($d)|ConvertFrom-Json; "
        "[Array]::Clear($d,0,$d.Length); "
        "Write-Output $j.root_token"
    )
    proc = subprocess.run(
        ["powershell", "-NoProfile", "-Command", ps],
        capture_output=True,
        text=True,
        timeout=10,
    )
    if proc.returncode != 0:
        return None
    tok = proc.stdout.strip()
    return tok or None


def _openbao_is_healthy() -> bool:
    if not CA_CERT_PATH.is_file():
        return False
    ctx = ssl.create_default_context(cafile=str(CA_CERT_PATH))
    try:
        with httpx.Client(base_url=OPENBAO_BASE_URL, verify=ctx, timeout=2.0) as c:
            r = c.get("/v1/sys/health")
            return r.status_code == 200 and r.json().get("sealed") is False
    except Exception:
        return False


class _LocalHarnessControlPlaneProvider:
    """Test-only control-plane provider that mints fresh single-use Secret IDs."""

    def __init__(self, root_token: str, *, max_mints: int | None = None) -> None:
        self._root_token = root_token
        self._max_mints = max_mints
        self._mint_count = 0
        ctx = ssl.create_default_context(cafile=str(CA_CERT_PATH))
        self._admin_http = httpx.Client(
            base_url=OPENBAO_BASE_URL,
            verify=ctx,
            timeout=5.0,
            headers={"X-Vault-Token": root_token},
        )

    def get_credentials(self, context: AuthenticatedTenantContext) -> AppRoleCredential:
        if self._max_mints is not None and self._mint_count >= self._max_mints:
            raise OpenBaoAuthenticationError("Control-plane single-use Secret ID budget exhausted.")
        self._mint_count += 1
        r_ent = self._admin_http.get(f"/v1/identity/entity/name/{context.tenant_id}")
        r_ent.raise_for_status()
        expected_entity_id = r_ent.json()["data"]["id"]

        r_rid = self._admin_http.get(f"/v1/auth/approle/role/{context.tenant_id}/role-id")
        r_rid.raise_for_status()
        role_id = r_rid.json()["data"]["role_id"]

        r_sid = self._admin_http.post(f"/v1/auth/approle/role/{context.tenant_id}/secret-id", json={})
        r_sid.raise_for_status()
        secret_id = r_sid.json()["data"]["secret_id"]

        return AppRoleCredential(
            role_id=role_id,
            secret_id=secret_id,
            expected_entity_id=expected_entity_id,
        )

    def revoke_client_tokens(self, client: OpenBaoTransitClient) -> None:
        for entry in list(client._cache.values()):
            self._admin_http.post("/v1/auth/token/revoke-accessor", json={"accessor": entry.accessor})

    def close(self) -> None:
        self._admin_http.close()


@pytest.fixture(scope="module")
def live_control_plane():
    if not _openbao_is_healthy():
        pytest.skip("Local OpenBao 2.7.3 harness is not running or is sealed.")
    root_token = _load_local_root_token_for_test_control_plane()
    if not root_token:
        pytest.skip("Local DPAPI OpenBao bootstrap token unavailable.")
    provider = _LocalHarnessControlPlaneProvider(root_token)
    try:
        yield provider
    finally:
        provider.close()


def test_live_openbao_tenant_isolation_and_lifecycle(live_control_plane: _LocalHarnessControlPlaneProvider) -> None:
    cfg = OpenBaoConfig(
            base_url=OPENBAO_BASE_URL,
        environment="local-dev",
        ca_cert_path=CA_CERT_PATH,
    )
    alpha = AuthenticatedTenantContext("tenant-alpha", "local-dev")
    beta = AuthenticatedTenantContext("tenant-beta", "local-dev")

    with OpenBaoTransitClient(cfg, live_control_plane) as client:
        try:
            # 1-3: Alpha auth, encrypt, decrypt round-trip
            pt_alpha = b"guardaxis-live-alpha-payload"
            ct_alpha = client.encrypt_bytes(alpha, pt_alpha)
            assert ct_alpha.startswith("vault:v1:")
            assert client.decrypt_bytes(alpha, ct_alpha) == pt_alpha

            # 4-6: Beta auth, encrypt, decrypt round-trip
            pt_beta = b"guardaxis-live-beta-payload"
            ct_beta = client.encrypt_bytes(beta, pt_beta)
            assert ct_beta.startswith("vault:v1:")
            assert client.decrypt_bytes(beta, ct_beta) == pt_beta

            # 7-10 & 14: Cross-tenant encrypt/decrypt denied (403) + Entity policy intact
            alpha_token = client._cache[("local-dev", "tenant-alpha")].token
            beta_token = client._cache[("local-dev", "tenant-beta")].token
            ssl_ctx = ssl.create_default_context(cafile=str(CA_CERT_PATH))
            with httpx.Client(base_url=OPENBAO_BASE_URL, verify=ssl_ctx, timeout=5.0) as raw:
                r7 = raw.post(
                    "/v1/transit/encrypt/local-dev--tenant-beta--kek",
                    json={"plaintext": base64.b64encode(pt_alpha).decode()},
                    headers={"X-Vault-Token": alpha_token},
                )
                assert r7.status_code == 403

                r8 = raw.post(
                    "/v1/transit/decrypt/local-dev--tenant-beta--kek",
                    json={"ciphertext": ct_beta},
                    headers={"X-Vault-Token": alpha_token},
                )
                assert r8.status_code == 403

                r9 = raw.post(
                    "/v1/transit/encrypt/local-dev--tenant-alpha--kek",
                    json={"plaintext": base64.b64encode(pt_beta).decode()},
                    headers={"X-Vault-Token": beta_token},
                )
                assert r9.status_code == 403

                r10 = raw.post(
                    "/v1/transit/decrypt/local-dev--tenant-alpha--kek",
                    json={"ciphertext": ct_alpha},
                    headers={"X-Vault-Token": beta_token},
                )
                assert r10.status_code == 403

                r14 = raw.get("/v1/auth/token/lookup-self", headers={"X-Vault-Token": alpha_token})
                assert r14.status_code == 200
                data14 = r14.json()["data"]
                assert data14["policies"] == ["tenant-runtime-minimal"]
                assert data14["identity_policies"] == ["tenant-transit-self"]

            # 13: Token expiry/invalidation triggers fresh single-use reauthentication
            old_accessor = client._cache[("local-dev", "tenant-alpha")].accessor
            live_control_plane._admin_http.post("/v1/auth/token/revoke-accessor", json={"accessor": old_accessor})
            client.invalidate_token(alpha)
            ct_alpha_2 = client.encrypt_bytes(alpha, b"reauth-ok")
            assert client.decrypt_bytes(alpha, ct_alpha_2) == b"reauth-ok"
        finally:
            live_control_plane.revoke_client_tokens(client)


def test_live_openbao_invalid_credentials_and_unavailable(live_control_plane: _LocalHarnessControlPlaneProvider) -> None:
    cfg = OpenBaoConfig(
        base_url=OPENBAO_BASE_URL,
        environment="local-dev",
        ca_cert_path=CA_CERT_PATH,
    )
    alpha = AuthenticatedTenantContext("tenant-alpha", "local-dev")

    class _InvalidSecretProvider:
        def get_credentials(self, context: AuthenticatedTenantContext) -> AppRoleCredential:
            return AppRoleCredential("00000000-0000-0000-0000-000000000000", "invalid-secret", "ent-x")

    # 11: Invalid credentials fail closed
    with OpenBaoTransitClient(cfg, _InvalidSecretProvider()) as client:
        with pytest.raises(OpenBaoAuthenticationError):
            client.encrypt_bytes(alpha, b"fail")

    # 12: OpenBao unavailable fails closed
    bad_cfg = OpenBaoConfig(
        base_url="https://127.0.0.1:8299",
        environment="local-dev",
        ca_cert_path=CA_CERT_PATH,
        connect_timeout_seconds=0.5,
        read_timeout_seconds=0.5,
    )
    with OpenBaoTransitClient(bad_cfg, live_control_plane) as client:
        with pytest.raises(OpenBaoTransportError):
            client.encrypt_bytes(alpha, b"unreachable")
