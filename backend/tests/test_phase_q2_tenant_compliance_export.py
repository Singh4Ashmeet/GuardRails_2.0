"""Security, cryptographic, legacy compatibility, and PG16 RLS tests for Q2.1.3.5 Loop 2."""
from __future__ import annotations

import asyncio
import base64
import io
import json
import logging
import os
import secrets
import uuid
import zipfile
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import httpx
import pytest
from alembic import command
from alembic.config import Config
from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, text
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from backend.core.security_envelope import (
    DecryptionError,
    KeyMismatchError,
    MalformedEnvelopeError,
    SecurityEnvelope,
    UnsupportedVersionError,
)
from backend.db.database import Base
from backend.db.models import AnalystUser, Application, AuditLog, Conversation, OpenBaoCluster, Organization, TenantOpenBaoBinding
from backend.middleware.rbac import RoleContext
from backend.routers import admin as admin_router
from backend.services.compliance_export import ComplianceExporter
from backend.services.openbao_binding_resolver import (
    DatabaseTenantBindingResolver,
    ResolvedTenantBinding,
    SecretFileCredentialProvider,
)
from backend.services.openbao_client import (
    AuthenticatedTenantContext,
    OpenBaoAuthenticationError,
    OpenBaoAuthorizationError,
    OpenBaoConfig,
    OpenBaoIdentityVerificationError,
    OpenBaoResponseError,
    OpenBaoTransitClient,
    OpenBaoTransportError,
)
from backend.services.tenant_envelope import (
    TenantEnvelopeService,
    V3_ALGORITHM,
    V3_ENVELOPE_VERSION,
)
from config.settings import settings
from backend.tests.pg_fixture import role_dsn


def _write_secret_file(path: Path, content: str) -> Path:
    path.write_text(content, encoding="utf-8")
    if os.name != "nt":
        os.chmod(path, 0o600)
    return path


class _SimulatedOpenBao:
    """In-memory deterministic OpenBao Transit + AppRole simulator for tests."""

    def __init__(
        self,
        *,
        entity_map: dict[str, str] | None = None,
        fail_transport: bool = False,
        auth_status: int = 200,
        encrypt_status: int = 200,
        decrypt_status: int = 200,
        key_version: int = 1,
    ) -> None:
        self.entity_map = entity_map or {"role_a": "ent_a", "role_b": "ent_b"}
        self.fail_transport = fail_transport
        self.auth_status = auth_status
        self.encrypt_status = encrypt_status
        self.decrypt_status = decrypt_status
        self.key_version = key_version
        self.captured_plaintexts: list[tuple[str, bytes]] = []
        self._wrapped: dict[str, tuple[str, bytes]] = {}
        self._tokens: dict[str, tuple[str, str]] = {}

    def transport(self) -> httpx.MockTransport:
        def _handler(request: httpx.Request) -> httpx.Response:
            if self.fail_transport:
                raise httpx.ConnectTimeout("simulated openbao outage", request=request)

            path = request.url.path
            if path == "/v1/auth/approle/login":
                if self.auth_status != 200:
                    return httpx.Response(self.auth_status, json={"errors": ["auth denied"]})
                body = json.loads(request.content.decode("utf-8"))
                role_id = body["role_id"]
                tenant = "org_a" if role_id.startswith("role_a") else "org_b"
                ent_id = self.entity_map.get(role_id, "ent_unknown")
                tok = f"tok_{role_id}_{uuid.uuid4().hex[:8]}"
                self._tokens[tok] = (ent_id, tenant)
                return httpx.Response(
                    200,
                    json={
                        "auth": {
                            "client_token": tok,
                            "entity_id": ent_id,
                            "accessor": f"acc_{role_id}",
                            "lease_duration": 120,
                        }
                    },
                )

            if path == "/v1/auth/token/lookup-self":
                tok = request.headers.get("X-Vault-Token", "")
                ent_id, tenant = self._tokens.get(tok, ("ent_unknown", "unknown"))
                return httpx.Response(
                    200,
                    json={
                        "data": {
                            "entity_id": ent_id,
                            "policies": ["tenant-runtime-minimal"],
                            "identity_policies": ["tenant-transit-self"],
                            "meta": {"role_name": tenant},
                            "ttl": 120,
                        }
                    },
                )

            if path.startswith("/v1/transit/encrypt/"):
                if self.encrypt_status != 200:
                    return httpx.Response(self.encrypt_status, json={"errors": ["encrypt denied"]})
                key_name = path.rsplit("/", 1)[-1]
                body = json.loads(request.content.decode("utf-8"))
                pt = base64.b64decode(body["plaintext"])
                self.captured_plaintexts.append((key_name, pt))
                ct = f"vault:v{self.key_version}:{base64.b64encode(pt).decode('ascii')}"
                self._wrapped[ct] = (key_name, pt)
                return httpx.Response(200, json={"data": {"ciphertext": ct}})

            if path.startswith("/v1/transit/decrypt/"):
                if self.decrypt_status != 200:
                    return httpx.Response(self.decrypt_status, json={"errors": ["decrypt denied"]})
                key_name = path.rsplit("/", 1)[-1]
                body = json.loads(request.content.decode("utf-8"))
                ct = body["ciphertext"]
                rec = self._wrapped.get(ct)
                if rec is None or rec[0] != key_name:
                    return httpx.Response(400, json={"errors": ["wrong key or invalid ciphertext"]})
                return httpx.Response(
                    200,
                    json={"data": {"plaintext": base64.b64encode(rec[1]).decode("ascii")}},
                )

            return httpx.Response(404, json={"errors": ["not found"]})

        return httpx.MockTransport(_handler)


def _binding_a() -> ResolvedTenantBinding:
    return ResolvedTenantBinding(
        binding_id="bind_a",
        tenant_id="org_a",
        cluster_id="cl_1",
        cluster_key="dev-1",
        environment="dev",
        openbao_cluster_id="bao-1",
        transit_mount="transit",
        openbao_entity_id="ent_a",
        approle_name="org_a",
        approle_role_id="role_a",
        transit_key_name="dev--org_a--kek",
    )


def _binding_b() -> ResolvedTenantBinding:
    return ResolvedTenantBinding(
        binding_id="bind_b",
        tenant_id="org_b",
        cluster_id="cl_1",
        cluster_key="dev-1",
        environment="dev",
        openbao_cluster_id="bao-1",
        transit_mount="transit",
        openbao_entity_id="ent_b",
        approle_name="org_b",
        approle_role_id="role_b",
        transit_key_name="dev--org_b--kek",
    )


def test_v3_envelope_crypto_correctness_and_tampering(tmp_path: Path) -> None:
    sec_file = _write_secret_file(tmp_path / "sec.json", json.dumps({"bindings": {"bind_a": "sec_a"}}))
    resolver = DatabaseTenantBindingResolver(SecretFileCredentialProvider(sec_file))
    bao = _SimulatedOpenBao()
    cfg = OpenBaoConfig(base_url="https://127.0.0.1:8200", environment="dev")
    ctx_a = AuthenticatedTenantContext(tenant_id="org_a", environment="dev")
    bind_a = _binding_a()
    svc = TenantEnvelopeService()

    with OpenBaoTransitClient(cfg, resolver.build_credential_provider(bind_a), transport=bao.transport()) as client:
        e1 = svc.seal_bytes(b"payload-1", context=ctx_a, binding=bind_a, transit_client=client, aad={"conversation_id": "c1"})
        e2 = svc.seal_bytes(b"payload-1", context=ctx_a, binding=bind_a, transit_client=client, aad={"conversation_id": "c1"})

        assert e1["version"] == V3_ENVELOPE_VERSION
        assert e1["algorithm"] == V3_ALGORITHM
        assert e1["nonce"] != e2["nonce"]
        assert len(bao.captured_plaintexts) == 2
        assert bao.captured_plaintexts[0][1] != bao.captured_plaintexts[1][1]  # distinct 256-bit DEKs

        assert svc.open_bytes(e1, context=ctx_a, binding=bind_a, transit_client=client) == b"payload-1"

        # Tampering: wrong AAD, modified ciphertext, modified nonce, modified wrapped_dek, modified metadata
        tamper_aad = {**e1, "aad": {"conversation_id": "c2"}}
        with pytest.raises(DecryptionError):
            svc.open_bytes(tamper_aad, context=ctx_a, binding=bind_a, transit_client=client)

        ct_raw = bytearray(base64.b64decode(e1["ciphertext"]))
        ct_raw[0] ^= 0xFF
        with pytest.raises(DecryptionError):
            svc.open_bytes({**e1, "ciphertext": base64.b64encode(bytes(ct_raw)).decode("ascii")}, context=ctx_a, binding=bind_a, transit_client=client)

        n_raw = bytearray(base64.b64decode(e1["nonce"]))
        n_raw[0] ^= 0xFF
        with pytest.raises(DecryptionError):
            svc.open_bytes({**e1, "nonce": base64.b64encode(bytes(n_raw)).decode("ascii")}, context=ctx_a, binding=bind_a, transit_client=client)

        with pytest.raises(OpenBaoResponseError):
            svc.open_bytes({**e1, "wrapped_dek": "vault:v1:AAAA"}, context=ctx_a, binding=bind_a, transit_client=client)

        with pytest.raises(MalformedEnvelopeError):
            svc.open_bytes({**e1, "transit_key_version": 99}, context=ctx_a, binding=bind_a, transit_client=client)

        with pytest.raises(KeyMismatchError):
            svc.open_bytes({**e1, "purpose": "other"}, context=ctx_a, binding=bind_a, transit_client=client)


def test_v3_cross_tenant_isolation_and_mismatches(tmp_path: Path) -> None:
    sec_file = _write_secret_file(
        tmp_path / "sec.json",
        json.dumps({"bindings": {"bind_a": "sec_a", "bind_b": "sec_b"}}),
    )
    resolver = DatabaseTenantBindingResolver(SecretFileCredentialProvider(sec_file))
    bao = _SimulatedOpenBao()
    cfg = OpenBaoConfig(base_url="https://127.0.0.1:8200", environment="dev")
    ctx_a = AuthenticatedTenantContext(tenant_id="org_a", environment="dev")
    ctx_b = AuthenticatedTenantContext(tenant_id="org_b", environment="dev")
    bind_a, bind_b = _binding_a(), _binding_b()
    svc = TenantEnvelopeService()

    with OpenBaoTransitClient(cfg, resolver.build_credential_provider(bind_a), transport=bao.transport()) as client_a:
        env_a = svc.seal_bytes(b"tenant-a-secret", context=ctx_a, binding=bind_a, transit_client=client_a)

    with OpenBaoTransitClient(cfg, resolver.build_credential_provider(bind_b), transport=bao.transport()) as client_b:
        # Tenant B cannot decrypt Tenant A's export
        with pytest.raises(KeyMismatchError, match="tenant_id"):
            svc.open_bytes(env_a, context=ctx_b, binding=bind_b, transit_client=client_b)

        # Tenant A cannot use Tenant B's binding
        with pytest.raises(KeyMismatchError, match="does not match"):
            svc.seal_bytes(b"bad", context=ctx_a, binding=bind_b, transit_client=client_b)

        # Cluster, binding, and transit_key_name mismatches all rejected
        with pytest.raises(KeyMismatchError, match="cluster_id"):
            svc.open_bytes({**env_a, "cluster_id": "cl_other"}, context=ctx_a, binding=bind_a, transit_client=client_b)
        with pytest.raises(KeyMismatchError, match="binding_id"):
            svc.open_bytes({**env_a, "binding_id": "bind_other"}, context=ctx_a, binding=bind_a, transit_client=client_b)
        with pytest.raises(KeyMismatchError, match="transit_key_name"):
            svc.open_bytes({**env_a, "transit_key_name": "dev--org_b--kek"}, context=ctx_a, binding=bind_a, transit_client=client_b)


def test_v3_transit_key_version_rotation_continuity(tmp_path: Path) -> None:
    sec_file = _write_secret_file(tmp_path / "sec.json", json.dumps({"bindings": {"bind_a": "sec_a"}}))
    resolver = DatabaseTenantBindingResolver(SecretFileCredentialProvider(sec_file))
    bao = _SimulatedOpenBao(key_version=1)
    cfg = OpenBaoConfig(base_url="https://127.0.0.1:8200", environment="dev")
    ctx_a = AuthenticatedTenantContext(tenant_id="org_a", environment="dev")
    bind_a = _binding_a()
    svc = TenantEnvelopeService()

    with OpenBaoTransitClient(cfg, resolver.build_credential_provider(bind_a), transport=bao.transport()) as client:
        env_v1 = svc.seal_bytes(b"export-under-v1", context=ctx_a, binding=bind_a, transit_client=client)
        assert env_v1["transit_key_version"] == 1

        # Rotate Transit key version to v2
        bao.key_version = 2
        env_v2 = svc.seal_bytes(b"export-under-v2", context=ctx_a, binding=bind_a, transit_client=client)
        assert env_v2["transit_key_version"] == 2

        # Both historical v1 and new v2 decrypt cleanly
        assert svc.open_bytes(env_v1, context=ctx_a, binding=bind_a, transit_client=client) == b"export-under-v1"
        assert svc.open_bytes(env_v2, context=ctx_a, binding=bind_a, transit_client=client) == b"export-under-v2"


def test_v3_and_legacy_v1_v2_version_routing(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(settings, "EXPORT_ENCRYPTION_SECRET", "legacy-export-secret-at-least-32-chars-long!!")
    sec_file = _write_secret_file(tmp_path / "sec.json", json.dumps({"bindings": {"bind_a": "sec_a"}}))
    resolver = DatabaseTenantBindingResolver(SecretFileCredentialProvider(sec_file))
    bao = _SimulatedOpenBao()
    cfg = OpenBaoConfig(base_url="https://127.0.0.1:8200", environment="dev")
    exporter = ComplianceExporter(
        openbao_config=cfg,
        binding_resolver=resolver,
        openbao_transport=bao.transport(),
    )

    async def _run() -> None:
        engine = create_async_engine("sqlite+aiosqlite:///:memory:")
        async with engine.begin() as conn:
            await conn.run_sync(Base.metadata.create_all)
        maker = async_sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)

        async with maker() as s:
            s.add(Organization(id="org_a", slug="org-a", name="Org A", status="active"))
            s.add(AnalystUser(id="an_a", email="an_a@example.com", display_name="Analyst A", status="active", is_active=True))
            s.add(Application(id="app_a", tenant_id="org_a", slug="app-a", name="App A", status="active"))
            s.add(
                OpenBaoCluster(
                    id="cl_1",
                    cluster_key="dev-1",
                    environment="dev",
                    openbao_cluster_id="bao-1",
                    approle_mount_accessor="acc-1",
                    transit_mount="transit",
                    status="active",
                )
            )
            s.add(
                OpenBaoCluster(
                    id="cl_2",
                    cluster_key="dev-2",
                    environment="dev",
                    openbao_cluster_id="bao-2",
                    approle_mount_accessor="acc-2",
                    transit_mount="transit",
                    status="active",
                )
            )
            s.add(
                TenantOpenBaoBinding(
                    id="bind_a",
                    tenant_id="org_a",
                    cluster_id="cl_1",
                    openbao_entity_id="ent_a",
                    approle_name="org_a",
                    approle_role_id="role_a",
                    transit_key_name="dev--org_a--kek",
                    status="active",
                    provisioning_state="verified",
                    verified_at=datetime.now(timezone.utc),
                    provisioning_config_digest="f" * 64,
                )
            )
            s.add(Conversation(conv_id="conv_1", tenant_id="org_a", application_id="app_a", user_id="user_a"))
            await s.commit()

            # New export uses v3
            ret_until = datetime.now(timezone.utc) + timedelta(days=365)
            sealed_io = await exporter.export_conversation_evidence(
                s,
                conversation_id="conv_1",
                tenant_id="org_a",
                created_by_analyst_id="an_a",
                retention_until=ret_until,
            )
            sealed_v3 = json.loads(sealed_io.getvalue().decode("utf-8"))
            assert sealed_v3["version"] == 3
            assert sealed_v3["tenant_id"] == "org_a"
            raw_zip = await exporter.open_evidence_envelope(s, sealed_v3, tenant_id="org_a")
            with zipfile.ZipFile(io.BytesIO(raw_zip), "r") as zf:
                assert "transcript.json" in zf.namelist()

            # Legacy v2 fixture decrypts without touching OpenBao
            bao.fail_transport = True
            legacy_v2 = exporter.envelope.seal_bytes(b"legacy-v2-bytes", aad={"conversation_id": "conv_1"})
            assert await exporter.open_evidence_envelope(s, legacy_v2) == b"legacy-v2-bytes"

            # Legacy v1 fixture (unversioned AES-256-GCM) decrypts without touching OpenBao
            from cryptography.hazmat.primitives.ciphers.aead import AESGCM
            import hashlib
            v1_key = hashlib.sha256(settings.EXPORT_ENCRYPTION_SECRET.encode("utf-8")).digest()
            v1_nonce = os.urandom(12)
            v1_aad = {"conversation_id": "conv_1"}
            v1_ct = AESGCM(v1_key).encrypt(v1_nonce, b"legacy-v1-bytes", json.dumps(v1_aad, sort_keys=True).encode("utf-8"))
            legacy_v1 = {
                "algorithm": "AES-256-GCM",
                "nonce": base64.b64encode(v1_nonce).decode("ascii"),
                "aad": v1_aad,
                "ciphertext": base64.b64encode(v1_ct).decode("ascii"),
            }
            assert await exporter.open_evidence_envelope(s, legacy_v1) == b"legacy-v1-bytes"

            # Malformed v3 never falls through to legacy decryption
            with pytest.raises(MalformedEnvelopeError):
                await exporter.open_evidence_envelope(s, {"version": 3, "algorithm": "AES-256-GCM"}, tenant_id="org_a")
            with pytest.raises(UnsupportedVersionError):
                await exporter.open_evidence_envelope(s, {"version": 99}, tenant_id="org_a")

        await engine.dispose()

    asyncio.run(_run())


def test_v3_compliance_exporter_openbao_failures_and_http_503(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    monkeypatch.setattr(settings, "EXPORT_ENCRYPTION_SECRET", "global-fallback-must-never-be-used-32chars!")
    sec_val = "super-secret-approle-id-no-leak"
    sec_file = _write_secret_file(tmp_path / "sec.json", json.dumps({"bindings": {"bind_a": sec_val}}))
    resolver = DatabaseTenantBindingResolver(SecretFileCredentialProvider(sec_file))
    cfg = OpenBaoConfig(base_url="https://127.0.0.1:8200", environment="dev")

    async def _run() -> None:
        engine = create_async_engine("sqlite+aiosqlite:///:memory:")
        async with engine.begin() as conn:
            await conn.run_sync(Base.metadata.create_all)
        maker = async_sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)

        async with maker() as s:
            s.add(Organization(id="org_a", slug="org-a", name="Org A", status="active"))
            s.add(AnalystUser(id="an_a", email="an_a@example.com", display_name="Analyst A", status="active", is_active=True))
            s.add(Application(id="app_a", tenant_id="org_a", slug="app-a", name="App A", status="active"))
            s.add(
                OpenBaoCluster(
                    id="cl_1",
                    cluster_key="dev-1",
                    environment="dev",
                    openbao_cluster_id="bao-1",
                    approle_mount_accessor="acc-1",
                    transit_mount="transit",
                    status="active",
                )
            )
            s.add(
                OpenBaoCluster(
                    id="cl_2",
                    cluster_key="dev-2",
                    environment="dev",
                    openbao_cluster_id="bao-2",
                    approle_mount_accessor="acc-2",
                    transit_mount="transit",
                    status="active",
                )
            )
            s.add(
                TenantOpenBaoBinding(
                    id="bind_a",
                    tenant_id="org_a",
                    cluster_id="cl_1",
                    openbao_entity_id="ent_a",
                    approle_name="org_a",
                    approle_role_id="role_a",
                    transit_key_name="dev--org_a--kek",
                    status="active",
                    provisioning_state="verified",
                    verified_at=datetime.now(timezone.utc),
                    provisioning_config_digest="f" * 64,
                )
            )
            s.add(Conversation(conv_id="conv_fail", tenant_id="org_a", application_id="app_a", user_id="user_a"))
            await s.commit()

            # 1. OpenBao unavailable -> fails closed on encrypt & decrypt, never falls back to global secret
            ret_until = datetime.now(timezone.utc) + timedelta(days=365)
            bao_down = _SimulatedOpenBao(fail_transport=True)
            exp_down = ComplianceExporter(openbao_config=cfg, binding_resolver=resolver, openbao_transport=bao_down.transport())
            with pytest.raises(OpenBaoTransportError):
                await exp_down.export_conversation_evidence(
                    s, conversation_id="conv_fail", tenant_id="org_a", created_by_analyst_id="an_a", retention_until=ret_until
                )

            # Seed valid v3 envelope, then fail decrypt on OpenBao outage
            bao_ok = _SimulatedOpenBao()
            exp_ok = ComplianceExporter(openbao_config=cfg, binding_resolver=resolver, openbao_transport=bao_ok.transport())
            v3_env = json.loads(
                (
                    await exp_ok.export_conversation_evidence(
                        s, conversation_id="conv_fail", tenant_id="org_a", created_by_analyst_id="an_a", retention_until=ret_until
                    )
                ).getvalue()
            )
            with pytest.raises(OpenBaoTransportError):
                await exp_down.open_evidence_envelope(s, v3_env, tenant_id="org_a")

            # 2. Auth failure, wrong entity, wrong Transit key (403), unwrap failure (400)
            for bao_err, exc_cls in [
                (_SimulatedOpenBao(auth_status=400), OpenBaoAuthenticationError),
                (_SimulatedOpenBao(entity_map={"role_a": "ent_wrong"}), OpenBaoIdentityVerificationError),
                (_SimulatedOpenBao(encrypt_status=403), OpenBaoAuthorizationError),
            ]:
                exp_err = ComplianceExporter(openbao_config=cfg, binding_resolver=resolver, openbao_transport=bao_err.transport())
                with pytest.raises(exc_cls) as ei:
                    await exp_err.export_conversation_evidence(
                        s, conversation_id="conv_fail", tenant_id="org_a", created_by_analyst_id="an_a", retention_until=ret_until
                    )
                assert sec_val not in str(ei.value)

            bao_unwrap_fail = _SimulatedOpenBao(decrypt_status=400)
            exp_unwrap = ComplianceExporter(openbao_config=cfg, binding_resolver=resolver, openbao_transport=bao_unwrap_fail.transport())
            with pytest.raises(OpenBaoResponseError):
                await exp_unwrap.open_evidence_envelope(s, v3_env, tenant_id="org_a")

            # 3. Inactive (suspended) & missing binding -> fails closed
            await s.execute(text("UPDATE tenant_openbao_bindings SET status = 'suspended' WHERE id = 'bind_a'"))
            await s.commit()
            with pytest.raises(OpenBaoAuthorizationError):
                await exp_ok.export_conversation_evidence(
                    s, conversation_id="conv_fail", tenant_id="org_a", created_by_analyst_id="an_a", retention_until=ret_until
                )

            await s.execute(text("DELETE FROM compliance_exports WHERE binding_id = 'bind_a'"))
            await s.execute(text("DELETE FROM historical_key_references WHERE binding_id = 'bind_a'"))
            await s.execute(text("DELETE FROM tenant_openbao_bindings WHERE id = 'bind_a'"))
            await s.commit()
            with pytest.raises(OpenBaoAuthorizationError):
                await exp_ok.export_conversation_evidence(
                    s, conversation_id="conv_fail", tenant_id="org_a", created_by_analyst_id="an_a", retention_until=ret_until
                )

        await engine.dispose()

    with caplog.at_level(logging.DEBUG):
        asyncio.run(_run())
    assert sec_val not in caplog.text
    assert "tok_role_a" not in caplog.text

    # 4. HTTP router returns controlled 503 when OpenBao fails (no secret/internal leak)
    app = FastAPI()
    app.include_router(admin_router.router)

    async def _override_admin():
        return RoleContext(
            analyst_id="an_1",
            email="a@g.local",
            roles=["ADMIN"],
            tenant_id="org_a",
            is_platform_admin=False,
        )

    async def _fail_export(*args, **kwargs):
        raise OpenBaoTransportError("OpenBao transport failed")

    from backend.db.database import get_tenant_db
    from backend.middleware.auth import require_operator_identity

    app.dependency_overrides[require_operator_identity] = _override_admin

    async def _fake_db():
        yield None

    app.dependency_overrides[get_tenant_db] = _fake_db

    monkeypatch.setattr(admin_router.compliance_exporter, "export_conversation_evidence", _fail_export)
    client = TestClient(app)
    resp = client.get("/admin/export/evidence/conv_fail")
    assert resp.status_code == 503
    assert resp.json() == {"detail": "Tenant encryption service unavailable."}


def test_pg16_v3_compliance_export_rls_isolation(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """
    Loop 2 PG16 RLS test: Verify ComplianceExporter v3 export/decrypt obeys
    PostgreSQL RLS under guardaxis_app across two active tenants.
    """
    pg16_dsn = os.environ.get("GUARDAXIS_TEST_PG16_DSN", "").strip()
    if not pg16_dsn:
        pytest.skip("GUARDAXIS_TEST_PG16_DSN not set; PG16 v3 export RLS test skipped.")

    sync_admin = pg16_dsn.replace("postgresql+asyncpg://", "postgresql://", 1)
    db_name = f"guardaxis_l2_{uuid.uuid4().hex[:8]}"
    admin_eng = create_engine(sync_admin, isolation_level="AUTOCOMMIT")
    with admin_eng.connect() as conn:
        conn.execute(text(f"DROP DATABASE IF EXISTS {db_name}"))
        conn.execute(text(f"CREATE DATABASE {db_name}"))
        for rname, can_login in [
            ("guardaxis_migrator", True),
            ("guardaxis_app", True),
            ("guardaxis_auth_fn_owner", False),
            ("guardaxis_control_plane", True),
            ("guardaxis_auth_broker", True),
            ("guardaxis_audit_fn_owner", False),
        ]:
            lk = "LOGIN" if can_login else "NOLOGIN"
            ex = conn.execute(text("SELECT 1 FROM pg_roles WHERE rolname = :r"), {"r": rname}).scalar()
            if ex:
                conn.execute(
                    text(
                        f"ALTER ROLE {rname} WITH {lk} "
                        "NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS NOREPLICATION"
                    )
                )
            else:
                conn.execute(
                    text(
                        f"CREATE ROLE {rname} WITH {lk} "
                        "NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS NOREPLICATION"
                    )
                )

    base_part, _, _ = sync_admin.rpartition("/")
    db_dsn = f"{base_part}/{db_name}"
    async_admin_dsn = db_dsn.replace("postgresql://", "postgresql+asyncpg://", 1)
    app_async_dsn = role_dsn("guardaxis_app", db_name)

    sec_file = _write_secret_file(
        tmp_path / "pg16_l2.json",
        json.dumps({"bindings": {"bind_a": "sec_pg_a", "bind_b": "sec_pg_b"}}),
    )
    bao = _SimulatedOpenBao()
    cfg = OpenBaoConfig(base_url="https://127.0.0.1:8200", environment="dev")
    exporter = ComplianceExporter(
        openbao_config=cfg,
        binding_resolver=DatabaseTenantBindingResolver(SecretFileCredentialProvider(sec_file)),
        openbao_transport=bao.transport(),
    )

    async def _run() -> None:
        monkeypatch.setattr(settings, "MIGRATION_DATABASE_URL", async_admin_dsn)
        monkeypatch.setattr(settings, "DATABASE_URL", async_admin_dsn)
        cfg_alembic = Config(str(Path(__file__).resolve().parents[2] / "alembic.ini"))
        cfg_alembic.set_main_option("sqlalchemy.url", db_dsn)
        command.upgrade(cfg_alembic, "head")

        seed_eng = create_engine(db_dsn)
        with seed_eng.begin() as conn:
            conn.execute(
                text(
                    "INSERT INTO organizations (id, slug, name, status) VALUES "
                    "('org_a', 'org-a', 'Org A', 'active'), ('org_b', 'org-b', 'Org B', 'active')"
                )
            )
            conn.execute(
                text(
                    "INSERT INTO analysts (id, email, display_name, team, status, is_active, is_platform_admin, created_at) "
                    "VALUES ('an_pg_a', 'an_pg_a@example.com', 'Analyst PG A', 'guardaxis', 'active', true, false, now())"
                )
            )
            conn.execute(
                text(
                    "INSERT INTO applications (id, tenant_id, slug, name, status, created_at, updated_at) VALUES "
                    "('app_a', 'org_a', 'app-a', 'App A', 'active', now(), now()), "
                    "('app_b', 'org_b', 'app-b', 'App B', 'active', now(), now())"
                )
            )
            conn.execute(text("SET LOCAL ROLE guardaxis_control_plane"))
            conn.execute(
                text(
                    "INSERT INTO openbao_clusters "
                    "(id, cluster_key, environment, openbao_cluster_id, approle_mount_accessor, transit_mount, status, created_at, updated_at) "
                    "VALUES ('cl_1', 'dev-pg', 'dev', 'bao-pg', 'acc-pg', 'transit', 'active', now(), now())"
                )
            )
            conn.execute(
                text(
                    "INSERT INTO tenant_openbao_bindings "
                    "(id, tenant_id, cluster_id, openbao_entity_id, approle_name, approle_role_id, transit_key_name, status, provisioning_state, verified_at, provisioning_config_digest, created_at, updated_at) VALUES "
                    "('bind_a', 'org_a', 'cl_1', 'ent_a', 'org_a', 'role_a', 'dev--org_a--kek', 'active', 'verified', now(), repeat('a', 64), now(), now()), "
                    "('bind_b', 'org_b', 'cl_1', 'ent_b', 'org_b', 'role_b', 'dev--org_b--kek', 'active', 'verified', now(), repeat('b', 64), now(), now())"
                )
            )
        seed_eng.dispose()

        app_eng = create_async_engine(app_async_dsn)
        maker = async_sessionmaker(app_eng, class_=AsyncSession, expire_on_commit=False)

        try:
            # Seed tenant-scoped conversations under guardaxis_app RLS
            async with maker() as s:
                await s.execute(text("SELECT pg_catalog.set_config('app.current_tenant_id', 'org_a', true)"))
                s.add(Conversation(conv_id="conv_pg_a", tenant_id="org_a", application_id="app_a", user_id="user_pg_a"))
                await s.commit()

            async with maker() as s:
                await s.execute(text("SELECT pg_catalog.set_config('app.current_tenant_id', 'org_b', true)"))
                s.add(Conversation(conv_id="conv_pg_b", tenant_id="org_b", application_id="app_b", user_id="user_pg_b"))
                await s.commit()

            # Export under org_a RLS
            ret_until = datetime.now(timezone.utc) + timedelta(days=365)
            async with maker() as s:
                await s.execute(text("SELECT pg_catalog.set_config('app.current_tenant_id', 'org_a', true)"))
                env_a = json.loads(
                    (
                        await exporter.export_conversation_evidence(
                            s,
                            conversation_id="conv_pg_a",
                            tenant_id="org_a",
                            created_by_analyst_id="an_pg_a",
                            retention_until=ret_until,
                        )
                    ).getvalue()
                )
                assert env_a["version"] == 3
                assert env_a["binding_id"] == "bind_a"
                raw_a = await exporter.open_evidence_envelope(s, env_a, tenant_id="org_a")
                with zipfile.ZipFile(io.BytesIO(raw_a), "r") as zf:
                    assert "transcript.json" in zf.namelist()

            # Under org_b RLS, cannot decrypt org_a's export
            async with maker() as s:
                await s.execute(text("SELECT pg_catalog.set_config('app.current_tenant_id', 'org_b', true)"))
                with pytest.raises(KeyMismatchError):
                    await exporter.open_evidence_envelope(s, env_a, tenant_id="org_b")

            # Rotate org_a binding: bind_a -> cleanup_pending, bind_a_2 -> active (migrated_from_binding_id='bind_a')
            rot_eng = create_engine(db_dsn)
            with rot_eng.begin() as conn:
                conn.execute(text("SET LOCAL ROLE guardaxis_control_plane"))
                conn.execute(
                    text("UPDATE tenant_openbao_bindings SET status = 'cleanup_pending' WHERE id = 'bind_a'")
                )
                conn.execute(
                    text(
                        "INSERT INTO tenant_openbao_bindings "
                        "(id, tenant_id, cluster_id, openbao_entity_id, approle_name, approle_role_id, transit_key_name, status, migrated_from_binding_id, provisioning_state, verified_at, provisioning_config_digest, created_at, updated_at) "
                        "VALUES ('bind_a_2', 'org_a', 'cl_1', 'ent_a_2', 'org_a_2', 'role_a_2', 'dev--org_a--kek', 'active', 'bind_a', 'verified', now(), repeat('a', 64), now(), now())"
                    )
                )
            rot_eng.dispose()

            # Update secret file & simulator for bind_a_2 while keeping bind_a secret for historical decrypt
            _write_secret_file(
                sec_file,
                json.dumps({"bindings": {"bind_a": "sec_pg_a", "bind_a_2": "sec_pg_a_2", "bind_b": "sec_pg_b"}}),
            )
            bao.entity_map["role_a_2"] = "ent_a_2"

            async with maker() as s:
                await s.execute(text("SELECT pg_catalog.set_config('app.current_tenant_id', 'org_a', true)"))
                # Old export encrypted under bind_a (now cleanup_pending) STILL decrypts
                raw_old = await exporter.open_evidence_envelope(s, env_a, tenant_id="org_a")
                with zipfile.ZipFile(io.BytesIO(raw_old), "r") as zf:
                    assert "transcript.json" in zf.namelist()

                # New export uses ONLY the new active binding bind_a_2
                env_a2 = json.loads(
                    (
                        await exporter.export_conversation_evidence(
                            s,
                            conversation_id="conv_pg_a",
                            tenant_id="org_a",
                            created_by_analyst_id="an_pg_a",
                            retention_until=ret_until,
                        )
                    ).getvalue()
                )
                assert env_a2["binding_id"] == "bind_a_2"

            # Under org_b RLS, cannot resolve or decrypt org_a's historical bind_a export
            async with maker() as s:
                await s.execute(text("SELECT pg_catalog.set_config('app.current_tenant_id', 'org_b', true)"))
                with pytest.raises(KeyMismatchError):
                    await exporter.open_evidence_envelope(s, env_a, tenant_id="org_b")
                with pytest.raises(OpenBaoAuthorizationError):
                    await exporter._resolve_binding_resolver().resolve_binding_for_decrypt(
                        s,
                        AuthenticatedTenantContext(tenant_id="org_b", environment="dev"),
                        binding_id="bind_a",
                        cluster_id="cl_1",
                        transit_key_name="dev--org_b--kek",
                    )
        finally:
            await app_eng.dispose()

    try:
        asyncio.run(_run())
    finally:
        with admin_eng.connect() as conn:
            conn.execute(
                text(
                    "SELECT pg_terminate_backend(pid) FROM pg_stat_activity "
                    "WHERE datname = :d AND pid <> pg_backend_pid()"
                ),
                {"d": db_name},
            )
            conn.execute(text(f"DROP DATABASE IF EXISTS {db_name}"))
        admin_eng.dispose()


def test_historical_binding_decrypt_only_and_adversarial(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """
    Loop 2.4: Verify historical binding decrypt-only policy, tampering rejection,
    status rejections, and OpenBao outage fail-closed behavior.
    """
    monkeypatch.setattr(settings, "EXPORT_ENCRYPTION_SECRET", "global-fallback-must-never-be-used-32chars!")
    sec_file = _write_secret_file(
        tmp_path / "hist_sec.json",
        json.dumps({"bindings": {"bind_a1": "sec_a1", "bind_a2": "sec_a2", "bind_b1": "sec_b1"}}),
    )
    resolver = DatabaseTenantBindingResolver(SecretFileCredentialProvider(sec_file))
    bao = _SimulatedOpenBao(entity_map={"role_a1": "ent_a1", "role_a2": "ent_a2", "role_b1": "ent_b1"})
    cfg = OpenBaoConfig(base_url="https://127.0.0.1:8200", environment="dev")
    exporter = ComplianceExporter(openbao_config=cfg, binding_resolver=resolver, openbao_transport=bao.transport())

    async def _run() -> None:
        engine = create_async_engine("sqlite+aiosqlite:///:memory:")
        async with engine.begin() as conn:
            await conn.run_sync(Base.metadata.create_all)
        maker = async_sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)

        async with maker() as s:
            s.add(Organization(id="org_a", slug="org-a", name="Org A", status="active"))
            s.add(Organization(id="org_b", slug="org-b", name="Org B", status="active"))
            s.add(Application(id="app_a", tenant_id="org_a", slug="app-a", name="App A", status="active"))
            s.add(
                OpenBaoCluster(
                    id="cl_1",
                    cluster_key="dev-1",
                    environment="dev",
                    openbao_cluster_id="bao-1",
                    approle_mount_accessor="acc-1",
                    transit_mount="transit",
                    status="active",
                )
            )
            s.add(
                OpenBaoCluster(
                    id="cl_2",
                    cluster_key="dev-2",
                    environment="dev",
                    openbao_cluster_id="bao-2",
                    approle_mount_accessor="acc-2",
                    transit_mount="transit",
                    status="active",
                )
            )
            s.add(
                TenantOpenBaoBinding(
                    id="bind_a1",
                    tenant_id="org_a",
                    cluster_id="cl_1",
                    openbao_entity_id="ent_a1",
                    approle_name="org_a_1",
                    approle_role_id="role_a1",
                    transit_key_name="dev--org_a--kek",
                    status="active",
                    provisioning_state="verified",
                    verified_at=datetime.now(timezone.utc),
                    provisioning_config_digest="f" * 64,
                )
            )
            s.add(
                TenantOpenBaoBinding(
                    id="bind_b1",
                    tenant_id="org_b",
                    cluster_id="cl_1",
                    openbao_entity_id="ent_b1",
                    approle_name="org_b_1",
                    approle_role_id="role_b1",
                    transit_key_name="dev--org_b--kek",
                    status="active",
                    provisioning_state="verified",
                    verified_at=datetime.now(timezone.utc),
                    provisioning_config_digest="f" * 64,
                )
            )
            s.add(Conversation(conv_id="conv_hist", tenant_id="org_a", application_id="app_a", user_id="user_a"))
            await s.commit()

            # 1. Seal under active bind_a1
            ret_until = datetime.now(timezone.utc) + timedelta(days=365)
            env_a1 = json.loads(
                (
                    await exporter.export_conversation_evidence(
                        s,
                        conversation_id="conv_hist",
                        tenant_id="org_a",
                        created_by_analyst_id="an_a",
                        retention_until=ret_until,
                    )
                ).getvalue()
            )
            assert env_a1["binding_id"] == "bind_a1"

            # 2. Rotate bind_a1 -> cleanup_pending, bind_a2 -> active on cl_2 (migrated_from_binding_id='bind_a1')
            await s.execute(text("UPDATE tenant_openbao_bindings SET status = 'cleanup_pending' WHERE id = 'bind_a1'"))
            s.add(
                TenantOpenBaoBinding(
                    id="bind_a2",
                    tenant_id="org_a",
                    cluster_id="cl_2",
                    openbao_entity_id="ent_a2",
                    approle_name="org_a_2",
                    approle_role_id="role_a2",
                    transit_key_name="dev--org_a--kek",
                    status="active",
                    migrated_from_binding_id="bind_a1",
                    provisioning_state="verified",
                    verified_at=datetime.now(timezone.utc),
                    provisioning_config_digest="f" * 64,
                )
            )
            await s.commit()

            # Tenant A can decrypt old export via retained historical bind_a1
            raw = await exporter.open_evidence_envelope(s, env_a1, tenant_id="org_a")
            with zipfile.ZipFile(io.BytesIO(raw), "r") as zf:
                assert "transcript.json" in zf.namelist()

            # Tenant B cannot decrypt Tenant A's historical export
            with pytest.raises(KeyMismatchError):
                await exporter.open_evidence_envelope(s, env_a1, tenant_id="org_b")

            # Historical binding cannot be used to create a new export (uses bind_a2, never bind_a1)
            env_a2 = json.loads(
                (
                    await exporter.export_conversation_evidence(
                        s,
                        conversation_id="conv_hist",
                        tenant_id="org_a",
                        created_by_analyst_id="an_a",
                        retention_until=ret_until,
                    )
                ).getvalue()
            )
            assert env_a2["binding_id"] == "bind_a2"

            # If bind_a2 is removed so only cleanup_pending bind_a1 remains, new export MUST fail
            await s.execute(text("DELETE FROM compliance_exports WHERE binding_id = 'bind_a2'"))
            await s.execute(text("DELETE FROM historical_key_references WHERE binding_id = 'bind_a2'"))
            await s.execute(text("DELETE FROM tenant_openbao_bindings WHERE id = 'bind_a2'"))
            await s.commit()
            with pytest.raises(OpenBaoAuthorizationError, match="No active OpenBao binding"):
                await exporter.export_conversation_evidence(
                    s,
                    conversation_id="conv_hist",
                    tenant_id="org_a",
                    created_by_analyst_id="an_a",
                    retention_until=ret_until,
                )

            # Non-rotated cleanup_pending (no active successor) MUST fail historical decrypt
            with pytest.raises(OpenBaoAuthorizationError, match="retained rotation predecessor"):
                await exporter.open_evidence_envelope(s, env_a1, tenant_id="org_a")

            # Restore active successor bind_a2 on cl_2 for remaining tests
            s.add(
                TenantOpenBaoBinding(
                    id="bind_a2",
                    tenant_id="org_a",
                    cluster_id="cl_2",
                    openbao_entity_id="ent_a2",
                    approle_name="org_a_2",
                    approle_role_id="role_a2",
                    transit_key_name="dev--org_a--kek",
                    status="active",
                    migrated_from_binding_id="bind_a1",
                    provisioning_state="verified",
                    verified_at=datetime.now(timezone.utc),
                    provisioning_config_digest="f" * 64,
                )
            )
            await s.commit()

            # Envelope tampering: binding_id, cluster_id, transit_key_name rejected by manifest provenance check
            with pytest.raises(KeyMismatchError):
                await exporter.open_evidence_envelope(s, {**env_a1, "binding_id": "bind_missing"}, tenant_id="org_a")
            with pytest.raises(KeyMismatchError):
                await exporter.open_evidence_envelope(s, {**env_a1, "cluster_id": "cl_missing"}, tenant_id="org_a")
            with pytest.raises(KeyMismatchError):
                await exporter.open_evidence_envelope(
                    s, {**env_a1, "transit_key_name": "dev--org_b--kek"}, tenant_id="org_a"
                )

            # Disallowed statuses on bind_a1: suspended, cleanup_verified, deprovisioned, pending, rotating
            for bad_status in ("suspended", "cleanup_verified", "deprovisioned", "pending", "rotating"):
                await s.execute(
                    text("UPDATE tenant_openbao_bindings SET status = :st WHERE id = 'bind_a1'"),
                    {"st": bad_status},
                )
                await s.commit()
                with pytest.raises(OpenBaoAuthorizationError):
                    await exporter.open_evidence_envelope(s, env_a1, tenant_id="org_a")

            # Restore cleanup_pending and verify OpenBao outage fails closed without global-secret fallback
            await s.execute(text("UPDATE tenant_openbao_bindings SET status = 'cleanup_pending' WHERE id = 'bind_a1'"))
            await s.commit()
            bao.fail_transport = True
            with pytest.raises(OpenBaoTransportError):
                await exporter.open_evidence_envelope(s, env_a1, tenant_id="org_a")

        await engine.dispose()

    asyncio.run(_run())
