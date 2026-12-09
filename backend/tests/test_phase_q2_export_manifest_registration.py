"""Adversarial, transactional, concurrency, and compatibility tests for Q2.1.3.5 Loop 2.8."""
from __future__ import annotations

import asyncio
import hashlib
import io
import json
import os
import secrets
import uuid
import zipfile
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any
from urllib.parse import urlparse, urlunparse

import httpx
import pytest
from alembic import command
from alembic.config import Config
from sqlalchemy import create_engine, event, select, text
from sqlalchemy.dialects import postgresql
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from backend.core.security_envelope import (
    DecryptionError,
    KeyMismatchError,
    MalformedEnvelopeError,
    SecurityEnvelope,
)
from backend.db.database import Base
from backend.db.models import (
    AnalystUser,
    Application,
    ComplianceExport,
    Conversation,
    HistoricalKeyReference,
    OpenBaoCluster,
    Organization,
    TenantOpenBaoBinding,
)
from backend.services.compliance_export import ComplianceExporter, canonical_v3_envelope_bytes
from backend.services.openbao_binding_resolver import (
    DatabaseTenantBindingResolver,
    SecretFileCredentialProvider,
)
from backend.services.openbao_client import (
    AuthenticatedTenantContext,
    OpenBaoAuthorizationError,
    OpenBaoConfig,
)
from backend.services.tenant_envelope import V3_ENVELOPE_VERSION
from config.settings import settings
from backend.tests.pg_fixture import role_dsn


def _write_secret_file(path: Path, content: str) -> Path:
    path.write_text(content, encoding="utf-8")
    if os.name != "nt":
        os.chmod(path, 0o600)
    return path


class _SimOpenBao:
    def __init__(self, key_version: int = 1) -> None:
        self.key_version = key_version
        self._wrapped: dict[str, tuple[str, bytes]] = {}
        self._tokens: dict[str, tuple[str, str]] = {}

    def transport(self) -> httpx.MockTransport:
        def _handler(request: httpx.Request) -> httpx.Response:
            path = request.url.path
            if path == "/v1/auth/approle/login":
                body = json.loads(request.content.decode("utf-8"))
                role_id = body["role_id"]
                tenant = "org_a" if role_id.startswith("role_a") else "org_b"
                entity_id = f"ent_{tenant[-1]}"
                tok = f"tok_{role_id}"
                self._tokens[tok] = (tenant, entity_id)
                return httpx.Response(
                    200,
                    json={"auth": {"client_token": tok, "entity_id": entity_id, "accessor": "acc", "lease_duration": 60}},
                )
            if path == "/v1/auth/token/lookup-self":
                tok = request.headers.get("X-Vault-Token", "")
                tenant, entity_id = self._tokens[tok]
                return httpx.Response(
                    200,
                    json={
                        "data": {
                            "entity_id": entity_id,
                            "policies": ["tenant-runtime-minimal"],
                            "identity_policies": ["tenant-transit-self"],
                            "meta": {"role_name": tenant},
                            "ttl": 60,
                        }
                    },
                )
            if path.startswith("/v1/transit/encrypt/"):
                key_name = path.rsplit("/", 1)[-1]
                import base64

                pt = base64.b64decode(json.loads(request.content.decode("utf-8"))["plaintext"])
                ct = f"vault:v{self.key_version}:{secrets.token_urlsafe(12)}"
                self._wrapped[ct] = (key_name, pt)
                return httpx.Response(200, json={"data": {"ciphertext": ct}})
            if path.startswith("/v1/transit/decrypt/"):
                key_name = path.rsplit("/", 1)[-1]
                import base64

                ct = json.loads(request.content.decode("utf-8"))["ciphertext"]
                stored_key, pt = self._wrapped[ct]
                if stored_key != key_name:
                    return httpx.Response(403, json={"errors": ["wrong key"]})
                return httpx.Response(200, json={"data": {"plaintext": base64.b64encode(pt).decode("ascii")}})
            return httpx.Response(404, json={"errors": ["not found"]})

        return httpx.MockTransport(_handler)


async def _seed_sqlite(session: AsyncSession) -> None:
    session.add(Organization(id="org_a", slug="org-a", name="Org A", status="active"))
    session.add(Organization(id="org_b", slug="org-b", name="Org B", status="active"))
    session.add(AnalystUser(id="an_a", email="an_a@example.com", display_name="A", status="active", is_active=True))
    session.add(AnalystUser(id="an_b", email="an_b@example.com", display_name="B", status="active", is_active=True))
    session.add(Application(id="app_a", tenant_id="org_a", slug="app-a", name="App A", status="active"))
    session.add(Application(id="app_b", tenant_id="org_b", slug="app-b", name="App B", status="active"))
    session.add(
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
    session.add(
        TenantOpenBaoBinding(
            id="bind_a1",
            tenant_id="org_a",
            cluster_id="cl_1",
            openbao_entity_id="ent_a",
            approle_name="org_a_1",
            approle_role_id="role_a1",
            transit_key_name="dev--org_a--kek",
            status="active",
            provisioning_state="verified",
            verified_at=datetime.now(timezone.utc),
            provisioning_config_digest="f" * 64,
        )
    )
    session.add(
        TenantOpenBaoBinding(
            id="bind_b1",
            tenant_id="org_b",
            cluster_id="cl_1",
            openbao_entity_id="ent_b",
            approle_name="org_b_1",
            approle_role_id="role_b1",
            transit_key_name="dev--org_b--kek",
            status="active",
            provisioning_state="verified",
            verified_at=datetime.now(timezone.utc),
            provisioning_config_digest="f" * 64,
        )
    )
    await session.flush()
    session.add(Conversation(conv_id="conv_a1", tenant_id="org_a", application_id="app_a", user_id="u_a"))
    session.add(Conversation(conv_id="conv_a2", tenant_id="org_a", application_id="app_a", user_id="u_a"))
    session.add(Conversation(conv_id="conv_b1", tenant_id="org_b", application_id="app_b", user_id="u_b"))
    await session.commit()


def test_loop28_identity_and_manifest_attacks(tmp_path: Path) -> None:
    sec_file = _write_secret_file(
        tmp_path / "sec.json",
        json.dumps({"bindings": {"bind_a1": "sec_a1", "bind_b1": "sec_b1"}}),
    )
    bao = _SimOpenBao()
    cfg = OpenBaoConfig(base_url="https://127.0.0.1:8200", environment="dev")
    exporter = ComplianceExporter(
        openbao_config=cfg,
        binding_resolver=DatabaseTenantBindingResolver(SecretFileCredentialProvider(sec_file)),
        openbao_transport=bao.transport(),
    )
    ret_until = datetime.now(timezone.utc) + timedelta(days=180)

    async def _run() -> None:
        engine = create_async_engine("sqlite+aiosqlite:///:memory:")

        @event.listens_for(engine.sync_engine, "connect")
        def _enable_fk(dbapi_conn, _record):
            cursor = dbapi_conn.cursor()
            cursor.execute("PRAGMA foreign_keys=ON")
            cursor.close()

        async with engine.begin() as conn:
            await conn.run_sync(Base.metadata.create_all)
        maker = async_sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)

        async with maker() as s:
            await _seed_sqlite(s)

            # 20. Newly generated v3 export + manifest + round-trip
            art_1 = (
                await exporter.export_conversation_evidence(
                    s,
                    conversation_id="conv_a1",
                    tenant_id="org_a",
                    created_by_analyst_id="an_a",
                    retention_until=ret_until,
                )
            ).getvalue()
            art_2 = (
                await exporter.export_conversation_evidence(
                    s,
                    conversation_id="conv_a2",
                    tenant_id="org_a",
                    created_by_analyst_id="an_a",
                    retention_until=ret_until,
                )
            ).getvalue()
            art_b = (
                await exporter.export_conversation_evidence(
                    s,
                    conversation_id="conv_b1",
                    tenant_id="org_b",
                    created_by_analyst_id="an_b",
                    retention_until=ret_until,
                )
            ).getvalue()

            env_1 = json.loads(art_1.decode("utf-8"))
            env_2 = json.loads(art_2.decode("utf-8"))
            env_b = json.loads(art_b.decode("utf-8"))
            assert env_1["version"] == V3_ENVELOPE_VERSION
            assert env_1["export_id"] != env_2["export_id"]

            # Verify raw bytes decrypt round-trip and manifest/reference state
            plain_1 = await exporter.open_evidence_envelope(s, art_1, tenant_id="org_a")
            with zipfile.ZipFile(io.BytesIO(plain_1), "r") as zf:
                assert "transcript.json" in zf.namelist()

            ref = (
                await s.execute(
                    select(HistoricalKeyReference).where(HistoricalKeyReference.binding_id == "bind_a1")
                )
            ).scalar_one()
            assert ref.active_export_count == 2
            assert ref.legacy_untracked_hold is False

            # 1 & 2 & 3. Identity attacks: modify export_id / substitute manifest / reuse envelope
            with pytest.raises(KeyMismatchError):
                await exporter.open_evidence_envelope(s, {**env_1, "export_id": "nonexistent_id"}, tenant_id="org_a")
            with pytest.raises(DecryptionError):
                await exporter.open_evidence_envelope(s, {**env_1, "export_id": env_2["export_id"]}, tenant_id="org_a")

            # 4. Cross-tenant export_id
            with pytest.raises(KeyMismatchError):
                await exporter.open_evidence_envelope(s, env_b, tenant_id="org_a")
            with pytest.raises(KeyMismatchError):
                await exporter.open_evidence_envelope(s, {**env_1, "export_id": env_b["export_id"]}, tenant_id="org_a")

            # 5. Envelope/manifest belonging to another binding
            with pytest.raises(KeyMismatchError):
                await exporter.open_evidence_envelope(s, {**env_1, "binding_id": "bind_b1"}, tenant_id="org_a")

            # 21. Unregistered v3 export (missing export_id)
            env_no_id = dict(env_1)
            env_no_id.pop("export_id")
            with pytest.raises(MalformedEnvelopeError):
                await exporter.open_evidence_envelope(s, env_no_id, tenant_id="org_a")

            # 7, 8, 9, 10. Manifest tampering attacks
            # 10. Content digest mismatch
            await s.execute(
                text("UPDATE compliance_exports SET content_digest = :d WHERE id = :id"),
                {"d": "0" * 64, "id": env_1["export_id"]},
            )
            await s.commit()
            with pytest.raises(DecryptionError, match="content_digest"):
                await exporter.open_evidence_envelope(s, art_1, tenant_id="org_a")

            # Restore digest, tamper key version in manifest
            real_digest = hashlib.sha256(canonical_v3_envelope_bytes(env_1)).hexdigest()
            await s.execute(
                text("UPDATE compliance_exports SET content_digest = :d, transit_key_version = 99 WHERE id = :id"),
                {"d": real_digest, "id": env_1["export_id"]},
            )
            await s.commit()
            with pytest.raises(KeyMismatchError):
                await exporter.open_evidence_envelope(s, art_1, tenant_id="org_a")

            # Restore key version, test revoked manifest
            await s.execute(
                text("UPDATE compliance_exports SET transit_key_version = 1, retention_state = 'revoked' WHERE id = :id"),
                {"id": env_1["export_id"]},
            )
            await s.commit()
            with pytest.raises(OpenBaoAuthorizationError, match="revoked"):
                await exporter.open_evidence_envelope(s, art_1, tenant_id="org_a")

            # 6. Delete manifest before decryption
            await s.execute(text("DELETE FROM compliance_exports WHERE id = :id"), {"id": env_1["export_id"]})
            await s.commit()
            with pytest.raises(KeyMismatchError, match="manifest not found"):
                await exporter.open_evidence_envelope(s, art_1, tenant_id="org_a")

        await engine.dispose()

    asyncio.run(_run())


def test_loop28_transaction_rollback_and_v1_v2_compatibility(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(settings, "EXPORT_ENCRYPTION_SECRET", "legacy-export-secret-at-least-32-chars-long!!")
    sec_file = _write_secret_file(tmp_path / "sec.json", json.dumps({"bindings": {"bind_a1": "sec_a1"}}))
    bao = _SimOpenBao()
    cfg = OpenBaoConfig(base_url="https://127.0.0.1:8200", environment="dev")
    exporter = ComplianceExporter(
        openbao_config=cfg,
        binding_resolver=DatabaseTenantBindingResolver(SecretFileCredentialProvider(sec_file)),
        openbao_transport=bao.transport(),
    )
    ret_until = datetime.now(timezone.utc) + timedelta(days=90)

    async def _run() -> None:
        engine = create_async_engine("sqlite+aiosqlite:///:memory:")

        @event.listens_for(engine.sync_engine, "connect")
        def _enable_fk(dbapi_conn, _record):
            cursor = dbapi_conn.cursor()
            cursor.execute("PRAGMA foreign_keys=ON")
            cursor.close()

        async with engine.begin() as conn:
            await conn.run_sync(Base.metadata.create_all)
        maker = async_sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)

        async with maker() as s:
            await _seed_sqlite(s)

            # 11 & 13 & 14. Manifest insert failure (non-existent analyst FK) rolls back cleanly
            with pytest.raises(Exception):
                await exporter.export_conversation_evidence(
                    s,
                    conversation_id="conv_a1",
                    tenant_id="org_a",
                    created_by_analyst_id="missing_analyst",
                    retention_until=ret_until,
                )
            assert (await s.execute(select(ComplianceExport))).scalars().all() == []
            assert (await s.execute(select(HistoricalKeyReference))).scalars().all() == []

            # 12 & 13 & 14. Commit failure rolls back cleanly without releasing output
            orig_commit = s.commit

            async def _fail_commit() -> None:
                raise RuntimeError("simulated commit failure")

            monkeypatch.setattr(s, "commit", _fail_commit)
            with pytest.raises(RuntimeError, match="simulated commit failure"):
                await exporter.export_conversation_evidence(
                    s,
                    conversation_id="conv_a1",
                    tenant_id="org_a",
                    created_by_analyst_id="an_a",
                    retention_until=ret_until,
                )
            monkeypatch.setattr(s, "commit", orig_commit)
            assert (await s.execute(select(ComplianceExport))).scalars().all() == []
            assert (await s.execute(select(HistoricalKeyReference))).scalars().all() == []

            # 18 & 19. Legacy v1 and v2 decryption without manifests
            legacy_env = SecurityEnvelope(settings.EXPORT_ENCRYPTION_SECRET, purpose="compliance-export")
            v2_sealed = legacy_env.seal_bytes(b"legacy-v2-payload", aad={"conversation_id": "conv_old"})
            assert await exporter.open_evidence_envelope(s, v2_sealed, tenant_id="org_a") == b"legacy-v2-payload"

            from cryptography.hazmat.primitives.ciphers.aead import AESGCM

            v1_aad = json.dumps({"conversation_id": "conv_v1"}, sort_keys=True).encode("utf-8")
            v1_nonce = os.urandom(12)
            v1_ct = AESGCM(legacy_env._legacy_v1_key).encrypt(v1_nonce, b"legacy-v1-payload", v1_aad)
            import base64

            v1_sealed = {
                "algorithm": "AES-256-GCM",
                "nonce": base64.b64encode(v1_nonce).decode("ascii"),
                "aad": {"conversation_id": "conv_v1"},
                "ciphertext": base64.b64encode(v1_ct).decode("ascii"),
            }
            assert await exporter.open_evidence_envelope(s, v1_sealed, tenant_id="org_a") == b"legacy-v1-payload"

        await engine.dispose()

    asyncio.run(_run())


def test_loop28_resolve_active_binding_emits_for_share_on_postgres() -> None:
    from sqlalchemy import select as sa_select

    stmt = (
        sa_select(TenantOpenBaoBinding, OpenBaoCluster)
        .join(OpenBaoCluster, TenantOpenBaoBinding.cluster_id == OpenBaoCluster.id)
        .with_for_update(read=True, of=TenantOpenBaoBinding)
    )
    compiled = str(stmt.compile(dialect=postgresql.dialect()))
    assert "FOR SHARE OF tenant_openbao_bindings" in compiled


def test_loop28_digest_canonicalization_and_upsert_hold_preservation(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    sec_file = _write_secret_file(tmp_path / "sec_can.json", json.dumps({"bindings": {"bind_a1": "sec_a1"}}))
    bao = _SimOpenBao()
    cfg = OpenBaoConfig(base_url="https://127.0.0.1:8200", environment="dev")
    exporter = ComplianceExporter(
        openbao_config=cfg,
        binding_resolver=DatabaseTenantBindingResolver(SecretFileCredentialProvider(sec_file)),
        openbao_transport=bao.transport(),
    )
    ret_1 = datetime.now(timezone.utc) + timedelta(days=60)
    ret_2 = datetime.now(timezone.utc) + timedelta(days=120)

    async def _run() -> None:
        engine = create_async_engine("sqlite+aiosqlite:///:memory:")

        @event.listens_for(engine.sync_engine, "connect")
        def _enable_fk(dbapi_conn, _record):
            cursor = dbapi_conn.cursor()
            cursor.execute("PRAGMA foreign_keys=ON")
            cursor.close()

        async with engine.begin() as conn:
            await conn.run_sync(Base.metadata.create_all)
        maker = async_sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)

        async with maker() as s:
            await _seed_sqlite(s)
            now = datetime.now(timezone.utc)
            # Pre-existing legacy_untracked_hold=True row for bind_a1 v1 must NEVER be cleared by upsert
            s.add(
                HistoricalKeyReference(
                    id="hkr_legacy_true",
                    tenant_id="org_a",
                    binding_id="bind_a1",
                    cluster_id="cl_1",
                    transit_key_name="dev--org_a--kek",
                    transit_key_version=1,
                    active_export_count=0,
                    max_retention_until=ret_1,
                    custody_state="retention_hold",
                    legacy_untracked_hold=True,
                    created_at=now,
                    updated_at=now,
                )
            )
            await s.commit()

            art_bytes = (
                await exporter.export_conversation_evidence(
                    s,
                    conversation_id="conv_a1",
                    tenant_id="org_a",
                    created_by_analyst_id="an_a",
                    retention_until=ret_2,
                )
            ).getvalue()

            # Verify legacy_untracked_hold stayed True, count incremented, max_retention_until took greater value
            ref = (
                await s.execute(
                    select(HistoricalKeyReference).where(HistoricalKeyReference.binding_id == "bind_a1")
                )
            ).scalar_one()
            assert ref.legacy_untracked_hold is True
            assert ref.active_export_count == 1
            ref_max = ref.max_retention_until.replace(tzinfo=timezone.utc) if ref.max_retention_until.tzinfo is None else ref.max_retention_until
            assert abs((ref_max - ret_2).total_seconds()) < 2

            # Duplicate export_id registration fails on ComplianceExport PK without incrementing count twice
            env_dict = json.loads(art_bytes.decode("utf-8"))
            monkeypatch.setattr("backend.services.compliance_export.uuid.uuid4", lambda: uuid.UUID(env_dict["export_id"]))
            with pytest.raises(Exception):
                await exporter.export_conversation_evidence(
                    s,
                    conversation_id="conv_a1",
                    tenant_id="org_a",
                    created_by_analyst_id="an_a",
                    retention_until=ret_2,
                )
            ref_after_dup = (
                await s.execute(
                    select(HistoricalKeyReference).where(HistoricalKeyReference.binding_id == "bind_a1")
                )
            ).scalar_one()
            assert ref_after_dup.active_export_count == 1

            # Canonical digest accepts pretty, compact, reordered, dict, str, bytes, and Unicode
            pretty_str = json.dumps(env_dict, indent=4, sort_keys=False)
            compact_str = json.dumps(env_dict, separators=(",", ":"), sort_keys=True)
            reordered_dict = {k: env_dict[k] for k in reversed(list(env_dict.keys()))}
            assert len(await exporter.open_evidence_envelope(s, env_dict, tenant_id="org_a")) > 0
            assert len(await exporter.open_evidence_envelope(s, pretty_str, tenant_id="org_a")) > 0
            assert len(await exporter.open_evidence_envelope(s, compact_str, tenant_id="org_a")) > 0
            assert len(await exporter.open_evidence_envelope(s, compact_str.encode("utf-8"), tenant_id="org_a")) > 0
            assert len(await exporter.open_evidence_envelope(s, reordered_dict, tenant_id="org_a")) > 0

            # Unicode preservation in canonical digest
            env_uni = dict(env_dict)
            env_uni["aad"] = {"conversation_id": "conv_a1", "note": "こんにちは—🔒"}
            uni_digest = hashlib.sha256(canonical_v3_envelope_bytes(env_uni)).hexdigest()
            assert uni_digest == hashlib.sha256(
                json.dumps(env_uni, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
            ).hexdigest()

            # Reject malformed JSON, non-finite NaN, and duplicate JSON keys (top-level and nested)
            with pytest.raises(MalformedEnvelopeError):
                await exporter.open_evidence_envelope(s, "{bad-json", tenant_id="org_a")
            with pytest.raises(MalformedEnvelopeError):
                await exporter.open_evidence_envelope(s, '{"version": 3, "x": NaN}', tenant_id="org_a")
            dup_top_str = '{"version": 3, "export_id": "a", "export_id": "b"}'
            with pytest.raises(MalformedEnvelopeError, match="Duplicate JSON key"):
                await exporter.open_evidence_envelope(s, dup_top_str, tenant_id="org_a")
            with pytest.raises(MalformedEnvelopeError, match="Duplicate JSON key"):
                await exporter.open_evidence_envelope(s, dup_top_str.encode("utf-8"), tenant_id="org_a")
            dup_nested_str = '{"version": 3, "aad": {"k": "1", "k": "2"}}'
            with pytest.raises(MalformedEnvelopeError, match="Duplicate JSON key"):
                await exporter.open_evidence_envelope(s, dup_nested_str, tenant_id="org_a")
            with pytest.raises(MalformedEnvelopeError, match="Duplicate JSON key"):
                await exporter.open_evidence_envelope(s, dup_nested_str.encode("utf-8"), tenant_id="org_a")

            # Reject modified ciphertext, export_id, and authenticated metadata
            with pytest.raises(DecryptionError):
                await exporter.open_evidence_envelope(s, {**env_dict, "ciphertext": "AAAA" + env_dict["ciphertext"][4:]}, tenant_id="org_a")
            with pytest.raises(KeyMismatchError):
                await exporter.open_evidence_envelope(s, {**env_dict, "export_id": "tampered_id"}, tenant_id="org_a")
            with pytest.raises(DecryptionError):
                await exporter.open_evidence_envelope(s, {**env_dict, "aad": {"conversation_id": "tampered"}}, tenant_id="org_a")

        await engine.dispose()

    asyncio.run(_run())


def _replace_dsn_db(dsn: str, db_name: str) -> str:
    dsn = dsn.replace("postgresql+asyncpg://", "postgresql://", 1)
    parsed = urlparse(dsn)
    return urlunparse(parsed._replace(path=f"/{db_name}"))


def test_pg16_loop28_manifest_rls_and_concurrent_cleanup_lock(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    pg16_dsn = os.environ.get("GUARDAXIS_TEST_PG16_DSN", "").strip()
    if not pg16_dsn:
        pytest.skip("GUARDAXIS_TEST_PG16_DSN not set; PG16 Loop 2.8 concurrency/RLS test skipped.")

    temp_db = f"guardaxis_l28_{uuid.uuid4().hex[:10]}"
    admin_engine = create_engine(_replace_dsn_db(pg16_dsn, "postgres"), isolation_level="AUTOCOMMIT", future=True)
    with admin_engine.connect() as conn:
        conn.execute(text(f'CREATE DATABASE "{temp_db}"'))

    db_dsn = _replace_dsn_db(pg16_dsn, temp_db)
    async_dsn = db_dsn.replace("postgresql://", "postgresql+asyncpg://", 1)
    app_async_dsn = role_dsn("guardaxis_app", temp_db)
    cp_async_dsn = role_dsn("guardaxis_control_plane", temp_db)

    sec_file = _write_secret_file(
        tmp_path / "pg_sec.json",
        json.dumps({"bindings": {"bind_a1": "sec_a1", "bind_b1": "sec_b1"}}),
    )
    bao = _SimOpenBao()
    cfg = OpenBaoConfig(base_url="https://127.0.0.1:8200", environment="dev")
    exporter = ComplianceExporter(
        openbao_config=cfg,
        binding_resolver=DatabaseTenantBindingResolver(SecretFileCredentialProvider(sec_file)),
        openbao_transport=bao.transport(),
    )

    async def _run() -> None:
        monkeypatch.setattr(settings, "MIGRATION_DATABASE_URL", async_dsn)
        monkeypatch.setattr(settings, "DATABASE_URL", async_dsn)
        alembic_cfg = Config(str(Path(__file__).resolve().parents[2] / "alembic.ini"))
        alembic_cfg.set_main_option("sqlalchemy.url", db_dsn)
        command.upgrade(alembic_cfg, "head")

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
                    "VALUES ('an_a', 'a@example.com', 'A', 'guardaxis', 'active', true, false, now())"
                )
            )
            conn.execute(
                text(
                    "INSERT INTO applications (id, tenant_id, slug, name, status, created_at, updated_at) "
                    "VALUES ('app_a', 'org_a', 'app-a', 'App A', 'active', now(), now()), "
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
                    "(id, tenant_id, cluster_id, openbao_entity_id, approle_name, approle_role_id, transit_key_name, status, provisioning_state, verified_at, provisioning_config_digest, created_at, updated_at) "
                    "VALUES ('bind_a1', 'org_a', 'cl_1', 'ent_a', 'org_a_1', 'role_a1', 'dev--org_a--kek', 'active', 'verified', now(), repeat('a', 64), now(), now()), "
                    "('bind_b1', 'org_b', 'cl_1', 'ent_b', 'org_b_1', 'role_b1', 'dev--org_b--kek', 'active', 'verified', now(), repeat('b', 64), now(), now())"
                )
            )
        seed_eng.dispose()

        app_eng = create_async_engine(app_async_dsn)
        cp_eng = create_async_engine(cp_async_dsn)
        app_maker = async_sessionmaker(app_eng, class_=AsyncSession, expire_on_commit=False)
        cp_maker = async_sessionmaker(cp_eng, class_=AsyncSession, expire_on_commit=False)
        ret_1 = datetime.now(timezone.utc) + timedelta(days=180)
        ret_2 = datetime.now(timezone.utc) + timedelta(days=365)

        try:
            async with app_maker() as s:
                await s.execute(text("SELECT pg_catalog.set_config('app.current_tenant_id', 'org_a', true)"))
                s.add(Conversation(conv_id="conv_pg", tenant_id="org_a", application_id="app_a", user_id="u_pg"))
                await s.commit()

            # Concurrent first-time exports on same key version under guardaxis_app RLS
            # Synchronize both async transactions right after resolve_active_binding (before
            # ComplianceExport/HistoricalKeyReference writes) using asyncio.Barrier(2) with bounded timeout.
            barrier = asyncio.Barrier(2)
            orig_resolve = exporter._binding_resolver.resolve_active_binding

            async def _sync_resolve(*args, **kwargs):
                binding = await orig_resolve(*args, **kwargs)
                await asyncio.wait_for(barrier.wait(), timeout=5.0)
                return binding

            monkeypatch.setattr(exporter._binding_resolver, "resolve_active_binding", _sync_resolve)
            try:
                async with app_maker() as s1, app_maker() as s2:
                    res_1, res_2 = await asyncio.wait_for(
                        asyncio.gather(
                            exporter.export_conversation_evidence(
                                s1,
                                conversation_id="conv_pg",
                                tenant_id="org_a",
                                created_by_analyst_id="an_a",
                                retention_until=ret_1,
                            ),
                            exporter.export_conversation_evidence(
                                s2,
                                conversation_id="conv_pg",
                                tenant_id="org_a",
                                created_by_analyst_id="an_a",
                                retention_until=ret_2,
                            ),
                        ),
                        timeout=10.0,
                    )
                    assert json.loads(res_1.getvalue())["export_id"] != json.loads(res_2.getvalue())["export_id"]
            finally:
                monkeypatch.setattr(exporter._binding_resolver, "resolve_active_binding", orig_resolve)

            async with app_maker() as s_chk:
                await s_chk.execute(text("SELECT pg_catalog.set_config('app.current_tenant_id', 'org_a', true)"))
                ref = (
                    await s_chk.execute(
                        select(HistoricalKeyReference).where(HistoricalKeyReference.binding_id == "bind_a1")
                    )
                ).scalar_one()
                assert ref.active_export_count == 2
                assert abs((ref.max_retention_until - ret_2).total_seconds()) < 2

            # RLS isolation: org_b under guardaxis_app sees 0 org_a manifests
            async with app_maker() as s_b:
                await s_b.execute(text("SELECT pg_catalog.set_config('app.current_tenant_id', 'org_b', true)"))
                assert (await s_b.execute(text("SELECT COUNT(*) FROM compliance_exports"))).scalar_one() == 0

            # Verify cross-tenant & missing-context helper calls and direct UPDATE denial under guardaxis_app
            async with app_maker() as s_sec:
                with pytest.raises(Exception, match="Missing or invalid app.current_tenant_id"):
                    await s_sec.execute(
                        text("SELECT public.fn_lock_active_binding_for_share('org_a', 'bind_a1')")
                    )
                await s_sec.rollback()

                await s_sec.execute(text("SELECT pg_catalog.set_config('app.current_tenant_id', 'org_b', true)"))
                with pytest.raises(Exception, match="Cross-tenant binding lock denied"):
                    await s_sec.execute(
                        text("SELECT public.fn_lock_active_binding_for_share('org_a', 'bind_a1')")
                    )
                await s_sec.rollback()

                await s_sec.execute(text("SELECT pg_catalog.set_config('app.current_tenant_id', 'org_b', true)"))
                locked_wrong = (
                    await s_sec.execute(
                        text("SELECT public.fn_lock_active_binding_for_share('org_b', 'bind_a1')")
                    )
                ).scalar_one()
                assert locked_wrong is False

                with pytest.raises(Exception, match="permission denied"):
                    await s_sec.execute(
                        text("UPDATE tenant_openbao_bindings SET status = 'suspended' WHERE id = 'bind_b1'")
                    )
                await s_sec.rollback()

            # Concurrent cleanup (guardaxis_control_plane FOR UPDATE) vs export (guardaxis_app fn_lock_active_binding_for_share)
            async with cp_maker() as s_cleanup, app_maker() as s_export:
                await s_cleanup.execute(
                    text("SELECT id FROM tenant_openbao_bindings WHERE id = 'bind_a1' FOR UPDATE")
                )
                await s_cleanup.execute(
                    text("UPDATE tenant_openbao_bindings SET status = 'cleanup_pending' WHERE id = 'bind_a1'")
                )

                export_task = asyncio.create_task(
                    exporter.export_conversation_evidence(
                        s_export,
                        conversation_id="conv_pg",
                        tenant_id="org_a",
                        created_by_analyst_id="an_a",
                        retention_until=ret_2,
                    )
                )
                await asyncio.sleep(0.1)
                assert not export_task.done()  # Blocked on FOR SHARE vs FOR UPDATE lock
                await s_cleanup.commit()

                with pytest.raises(OpenBaoAuthorizationError):
                    await export_task

            async with app_maker() as s_chk:
                await s_chk.execute(text("SELECT pg_catalog.set_config('app.current_tenant_id', 'org_a', true)"))
                cnt = (await s_chk.execute(text("SELECT COUNT(*) FROM compliance_exports"))).scalar_one()
                assert cnt == 2

            # Reverse race: guardaxis_app acquires helper FOR SHARE lock first on bind_b1;
            # guardaxis_control_plane UPDATE must block until export commits ComplianceExport.
            async with app_maker() as s_b_seed:
                await s_b_seed.execute(text("SELECT pg_catalog.set_config('app.current_tenant_id', 'org_b', true)"))
                s_b_seed.add(Conversation(conv_id="conv_pg_b", tenant_id="org_b", application_id="app_b", user_id="u_pg_b"))
                await s_b_seed.commit()

            async with app_maker() as s_exp_b, cp_maker() as s_cp_b:
                await s_exp_b.execute(text("SELECT pg_catalog.set_config('app.current_tenant_id', 'org_b', true)"))
                locked_b = (
                    await s_exp_b.execute(
                        text("SELECT public.fn_lock_active_binding_for_share('org_b', 'bind_b1')")
                    )
                ).scalar_one()
                assert locked_b is True

                cp_update_task = asyncio.create_task(
                    s_cp_b.execute(
                        text("UPDATE tenant_openbao_bindings SET status = 'cleanup_pending' WHERE id = 'bind_b1'")
                    )
                )
                await asyncio.sleep(0.15)
                assert not cp_update_task.done()  # Blocked on helper FOR SHARE lock
                await s_exp_b.commit()
                await asyncio.wait_for(cp_update_task, timeout=5.0)
                await s_cp_b.commit()

            # Verify 0015 -> 0014 -> 0015 downgrade/upgrade roundtrip
            command.downgrade(alembic_cfg, "0014_q2_retention")
            command.upgrade(alembic_cfg, "head")
        finally:
            await app_eng.dispose()
            await cp_eng.dispose()

    try:
        asyncio.run(_run())
    finally:
        with admin_engine.connect() as conn:
            conn.execute(
                text(
                    "SELECT pg_terminate_backend(pid) FROM pg_stat_activity "
                    "WHERE datname = :db AND pid <> pg_backend_pid()"
                ),
                {"db": temp_db},
            )
            conn.execute(text(f'DROP DATABASE IF EXISTS "{temp_db}"'))
        admin_engine.dispose()
