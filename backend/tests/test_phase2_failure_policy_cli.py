"""Unit and live PostgreSQL 16 tests for Failure Policy CLI & operational tooling."""
from __future__ import annotations

import asyncio
import base64
import json
import os
import subprocess
import sys
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import AsyncMock

import pytest
from sqlalchemy import create_engine, text
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from backend.db.database import Base
from backend.services.failure_policy_registry import (
    DurableFailurePolicyRegistry,
    FailurePolicyError,
    FailurePolicyRegistry,
)
from backend.services.failure_policy_tooling import (
    build_and_sign_policy_bundle,
    generate_ed25519_keypair,
    inspect_registry_status,
    load_ed25519_private_key,
    parse_trusted_keys_env,
    register_signed_bundle,
)
from backend.tests.pg_fixture import role_dsn
from scripts import failure_policy_cli


def _repo_root() -> Path:
    return Path(__file__).resolve().parents[2]


# ---------------------------------------------------------------------------
# Unit tests (no PostgreSQL required)
# ---------------------------------------------------------------------------


def test_keygen_and_sign_roundtrip_and_overwrite_guard(tmp_path: Path, capsys) -> None:
    priv_path = tmp_path / "ops-policy.key"

    rc = failure_policy_cli.main(
        ["keygen", "--key-id", "prod-2026-01", "--private-key-out", str(priv_path)]
    )
    assert rc == 0
    payload = json.loads(capsys.readouterr().out)
    trusted_env = payload["FAILURE_POLICY_TRUSTED_KEYS"]
    assert trusted_env.startswith("prod-2026-01=")
    parsed = parse_trusted_keys_env(trusted_env)
    assert "prod-2026-01" in parsed
    assert len(parsed["prod-2026-01"]) == 32

    # Refuses overwrite without --force
    with pytest.raises(FileExistsError):
        generate_ed25519_keypair(key_id="prod-2026-01", private_key_path=priv_path, force=False)

    bundle_path = tmp_path / "bundle-v1.json"
    rc_sign = failure_policy_cli.main(
        [
            "sign",
            "--key-id",
            "prod-2026-01",
            "--private-key-file",
            str(priv_path),
            "--version",
            "1",
            "--expires-in-days",
            "30",
            "--out",
            str(bundle_path),
        ]
    )
    assert rc_sign == 0
    sign_out = json.loads(capsys.readouterr().out)
    assert sign_out["failure_policy_version"] == 1

    bundle = json.loads(bundle_path.read_text(encoding="utf-8"))
    assert bundle["failure_policy_version"] == 1
    assert bundle["key_id"] == "prod-2026-01"

    reg = FailurePolicyRegistry(parsed)
    res = reg.activate(bundle)
    assert res.activated is True
    assert res.active_version == 1


def test_parse_trusted_keys_env_rejects_malformed_duplicate_and_wrong_length() -> None:
    with pytest.raises(FailurePolicyError):
        parse_trusted_keys_env("missing_equals")

    short_b64 = base64.urlsafe_b64encode(b"too-short").decode("ascii")
    with pytest.raises(FailurePolicyError):
        parse_trusted_keys_env(f"k1={short_b64}")

    valid_b64 = base64.urlsafe_b64encode(b"a" * 32).rstrip(b"=").decode("ascii")
    with pytest.raises(FailurePolicyError, match="duplicate_key_id"):
        parse_trusted_keys_env(f"k1={valid_b64},k1={valid_b64}")

    with pytest.raises(FailurePolicyError, match="invalid_trust_key"):
        parse_trusted_keys_env(f"k1={valid_b64[:40]}!@")


def test_bundle_validation_rejects_unsupported_fields_and_bad_issued_at(tmp_path: Path) -> None:
    priv_path = tmp_path / "k1.key"
    key_id, pub_b64 = generate_ed25519_keypair(key_id="k1", private_key_path=priv_path)
    priv = load_ed25519_private_key(priv_path)
    reg = FailurePolicyRegistry(parse_trusted_keys_env(f"{key_id}={pub_b64}"))

    signed = json.loads(build_and_sign_policy_bundle(private_key=priv, key_id="k1", version=1))
    signed["unsigned_extra"] = "evil"
    res_extra = reg.activate(signed)
    assert res_extra.activated is False
    assert res_extra.reason == "unsupported_bundle_field"

    naive_issued = json.loads(build_and_sign_policy_bundle(private_key=priv, key_id="k1", version=1))
    naive_issued["issued_at"] = "2026-01-01T00:00:00"
    res_naive = reg.activate(naive_issued)
    assert res_naive.activated is False
    assert res_naive.reason == "invalid_issued_at"


def test_cli_sign_rejects_timezone_naive_expires_at(tmp_path: Path) -> None:
    priv_path = tmp_path / "k1.key"
    generate_ed25519_keypair(key_id="k1", private_key_path=priv_path)
    with pytest.raises(ValueError, match="timezone"):
        failure_policy_cli.main(
            [
                "sign",
                "--key-id",
                "k1",
                "--private-key-file",
                str(priv_path),
                "--version",
                "1",
                "--expires-at",
                "2030-01-01T00:00:00",
                "--out",
                str(tmp_path / "out.json"),
            ]
        )


def test_remote_postgres_without_tls_rejected(tmp_path: Path) -> None:
    priv_path = tmp_path / "k1.key"
    key_id, pub_b64 = generate_ed25519_keypair(key_id="k1", private_key_path=priv_path)
    priv = load_ed25519_private_key(priv_path)
    signed = build_and_sign_policy_bundle(private_key=priv, key_id="k1", version=1)
    with pytest.raises(FailurePolicyError, match="postgres_tls_required"):
        asyncio.run(
            register_signed_bundle(
                db_url="postgresql+asyncpg://guardaxis_control_plane:pw@db.example.com:5432/postgres",
                signed_bytes=signed,
                trusted_keys_raw=f"{key_id}={pub_b64}",
            )
        )


def test_cli_register_and_status_on_sqlite(tmp_path: Path, capsys) -> None:
    db_file = tmp_path / "policy_cli.sqlite3"
    db_url = f"sqlite+aiosqlite:///{db_file.as_posix()}"

    async def _init_db() -> None:
        engine = create_async_engine(db_url)
        async with engine.begin() as conn:
            await conn.run_sync(Base.metadata.create_all)
        await engine.dispose()

    asyncio.run(_init_db())

    priv_path = tmp_path / "k1.key"
    key_id, pub_b64 = generate_ed25519_keypair(key_id="k1", private_key_path=priv_path)
    trusted_entry = f"{key_id}={pub_b64}"
    priv = load_ed25519_private_key(priv_path)
    signed_bytes = build_and_sign_policy_bundle(private_key=priv, key_id="k1", version=1)
    bundle_path = tmp_path / "b1.json"
    bundle_path.write_bytes(signed_bytes)

    rc_reg = failure_policy_cli.main(
        [
            "register",
            "--db-url",
            db_url,
            "--trusted-keys",
            trusted_entry,
            "--bundle-file",
            str(bundle_path),
        ]
    )
    assert rc_reg == 0
    reg_payload = json.loads(capsys.readouterr().out)
    assert reg_payload["activated"] is True
    assert reg_payload["active_version"] == 1

    rc_status = failure_policy_cli.main(
        ["status", "--db-url", db_url, "--trusted-keys", trusted_entry]
    )
    assert rc_status == 0
    status_payload = json.loads(capsys.readouterr().out)
    assert status_payload["state"]["active_version"] == 1
    assert status_payload["recovery"]["recovered"] is True


# ---------------------------------------------------------------------------
# Live PostgreSQL 16 role-isolated E2E tests
# ---------------------------------------------------------------------------


def _require_pg16_env() -> str:
    dsn = os.environ.get("GUARDAXIS_TEST_PG16_DSN", "").strip()
    if not dsn:
        pytest.skip("GUARDAXIS_TEST_PG16_DSN is not set.")
    for env_name in (
        "GUARDAXIS_TEST_PG_MIGRATOR_DSN",
        "GUARDAXIS_TEST_PG_APP_DSN",
        "GUARDAXIS_TEST_PG_CONTROL_PLANE_DSN",
    ):
        if not os.environ.get(env_name, "").strip():
            pytest.skip(f"{env_name} is not set.")
    return dsn.replace("postgresql+asyncpg://", "postgresql://", 1)


@pytest.fixture
def migrated_pg16_db():
    admin_dsn = _require_pg16_env()
    db_name = f"guardaxis_fp_cli_{uuid.uuid4().hex[:10]}"
    admin_engine = create_engine(admin_dsn, isolation_level="AUTOCOMMIT")
    with admin_engine.connect() as conn:
        conn.execute(text(f'CREATE DATABASE "{db_name}"'))
        conn.execute(text(f'ALTER DATABASE "{db_name}" OWNER TO guardaxis_migrator'))

    try:
        migrator_sync_dsn = role_dsn("guardaxis_migrator", db_name, async_driver=False)
        env = os.environ.copy()
        env["MIGRATION_DATABASE_URL"] = migrator_sync_dsn
        env["DATABASE_URL"] = migrator_sync_dsn
        proc = subprocess.run(
            [sys.executable, "-m", "alembic", "upgrade", "head"],
            cwd=str(_repo_root()),
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        assert proc.returncode == 0, f"alembic upgrade failed:\n{proc.stdout}\n{proc.stderr}"
        yield db_name
    finally:
        with admin_engine.connect() as conn:
            conn.execute(
                text(
                    "SELECT pg_terminate_backend(pid) FROM pg_stat_activity "
                    "WHERE datname = :db AND pid <> pg_backend_pid()"
                ),
                {"db": db_name},
            )
            conn.execute(text(f'DROP DATABASE IF EXISTS "{db_name}"'))
        admin_engine.dispose()


@pytest.mark.asyncio
async def test_pg16_failure_policy_cli_e2e_registration_recovery_and_negatives(
    migrated_pg16_db: str,
    tmp_path: Path,
    monkeypatch,
) -> None:
    db_name = migrated_pg16_db
    app_async_dsn = role_dsn("guardaxis_app", db_name, async_driver=True)
    cp_async_dsn = role_dsn("guardaxis_control_plane", db_name, async_driver=True)

    priv_path = tmp_path / "prod-k1.key"
    key_id, pub_b64 = generate_ed25519_keypair(key_id="prod-k1", private_key_path=priv_path)
    trusted_entry = f"{key_id}={pub_b64}"
    priv = load_ed25519_private_key(priv_path)
    trusted_map = parse_trusted_keys_env(trusted_entry)

    # 1. Empty registry starts in baseline (unrecovered)
    initial_state, initial_rec = await inspect_registry_status(
        db_url=app_async_dsn, trusted_keys_raw=trusted_entry
    )
    assert initial_state["active_version"] == 0
    assert initial_rec is not None and initial_rec.recovered is False

    # 2. guardaxis_app is rejected by register_signed_bundle role guard AND by PG RLS/grants
    v1_bytes = build_and_sign_policy_bundle(private_key=priv, key_id="prod-k1", version=1)
    with pytest.raises(FailurePolicyError, match="unauthorized_registration_role"):
        await register_signed_bundle(
            db_url=app_async_dsn,
            signed_bytes=v1_bytes,
            trusted_keys_raw=trusted_entry,
            source="unprivileged_app",
        )
    app_write_engine = create_async_engine(app_async_dsn)
    try:
        app_write_sf = async_sessionmaker(app_write_engine, class_=AsyncSession, expire_on_commit=False)
        res_app_direct = await DurableFailurePolicyRegistry(
            app_write_sf, trusted_map, read_only=False, audit_events=True
        ).receive(v1_bytes, source="unprivileged_app_direct")
        assert res_app_direct.activated is False
        assert res_app_direct.durable is False
    finally:
        await app_write_engine.dispose()

    # 3. guardaxis_control_plane registers valid v1 bundle
    reg_v1 = await register_signed_bundle(
        db_url=cp_async_dsn,
        signed_bytes=v1_bytes,
        trusted_keys_raw=trusted_entry,
        source="operator_cli_pg16",
    )
    assert reg_v1.activated is True
    assert reg_v1.active_version == 1

    # Verify audit event written by control_plane
    cp_engine = create_async_engine(cp_async_dsn)
    try:
        async with cp_engine.connect() as conn:
            audit_count = (
                await conn.execute(
                    text(
                        "SELECT count(*) FROM audit_events "
                        "WHERE event_type = 'failure_policy_activated' AND audit_scope = 'platform'"
                    )
                )
            ).scalar_one()
            assert audit_count >= 1
    finally:
        await cp_engine.dispose()

    # 4. guardaxis_app recovers v1 on restart
    app_engine = create_async_engine(app_async_dsn)
    try:
        app_session_factory = async_sessionmaker(
            app_engine, class_=AsyncSession, expire_on_commit=False
        )
        ro_reg = DurableFailurePolicyRegistry(
            app_session_factory,
            trusted_map,
            read_only=True,
            audit_events=False,
        )
        rec = await ro_reg.recover()
        assert rec.recovered is True
        assert rec.active_version == 1
    finally:
        await app_engine.dispose()

    # 5. Full main.initialize_readiness() with guardaxis_app & PG16 WAL operational fallback
    import backend.main as app_main

    monkeypatch.setattr(app_main.settings, "DATABASE_URL", app_async_dsn)
    monkeypatch.setattr(app_main.settings, "FAILURE_POLICY_TRUSTED_KEYS", trusted_entry)
    monkeypatch.setattr(app_main.settings, "FAILURE_POLICY_REVOKED_KEYS", "")
    monkeypatch.setattr(
        app_main.redis_manager,
        "health_check",
        AsyncMock(return_value={"status": "healthy"}),
    )

    test_engine = create_async_engine(app_async_dsn)
    test_sf = async_sessionmaker(test_engine, class_=AsyncSession, expire_on_commit=False)
    monkeypatch.setattr(app_main, "async_session_factory", test_sf)
    try:
        await app_main.initialize_readiness()
        report = app_main.readiness_manager.report()
        assert report.ready is True
        assert report.reason == "ok"
        assert report.policy_state == "recovered"
        deps = {d.name: d for d in report.dependencies}
        assert deps["postgresql"].state.value == "healthy"
        assert deps["postgresql_wal"].state.value == "degraded"
        assert deps["postgresql_wal"].reason == "wal_capacity_unverified_operational_only"
        assert deps["redis"].state.value == "healthy"
    finally:
        await test_engine.dispose()

    # 6. Negative cases rejected by guardaxis_control_plane
    # 6a. Invalid signature
    bad_sig = json.loads(v1_bytes.decode("utf-8"))
    bad_sig["failure_policy_version"] = 2
    bad_sig["signature_b64"] = base64.urlsafe_b64encode(b"\x00" * 64).decode("ascii")
    res_bad_sig = await register_signed_bundle(
        db_url=cp_async_dsn,
        signed_bytes=json.dumps(bad_sig).encode("utf-8"),
        trusted_keys_raw=trusted_entry,
    )
    assert res_bad_sig.activated is False

    # 6b. Unknown key
    other_priv_path = tmp_path / "unknown.key"
    generate_ed25519_keypair(key_id="unknown-key", private_key_path=other_priv_path)
    other_priv = load_ed25519_private_key(other_priv_path)
    unknown_bytes = build_and_sign_policy_bundle(
        private_key=other_priv, key_id="unknown-key", version=2
    )
    res_unknown = await register_signed_bundle(
        db_url=cp_async_dsn, signed_bytes=unknown_bytes, trusted_keys_raw=trusted_entry
    )
    assert res_unknown.activated is False

    # 6c. Revoked key
    v2_bytes = build_and_sign_policy_bundle(private_key=priv, key_id="prod-k1", version=2)
    res_revoked = await register_signed_bundle(
        db_url=cp_async_dsn,
        signed_bytes=v2_bytes,
        trusted_keys_raw=trusted_entry,
        revoked_keys_raw="prod-k1",
    )
    assert res_revoked.activated is False

    # 6d. Expired bundle (signed in the past so expiry < current UTC time)
    past = datetime.now(timezone.utc) - timedelta(hours=2)
    expired_bytes = build_and_sign_policy_bundle(
        private_key=priv,
        key_id="prod-k1",
        version=2,
        now=past,
        expires_at=past + timedelta(minutes=5),
    )
    res_expired = await register_signed_bundle(
        db_url=cp_async_dsn, signed_bytes=expired_bytes, trusted_keys_raw=trusted_entry
    )
    assert res_expired.activated is False

    # 6e. Idempotent duplicate (same v1_bytes returns reason='duplicate')
    res_dup = await register_signed_bundle(
        db_url=cp_async_dsn, signed_bytes=v1_bytes, trusted_keys_raw=trusted_entry
    )
    assert res_dup.activated is True
    assert res_dup.reason == "duplicate"

    # 6f. Digest tamper (valid signature on v2, but altered body)
    tampered = json.loads(v2_bytes.decode("utf-8"))
    tampered["rules"]["redis_session_store"]["http_status"] = 500
    res_tampered = await register_signed_bundle(
        db_url=cp_async_dsn,
        signed_bytes=json.dumps(tampered).encode("utf-8"),
        trusted_keys_raw=trusted_entry,
    )
    assert res_tampered.activated is False

    # 6g. Upgrade to v2 and verify rollback to v1 is rejected
    v2_clean_bytes = build_and_sign_policy_bundle(
        private_key=priv, key_id="prod-k1", version=2, bundle_id="policy-v2-clean"
    )
    res_v2 = await register_signed_bundle(
        db_url=cp_async_dsn, signed_bytes=v2_clean_bytes, trusted_keys_raw=trusted_entry
    )
    assert res_v2.activated is True
    assert res_v2.active_version == 2

    v1_rollback_bytes = build_and_sign_policy_bundle(
        private_key=priv, key_id="prod-k1", version=1, bundle_id="policy-v1-rollback"
    )
    res_rollback = await register_signed_bundle(
        db_url=cp_async_dsn, signed_bytes=v1_rollback_bytes, trusted_keys_raw=trusted_entry
    )
    assert res_rollback.activated is False
    assert res_rollback.reason == "rollback"

    # Confirm active version remained 2 after rollback rejection
    final_state, _ = await inspect_registry_status(
        db_url=app_async_dsn, trusted_keys_raw=trusted_entry
    )
    assert final_state["active_version"] == 2
