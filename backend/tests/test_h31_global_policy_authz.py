"""H3.1 regression tests for global policy/configuration authorization."""
from __future__ import annotations

import asyncio

from backend.db.database import get_db
from backend.routers import admin as admin_router
from backend.services import policy_runtime as policy_runtime_module
from backend.tests.test_phase1_2_rbac_and_guards import _provision_user, _setup_sqlite_db
from config.settings import settings


def _login(client, *, organization_slug: str, email: str, password: str) -> str:
    response = client.post(
        "/auth/login",
        json={
            "organization_slug": organization_slug,
            "email": email,
            "password": password,
        },
    )
    assert response.status_code == 200, response.text
    return response.json()["session_token"]


def test_global_mutations_require_verified_platform_admin(tmp_path, client, monkeypatch):
    engine, session_factory, override = _setup_sqlite_db(tmp_path)
    _provision_user(
        session_factory,
        email="platform@g.local",
        password="PlatformPassword!1",
        role="ADMIN",
        org_slug="platform-org",
        is_platform_admin=True,
    )
    _provision_user(
        session_factory,
        email="admin-a@g.local",
        password="TenantAPassword!1",
        role="ADMIN",
        org_slug="tenant-a",
    )
    _provision_user(
        session_factory,
        email="admin-b@g.local",
        password="TenantBPassword!1",
        role="ADMIN",
        org_slug="tenant-b",
    )
    client.app.dependency_overrides[get_db] = override

    rules_file = tmp_path / "rules.yaml"
    original_rules = "rules:\n  - id: R-ORIGINAL\n    name: Original\n    verdict: BLOCK\n    priority: 1\n    match_type: signal\n    conditions: [bypass_request]\n"
    rules_file.write_text(original_rules, encoding="utf-8")
    monkeypatch.setattr(admin_router, "Path", lambda _: rules_file)

    original_pass_threshold = settings.PASS_THRESHOLD
    original_escalate_threshold = settings.ESCALATE_THRESHOLD
    original_policy_snapshot = policy_runtime_module.policy_runtime.snapshot()
    try:
        platform_token = _login(
            client,
            organization_slug="platform-org",
            email="platform@g.local",
            password="PlatformPassword!1",
        )
        admin_a_token = _login(
            client,
            organization_slug="tenant-a",
            email="admin-a@g.local",
            password="TenantAPassword!1",
        )
        admin_b_token = _login(
            client,
            organization_slug="tenant-b",
            email="admin-b@g.local",
            password="TenantBPassword!1",
        )

        config_before = (settings.PASS_THRESHOLD, settings.ESCALATE_THRESHOLD)
        rules_before = rules_file.read_text(encoding="utf-8")

        unauthorized_headers = {"x-session-token": admin_a_token}
        for query in ("", "?is_platform_admin=true&tenant_id=tenant-b"):
            response = client.put(
                f"/admin/config{query}",
                headers={**unauthorized_headers, "x-platform-admin": "true"},
                json={"pass_threshold": 1, "escalate_threshold": 2, "role": "platform_admin"},
            )
            assert response.status_code == 403
            assert (settings.PASS_THRESHOLD, settings.ESCALATE_THRESHOLD) == config_before

            response = client.put(
                f"/admin/rules{query}",
                headers={**unauthorized_headers, "x-platform-admin": "true"},
                json={"yaml_text": "rules: []\n", "role": "platform_admin"},
            )
            assert response.status_code == 403
            assert rules_file.read_text(encoding="utf-8") == rules_before

        for token in (admin_a_token, admin_b_token):
            response = client.put(
                "/admin/config",
                headers={"x-session-token": token},
                json={"pass_threshold": 1},
            )
            assert response.status_code == 403
            assert (settings.PASS_THRESHOLD, settings.ESCALATE_THRESHOLD) == config_before

            response = client.put(
                "/admin/rules",
                headers={"x-session-token": token},
                json={"yaml_text": "rules: []\n"},
            )
            assert response.status_code == 403
            assert rules_file.read_text(encoding="utf-8") == rules_before

        for path, payload in (
            ("/admin/config", {"pass_threshold": 1}),
            ("/admin/rules", {"yaml_text": rules_before}),
        ):
            response = client.put(path, json=payload)
            assert response.status_code == 401
            assert (settings.PASS_THRESHOLD, settings.ESCALATE_THRESHOLD) == config_before
            assert rules_file.read_text(encoding="utf-8") == rules_before

        platform_config = client.put(
            "/admin/config",
            headers={"x-session-token": platform_token},
            json={"pass_threshold": 41, "escalate_threshold": 61},
        )
        assert platform_config.status_code == 200
        assert settings.PASS_THRESHOLD == 41
        assert settings.ESCALATE_THRESHOLD == 61

        platform_rules = client.put(
            "/admin/rules",
            headers={"x-session-token": platform_token},
            json={"yaml_text": rules_before.replace("R-ORIGINAL", "R-PLATFORM")},
        )
        assert platform_rules.status_code == 200
        assert "R-PLATFORM" in rules_file.read_text(encoding="utf-8")
    finally:
        settings.PASS_THRESHOLD = original_pass_threshold
        settings.ESCALATE_THRESHOLD = original_escalate_threshold
        policy_runtime_module.policy_runtime._snapshot = original_policy_snapshot
        asyncio.run(engine.dispose())
