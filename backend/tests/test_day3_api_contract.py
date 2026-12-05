"""
Day 3+ API contract tests for /api namespace and operator endpoints.
"""
from __future__ import annotations

import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", ".."))

from backend.db.database import get_db
from backend.middleware.rbac import build_role_context
from backend.routers import conversation as conversation_router
from backend.security.passwords import hash_password
from backend.services.redis_manager import redis_manager


class FakeResult:
    def __init__(self, value):
        self.value = value

    def scalars(self):
        return self

    def all(self):
        return list(self.value) if isinstance(self.value, list) else [self.value]

    def scalar_one_or_none(self):
        if isinstance(self.value, list):
            return self.value[0] if self.value else None
        return self.value


class FakeSession:
    def __init__(self, execute_results=None):
        self.execute_results = list(execute_results or [])
        self.committed = 0

    async def execute(self, stmt):
        if self.execute_results:
            return FakeResult(self.execute_results.pop(0))
        return FakeResult([])

    async def commit(self):
        self.committed += 1

    async def rollback(self):
        return None

    async def close(self):
        return None


def override_db(session):
    async def _override():
        yield session

    return _override


def test_api_namespace_health_and_metrics_dashboard(monkeypatch, client):
    async def fake_metrics(session_factory):
        return {
            "total": 1,
            "pass_count": 0,
            "escalate_count": 1,
            "block_count": 0,
            "avg_latency_ms": 42,
            "dashboard": {"cards": {"escalate_count": 1}},
        }

    monkeypatch.setattr("backend.main.collect_metrics_payload", fake_metrics)

    health = client.get("/api/health")
    metrics = client.get("/api/metrics/dashboard", headers={"x-api-key": "test-api-key"})

    assert health.status_code == 200
    assert metrics.status_code == 200
    assert metrics.json()["time_range"] == "24h"


def test_admin_roles_and_config_contract(monkeypatch, client):
    async def fake_validate_session(token):
        return {"analyst_id": "admin_1", "tenant_id": "org_1", "email": "admin@demo.com", "principal_type": "human"}

    async def fake_load_role_context_from_db(db, *, analyst_id=None, tenant_id=None, email=None, session_created_at=None):
        return build_role_context(
            analyst_id="admin_1",
            email="admin@demo.com",
            roles=["ADMIN"],
            auth_type="session",
            tenant_id=tenant_id or "org_1",
        )

    monkeypatch.setattr(redis_manager, "validate_session", fake_validate_session)
    monkeypatch.setattr("backend.middleware.auth._load_role_context_from_db", fake_load_role_context_from_db)

    # Machine API key must not access admin endpoints
    machine_roles = client.get("/api/admin/roles", headers={"x-api-key": "test-api-key"})
    assert machine_roles.status_code == 403

    headers = {"x-session-token": "admin-session-token"}
    roles = client.get("/api/admin/roles", headers=headers)
    config = client.get("/api/admin/config", headers=headers)

    assert roles.status_code == 200
    assert {role["name"] for role in roles.json()["roles"]} >= {"ADMIN", "ANALYST", "AUDITOR"}
    assert config.status_code == 200
    assert "llm_timeout_seconds" in config.json()


def test_api_login_alias_and_bearer_session_contract(monkeypatch, client):
    fake_org = type("Org", (), {"id": "org_1", "slug": "demo-org", "status": "active"})()
    fake_analyst = type(
        "Analyst",
        (),
        {
            "id": "analyst_demo",
            "email": "analyst@demo.com",
            "display_name": "Demo Analyst",
            "password_hash": hash_password("DemoPass123!"),
            "is_active": True,
            "status": "active",
            "last_login_at": None,
        },
    )()
    fake_membership = type("Mem", (), {"id": "mem_demo", "tenant_id": "org_1", "analyst_id": "analyst_demo", "is_active": True, "status": "active"})()
    session = FakeSession(execute_results=[fake_org, fake_analyst, fake_membership, ["ANALYST"]])
    client.app.dependency_overrides[get_db] = override_db(session)

    async def fake_load_role_context_from_db(db, *, analyst_id=None, tenant_id=None, email=None, session_created_at=None):
        return build_role_context(
            analyst_id=analyst_id or fake_analyst.id,
            email=email or fake_analyst.email,
            roles=["ANALYST"],
            auth_type="session",
            tenant_id=tenant_id or "org_1",
        )

    monkeypatch.setattr("backend.middleware.auth._load_role_context_from_db", fake_load_role_context_from_db)
    login_response = client.post(
        "/api/login",
        json={
            "organization_slug": "demo-org",
            "email": "analyst@demo.com",
            "password": "DemoPass123!",
            "display_name": "Demo Analyst",
        },
    )

    assert login_response.status_code == 200
    body = login_response.json()
    assert body["session_token"]
    assert body["analyst"]["email"] == "analyst@demo.com"

    me_response = client.get(
        "/api/me",
        headers={"Authorization": f"Bearer {body['session_token']}"},
    )
    assert me_response.status_code == 200
    assert me_response.json()["email"] == "analyst@demo.com"
    assert me_response.json()["principal_type"] == "human"


def test_conversation_fetch_contract(monkeypatch, client):
    audit_row = type(
        "AuditRow",
        (),
        {
            "audit_id": "aud_contract",
            "verdict": "ESCALATE",
            "score": 70.0,
            "signals_triggered": ["policy_probing"],
            "rules_fired": [],
            "rationale": "Needs review",
            "analysis_context": {
                "conversation_risk_score": 72,
                "attack_stage": "PROBING",
                "reasoning_trace": ["Policy probing detected."],
                "domain_profile": "banking",
                "policy_version": "2026.04",
                "signal_pack_version": "banking-v2",
                "risk_taxonomy_version": "universal-v1",
                "taxonomy_categories": ["guardrail_evasion"],
                "feedback_labels": ["domain:banking", "verdict:escalate"],
                "output_action": "ALLOW",
                "guardrail_report": {"layers": [{"name": "input_guardrails"}]},
            },
        },
    )()
    assignment = type(
        "Assignment",
        (),
        {"id": "asg_contract", "assigned_to": "analyst_1", "status": "pending", "priority": 72},
    )()
    session = FakeSession(execute_results=[audit_row, assignment])
    client.app.dependency_overrides[get_db] = override_db(session)

    async def fake_history(db, conv_id, client_history=None):
        return [{"role": "user", "content": "What rules trigger blocks?", "turn": 1}]

    async def fake_trail(db, conv_id):
        return [{"audit_id": "aud_contract"}]

    monkeypatch.setattr(conversation_router, "fetch_conversation_history", fake_history)
    monkeypatch.setattr(conversation_router, "get_audit_trail", fake_trail)

    async def fake_validate_session(token):
        return {"analyst_id": "analyst_1", "tenant_id": "org_1", "email": "analyst1@demo.com", "principal_type": "human"}

    async def fake_load_role_context_from_db(db, *, analyst_id=None, tenant_id=None, email=None, session_created_at=None):
        return build_role_context(
            analyst_id="analyst_1",
            email="analyst1@demo.com",
            roles=["ANALYST"],
            auth_type="session",
            tenant_id=tenant_id or "org_1",
        )

    monkeypatch.setattr(redis_manager, "validate_session", fake_validate_session)
    monkeypatch.setattr("backend.middleware.auth._load_role_context_from_db", fake_load_role_context_from_db)

    response = client.get("/api/conversation/conv_contract", headers={"x-session-token": "analyst-sess"})
    body = response.json()

    assert response.status_code == 200
    assert body["id"] == "conv_contract"
    assert body["conv_id"] == "conv_contract"
    assert body["risk_score"] == 72
    assert body["attack_stage"] == "PROBING"
    assert body["domain_profile"] == "banking"
    assert body["taxonomy_categories"] == ["guardrail_evasion"]
    assert body["guardrail_report"]["layers"][0]["name"] == "input_guardrails"
    assert body["messages"]
    assert body["assignment"]["assignment_id"] == "asg_contract"
