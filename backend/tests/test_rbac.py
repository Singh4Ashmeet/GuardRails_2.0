"""
Day 3 RBAC and operator session tests.
"""
from __future__ import annotations

import os
import sys
from datetime import datetime, timezone

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", ".."))

from backend.db.database import get_db
from backend.security.passwords import hash_password
from backend.services import redis_manager as redis_module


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

    def scalar_one(self):
        if isinstance(self.value, list):
            return self.value[0]
        return self.value

    def one(self):
        return self.value


class FakeSession:
    def __init__(self, execute_results=None):
        self.execute_results = list(execute_results or [])
        self.added = []

    async def execute(self, stmt):
        if self.execute_results:
            return FakeResult(self.execute_results.pop(0))
        return FakeResult([])

    def add(self, obj):
        if getattr(obj, "id", None) is None:
            setattr(obj, "id", f"obj_{len(self.added) + 1}")
        self.added.append(obj)

    async def flush(self):
        return None

    async def commit(self):
        return None

    async def refresh(self, obj):
        return None

    async def rollback(self):
        return None

    async def close(self):
        return None


def override_db(session):
    async def _override():
        yield session

    return _override


def test_auth_login_authenticates_provisioned_operator(monkeypatch, client):
    fake_org = type("Org", (), {"id": "org_1", "slug": "demo-org", "status": "active"})()
    fake_user = type(
        "Analyst",
        (),
        {
            "id": "analyst_1",
            "email": "analyst@example.com",
            "display_name": "Analyst One",
            "password_hash": hash_password("StrongPass123!"),
            "is_active": True,
            "status": "active",
            "last_login_at": datetime.now(timezone.utc),
        },
    )()
    fake_membership = type("Mem", (), {"id": "mem_1", "tenant_id": "org_1", "analyst_id": "analyst_1", "is_active": True, "status": "active"})()
    session = FakeSession(execute_results=[fake_org, fake_user, fake_membership, ["ANALYST"]])
    client.app.dependency_overrides[get_db] = override_db(session)

    async def fake_create_session(**kwargs):
        return "sess_day3"

    monkeypatch.setattr(redis_module.redis_manager, "create_session", fake_create_session)

    response = client.post(
        "/auth/login",
        json={"organization_slug": "demo-org", "email": "analyst@example.com", "password": "StrongPass123!"},
    )
    body = response.json()

    assert response.status_code == 200
    assert body["session_token"] == "sess_day3"
    assert body["roles"] == ["ANALYST"]
    assert body["principal_type"] == "human"
    assert "password_hash" not in body


def test_invalid_session_blocks_analyst_queue(monkeypatch, client):
    session = FakeSession()
    client.app.dependency_overrides[get_db] = override_db(session)

    async def fake_validate_session(token):
        return None

    monkeypatch.setattr(redis_module.redis_manager, "validate_session", fake_validate_session)

    response = client.get("/analyst/queue", headers={"x-session-token": "bad-token"})
    assert response.status_code == 401


def test_admin_route_requires_admin_role(monkeypatch, client):
    analyst = type(
        "Analyst",
        (),
        {"id": "analyst_2", "email": "analyst2@example.com", "is_active": True},
    )()
    fake_org = type("Org", (), {"id": "org_1", "slug": "demo-org", "status": "active"})()
    fake_membership = type("Mem", (), {"id": "mem_2", "tenant_id": "org_1", "analyst_id": "analyst_2", "is_active": True, "status": "active"})()
    session = FakeSession(execute_results=[analyst, fake_org, fake_membership, ["ANALYST"]])
    client.app.dependency_overrides[get_db] = override_db(session)

    async def fake_validate_session(token):
        return {"analyst_id": "analyst_2", "tenant_id": "org_1", "email": "analyst2@example.com"}

    monkeypatch.setattr(redis_module.redis_manager, "validate_session", fake_validate_session)

    response = client.get("/admin/system/status", headers={"x-session-token": "sess_2"})
    assert response.status_code == 403
