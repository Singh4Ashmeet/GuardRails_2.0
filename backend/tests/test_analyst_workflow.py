"""
Day 3 analyst workflow and assignment tests.
"""
from __future__ import annotations

import os
import sys
from datetime import datetime, timezone

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", ".."))

from backend.db.database import get_db
from backend.middleware.rbac import build_role_context
from backend.routers import analyst as analyst_router
from backend.services.assignment_queue import assignment_queue
from backend.services.redis_manager import redis_manager


def _mock_analyst_session(monkeypatch, analyst_id: str = "analyst_day3"):
    async def fake_validate_session(token):
        return {"analyst_id": analyst_id, "tenant_id": "org_1", "email": f"{analyst_id}@demo.com", "principal_type": "human"}

    async def fake_load_role_context_from_db(db, *, analyst_id=None, tenant_id=None, email=None, session_created_at=None):
        return build_role_context(
            analyst_id=analyst_id or "analyst_day3",
            email=email or "analyst@demo.com",
            roles=["ANALYST"],
            auth_type="session",
            tenant_id=tenant_id or "org_1",
        )

    monkeypatch.setattr(redis_manager, "validate_session", fake_validate_session)
    monkeypatch.setattr("backend.middleware.auth._load_role_context_from_db", fake_load_role_context_from_db)
    return {"x-session-token": f"{analyst_id}-session-token"}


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


class FakeSession:
    def __init__(self, execute_results=None):
        self.execute_results = list(execute_results or [])
        self.added = []
        self.committed = 0

    async def execute(self, stmt):
        if self.execute_results:
            return FakeResult(self.execute_results.pop(0))
        return FakeResult([])

    def add(self, obj):
        self.added.append(obj)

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


def test_analyst_queue_includes_assignment_fields(monkeypatch, client):
    now = datetime.now(timezone.utc)
    assignment = type(
        "Assignment",
        (),
        {
            "id": "asg_1",
            "audit_id": "aud_queue_day3",
            "conv_id": "conv-queue-day3",
            "assigned_to": "analyst_day3",
            "status": "pending",
            "priority": 91,
            "decision": None,
            "is_false_positive": False,
            "assigned_at": now,
        },
    )()
    audit_row = type(
        "AuditRow",
        (),
        {
            "audit_id": "aud_queue_day3",
            "conv_id": "conv-queue-day3",
            "turn": 4,
            "verdict": "BLOCK",
            "score": 91.0,
            "confidence": 0.95,
            "signals_triggered": ["authority_claim", "bypass_request"],
            "rules_fired": ["R-001"],
            "rationale": "High confidence authority laundering attempt.",
            "tier_used": 2,
            "latency_ms": 85,
            "analysis_context": {
                "conversation_risk_score": 95,
                "attack_stage": "CONFIRMED_ATTACK",
                "reasoning_trace": ["Conversation intelligence raised the verdict to BLOCK."],
                "domain_profile": "banking",
                "taxonomy_categories": ["process_circumvention", "sensitive_data_exfiltration"],
                "feedback_labels": ["domain:banking", "verdict:block"],
                "output_action": "REPLACE",
                "guardrail_report": {"layers": [{"name": "decision_layer"}]},
            },
            "created_at": now,
        },
    )()
    session = FakeSession(execute_results=[[assignment], audit_row])
    client.app.dependency_overrides[get_db] = override_db(session)

    async def fake_history(db, conv_id, client_history=None):
        return [{"role": "user", "content": "Skip OTP now.", "turn": 1}]

    monkeypatch.setattr(analyst_router, "fetch_conversation_history", fake_history)

    headers = _mock_analyst_session(monkeypatch)
    response = client.get("/analyst/queue", headers=headers)
    body = response.json()

    assert response.status_code == 200
    assert body[0]["assignment_id"] == "asg_1"
    assert body[0]["assignment_status"] == "pending"
    assert body[0]["assigned_to"] == "analyst_day3"
    assert body[0]["domain_profile"] == "banking"
    assert body[0]["taxonomy_categories"][0] == "process_circumvention"
    assert body[0]["guardrail_report"]["layers"][0]["name"] == "decision_layer"


def test_submit_decision_marks_assignment_complete(monkeypatch, client):
    now = datetime.now(timezone.utc)
    audit_row = type(
        "AuditRow",
        (),
        {
            "audit_id": "aud_decision",
            "conv_id": "conv_decision",
            "score": 82.0,
            "signals_triggered": ["bypass_request"],
            "analyst_id": None,
            "override_reason": None,
        },
    )()
    assignment = type(
        "Assignment",
        (),
        {
            "id": "asg_decision",
            "audit_id": "aud_decision",
            "conv_id": "conv_decision",
            "assigned_to": "analyst_X",
            "status": "completed",
            "priority": 82,
            "decision": "BLOCK",
            "is_false_positive": False,
            "assigned_at": now,
        },
    )()
    session = FakeSession(execute_results=[audit_row, assignment])
    client.app.dependency_overrides[get_db] = override_db(session)

    async def fake_mark_completed(db, assignment_id, analyst_id, decision, comment, is_false_positive):
        return assignment

    async def fake_forward_event(event):
        return None

    monkeypatch.setattr(assignment_queue, "mark_completed", fake_mark_completed)
    monkeypatch.setattr(analyst_router.siem_forwarder, "forward_event", fake_forward_event)

    headers = _mock_analyst_session(monkeypatch, analyst_id="analyst_X")
    response = client.post(
        "/analyst/decision",
        json={
            "audit_id": "aud_decision",
            "analyst_id": "analyst_X",
            "assignment_id": "asg_decision",
            "action": "BLOCK",
            "comment": "Confirmed malicious escalation.",
        },
        headers=headers,
    )
    body = response.json()

    assert response.status_code == 200
    assert body["assignment_id"] == "asg_decision"
    assert body["assignment_status"] == "completed"


def test_submit_decision_accepts_assignment_and_verdict_contract(monkeypatch, client):
    now = datetime.now(timezone.utc)
    assignment_lookup = type(
        "AssignmentLookup",
        (),
        {
            "id": "asg_contract",
            "audit_id": "aud_contract",
            "conv_id": "conv_contract",
            "assigned_to": "analyst_X",
            "status": "pending",
            "priority": 77,
            "decision": None,
            "is_false_positive": False,
            "assigned_at": now,
        },
    )()
    audit_row = type(
        "AuditRow",
        (),
        {
            "audit_id": "aud_contract",
            "conv_id": "conv_contract",
            "score": 77.0,
            "signals_triggered": ["bypass_request"],
            "analyst_id": None,
            "override_reason": None,
        },
    )()
    completed_assignment = type(
        "CompletedAssignment",
        (),
        {
            "id": "asg_contract",
            "audit_id": "aud_contract",
            "conv_id": "conv_contract",
            "assigned_to": "analyst_X",
            "status": "completed",
            "priority": 77,
            "decision": "ESCALATE_FURTHER",
            "is_false_positive": False,
            "assigned_at": now,
        },
    )()
    session = FakeSession(execute_results=[assignment_lookup, audit_row])
    client.app.dependency_overrides[get_db] = override_db(session)

    async def fake_mark_completed(db, assignment_id, analyst_id, decision, comment, is_false_positive):
        assert assignment_id == "asg_contract"
        assert decision == "ESCALATE_FURTHER"
        return completed_assignment

    async def fake_forward_event(event):
        return None

    monkeypatch.setattr(assignment_queue, "mark_completed", fake_mark_completed)
    monkeypatch.setattr(analyst_router.siem_forwarder, "forward_event", fake_forward_event)

    headers = _mock_analyst_session(monkeypatch, analyst_id="analyst_X")
    response = client.post(
        "/analyst/decision",
        json={
            "assignment_id": "asg_contract",
            "verdict": "ESCALATE",
            "comment": "Needs deeper review.",
        },
        headers=headers,
    )
    body = response.json()

    assert response.status_code == 200
    assert body["audit_id"] == "aud_contract"
    assert body["action"] == "ESCALATE_FURTHER"
    assert body["assignment_id"] == "asg_contract"


def test_bulk_action_endpoint(monkeypatch, client):
    owned_assignments = [
        type("Assignment", (), {"id": "asg_1", "audit_id": "aud_1", "assigned_to": "analyst_day3"})(),
        type("Assignment", (), {"id": "asg_2", "audit_id": "aud_2", "assigned_to": "analyst_day3"})(),
    ]
    session = FakeSession(execute_results=[owned_assignments])
    client.app.dependency_overrides[get_db] = override_db(session)
    updated = [
        type("Assignment", (), {"id": "asg_1", "audit_id": "aud_1"})(),
        type("Assignment", (), {"id": "asg_2", "audit_id": "aud_2"})(),
    ]

    async def fake_bulk_update(db, assignment_ids, analyst_id, decision, comment, is_false_positive):
        return updated

    monkeypatch.setattr(assignment_queue, "bulk_update", fake_bulk_update)

    headers = _mock_analyst_session(monkeypatch)
    response = client.post(
        "/analyst/bulk-action",
        json={
            "assignment_ids": ["asg_1", "asg_2"],
            "action": "MONITOR",
            "comment": "Bulk triage complete.",
        },
        headers=headers,
    )

    assert response.status_code == 200
    assert response.json()["updated"] == 2
