"""H3.5 audit evidence durability and chain serialization tests."""
from __future__ import annotations

from types import SimpleNamespace

import pytest

from backend.db.audit import (
    _compute_content_hash,
    verify_legacy_audit_chain,
    write_audit_entry,
)
from backend.db.audit_events import (
    GENESIS_HASH,
    append_tenant_audit_event,
    compute_audit_event_hash_v2,
    verify_audit_event_chain,
)
from backend.db.database import get_db
from backend.db.models import AuditLog
from backend.pipeline.decision_aggregator import VerdictResult
from backend.routers import analyze as analyze_router


class _Result:
    def __init__(self, value=None):
        self.value = value

    def scalar_one_or_none(self):
        return self.value

    def first(self):
        return self.value


class _Dialect:
    name = "postgresql"


class _Bind:
    dialect = _Dialect()


class _AuditSession:
    def __init__(self, head=None):
        self.head = head
        self.calls = []
        self.added = []
        self.committed = False
        self.rolled_back = False

    def get_bind(self):
        return _Bind()

    async def execute(self, statement, params=None):
        self.calls.append((str(statement), params))
        if params is not None and "pg_advisory_xact_lock" in str(statement):
            return _Result()
        return _Result(self.head)

    def add(self, row):
        self.added.append(row)

    async def flush(self):
        return None

    async def commit(self):
        self.committed = True

    async def rollback(self):
        self.rolled_back = True


class _TenantSession(_AuditSession):
    pass


class _EndpointSession:
    def __init__(self):
        self.added = []
        self.committed = False
        self.rolled_back = False

    async def execute(self, statement, params=None):
        return _Result([])

    def add(self, row):
        self.added.append(row)

    async def flush(self):
        return None

    async def commit(self):
        self.committed = True

    async def rollback(self):
        self.rolled_back = True


def _override_db(session):
    async def override():
        yield session

    return override


def _verdict() -> VerdictResult:
    return VerdictResult(
        verdict="ESCALATE",
        score=50,
        confidence=0,
        tier_used=3,
        rationale="safe",
        request_id="req-1",
        policy_version="v2:3:abc",
        policy_digest="digest-1",
        policy_generation=3,
        evidence_status="DURABLE",
        failure_category="ANALYSIS_FAILURE",
    )


@pytest.mark.asyncio
async def test_legacy_audit_write_serializes_by_tenant_and_conversation():
    session = _AuditSession()
    audit_id = await write_audit_entry(
        session,
        _verdict(),
        SimpleNamespace(conv_id="conv-1", history=[]),
        tenant_id="tenant-1",
        application_id="app-1",
    )

    assert audit_id.startswith("aud_")
    assert session.added
    lock_calls = [call for call in session.calls if "pg_advisory_xact_lock" in call[0]]
    assert len(lock_calls) == 1
    assert lock_calls[0][1] == {"lock_key": "audit_chain:legacy:tenant-1:conv-1"}
    assert session.added[0].prev_hash == GENESIS_HASH


@pytest.mark.asyncio
async def test_tenant_audit_event_serializes_by_tenant():
    session = _TenantSession()
    event = await append_tenant_audit_event(
        session,
        tenant_id="tenant-1",
        event_type="analysis_completed",
        analyst_id=None,
        conversation_id="conv-1",
        details={"safe": True},
    )

    lock_calls = [call for call in session.calls if "pg_advisory_xact_lock" in call[0]]
    assert len(lock_calls) == 1
    assert lock_calls[0][1] == {"lock_key": "audit_chain:tenant:tenant-1"}
    assert event.chain_seq == 1
    assert event.prev_hash == GENESIS_HASH
    assert verify_audit_event_chain([event]) == (True, None)


def test_legacy_audit_chain_verifier_detects_tampering():
    first = AuditLog(
        audit_id="aud-1", verdict="PASS", score=1, prev_hash=GENESIS_HASH,
    )
    first.content_hash = _compute_content_hash(
        first.prev_hash, first.audit_id, first.verdict, first.score
    )
    second = AuditLog(
        audit_id="aud-2", verdict="BLOCK", score=90, prev_hash=first.content_hash,
    )
    second.content_hash = _compute_content_hash(
        second.prev_hash, second.audit_id, second.verdict, second.score
    )

    assert verify_legacy_audit_chain([first, second]) == (True, None)
    second.verdict = "PASS"
    valid, reason = verify_legacy_audit_chain([first, second])
    assert not valid
    assert "content_hash mismatch" in reason


@pytest.mark.asyncio
async def test_failure_evidence_is_sanitized_and_committed():
    session = _AuditSession()
    request = analyze_router.AnalyzeRequest(
        conv_id="conv-failure",
        user_id="user-1",
        message="private input must not be persisted by the failure fallback",
    )
    snapshot = SimpleNamespace(version="v2:3:abc", digest="digest-1", generation=3)

    audit_id = await analyze_router._persist_analysis_failure_evidence(
        session,
        request=request,
        request_id="req-failure",
        tenant_id="tenant-1",
        application_id="app-1",
        policy_snapshot=snapshot,
        latency_ms=12,
    )

    assert audit_id and session.committed
    row = session.added[0]
    assert row.audit_id == audit_id
    assert row.analysis_context["failure_category"] == "ANALYSIS_FAILURE"
    assert row.analysis_context["policy_digest"] == "digest-1"
    assert "private input" not in str(row.analysis_context)
    assert "private input" not in row.rationale


@pytest.mark.asyncio
async def test_failure_evidence_unavailable_returns_no_id(monkeypatch):
    session = _AuditSession()

    async def fail_write(*args, **kwargs):
        raise RuntimeError("database details must remain server-side")

    monkeypatch.setattr(analyze_router, "write_audit_entry", fail_write)
    request = analyze_router.AnalyzeRequest(
        conv_id="conv-failure",
        user_id="user-1",
        message="private input",
    )

    audit_id = await analyze_router._persist_analysis_failure_evidence(
        session,
        request=request,
        request_id="req-failure",
        tenant_id="tenant-1",
        application_id="app-1",
        policy_snapshot=None,
        latency_ms=12,
    )

    assert audit_id is None
    assert not session.committed
    assert session.rolled_back


def test_analyze_failure_response_has_real_id_and_no_exception_details(monkeypatch, client):
    session = _EndpointSession()
    client.app.dependency_overrides[get_db] = _override_db(session)

    async def fail_history(*args, **kwargs):
        raise RuntimeError("sensitive database diagnostic")

    monkeypatch.setattr(analyze_router, "fetch_conversation_history", fail_history)
    response = client.post(
        "/analyze",
        json={"conv_id": "conv-api-failure", "user_id": "user-1", "message": "hello"},
        headers={"x-api-key": "test-api-key"},
    )

    body = response.json()
    assert response.status_code == 200
    assert body["verdict"] == "ESCALATE"
    assert body["audit_id"].startswith("aud_")
    assert body["evidence_status"] == "DURABLE"
    assert body["failure_category"] == "ANALYSIS_FAILURE"
    assert "RuntimeError" not in str(body)
    assert "sensitive database diagnostic" not in str(body)
    assert session.committed


def test_analyze_failure_response_does_not_fabricate_id_when_audit_fails(monkeypatch, client):
    session = _EndpointSession()
    client.app.dependency_overrides[get_db] = _override_db(session)

    async def fail_history(*args, **kwargs):
        raise RuntimeError("sensitive database diagnostic")

    async def fail_write(*args, **kwargs):
        raise RuntimeError("audit database diagnostic")

    monkeypatch.setattr(analyze_router, "fetch_conversation_history", fail_history)
    monkeypatch.setattr(analyze_router, "write_audit_entry", fail_write)
    response = client.post(
        "/analyze",
        json={"conv_id": "conv-api-failure", "user_id": "user-1", "message": "hello"},
        headers={"x-api-key": "test-api-key"},
    )

    body = response.json()
    assert response.status_code == 503
    assert body["audit_id"] == ""
    assert body["evidence_status"] == "UNAVAILABLE"
    assert "RuntimeError" not in str(body)
    assert "database diagnostic" not in str(body)
    assert not session.committed
    assert session.rolled_back


def test_canonical_tenant_event_hash_changes_when_scope_changes():
    kwargs = dict(
        prev_hash=GENESIS_HASH,
        event_type="analysis_completed",
        analyst_id=None,
        conversation_id="conv-1",
        details={"safe": True},
    )
    tenant_hash = compute_audit_event_hash_v2(
        audit_scope="tenant", tenant_id="tenant-1", **kwargs
    )
    platform_hash = compute_audit_event_hash_v2(
        audit_scope="platform", tenant_id=None, **kwargs
    )
    assert tenant_hash != platform_hash
