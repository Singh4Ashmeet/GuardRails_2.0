"""
Day 3 compliance export and circuit breaker tests.
"""
from __future__ import annotations

import json
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", ".."))

from backend.pipeline.llm_classifier import LLMResult
from backend.services.compliance_export import ComplianceExporter
from backend.services.circuit_breaker import LLMCircuitBreaker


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

    async def execute(self, stmt):
        if self.execute_results:
            return FakeResult(self.execute_results.pop(0))
        return FakeResult([])


def test_compliance_export_generates_pdf(monkeypatch):
    exporter = ComplianceExporter()
    session = FakeSession(execute_results=[[], []])

    async def fake_collect_metrics(session_factory):
        return {"total": 5, "pass_count": 2, "escalate_count": 2, "block_count": 1, "avg_latency_ms": 125.0}

    monkeypatch.setattr("backend.services.compliance_export.collect_metrics_payload", fake_collect_metrics)

    import datetime as dt

    report = exporter.generate_audit_report(
        session,
        start_date=dt.datetime.now(dt.timezone.utc),
        end_date=dt.datetime.now(dt.timezone.utc),
    )
    pdf_bytes = __import__("asyncio").run(report).getvalue()
    assert pdf_bytes.startswith(b"%PDF-1.4")


def test_evidence_export_returns_sealed_payload(monkeypatch):
    exporter = ComplianceExporter()
    session = FakeSession(execute_results=[[], []])

    async def fake_history(db, conv_id, client_history=None):
        return [{"role": "user", "content": "hello", "turn": 1}]

    async def fake_trail(db, conv_id):
        return [{"audit_id": "aud_1", "content_hash": "abc"}]

    monkeypatch.setattr("backend.services.compliance_export.fetch_conversation_history", fake_history)
    monkeypatch.setattr("backend.services.compliance_export.get_audit_trail", fake_trail)

    artifact = __import__("asyncio").run(
        exporter.export_conversation_evidence(session, conversation_id="conv_export")
    ).getvalue()
    payload = json.loads(artifact.decode("utf-8"))
    assert "ciphertext" in payload
    assert payload["version"] == 2
    assert payload["algorithm"] == "AES-256-GCM"
    assert payload["key_id"].startswith("k2-")


def test_evidence_export_fails_closed_when_encryption_unavailable(monkeypatch):
    import asyncio
    from backend.core import security_envelope as se_module
    from backend.core.security_envelope import CryptoDependencyError

    exporter = ComplianceExporter()
    session = FakeSession(execute_results=[[], []])

    async def fake_history(db, conv_id, client_history=None):
        return [{"role": "user", "content": "sensitive-transcript-data", "turn": 1}]

    async def fake_trail(db, conv_id):
        return [{"audit_id": "aud_1", "content_hash": "abc"}]

    monkeypatch.setattr("backend.services.compliance_export.fetch_conversation_history", fake_history)
    monkeypatch.setattr("backend.services.compliance_export.get_audit_trail", fake_trail)
    monkeypatch.setattr(se_module, "AESGCM", None)

    result = None
    with __import__("pytest").raises(CryptoDependencyError):
        result = asyncio.run(
            exporter.export_conversation_evidence(session, conversation_id="conv_fail_closed")
        )
    assert result is None


def test_circuit_breaker_opens_after_repeated_failures():
    breaker = LLMCircuitBreaker()

    class BrokenClassifier:
        async def classify(self, processed, signals):
            return LLMResult(parse_error="OLLAMA_UNAVAILABLE", verdict="ESCALATE")

    import asyncio

    for _ in range(3):
        asyncio.run(breaker.classify(BrokenClassifier(), None, None))

    assert breaker.state == "OPEN"
    fallback = asyncio.run(breaker.classify(BrokenClassifier(), None, None))
    assert fallback.parse_error == "LLM_CIRCUIT_OPEN"
