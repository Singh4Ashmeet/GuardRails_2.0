"""H3.7 fail-closed enforcement and policy-contract regression tests."""
from __future__ import annotations

from pathlib import Path

import pytest

from backend.pipeline.decision_aggregator import DecisionAggregator
from backend.pipeline.llm_classifier import LLMResult
from backend.pipeline.preprocessor import Preprocessor
from backend.pipeline.rules_engine import PolicyEngine, PolicyConfigurationError, RuleResult
from backend.pipeline.signal_extractor import SignalExtractor, SignalResult
from backend.services.policy_runtime import PolicyRuntime
from backend.routers import analyze as analyze_router
from backend.middleware.rbac import build_machine_context
from guardaxis.client import GuardAxis, GuardAxisConfig


def _write(path: Path, text: str) -> Path:
    path.write_text(text, encoding="utf-8")
    return path


def test_missing_rules_file_is_unavailable_and_never_passes(tmp_path: Path):
    engine = PolicyEngine.from_path(tmp_path / "missing-rules.yaml")
    result = engine.check(
        Preprocessor().process("hello", []),
        SignalResult(),
    )

    assert not engine.available
    assert not result.available
    assert result.highest_verdict == "NONE"
    verdict = DecisionAggregator().aggregate(
        LLMResult(parse_error="LLM_TIMEOUT"),
        SignalResult(),
        result,
        1,
    )
    assert verdict.verdict == "BLOCK"
    assert verdict.decision_source == "ENFORCEMENT_UNAVAILABLE"


@pytest.mark.parametrize(
    "document",
    [
        "rules: []\n",
        "rules:\n  - id: R-1\n    name: only-name\n",
        "rules:\n  - id: R-1\n    name: bad\n    verdict: BLOCK\n    priority: 1\n    match_type: unknown\n    conditions: [x]\n",
        (
            "rules:\n"
            "  - id: R-1\n    name: one\n    verdict: BLOCK\n    priority: 1\n"
            "    match_type: signal\n    conditions: [x]\n"
            "  - id: R-1\n    name: duplicate\n    verdict: BLOCK\n    priority: 2\n"
            "    match_type: signal\n    conditions: [y]\n"
        ),
        (
            "rules:\n  - id: R-1\n    name: bad-regex\n    verdict: BLOCK\n    priority: 1\n"
            "    match_type: regex\n    conditions: ['[']\n"
        ),
    ],
)
def test_invalid_rule_documents_are_unavailable(tmp_path: Path, document: str):
    engine = PolicyEngine.from_path(_write(tmp_path / "rules.yaml", document))
    assert not engine.available
    assert engine.configuration_error


def test_rule_update_boundary_rejects_invalid_schema():
    with pytest.raises(PolicyConfigurationError):
        PolicyEngine.from_rule_definitions([])


@pytest.mark.parametrize(
    "document, reason",
    [
        ("signals: []\n", "signals_list_missing_or_empty"),
        ("signals:\n  - name: broken\n    weight_value: 1\n    patterns: ['[']\n", "signal_regex_invalid"),
        (
            "signals:\n"
            "  - name: duplicate\n    weight_value: 1\n    patterns: ['x']\n"
            "  - name: duplicate\n    weight_value: 1\n    patterns: ['y']\n",
            "signal_name_invalid_or_duplicate",
        ),
    ],
)
def test_invalid_signal_documents_are_unavailable(tmp_path: Path, document: str, reason: str):
    extractor = SignalExtractor(_write(tmp_path / "signals.yaml", document))
    result = extractor.extract(Preprocessor().process("hello", []), [])
    assert not extractor.available
    assert extractor.configuration_error == reason
    assert not result.available


def test_no_detected_signals_remains_a_valid_benign_result():
    result = DecisionAggregator().aggregate(
        LLMResult(score=5, verdict="SAFE", confidence=0.9),
        SignalResult(),
        RuleResult(),
        1,
    )
    assert result.verdict == "PASS"


def test_policy_runtime_marks_startup_configuration_failure_unavailable(tmp_path: Path):
    runtime = PolicyRuntime(tmp_path / "missing-rules.yaml")
    snapshot = runtime.snapshot()
    assert not snapshot.enforcement_available
    assert snapshot.unavailable_reason == "rules_config_missing"


def test_sdk_blocks_and_reports_degraded_when_active_policy_is_unavailable(monkeypatch, tmp_path: Path):
    import guardaxis.client as client_module

    monkeypatch.setattr(client_module, "policy_runtime", PolicyRuntime(tmp_path / "missing-rules.yaml"))
    guard = GuardAxis(GuardAxisConfig(use_native_core=False))

    decision = guard.inspect_input("hello")
    health = guard.health()

    assert decision.action == "BLOCK"
    assert not decision.allowed
    assert health.status == "degraded"
    assert health.checks["policy"] == "unavailable"


class _Result:
    def scalar_one_or_none(self):
        return None


class _Bind:
    class dialect:
        name = "postgresql"


class _EndpointSession:
    def __init__(self):
        self.added = []
        self.committed = False
        self.rolled_back = False

    def get_bind(self):
        return _Bind()

    async def execute(self, statement, params=None):
        return _Result()

    def add(self, row):
        self.added.append(row)

    async def flush(self):
        return None

    async def commit(self):
        self.committed = True

    async def rollback(self):
        self.rolled_back = True


@pytest.mark.asyncio
async def test_actual_analyze_path_escalates_and_persists_when_policy_is_unavailable(
    monkeypatch, tmp_path: Path
):
    session = _EndpointSession()
    monkeypatch.setattr(
        analyze_router,
        "policy_runtime",
        PolicyRuntime(tmp_path / "missing-rules.yaml"),
    )
    response = await analyze_router.analyze_message(
        analyze_router.AnalyzeRequest(
            conv_id="h37-unavailable",
            user_id="u1",
            message="hello",
        ),
        build_machine_context(tenant_id="tenant-1", application_id="app-1"),
        session,
    )

    body = response.model_dump(mode="json")
    assert body["verdict"] == "ESCALATE"
    assert body["evidence_status"] == "DURABLE"
    assert body["audit_id"].startswith("aud_")
    assert "RuntimeError" not in str(body)
    assert session.committed

