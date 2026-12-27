"""H3.2 tests for atomic live policy replacement and cache identity."""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from threading import Event

import pytest
from fastapi import HTTPException

from backend.core.cache import AnalysisCache
from backend.pipeline.decision_aggregator import DecisionAggregator
from backend.pipeline.llm_classifier import LLMResult
from backend.pipeline.preprocessor import Preprocessor
from backend.pipeline.rules_engine import RuleResult
from backend.pipeline.signal_extractor import SignalResult
from backend.routers.admin import _validate_rules_payload
from backend.services.policy_runtime import PolicyConflictError, PolicyRuntime
from backend.services import policy_runtime as policy_runtime_module
from config.settings import settings


def _rules(rule_id: str, condition: str, verdict: str = "BLOCK") -> str:
    return (
        "rules:\n"
        f"  - id: {rule_id}\n"
        f"    name: {rule_id}\n"
        f"    verdict: {verdict}\n"
        "    priority: 1\n"
        "    match_type: signal\n"
        f"    conditions: [{condition}]\n"
    )


def _definitions(yaml_text: str) -> list[dict[str, object]]:
    import yaml

    parsed = yaml.safe_load(yaml_text)
    return _validate_rules_payload(yaml_text) if parsed else []


def _rule_result(engine, condition: str):
    processed = Preprocessor().process("benign text", [])
    signals = SignalResult(
        active_signals=[condition],
        signal_details={condition: 1.0},
        signal_score=1.0,
        has_critical=True,
    )
    return engine.check(processed, signals)


def test_valid_replacement_is_atomic_and_old_requests_keep_one_snapshot(tmp_path: Path):
    rules_path = tmp_path / "rules.yaml"
    first = _rules("R-FIRST", "first_signal")
    second = _rules("R-SECOND", "second_signal")
    rules_path.write_text(first, encoding="utf-8")
    runtime = PolicyRuntime(rules_path)

    before = runtime.snapshot()
    after = runtime.activate_rules(
        yaml_text=second,
        rule_definitions=_definitions(second),
        path=rules_path,
        expected_generation=before.generation,
    )

    assert after.generation == before.generation + 1
    assert after.version != before.version
    assert after.digest != before.digest
    assert _rule_result(before.engine, "first_signal").highest_verdict == "BLOCK"
    assert _rule_result(before.engine, "second_signal").highest_verdict == "NONE"
    assert _rule_result(after.engine, "second_signal").highest_verdict == "BLOCK"
    assert rules_path.read_text(encoding="utf-8") == second


def test_invalid_update_preserves_last_known_good_snapshot(tmp_path: Path):
    rules_path = tmp_path / "rules.yaml"
    first = _rules("R-FIRST", "first_signal")
    rules_path.write_text(first, encoding="utf-8")
    runtime = PolicyRuntime(rules_path)
    before = runtime.snapshot()
    original_file = rules_path.read_text(encoding="utf-8")

    with pytest.raises(HTTPException):
        _validate_rules_payload("rules:\n  - id: broken\n    verdict: ALLOW\n")

    after = runtime.snapshot()
    assert after is before
    assert rules_path.read_text(encoding="utf-8") == original_file


def test_persistence_failure_keeps_active_snapshot_and_file(tmp_path: Path, monkeypatch):
    rules_path = tmp_path / "rules.yaml"
    first = _rules("R-FIRST", "first_signal")
    second = _rules("R-SECOND", "second_signal")
    rules_path.write_text(first, encoding="utf-8")
    runtime = PolicyRuntime(rules_path)
    before = runtime.snapshot()

    def fail_write(*args, **kwargs):
        raise OSError("disposable persistence failure")

    monkeypatch.setattr(policy_runtime_module, "_atomic_write", fail_write)
    with pytest.raises(OSError):
        runtime.activate_rules(
            yaml_text=second,
            rule_definitions=_definitions(second),
            path=rules_path,
        )

    assert runtime.snapshot() is before
    assert rules_path.read_text(encoding="utf-8") == first


def test_reader_during_persistence_sees_only_old_or_new_snapshot(tmp_path: Path, monkeypatch):
    rules_path = tmp_path / "rules.yaml"
    first = _rules("R-FIRST", "first_signal")
    second = _rules("R-SECOND", "second_signal")
    rules_path.write_text(first, encoding="utf-8")
    runtime = PolicyRuntime(rules_path)
    before = runtime.snapshot()
    write_started = Event()
    release_write = Event()
    original_write = policy_runtime_module._atomic_write

    def blocked_write(path, content):
        write_started.set()
        assert release_write.wait(timeout=5)
        original_write(path, content)

    monkeypatch.setattr(policy_runtime_module, "_atomic_write", blocked_write)
    with ThreadPoolExecutor(max_workers=1) as executor:
        future = executor.submit(
            runtime.activate_rules,
            yaml_text=second,
            rule_definitions=_definitions(second),
            path=rules_path,
        )
        assert write_started.wait(timeout=5)
        # The writer holds the runtime lock, so the active reference remains
        # the complete old snapshot while persistence is in progress.
        assert runtime._snapshot is before
        reader = executor.submit(runtime.snapshot)
        release_write.set()
        after = future.result(timeout=5)
        assert reader.result(timeout=5) is after

    assert after is runtime.snapshot()
    assert after is not before
    assert _rule_result(after.engine, "second_signal").highest_verdict == "BLOCK"


def test_cache_identity_changes_for_policy_and_runtime_config():
    cache = AnalysisCache(ttl_seconds=60, max_entries=20)
    old_key = cache.build_key(
        conv_id="c1",
        user_id="u1",
        normalized_message="message",
        history_fingerprint="h1",
        tenant_id="tenant-a",
        application_id="app-a",
        policy_identity="generation-1:digest-a",
    )
    new_key = cache.build_key(
        conv_id="c1",
        user_id="u1",
        normalized_message="message",
        history_fingerprint="h1",
        tenant_id="tenant-a",
        application_id="app-a",
        policy_identity="generation-2:digest-b",
    )
    other_tenant_key = cache.build_key(
        conv_id="c1",
        user_id="u1",
        normalized_message="message",
        history_fingerprint="h1",
        tenant_id="tenant-b",
        application_id="app-a",
        policy_identity="generation-2:digest-b",
    )

    cache.set(old_key, {"verdict": "old"}, tenant_id="tenant-a")
    assert cache.get(new_key) is None
    assert cache.get(other_tenant_key) is None
    cache.set(new_key, {"verdict": "new"}, tenant_id="tenant-a")
    assert cache.get(new_key) == {"verdict": "new"}
    assert cache.get(old_key) == {"verdict": "old"}


def test_runtime_config_snapshot_changes_decision_and_cache_identity(tmp_path: Path):
    original_pass = settings.PASS_THRESHOLD
    original_escalate = settings.ESCALATE_THRESHOLD
    original_block = settings.BLOCK_THRESHOLD
    try:
        runtime = PolicyRuntime(tmp_path / "rules.yaml")
        before = runtime.snapshot()
        llm = LLMResult(parse_error="LLM_UNAVAILABLE")
        signals = SignalResult(active_signals=[], signal_details={}, signal_score=0.4, has_critical=False)
        rules = RuleResult()
        old_result = DecisionAggregator().aggregate(
            llm,
            signals,
            rules,
            1,
            runtime_config=before.decision_config,
        )
        after = runtime.activate_config(
            updates={"PASS_THRESHOLD": 10, "ESCALATE_THRESHOLD": 20, "BLOCK_THRESHOLD": 30}
        )
        new_result = DecisionAggregator().aggregate(
            llm,
            signals,
            rules,
            1,
            runtime_config=after.decision_config,
        )

        assert old_result.verdict == "PASS"
        assert new_result.verdict == "BLOCK"
        assert after.generation == before.generation + 1
        assert after.cache_identity != before.cache_identity
    finally:
        object.__setattr__(settings, "PASS_THRESHOLD", original_pass)
        object.__setattr__(settings, "ESCALATE_THRESHOLD", original_escalate)
        object.__setattr__(settings, "BLOCK_THRESHOLD", original_block)


def test_concurrent_updates_have_explicit_conflict_behavior(tmp_path: Path):
    rules_path = tmp_path / "rules.yaml"
    first = _rules("R-FIRST", "first_signal")
    rules_path.write_text(first, encoding="utf-8")
    runtime = PolicyRuntime(rules_path)
    expected_generation = runtime.snapshot().generation
    candidates = (
        ("R-A", "signal_a"),
        ("R-B", "signal_b"),
    )

    def activate(item: tuple[str, str]):
        rule_id, condition = item
        content = _rules(rule_id, condition)
        try:
            snapshot = runtime.activate_rules(
                yaml_text=content,
                rule_definitions=_definitions(content),
                path=rules_path,
                expected_generation=expected_generation,
            )
            return ("success", snapshot.generation, content)
        except PolicyConflictError:
            return ("conflict", None, content)

    with ThreadPoolExecutor(max_workers=2) as executor:
        results = list(executor.map(activate, candidates))

    assert [result[0] for result in results].count("success") == 1
    assert [result[0] for result in results].count("conflict") == 1
    winner = next(result for result in results if result[0] == "success")
    assert runtime.snapshot().generation == expected_generation + 1
    assert rules_path.read_text(encoding="utf-8") == winner[2]


def test_restart_loads_persisted_active_rules(tmp_path: Path):
    rules_path = tmp_path / "rules.yaml"
    first = _rules("R-FIRST", "first_signal")
    second = _rules("R-SECOND", "second_signal")
    rules_path.write_text(first, encoding="utf-8")
    runtime = PolicyRuntime(rules_path)
    active = runtime.activate_rules(
        yaml_text=second,
        rule_definitions=_definitions(second),
        path=rules_path,
    )

    restarted = PolicyRuntime(rules_path)
    assert restarted.snapshot().generation == 1
    assert restarted.snapshot().rules_digest == active.rules_digest
    assert _rule_result(restarted.snapshot().engine, "second_signal").highest_verdict == "BLOCK"
