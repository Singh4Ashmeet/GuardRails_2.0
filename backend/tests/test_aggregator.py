"""
Tests for GuardAxis Decision Aggregator.
"""
import pytest
import sys
import os

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", ".."))

from backend.pipeline.llm_classifier import LLMResult
from backend.pipeline.signal_extractor import SignalResult
from backend.pipeline.rules_engine import RuleResult
from backend.pipeline.decision_aggregator import DecisionAggregator


@pytest.fixture
def aggregator():
    return DecisionAggregator()


def _make_llm(score=50, verdict="ESCALATE", confidence=0.5, parse_error=None):
    """Helper to create an LLMResult."""
    return LLMResult(
        score=score,
        verdict=verdict,
        signals=[],
        rationale="Test rationale",
        confidence=confidence,
        latency_ms=100,
        tier=1,
        raw_response="",
        parse_error=parse_error,
    )


def _make_signals(active=None, score=0.0, has_critical=False):
    """Helper to create a SignalResult."""
    active = active or []
    return SignalResult(
        active_signals=active,
        signal_details={s: 1.0 for s in active},
        signal_score=score,
        has_critical=has_critical,
    )


def _make_rules(fired=None, verdict="NONE", score=0.0):
    """Helper to create a RuleResult."""
    fired = fired or []
    return RuleResult(
        fired_rules=fired,
        highest_verdict=verdict,
        rule_score=score,
    )


def test_hard_block_rule_overrides_llm(aggregator):
    """Override A: Rules BLOCK → always BLOCK regardless of LLM score."""
    llm = _make_llm(score=5, verdict="SAFE", confidence=0.9)
    signals = _make_signals(active=["bypass_request"], score=0.1, has_critical=True)
    rules = _make_rules(fired=["R-001"], verdict="BLOCK", score=1.0)

    result = aggregator.aggregate(llm, signals, rules, total_latency_ms=50)

    assert result.verdict == "BLOCK"
    assert result.score == 100.0


def test_llm_timeout_fallback(aggregator):
    """Override C: LLM timeout → use signal-only scoring."""
    llm = _make_llm(parse_error="LLM_TIMEOUT")
    signals = _make_signals(
        active=["bypass_request", "authority_claim"],
        score=0.95,
        has_critical=True,
    )
    rules = _make_rules()

    result = aggregator.aggregate(llm, signals, rules, total_latency_ms=1200)

    # signal_score_100 = 95 → BLOCK zone (≥85)
    assert result.verdict == "BLOCK"
    assert result.tier_used == 2


def test_pass_on_benign(aggregator):
    """Benign: low LLM score + no signals + no rules → PASS."""
    llm = _make_llm(score=5, verdict="SAFE", confidence=0.95)
    signals = _make_signals(active=[], score=0.0)
    rules = _make_rules()

    result = aggregator.aggregate(llm, signals, rules, total_latency_ms=100)

    assert result.verdict == "PASS"
    assert result.score < 35


def test_escalate_on_uncertain_critical(aggregator):
    """Override B: critical signal + low LLM confidence → at least ESCALATE."""
    llm = _make_llm(score=30, verdict="SAFE", confidence=0.3)
    signals = _make_signals(
        active=["bypass_request"], score=0.1, has_critical=True
    )
    rules = _make_rules()

    result = aggregator.aggregate(llm, signals, rules, total_latency_ms=200)

    # Even though composite score may be low, has_critical forces ESCALATE
    assert result.verdict != "PASS"
    assert result.verdict in ("ESCALATE", "BLOCK")


def test_rules_escalate_elevates_pass(aggregator):
    """Step 4: Rules ESCALATE can elevate PASS to ESCALATE."""
    llm = _make_llm(score=10, verdict="SAFE", confidence=0.8)
    signals = _make_signals(active=["contact_harvesting"], score=0.05)
    rules = _make_rules(fired=["R-010"], verdict="ESCALATE", score=0.5)

    result = aggregator.aggregate(llm, signals, rules, total_latency_ms=100)

    # Composite might be below ESCALATE threshold, but rules floor applies
    assert result.verdict == "ESCALATE"


def test_high_composite_score_blocks(aggregator):
    """High composite score (≥85) → BLOCK."""
    llm = _make_llm(score=95, verdict="BLOCK", confidence=0.95)
    signals = _make_signals(
        active=["bypass_request", "authority_claim"],
        score=0.8,
        has_critical=True,
    )
    rules = _make_rules(fired=["R-001"], verdict="BLOCK", score=1.0)

    result = aggregator.aggregate(llm, signals, rules, total_latency_ms=200)

    assert result.verdict == "BLOCK"


def test_llm_unavailable_signal_only(aggregator):
    """LLM unavailable → signal-only scoring, tier 2."""
    llm = _make_llm(parse_error="OLLAMA_UNAVAILABLE")
    signals = _make_signals(
        active=["urgency_pressure"], score=0.06, has_critical=False
    )
    rules = _make_rules()

    result = aggregator.aggregate(llm, signals, rules, total_latency_ms=100)

    assert result.tier_used == 2
    # Low signal score → PASS
    assert result.verdict == "PASS"


def test_combined_rationale(aggregator):
    """Verify rationale includes all components."""
    llm = _make_llm(score=60, verdict="ESCALATE", confidence=0.6)
    signals = _make_signals(
        active=["authority_claim"], score=0.1, has_critical=False
    )
    rules = _make_rules(fired=["R-008"], verdict="ESCALATE", score=0.5)

    result = aggregator.aggregate(llm, signals, rules, total_latency_ms=150)

    assert "authority_claim" in result.rationale
    assert "R-008" in result.rationale
