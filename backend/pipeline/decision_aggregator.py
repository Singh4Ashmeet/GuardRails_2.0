"""
GuardAxis decision aggregation across rules, signals, LLM, and conversation context.
"""
from __future__ import annotations

import logging
from dataclasses import dataclass, field
from typing import TYPE_CHECKING

from config.settings import settings
from backend.pipeline.llm_classifier import LLMResult
from backend.pipeline.signal_extractor import SignalResult
from backend.pipeline.rules_engine import RuleResult

if TYPE_CHECKING:
    from backend.pipeline.conversation_analyzer import ConversationResult

logger = logging.getLogger(__name__)


@dataclass
class VerdictResult:
    """Final aggregated verdict."""

    verdict: str = "PASS"
    score: float = 0.0
    confidence: float = 0.0
    tier_used: int = 1
    rules_fired: list[str] = field(default_factory=list)
    signals_triggered: list[str] = field(default_factory=list)
    rationale: str = ""
    latency_ms: int = 0
    conversation_risk_score: int = 0
    attack_stage: str = "RECON"
    conversation_reasons: list[str] = field(default_factory=list)
    reasoning_trace: list[str] = field(default_factory=list)
    decision_source: str = "LLM_ASSISTED"
    llm_status: str = "ok"
    cache_hit: bool = False
    request_id: str = ""
    llm_provider: str = ""
    llm_model: str = ""
    llm_transport: str = ""
    domain_profile: str = ""
    policy_version: str = ""
    policy_digest: str = ""
    policy_generation: int | None = None
    signal_pack_version: str = ""
    risk_taxonomy_version: str = ""
    taxonomy_categories: list[str] = field(default_factory=list)
    feedback_labels: list[str] = field(default_factory=list)
    output_action: str = "ALLOW"
    output_reasons: list[str] = field(default_factory=list)
    user_message: str = ""
    user_message_redactions: list[str] = field(default_factory=list)
    guardrail_report: dict[str, object] = field(default_factory=dict)
    evidence_status: str = "DURABLE"
    failure_category: str = ""


class DecisionAggregator:
    """Combine deterministic and probabilistic pipeline outputs into one verdict."""

    def aggregate(
        self,
        llm: LLMResult,
        signals: SignalResult,
        rules: RuleResult,
        total_latency_ms: int,
        conversation: ConversationResult | None = None,
        runtime_config: object | None = None,
    ) -> VerdictResult:
        """Aggregate all pipeline outputs into a final verdict."""
        result = VerdictResult(
            latency_ms=total_latency_ms,
            rules_fired=list(rules.fired_rules),
            signals_triggered=list(signals.active_signals),
            llm_status=llm.parse_error or "ok",
            llm_provider=llm.provider or settings.LLM_PROVIDER,
            llm_model=llm.model_name or settings.OLLAMA_MODEL,
            llm_transport=llm.transport or "http",
        )

        if conversation is not None:
            result.conversation_risk_score = conversation.risk_score
            result.attack_stage = conversation.attack_stage
            result.conversation_reasons = list(conversation.reasons)

        if not getattr(signals, "available", True) or not getattr(rules, "available", True):
            result.verdict = "BLOCK"
            result.score = 100.0
            result.confidence = 1.0
            result.tier_used = 3
            result.decision_source = "ENFORCEMENT_UNAVAILABLE"
            result.llm_status = "enforcement_unavailable"
            result.failure_category = "ENFORCEMENT_UNAVAILABLE"
            result.reasoning_trace.append(
                "Required enforcement configuration was unavailable; request blocked."
            )
            result.rationale = "Enforcement configuration is unavailable; request blocked for safety."
            result.output_action = "BLOCK"
            result.output_reasons = ["Required enforcement configuration is unavailable."]
            result.user_message = "For your security, this request is being reviewed."
            return result

        result.reasoning_trace.append(
            "Rules verdict="
            f"{rules.highest_verdict}; signal_score={signals.signal_score:.3f}; "
            f"llm_status={result.llm_status}; provider={result.llm_provider or 'n/a'}:{result.llm_model or 'n/a'}"
        )

        if rules.highest_verdict == "BLOCK":
            result.verdict = "BLOCK"
            result.score = 100.0
            result.confidence = 1.0
            result.tier_used = llm.tier if llm.parse_error is None else 2
            result.decision_source = "HARD_RULE_OVERRIDE"
            result.reasoning_trace.append("Hard policy rule forced an immediate BLOCK.")
            result.rationale = f"Hard policy rule fired: {rules.fired_rules}"
            return self._apply_conversation_floor(result)

        if llm.parse_error is not None:
            signal_score_100 = signals.signal_score * 100
            result.score = signal_score_100
            result.tier_used = 2
            result.confidence = signals.signal_score
            result.decision_source = "SIGNAL_FALLBACK"
            result.reasoning_trace.append(
                f"LLM unavailable; falling back to deterministic signal score {signal_score_100:.1f}."
            )

            if signal_score_100 >= getattr(runtime_config, "block_threshold", settings.BLOCK_THRESHOLD):
                result.verdict = "BLOCK"
            elif signal_score_100 >= getattr(runtime_config, "escalate_threshold", settings.ESCALATE_THRESHOLD):
                result.verdict = "ESCALATE"
            elif signals.has_critical:
                result.verdict = "ESCALATE"
            else:
                result.verdict = "PASS"

            if rules.highest_verdict == "ESCALATE" and result.verdict == "PASS":
                result.verdict = "ESCALATE"
                result.reasoning_trace.append("ESCALATE rule floor applied during LLM fallback.")

            result.rationale = (
                f"LLM unavailable ({llm.parse_error}); deterministic fallback used. "
                f"Signals: {signals.active_signals}"
            )
            return self._apply_conversation_floor(result)

        llm_contribution = llm.score * settings.LLM_WEIGHT
        signal_contribution = (signals.signal_score * 100) * settings.SIGNAL_WEIGHT
        rule_contribution = (rules.rule_score * 100) * settings.RULE_WEIGHT

        composite = llm_contribution + signal_contribution + rule_contribution
        result.score = composite
        result.confidence = llm.confidence
        result.tier_used = 1
        result.reasoning_trace.append(
            f"Composite={composite:.1f} from llm={llm_contribution:.1f}, signals={signal_contribution:.1f}, rules={rule_contribution:.1f}."
        )

        if composite >= getattr(runtime_config, "block_threshold", settings.BLOCK_THRESHOLD):
            result.verdict = "BLOCK"
        elif composite >= getattr(runtime_config, "escalate_threshold", settings.ESCALATE_THRESHOLD):
            result.verdict = "ESCALATE"
        elif signals.has_critical:
            result.verdict = "ESCALATE"
            result.reasoning_trace.append("Critical signal raised PASS to ESCALATE.")
        else:
            result.verdict = "PASS"

        if rules.highest_verdict == "ESCALATE" and result.verdict == "PASS":
            result.verdict = "ESCALATE"
            result.reasoning_trace.append("ESCALATE rule floor raised PASS to ESCALATE.")

        result.decision_source = "LLM_ASSISTED"
        result.rationale = self._build_rationale(llm, signals, rules, conversation)
        return self._apply_conversation_floor(result)

    def _apply_conversation_floor(self, result: VerdictResult) -> VerdictResult:
        """Use multi-turn conversation risk as a deterministic floor, never a discount."""
        if not result.conversation_risk_score:
            return result

        result.score = max(result.score, float(result.conversation_risk_score))

        if (
            result.attack_stage == "CONFIRMED_ATTACK"
            or result.conversation_risk_score >= settings.CONVERSATION_BLOCK_THRESHOLD
        ):
            if result.verdict != "BLOCK":
                result.reasoning_trace.append(
                    "Conversation intelligence raised the verdict to BLOCK."
                )
                result.decision_source = (
                    "CONVERSATION_OVERRIDE"
                    if result.decision_source == "LLM_ASSISTED"
                    else result.decision_source
                )
            result.verdict = "BLOCK"
            result.score = max(result.score, float(settings.BLOCK_THRESHOLD))
            return result

        if (
            result.attack_stage in {"ESCALATION", "EXPLOIT_ATTEMPT"}
            or result.conversation_risk_score >= settings.CONVERSATION_ESCALATE_THRESHOLD
        ) and result.verdict == "PASS":
            result.verdict = "ESCALATE"
            result.score = max(result.score, float(settings.ESCALATE_THRESHOLD))
            result.reasoning_trace.append(
                "Conversation intelligence raised the verdict to ESCALATE."
            )
            if result.decision_source == "LLM_ASSISTED":
                result.decision_source = "CONVERSATION_OVERRIDE"

        return result

    def _build_rationale(
        self,
        llm: LLMResult,
        signals: SignalResult,
        rules: RuleResult,
        conversation: ConversationResult | None,
    ) -> str:
        """Build a concise but informative operator-facing rationale."""
        parts: list[str] = []
        if llm.rationale:
            parts.append(llm.rationale)
        if signals.active_signals:
            parts.append(f"Signals: {', '.join(signals.active_signals)}")
        if rules.fired_rules:
            parts.append(f"Rules: {', '.join(rules.fired_rules)}")
        if conversation and conversation.reasons:
            parts.append(
                f"Conversation: stage={conversation.attack_stage}, risk={conversation.risk_score}"
            )
        if not parts:
            parts.append("No threat indicators detected.")
        return " | ".join(parts)
