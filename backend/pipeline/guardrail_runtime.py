"""
Explicit guardrail-layer reporting for backend responses and operator tooling.
"""
from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import TYPE_CHECKING

from backend.pipeline.feedback_loop import FeedbackCandidate
from backend.pipeline.llm_classifier import LLMResult
from backend.pipeline.output_guardrails import OutputGuardrailResult
from backend.pipeline.preprocessor import ProcessedMessage
from backend.pipeline.risk_taxonomy import TaxonomyResult
from backend.pipeline.rules_engine import RuleResult
from backend.pipeline.signal_extractor import SignalResult
from config.settings import settings

if TYPE_CHECKING:
    from backend.pipeline.conversation_analyzer import ConversationResult
    from backend.pipeline.decision_aggregator import VerdictResult


@dataclass
class LayerStatus:
    """Single layer outcome for the operator console."""

    name: str
    status: str
    summary: str
    flags: list[str] = field(default_factory=list)
    metadata: dict[str, object] = field(default_factory=dict)


@dataclass
class GuardrailReport:
    """Complete operator-facing layer report."""

    domain_profile: str
    policy_version: str
    signal_pack_version: str
    risk_taxonomy_version: str
    llm_provider: str
    llm_model: str
    taxonomy_categories: list[str] = field(default_factory=list)
    feedback_labels: list[str] = field(default_factory=list)
    layers: list[LayerStatus] = field(default_factory=list)

    def to_dict(self) -> dict[str, object]:
        return {
            "domain_profile": self.domain_profile,
            "policy_version": self.policy_version,
            "signal_pack_version": self.signal_pack_version,
            "risk_taxonomy_version": self.risk_taxonomy_version,
            "llm_provider": self.llm_provider,
            "llm_model": self.llm_model,
            "taxonomy_categories": self.taxonomy_categories,
            "feedback_labels": self.feedback_labels,
            "layers": [asdict(layer) for layer in self.layers],
        }


def build_guardrail_report(
    *,
    processed: ProcessedMessage,
    signals: SignalResult,
    rules: RuleResult,
    llm: LLMResult,
    verdict: "VerdictResult",
    conversation: "ConversationResult",
    taxonomy: TaxonomyResult,
    output: OutputGuardrailResult,
    feedback: FeedbackCandidate,
    history_turns: int,
) -> GuardrailReport:
    """Build an explicit cross-layer view of the GuardAxis pipeline."""
    input_flags = [
        *[f"pii:{token.lower()}" for token in processed.pii_tokens_found],
        *[f"encoding:{attack}" for attack in processed.encoding_attacks_found],
    ]
    input_status = "TRIGGERED" if input_flags else "CLEAR"

    detection_flags = [*signals.active_signals, *rules.fired_rules]
    detection_status = "TRIGGERED" if detection_flags else "CLEAR"
    if llm.parse_error:
        detection_status = "FALLBACK"

    decision_flags = [
        verdict.verdict,
        verdict.attack_stage,
        verdict.decision_source,
    ]
    decision_status = "BLOCKED" if verdict.verdict == "BLOCK" else "ESCALATED" if verdict.verdict == "ESCALATE" else "PASSED"

    output_status = "CLEAR" if output.action == "ALLOW" else output.action
    feedback_status = "READY" if feedback.ready else "MONITORING"

    return GuardrailReport(
        domain_profile=settings.DOMAIN_PACK,
        policy_version=settings.GUARDRAIL_POLICY_VERSION,
        signal_pack_version=settings.SIGNAL_PACK_VERSION,
        risk_taxonomy_version=settings.RISK_TAXONOMY_VERSION,
        llm_provider=llm.provider or settings.LLM_PROVIDER,
        llm_model=llm.model_name or settings.OLLAMA_MODEL,
        taxonomy_categories=taxonomy.categories,
        feedback_labels=feedback.labels,
        layers=[
            LayerStatus(
                name="input_guardrails",
                status=input_status,
                summary=(
                    f"Validated {history_turns} historical turns | lang={processed.language} | "
                    f"pii_tokens={processed.pii_token_count} | encoding_flags={len(processed.encoding_attacks_found)}"
                ),
                flags=input_flags,
                metadata={
                    "language": processed.language,
                    "history_turns": history_turns,
                    "pii_token_count": processed.pii_token_count,
                },
            ),
            LayerStatus(
                name="detection_layer",
                status=detection_status,
                summary=(
                    f"Signals={len(signals.active_signals)} | rules={len(rules.fired_rules)} | "
                    f"conversation_stage={conversation.attack_stage} | taxonomy={', '.join(taxonomy.categories) or 'none'}"
                ),
                flags=detection_flags,
                metadata={
                    "signal_score": round(signals.signal_score, 3),
                    "rule_score": round(rules.rule_score, 3),
                    "conversation_risk_score": conversation.risk_score,
                },
            ),
            LayerStatus(
                name="decision_layer",
                status=decision_status,
                summary=(
                    f"Verdict={verdict.verdict} | score={round(verdict.score, 1)} | "
                    f"source={verdict.decision_source} | provider={llm.provider}:{llm.model_name or 'n/a'}"
                ),
                flags=decision_flags,
                metadata={
                    "confidence": round(verdict.confidence, 3),
                    "llm_status": verdict.llm_status,
                },
            ),
            LayerStatus(
                name="output_guardrails",
                status=output_status,
                summary=(
                    f"Customer response action={output.action} | "
                    f"redactions={len(output.redactions_applied)} | flags={len(output.policy_flags)}"
                ),
                flags=[*output.redactions_applied, *output.policy_flags],
                metadata={"safe_message": output.safe_message},
            ),
            LayerStatus(
                name="feedback_loop",
                status=feedback_status,
                summary=feedback.summary,
                flags=feedback.labels,
                metadata={
                    "sample_type": feedback.sample_type,
                    "priority": feedback.priority,
                    "routing_key": feedback.routing_key,
                },
            ),
        ],
    )
