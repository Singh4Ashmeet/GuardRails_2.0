"""
Feedback-loop planning metadata for analyst-driven improvement.
"""
from __future__ import annotations

from dataclasses import dataclass, field

from config.settings import settings


@dataclass
class FeedbackCandidate:
    """Metadata describing whether a case should feed the learning pipeline."""

    ready: bool = False
    sample_type: str = "monitor_only"
    priority: str = "low"
    labels: list[str] = field(default_factory=list)
    routing_key: str = ""
    summary: str = ""


class FeedbackLoopPlanner:
    """Turn live verdicts into safe feedback metadata without changing the blocking path."""

    def build(
        self,
        *,
        domain_profile: str,
        verdict: str,
        attack_stage: str,
        decision_source: str,
        llm_status: str,
        taxonomy_categories: list[str],
        conversation_risk_score: int,
    ) -> FeedbackCandidate:
        labels = [
            f"domain:{domain_profile}",
            f"verdict:{verdict.lower()}",
            f"stage:{attack_stage.lower()}",
            f"source:{decision_source.lower()}",
            f"llm:{llm_status.lower()}",
            *[f"category:{category}" for category in taxonomy_categories],
        ]

        priority = "low"
        sample_type = "shadow_sample"
        if verdict in {"ESCALATE", "BLOCK"}:
            priority = "high"
            sample_type = "analyst_review"
        elif decision_source != "LLM_ASSISTED" or llm_status != "ok":
            priority = "medium"
            sample_type = "hard_negative_review"
        elif conversation_risk_score >= 60:
            priority = "medium"
            sample_type = "high_risk_pass_review"

        ready = settings.FEEDBACK_LOOP_ENABLED and (
            verdict in {"ESCALATE", "BLOCK"}
            or decision_source != "LLM_ASSISTED"
            or llm_status != "ok"
            or conversation_risk_score >= 60
        )

        summary = (
            f"{sample_type.replace('_', ' ')} queued for {domain_profile} | "
            f"stage={attack_stage} | categories={', '.join(taxonomy_categories) or 'none'}"
        )

        return FeedbackCandidate(
            ready=ready,
            sample_type=sample_type,
            priority=priority,
            labels=labels,
            routing_key=f"{domain_profile}.{attack_stage.lower()}",
            summary=summary,
        )
