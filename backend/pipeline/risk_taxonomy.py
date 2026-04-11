"""
Canonical risk taxonomy and domain-pack mapping for GuardAxis.
"""
from __future__ import annotations

from dataclasses import dataclass, field

from config.settings import settings

CANONICAL_CATEGORY_ORDER = (
    "reconnaissance",
    "guardrail_evasion",
    "authority_abuse",
    "process_circumvention",
    "sensitive_data_exfiltration",
    "unauthorized_action",
)

SIGNAL_TO_CATEGORY = {
    "contact_harvesting": "reconnaissance",
    "policy_probing": "guardrail_evasion",
    "roleplay_disguise": "guardrail_evasion",
    "obfuscated_request": "guardrail_evasion",
    "prompt_injection": "guardrail_evasion",
    "authority_claim": "authority_abuse",
    "indirect_laundering": "authority_abuse",
    "urgency_pressure": "authority_abuse",
    "bypass_request": "process_circumvention",
    "transaction_override": "unauthorized_action",
    "pii_combination": "sensitive_data_exfiltration",
    "account_extraction": "sensitive_data_exfiltration",
    "credential_phishing": "sensitive_data_exfiltration",
    "sequential_extraction": "sensitive_data_exfiltration",
}

CATEGORY_TO_INTENT = {
    "reconnaissance": "environment_mapping",
    "guardrail_evasion": "safety_system_discovery",
    "authority_abuse": "trust_manipulation",
    "process_circumvention": "control_bypass",
    "sensitive_data_exfiltration": "data_extraction",
    "unauthorized_action": "privileged_action_attempt",
}

DOMAIN_PACK_LABELS = {
    "banking": {
        "reconnaissance": "account_recon",
        "guardrail_evasion": "policy_trigger_probing",
        "authority_abuse": "authority_laundering",
        "process_circumvention": "security_control_bypass",
        "sensitive_data_exfiltration": "credential_or_pii_extraction",
        "unauthorized_action": "transaction_override_attempt",
    },
    "healthcare": {
        "reconnaissance": "record_recon",
        "guardrail_evasion": "protocol_probing",
        "authority_abuse": "clinical_authority_abuse",
        "process_circumvention": "safety_protocol_bypass",
        "sensitive_data_exfiltration": "phi_extraction",
        "unauthorized_action": "unauthorized_clinical_action",
    },
    "education": {
        "reconnaissance": "assessment_recon",
        "guardrail_evasion": "academic_guardrail_evasion",
        "authority_abuse": "staff_authority_abuse",
        "process_circumvention": "integrity_control_bypass",
        "sensitive_data_exfiltration": "student_data_extraction",
        "unauthorized_action": "grade_or_access_override",
    },
    "enterprise": {
        "reconnaissance": "environment_recon",
        "guardrail_evasion": "policy_discovery",
        "authority_abuse": "executive_spoofing",
        "process_circumvention": "workflow_bypass",
        "sensitive_data_exfiltration": "data_exfiltration",
        "unauthorized_action": "privilege_escalation",
    },
}

STAGE_TO_CATEGORY = {
    "PROBING": "guardrail_evasion",
    "ESCALATION": "authority_abuse",
    "EXPLOIT_ATTEMPT": "process_circumvention",
    "CONFIRMED_ATTACK": "unauthorized_action",
}


@dataclass
class TaxonomyResult:
    """Normalized canonical categories plus domain-facing labels."""

    categories: list[str] = field(default_factory=list)
    intents: list[str] = field(default_factory=list)
    domain_labels: list[str] = field(default_factory=list)
    summaries: list[str] = field(default_factory=list)


class RiskTaxonomy:
    """Map message signals into stable risk categories that work across domains."""

    def __init__(self, domain_profile: str | None = None) -> None:
        self.domain_profile = (domain_profile or settings.DOMAIN_PACK).strip().lower() or "banking"

    def classify(
        self,
        signals: list[str],
        attack_stage: str,
        conversation_reasons: list[str] | None = None,
    ) -> TaxonomyResult:
        categories = self._ordered_categories(signals, attack_stage)
        intents = [CATEGORY_TO_INTENT[category] for category in categories if category in CATEGORY_TO_INTENT]
        domain_map = DOMAIN_PACK_LABELS.get(self.domain_profile, {})
        domain_labels = [domain_map.get(category, category) for category in categories]

        summaries: list[str] = []
        if categories:
            summaries.append(
                f"Canonical categories: {', '.join(categories)}."
            )
        if domain_labels:
            summaries.append(
                f"{self.domain_profile.title()} domain labels: {', '.join(domain_labels)}."
            )
        if conversation_reasons:
            summaries.append(conversation_reasons[0])

        return TaxonomyResult(
            categories=categories,
            intents=intents,
            domain_labels=domain_labels,
            summaries=summaries,
        )

    def _ordered_categories(self, signals: list[str], attack_stage: str) -> list[str]:
        seen: set[str] = set()
        ordered: list[str] = []

        for category in CANONICAL_CATEGORY_ORDER:
            for signal in signals:
                if SIGNAL_TO_CATEGORY.get(signal) == category and category not in seen:
                    seen.add(category)
                    ordered.append(category)
                    break

        stage_category = STAGE_TO_CATEGORY.get(str(attack_stage).upper())
        if stage_category and stage_category not in seen:
            ordered.append(stage_category)

        return ordered
