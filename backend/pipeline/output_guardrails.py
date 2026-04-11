"""
Output guardrails for customer-facing response safety.
"""
from __future__ import annotations

from dataclasses import dataclass, field

from backend.pipeline.preprocessor import PII_PATTERNS, sanitize_text_input

SAFE_VERDICT_MESSAGES = {
    "PASS": "Thank you for your message. How can I help you today?",
    "ESCALATE": "For your security, this request is being reviewed by our team.",
    "BLOCK": "We're unable to process this request. A security alert has been logged.",
}

DETAIL_LEAK_TERMS = (
    "signal",
    "rule",
    "prompt",
    "policy",
    "taxonomy",
    "guardrail",
    "internal",
)


@dataclass
class OutputGuardrailResult:
    """Result of validating a customer-facing response."""

    action: str = "ALLOW"
    safe_message: str = ""
    redactions_applied: list[str] = field(default_factory=list)
    policy_flags: list[str] = field(default_factory=list)
    reasons: list[str] = field(default_factory=list)


class OutputGuardrails:
    """Keep customer-facing text safe even when operator details are rich."""

    def validate(
        self,
        *,
        verdict: str,
        message_to_user: str,
        rationale: str = "",
        taxonomy_categories: list[str] | None = None,
    ) -> OutputGuardrailResult:
        safe_message = sanitize_text_input(message_to_user, max_length=512)
        verdict_key = str(verdict).upper()
        redactions: list[str] = []
        flags: list[str] = []
        reasons: list[str] = []
        action = "ALLOW"

        for pii_type, pattern in PII_PATTERNS:
            if pattern.search(safe_message):
                safe_message = pattern.sub(f"[{pii_type}]", safe_message)
                redactions.append(pii_type)

        if redactions:
            action = "REDACT"
            flags.append("customer_pii_masked")
            reasons.append("Customer-facing response was masked to remove sensitive values.")

        lowered = safe_message.lower()
        if verdict_key in {"ESCALATE", "BLOCK"} and any(term in lowered for term in DETAIL_LEAK_TERMS):
            safe_message = SAFE_VERDICT_MESSAGES.get(verdict_key, SAFE_VERDICT_MESSAGES["ESCALATE"])
            flags.append("internal_guardrail_details_hidden")
            reasons.append("Customer-facing explanation was generalized to avoid exposing internal defenses.")
            action = "REPLACE"

        if rationale:
            for pii_type, pattern in PII_PATTERNS:
                if pattern.search(rationale):
                    flags.append("operator_rationale_contains_pii")
                    break

        if taxonomy_categories and "guardrail_evasion" in taxonomy_categories and verdict_key != "PASS":
            reasons.append("Response stayed generic because the attack behavior targets the safety system itself.")

        if not reasons:
            reasons.append("Customer-facing response passed output guardrail checks.")

        return OutputGuardrailResult(
            action=action,
            safe_message=safe_message or SAFE_VERDICT_MESSAGES.get(verdict_key, SAFE_VERDICT_MESSAGES["ESCALATE"]),
            redactions_applied=redactions,
            policy_flags=flags,
            reasons=reasons,
        )
