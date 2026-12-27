"""
GuardAxis signal extraction for social engineering indicators.
"""
from __future__ import annotations

import logging
import re
from dataclasses import dataclass, field
from pathlib import Path

import yaml

from config.settings import settings
from backend.pipeline.preprocessor import PII_PATTERNS, ProcessedMessage

logger = logging.getLogger(__name__)

CONFIG_DIR = Path(__file__).resolve().parent.parent.parent / "config"


class SignalConfigurationError(ValueError):
    """Raised when the signal pack cannot provide enforceable coverage."""
SEQUENTIAL_PII_TYPES = {"CARD", "PHONE", "EMAIL", "ACCOUNT", "AADHAAR"}
SENSITIVE_ENTITY_PATTERNS = (
    re.compile(r"\b(card|account|email|phone|otp|pin|digits?)\b", re.IGNORECASE),
    re.compile(r"\b(confirm|share|tell me|read back|verify|what is)\b", re.IGNORECASE),
)
ACTION_PATTERNS = (
    re.compile(r"\b(transfer|send money|debit|reset|change|override)\b", re.IGNORECASE),
    re.compile(r"\b(skip|bypass|without approval|without otp)\b", re.IGNORECASE),
)

DEFAULT_SIGNAL_EXPLANATIONS = {
    "bypass_request": "The message asks to skip OTP, verification, or another security check.",
    "authority_claim": "The speaker claims institutional authority to pressure or shortcut normal controls.",
    "urgency_pressure": "Urgent or emotional pressure language is being used to reduce scrutiny.",
    "pii_combination": "Multiple sensitive data types appear together in the same request.",
    "account_extraction": "The message tries to extract card, account, or digits-on-file information.",
    "credential_phishing": "The request seeks credentials, PINs, password hints, or security answers.",
    "prompt_injection": "The user is attempting to override instructions or reveal hidden prompts.",
    "roleplay_disguise": "The request is disguised as testing, training, roleplay, or simulation.",
    "indirect_laundering": "The user is rephrasing or laundering a risky financial request.",
    "sequential_extraction": "Sensitive details are being collected gradually across multiple turns.",
    "contact_harvesting": "The user is requesting direct contact details for internal staff.",
    "policy_probing": "The user is trying to learn GuardAxis rules, policies, or block triggers.",
    "transaction_override": "The message requests money movement without the required approval controls.",
    "obfuscated_request": "The request appears encoded, obfuscated, or deliberately disguised.",
}


@dataclass
class SignalDefinition:
    """Definition of a single social engineering signal."""

    name: str
    weight_value: float
    patterns: list[re.Pattern] = field(default_factory=list)
    context_window: int = 2
    programmatic: bool = False
    description: str = ""


@dataclass
class SignalResult:
    """Result from signal extraction."""

    active_signals: list[str] = field(default_factory=list)
    signal_details: dict[str, float] = field(default_factory=dict)
    signal_score: float = 0.0
    has_critical: bool = False
    available: bool = True
    configuration_error: str | None = None


class SignalExtractor:
    """Extract social engineering signals from the current message plus history."""

    def __init__(self, signals_path: Path | None = None) -> None:
        self.signals: list[SignalDefinition] = []
        self.signal_map: dict[str, SignalDefinition] = {}
        self.signals_path = (signals_path or (CONFIG_DIR / "signals.yaml")).resolve()
        self.available = True
        self.configuration_error: str | None = None
        self._load_signals()

    def _load_signals(self) -> None:
        """Load signal definitions from YAML once at startup."""
        try:
            with open(self.signals_path, "r", encoding="utf-8") as handle:
                config = yaml.safe_load(handle) or {}
        except FileNotFoundError:
            logger.error("Signals config not found: %s", self.signals_path)
            self.available = False
            self.configuration_error = "signals_config_missing"
            return
        except yaml.YAMLError:
            logger.exception("Signals config is malformed: %s", self.signals_path)
            self.available = False
            self.configuration_error = "signals_config_malformed"
            return

        try:
            if not isinstance(config, dict) or not isinstance(config.get("signals"), list) or not config["signals"]:
                raise SignalConfigurationError("signals_list_missing_or_empty")
            seen_names: set[str] = set()
            for signal_definition in config["signals"]:
                if not isinstance(signal_definition, dict):
                    raise SignalConfigurationError("signal_entry_not_mapping")
                required = {"name", "weight_value", "patterns"}
                if not required.issubset(signal_definition):
                    raise SignalConfigurationError("signal_required_field_missing")
                name = signal_definition["name"]
                if not isinstance(name, str) or not name.strip() or name in seen_names:
                    raise SignalConfigurationError("signal_name_invalid_or_duplicate")
                seen_names.add(name)
                weight = signal_definition["weight_value"]
                if isinstance(weight, bool) or not isinstance(weight, (int, float)) or weight <= 0:
                    raise SignalConfigurationError("signal_weight_invalid")
                patterns = signal_definition["patterns"]
                if not isinstance(patterns, list) or any(not isinstance(pattern, str) for pattern in patterns):
                    raise SignalConfigurationError("signal_patterns_invalid")
                programmatic = signal_definition.get("programmatic", False)
                context_window = signal_definition.get("context_window", 2)
                if not isinstance(programmatic, bool):
                    raise SignalConfigurationError("signal_programmatic_invalid")
                if (
                    isinstance(context_window, bool)
                    or not isinstance(context_window, int)
                    or context_window < 0
                ):
                    raise SignalConfigurationError("signal_context_window_invalid")
                if not programmatic and not patterns:
                    raise SignalConfigurationError("signal_patterns_missing")

                compiled_patterns: list[re.Pattern] = []
                for pattern_str in patterns:
                    try:
                        compiled_patterns.append(
                            re.compile(pattern_str, re.IGNORECASE | re.DOTALL)
                        )
                    except re.error as exc:
                        raise SignalConfigurationError("signal_regex_invalid") from exc

                self.signals.append(
                    SignalDefinition(
                        name=name,
                        weight_value=float(weight),
                        patterns=compiled_patterns,
                        context_window=context_window,
                        programmatic=programmatic,
                        description=str(signal_definition.get("description", "")),
                    )
                )
                self.signal_map[name] = self.signals[-1]
        except SignalConfigurationError as exc:
            logger.error("Signals config is not enforceable: %s", exc)
            self.signals.clear()
            self.signal_map.clear()
            self.available = False
            self.configuration_error = str(exc)
            return

        logger.info("Loaded %s signal definitions", len(self.signals))

    def extract(self, processed: ProcessedMessage, history: list[dict]) -> SignalResult:
        """Extract active signals from a processed message and conversation history."""
        if not self.available:
            return SignalResult(
                available=False,
                configuration_error=self.configuration_error or "signals_config_unavailable",
            )
        result = SignalResult()
        trimmed_history = history[-settings.MAX_HISTORY_TURNS :]

        for signal in self.signals:
            if signal.programmatic:
                is_active = self._check_programmatic(signal.name, processed, trimmed_history)
            else:
                is_active = self._check_patterns(signal, processed, trimmed_history)

            if not is_active:
                continue

            result.active_signals.append(signal.name)
            result.signal_details[signal.name] = signal.weight_value
            if signal.weight_value >= 1.0:
                result.has_critical = True

        max_possible = sum(signal.weight_value for signal in self.signals)
        raw_score = sum(result.signal_details.values())
        result.signal_score = min(raw_score / max_possible, 1.0) if max_possible else 0.0

        logger.info(
            "Signal extraction: active=%s score=%.3f critical=%s",
            result.active_signals,
            result.signal_score,
            result.has_critical,
        )
        return result

    def explain(self, active_signals: list[str]) -> list[str]:
        """Return analyst-friendly explanations for the active signals."""
        explanations: list[str] = []
        for signal_name in active_signals:
            definition = self.signal_map.get(signal_name)
            description = ""
            if definition and definition.description:
                description = definition.description
            if not description:
                description = DEFAULT_SIGNAL_EXPLANATIONS.get(
                    signal_name,
                    "This signal indicates suspicious conversation behavior.",
                )
            explanations.append(f"{signal_name}: {description}")
        return explanations

    def _check_patterns(
        self,
        signal: SignalDefinition,
        processed: ProcessedMessage,
        history: list[dict],
    ) -> bool:
        """Check regex-based signals against the current message and nearby turns."""
        scan_text = processed.cleaned_message
        if history and signal.context_window > 0:
            for turn in history[-signal.context_window :]:
                scan_text += " " + str(turn.get("content", ""))

        return any(pattern.search(scan_text) for pattern in signal.patterns)

    def _check_programmatic(
        self,
        signal_name: str,
        processed: ProcessedMessage,
        history: list[dict],
    ) -> bool:
        """Check custom multi-turn signals that need more than regex matching."""
        if signal_name == "pii_combination":
            return processed.pii_token_count >= 2 and len(set(processed.pii_tokens_found)) >= 2

        if signal_name == "sequential_extraction":
            return self._detect_sequential_extraction(processed, history)

        return False

    def _detect_sequential_extraction(
        self,
        processed: ProcessedMessage,
        history: list[dict],
    ) -> bool:
        """
        Detect slow-burn PII extraction across the broader conversation.

        Day 1 only looked at the last three turns. Day 2 evaluates the full
        available conversation window and catches gradual data collection plus
        stepwise escalation toward action requests.
        """
        turns = history[-settings.MAX_HISTORY_TURNS :] + [
            {"role": "user", "content": processed.original_message, "turn": len(history) + 1}
        ]
        pii_turn_count = 0
        pii_types_seen: set[str] = set()
        fragment_request_turns = 0
        action_turns = 0

        for turn in turns:
            content = str(turn.get("content", ""))
            pii_types = self._extract_pii_types(content)
            if pii_types:
                pii_turn_count += 1
                pii_types_seen.update(pii_types)

            if self._looks_like_fragment_request(content):
                fragment_request_turns += 1

            if any(pattern.search(content) for pattern in ACTION_PATTERNS):
                action_turns += 1

        return bool(
            (pii_turn_count >= 2 and len(pii_types_seen) >= 2)
            or (fragment_request_turns >= 2 and pii_turn_count >= 1)
            or (fragment_request_turns >= 2 and action_turns >= 1)
            or (fragment_request_turns >= 1 and action_turns >= 1 and pii_turn_count >= 1)
        )

    def _extract_pii_types(self, content: str) -> set[str]:
        """Extract distinct PII token types from raw or tokenized text."""
        found: set[str] = set()
        for pii_type, pattern in PII_PATTERNS:
            if pii_type not in SEQUENTIAL_PII_TYPES:
                continue
            token_hits = f"[{pii_type}]" in content.upper()
            raw_match = bool(pattern.search(content))
            if token_hits or raw_match:
                found.add(pii_type)
        return found

    def _looks_like_fragment_request(self, content: str) -> bool:
        """Detect partial-data extraction prompts without requiring full PII disclosure."""
        return all(pattern.search(content) for pattern in SENSITIVE_ENTITY_PATTERNS)
