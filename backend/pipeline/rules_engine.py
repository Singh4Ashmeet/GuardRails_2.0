"""
GuardAxis policy engine for deterministic hard rules.
"""
from __future__ import annotations

import logging
import re
from dataclasses import dataclass, field
from pathlib import Path

import yaml

try:
    import regex as regex_lib  # type: ignore[import-not-found]
except Exception:  # pragma: no cover - optional dependency
    regex_lib = None

from backend.pipeline.preprocessor import ProcessedMessage
from backend.pipeline.signal_extractor import SignalResult

logger = logging.getLogger(__name__)

_MAX_RUNTIME_REGEX_LENGTH = 500
_REDOS_NESTED_QUANTIFIER_RE = re.compile(
    r"\((?:[^()\\]|\\.)*(?:[+*]|\{\d+,\s*\})(?:[^()\\]|\\.)*\)\s*(?:[+*]|\{\d+,\s*\})"
)
_REDOS_REPEATED_ALT_RE = re.compile(
    r"\((?:[^()\\]|\\.)*\|(?:[^()\\]|\\.)*\)\s*(?:[+*]|\{\d+,\s*\})"
)


def _is_safe_runtime_regex(pattern: str) -> bool:
    """Reject structurally pathological patterns before any regex engine runs."""
    return (
        len(pattern) <= _MAX_RUNTIME_REGEX_LENGTH
        and not _REDOS_NESTED_QUANTIFIER_RE.search(pattern)
        and not _REDOS_REPEATED_ALT_RE.search(pattern)
    )

CONFIG_DIR = Path(__file__).resolve().parent.parent.parent / "config"


@dataclass
class RuleDefinition:
    """Definition of a single policy rule."""

    id: str
    name: str
    verdict: str
    priority: int
    match_type: str
    conditions: list[str] = field(default_factory=list)
    description: str = ""
    compiled_patterns: list[object] = field(default_factory=list)


@dataclass
class RuleResult:
    """Result from policy rule evaluation."""

    fired_rules: list[str] = field(default_factory=list)
    highest_verdict: str = "NONE"
    rule_score: float = 0.0


class PolicyEngine:
    """Evaluate deterministic policy rules against signals and message content."""

    def __init__(self) -> None:
        self.rules: list[RuleDefinition] = []
        self.rule_map: dict[str, RuleDefinition] = {}
        self._load_rules()

    def _load_rules(self) -> None:
        """Load rule definitions once from YAML."""
        rules_path = CONFIG_DIR / "rules.yaml"
        try:
            with open(rules_path, "r", encoding="utf-8") as handle:
                config = yaml.safe_load(handle) or {}
        except FileNotFoundError:
            logger.error("Rules config not found: %s", rules_path)
            return

        for rule_definition in config.get("rules", []):
            conditions = rule_definition.get("conditions", [])
            compiled_patterns: list[object] = []
            if rule_definition["match_type"] == "regex":
                for pattern_str in conditions:
                    try:
                        if regex_lib is not None:
                            compiled_patterns.append(regex_lib.compile(pattern_str, regex_lib.IGNORECASE))
                        else:
                            compiled_patterns.append(re.compile(pattern_str, re.IGNORECASE))
                    except Exception as exc:
                        logger.warning("Invalid regex in rule %s: %s", rule_definition["id"], exc)
            rule = RuleDefinition(
                id=rule_definition["id"],
                name=rule_definition["name"],
                verdict=rule_definition["verdict"],
                priority=rule_definition["priority"],
                match_type=rule_definition["match_type"],
                conditions=conditions,
                description=rule_definition.get("description", ""),
                compiled_patterns=compiled_patterns,
            )
            self.rules.append(rule)
            self.rule_map[rule.id] = rule

        self.rules.sort(key=lambda rule: rule.priority)
        logger.info("Loaded %s policy rules", len(self.rules))

    def check(self, processed: ProcessedMessage, signals: SignalResult) -> RuleResult:
        """Evaluate all rules and return the strongest deterministic verdict."""
        result = RuleResult()
        fired_verdicts: list[str] = []

        for rule in self.rules:
            fired = False

            if rule.match_type == "signal":
                fired = any(condition in signals.active_signals for condition in rule.conditions)
            elif rule.match_type == "signal_combo":
                fired = all(condition in signals.active_signals for condition in rule.conditions)
            elif rule.match_type == "regex":
                fired = self._check_regex_rule(rule, processed.original_message)

            if not fired:
                continue

            result.fired_rules.append(rule.id)
            fired_verdicts.append(rule.verdict)
            logger.info("Rule fired: %s -> %s", rule.id, rule.verdict)

        if "BLOCK" in fired_verdicts:
            result.highest_verdict = "BLOCK"
            result.rule_score = 1.0
        elif "ESCALATE" in fired_verdicts:
            result.highest_verdict = "ESCALATE"
            result.rule_score = 0.5

        return result

    def explain(self, fired_rules: list[str]) -> list[str]:
        """Return human-readable descriptions for the fired rules."""
        descriptions: list[str] = []
        for rule_id in fired_rules:
            rule = self.rule_map.get(rule_id)
            if rule is None:
                descriptions.append(f"{rule_id}: Deterministic policy rule fired.")
                continue
            descriptions.append(f"{rule_id}: {rule.description or rule.name}")
        return descriptions

    def _check_regex_rule(self, rule: RuleDefinition, original_message: str) -> bool:
        """Evaluate regex-based rules with bounded execution time."""
        patterns = rule.compiled_patterns or rule.conditions
        for pattern in patterns:
            try:
                raw_pattern = pattern.pattern if hasattr(pattern, "pattern") else pattern
                if isinstance(raw_pattern, str) and not _is_safe_runtime_regex(raw_pattern):
                    logger.warning("Rejected unsafe runtime regex in rule %s", rule.id)
                    continue
                if regex_lib is not None:
                    if isinstance(pattern, str):
                        matched = regex_lib.search(
                            pattern,
                            original_message,
                            flags=regex_lib.IGNORECASE,
                            timeout=0.05,
                        )
                    else:
                        matched = pattern.search(original_message, timeout=0.05)
                    if matched:
                        return True
                else:
                    if isinstance(pattern, str):
                        if re.search(pattern, original_message, re.IGNORECASE):
                            return True
                    elif pattern.search(original_message):
                        return True
            except TimeoutError:
                logger.warning("Regex evaluation timed out in rule %s", rule.id)
            except re.error as exc:
                logger.warning("Invalid regex in rule %s: %s", rule.id, exc)
        return False
