"""
GuardAxis policy engine for deterministic hard rules.
"""
from __future__ import annotations

import logging
import re
from dataclasses import dataclass, field
from pathlib import Path

import yaml

from backend.pipeline.preprocessor import ProcessedMessage
from backend.pipeline.signal_extractor import SignalResult

logger = logging.getLogger(__name__)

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
            rule = RuleDefinition(
                id=rule_definition["id"],
                name=rule_definition["name"],
                verdict=rule_definition["verdict"],
                priority=rule_definition["priority"],
                match_type=rule_definition["match_type"],
                conditions=rule_definition.get("conditions", []),
                description=rule_definition.get("description", ""),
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
        """Evaluate regex-based rules safely."""
        for pattern_str in rule.conditions:
            try:
                if re.search(pattern_str, original_message, re.IGNORECASE):
                    return True
            except re.error as exc:
                logger.warning("Invalid regex in rule %s: %s", rule.id, exc)
        return False
