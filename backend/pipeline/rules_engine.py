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


class PolicyConfigurationError(ValueError):
    """Raised when an application-policy rules document is not enforceable."""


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
    available: bool = True
    configuration_error: str | None = None


class PolicyEngine:
    """Evaluate deterministic policy rules against signals and message content."""

    def __init__(self) -> None:
        self.rules: list[RuleDefinition] = []
        self.rule_map: dict[str, RuleDefinition] = {}
        self.available = True
        self.configuration_error: str | None = None
        self._load_rules()

    @classmethod
    def from_rule_definitions(cls, rule_definitions: list[dict[str, object]]) -> "PolicyEngine":
        """Build an isolated engine from already validated rule definitions."""
        engine = cls.__new__(cls)
        engine.rules = []
        engine.rule_map = {}
        engine.available = True
        engine.configuration_error = None
        engine._load_rule_definitions(rule_definitions)
        return engine

    @classmethod
    def from_path(cls, rules_path: Path) -> "PolicyEngine":
        """Build an isolated engine from a specific rules file."""
        try:
            with open(rules_path, "r", encoding="utf-8") as handle:
                config = yaml.safe_load(handle) or {}
        except FileNotFoundError:
            logger.error("Rules config not found: %s", rules_path)
            return cls._unavailable("rules_config_missing")
        except yaml.YAMLError:
            logger.exception("Rules config is malformed: %s", rules_path)
            return cls._unavailable("rules_config_malformed")

        try:
            if not isinstance(config, dict):
                raise PolicyConfigurationError("rules_document_not_mapping")
            return cls.from_rule_definitions(config.get("rules"))
        except PolicyConfigurationError as exc:
            logger.error("Rules config is not enforceable: %s", exc)
            return cls._unavailable(str(exc))

    @classmethod
    def _unavailable(cls, reason: str) -> "PolicyEngine":
        engine = cls.__new__(cls)
        engine.rules = []
        engine.rule_map = {}
        engine.available = False
        engine.configuration_error = reason
        return engine

    def _load_rules(self) -> None:
        """Load rule definitions once from YAML."""
        rules_path = CONFIG_DIR / "rules.yaml"
        try:
            with open(rules_path, "r", encoding="utf-8") as handle:
                config = yaml.safe_load(handle) or {}
        except FileNotFoundError:
            logger.error("Rules config not found: %s", rules_path)
            self.available = False
            self.configuration_error = "rules_config_missing"
            return
        except yaml.YAMLError:
            logger.exception("Rules config is malformed: %s", rules_path)
            self.available = False
            self.configuration_error = "rules_config_malformed"
            return

        try:
            if not isinstance(config, dict):
                raise PolicyConfigurationError("rules_document_not_mapping")
            self._load_rule_definitions(config.get("rules"))
        except PolicyConfigurationError as exc:
            logger.error("Rules config is not enforceable: %s", exc)
            self.available = False
            self.configuration_error = str(exc)

    def _load_rule_definitions(self, rule_definitions: object) -> None:
        """Compile rule definitions into this engine exactly once."""
        if not isinstance(rule_definitions, list) or not rule_definitions:
            raise PolicyConfigurationError("rules_list_missing_or_empty")

        seen_ids: set[str] = set()
        allowed_match_types = {"signal", "signal_combo", "regex"}
        allowed_verdicts = {"BLOCK", "ESCALATE"}

        for rule_definition in rule_definitions:
            if not isinstance(rule_definition, dict):
                raise PolicyConfigurationError("rule_entry_not_mapping")
            required = {"id", "name", "verdict", "priority", "match_type", "conditions"}
            if not required.issubset(rule_definition):
                raise PolicyConfigurationError("rule_required_field_missing")
            rule_id = rule_definition["id"]
            if not isinstance(rule_id, str) or not rule_id.strip():
                raise PolicyConfigurationError("rule_id_invalid")
            if rule_id in seen_ids:
                raise PolicyConfigurationError("rule_id_duplicate")
            seen_ids.add(rule_id)
            if not isinstance(rule_definition["name"], str) or not rule_definition["name"].strip():
                raise PolicyConfigurationError("rule_name_invalid")
            verdict = rule_definition["verdict"]
            if not isinstance(verdict, str) or verdict not in allowed_verdicts:
                raise PolicyConfigurationError("rule_verdict_unsupported")
            priority = rule_definition["priority"]
            if isinstance(priority, bool) or not isinstance(priority, int) or priority <= 0:
                raise PolicyConfigurationError("rule_priority_invalid")
            match_type = rule_definition["match_type"]
            if not isinstance(match_type, str) or match_type not in allowed_match_types:
                raise PolicyConfigurationError("rule_match_type_unsupported")
            conditions = rule_definition.get("conditions", [])
            if (
                not isinstance(conditions, list)
                or not conditions
                or any(not isinstance(condition, str) or not condition for condition in conditions)
            ):
                raise PolicyConfigurationError("rule_conditions_invalid")
            compiled_patterns: list[object] = []
            if match_type == "regex":
                for pattern_str in conditions:
                    if not _is_safe_runtime_regex(pattern_str):
                        raise PolicyConfigurationError("rule_regex_unsafe")
                    try:
                        if regex_lib is not None:
                            compiled_patterns.append(regex_lib.compile(pattern_str, regex_lib.IGNORECASE))
                        else:
                            compiled_patterns.append(re.compile(pattern_str, re.IGNORECASE))
                    except Exception as exc:
                        raise PolicyConfigurationError("rule_regex_invalid") from exc
            rule = RuleDefinition(
                id=rule_id,
                name=str(rule_definition["name"]),
                verdict=verdict,
                priority=priority,
                match_type=match_type,
                conditions=conditions,
                description=str(rule_definition.get("description", "")),
                compiled_patterns=compiled_patterns,
            )
            self.rules.append(rule)
            self.rule_map[rule.id] = rule

        self.rules.sort(key=lambda rule: rule.priority)
        logger.info("Loaded %s policy rules", len(self.rules))

    def check(self, processed: ProcessedMessage, signals: SignalResult) -> RuleResult:
        """Evaluate all rules and return the strongest deterministic verdict."""
        if not self.available:
            return RuleResult(
                available=False,
                configuration_error=self.configuration_error or "rules_config_unavailable",
            )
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
