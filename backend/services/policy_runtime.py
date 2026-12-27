"""Atomic process-local lifecycle for the active application policy snapshot."""
from __future__ import annotations

import hashlib
import json
import os
import tempfile
import threading
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Mapping

from config.settings import settings
from backend.pipeline.rules_engine import PolicyEngine


class PolicyConflictError(RuntimeError):
    """Raised when an update was based on a stale active-policy generation."""


@dataclass(frozen=True, slots=True)
class PolicyDecisionConfig:
    """Decision-time settings captured with a policy snapshot."""

    llm_timeout_seconds: float
    llm_retry_attempts: int
    llm_retry_backoff_seconds: float
    pass_threshold: int
    escalate_threshold: int
    block_threshold: int


@dataclass(frozen=True, slots=True)
class PolicySnapshot:
    """Immutable reference to one coherent active policy/configuration state."""

    generation: int
    version: str
    digest: str
    rules_digest: str
    configuration_digest: str
    activated_at: str
    engine: PolicyEngine
    decision_config: PolicyDecisionConfig
    enforcement_available: bool = True
    unavailable_reason: str | None = None

    @property
    def cache_identity(self) -> str:
        """Stable identity used to prevent cross-generation cache reuse."""
        return f"{self.generation}:{self.rules_digest}:{self.configuration_digest}"


def _canonical_rules(rule_definitions: list[dict[str, object]]) -> str:
    normalized = [
        {
            "id": str(rule["id"]),
            "name": str(rule["name"]),
            "verdict": str(rule["verdict"]),
            "priority": int(rule["priority"]),
            "match_type": str(rule["match_type"]),
            "conditions": [str(condition) for condition in rule.get("conditions", [])],
            "description": str(rule.get("description", "")),
        }
        for rule in rule_definitions
    ]
    normalized.sort(key=lambda rule: (rule["priority"], rule["id"]))
    return json.dumps(normalized, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def _digest(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def _decision_config_from_settings() -> PolicyDecisionConfig:
    return PolicyDecisionConfig(
        llm_timeout_seconds=settings.LLM_TIMEOUT_SECONDS,
        llm_retry_attempts=settings.LLM_RETRY_ATTEMPTS,
        llm_retry_backoff_seconds=settings.LLM_RETRY_BACKOFF_SECONDS,
        pass_threshold=settings.PASS_THRESHOLD,
        escalate_threshold=settings.ESCALATE_THRESHOLD,
        block_threshold=settings.BLOCK_THRESHOLD,
    )


def _configuration_digest(config: PolicyDecisionConfig) -> str:
    return _digest(json.dumps(asdict(config), sort_keys=True, separators=(",", ":")))


def _atomic_write(path: Path, content: str) -> None:
    """Persist validated content without exposing a partially written file."""
    path = path.resolve()
    path.parent.mkdir(parents=True, exist_ok=True)
    temp_name: str | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            dir=path.parent,
            prefix=f".{path.name}.",
            suffix=".tmp",
            delete=False,
        ) as handle:
            temp_name = handle.name
            handle.write(content)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temp_name, path)
        temp_name = None
    finally:
        if temp_name:
            try:
                os.unlink(temp_name)
            except FileNotFoundError:
                pass


class PolicyRuntime:
    """Own and atomically replace the process-local active policy snapshot."""

    def __init__(self, rules_path: Path | None = None) -> None:
        self._lock = threading.RLock()
        self.rules_path = (rules_path or (Path(__file__).resolve().parents[2] / "config" / "rules.yaml")).resolve()
        engine = PolicyEngine.from_path(self.rules_path)
        rules = [
            {
                "id": rule.id,
                "name": rule.name,
                "verdict": rule.verdict,
                "priority": rule.priority,
                "match_type": rule.match_type,
                "conditions": list(rule.conditions),
                "description": rule.description,
            }
            for rule in engine.rules
        ]
        self._snapshot = self._make_snapshot(
            generation=1,
            engine=engine,
            rules_digest=_digest(_canonical_rules(rules)),
            decision_config=_decision_config_from_settings(),
            enforcement_available=engine.available,
            unavailable_reason=engine.configuration_error,
        )

    def snapshot(self) -> PolicySnapshot:
        """Return an immutable reference; callers hold one coherent snapshot."""
        with self._lock:
            return self._snapshot

    def activate_rules(
        self,
        *,
        yaml_text: str,
        rule_definitions: list[dict[str, object]],
        path: Path | None = None,
        expected_generation: int | None = None,
    ) -> PolicySnapshot:
        """Validate-then-atomically-persist and activate a rules snapshot."""
        candidate = PolicyEngine.from_rule_definitions(rule_definitions)
        rules_digest = _digest(_canonical_rules(rule_definitions))
        target = (path or self.rules_path).resolve()
        with self._lock:
            self._check_generation(expected_generation)
            next_snapshot = self._make_snapshot(
                generation=self._snapshot.generation + 1,
                engine=candidate,
                rules_digest=rules_digest,
                decision_config=self._snapshot.decision_config,
            )
            _atomic_write(target, yaml_text)
            self._snapshot = next_snapshot
            return self._snapshot

    def activate_config(
        self,
        *,
        updates: Mapping[str, object],
        expected_generation: int | None = None,
    ) -> PolicySnapshot:
        """Validate and atomically activate decision-relevant runtime settings."""
        if not updates:
            with self._lock:
                self._check_generation(expected_generation)
                return self._snapshot

        with self._lock:
            self._check_generation(expected_generation)
            candidate_data = settings.model_dump()
            candidate_data.update(updates)
            validated = type(settings).model_validate(candidate_data)
            for setting_name, value in updates.items():
                # The complete candidate was validated above. Bypass per-field
                # assignment validation so a valid multi-field transition does
                # not fail on an invalid intermediate ordering.
                object.__setattr__(settings, setting_name, getattr(validated, setting_name))
            decision_config = _decision_config_from_settings()
            self._snapshot = self._make_snapshot(
                generation=self._snapshot.generation + 1,
                engine=self._snapshot.engine,
                rules_digest=self._snapshot.rules_digest,
                decision_config=decision_config,
                enforcement_available=self._snapshot.enforcement_available,
                unavailable_reason=self._snapshot.unavailable_reason,
            )
            return self._snapshot

    def _check_generation(self, expected_generation: int | None) -> None:
        if expected_generation is not None and expected_generation != self._snapshot.generation:
            raise PolicyConflictError(
                f"Policy generation conflict: expected {expected_generation}, "
                f"active generation is {self._snapshot.generation}."
            )

    def _make_snapshot(
        self,
        *,
        generation: int,
        engine: PolicyEngine,
        rules_digest: str,
        decision_config: PolicyDecisionConfig,
        enforcement_available: bool | None = None,
        unavailable_reason: str | None = None,
    ) -> PolicySnapshot:
        configuration_digest = _configuration_digest(decision_config)
        digest = _digest(f"{rules_digest}:{configuration_digest}")
        return PolicySnapshot(
            generation=generation,
            version=f"{settings.GUARDRAIL_POLICY_VERSION}:{generation}:{digest[:16]}",
            digest=digest,
            rules_digest=rules_digest,
            configuration_digest=configuration_digest,
            activated_at=datetime.now(timezone.utc).isoformat(),
            engine=engine,
            decision_config=decision_config,
            enforcement_available=engine.available if enforcement_available is None else enforcement_available,
            unavailable_reason=(
                engine.configuration_error if unavailable_reason is None and not engine.available else unavailable_reason
            ),
        )


policy_runtime = PolicyRuntime()
