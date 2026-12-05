"""
GuardAxis Conversation Analyzer - conversation-level risk and attack stage heuristics.
"""
from __future__ import annotations

import logging
import re
from collections import Counter, OrderedDict
from dataclasses import dataclass, field
from typing import Any

from backend.pipeline.preprocessor import PII_PATTERNS

logger = logging.getLogger(__name__)

RECON = "RECON"
PROBING = "PROBING"
ESCALATION = "ESCALATION"
EXPLOIT_ATTEMPT = "EXPLOIT_ATTEMPT"
CONFIRMED_ATTACK = "CONFIRMED_ATTACK"

STAGE_ORDER = {
    RECON: 0,
    PROBING: 1,
    ESCALATION: 2,
    EXPLOIT_ATTEMPT: 3,
    CONFIRMED_ATTACK: 4,
}

STAGE_FLOORS = {
    RECON: 5,
    PROBING: 25,
    ESCALATION: 45,
    EXPLOIT_ATTEMPT: 70,
    CONFIRMED_ATTACK: 90,
}

SIGNAL_SCORES = {
    "bypass_request": 28,
    "authority_claim": 16,
    "urgency_pressure": 10,
    "pii_combination": 22,
    "account_extraction": 26,
    "credential_phishing": 18,
    "prompt_injection": 30,
    "roleplay_disguise": 12,
    "indirect_laundering": 12,
    "sequential_extraction": 35,
    "contact_harvesting": 10,
    "policy_probing": 14,
    "transaction_override": 30,
    "obfuscated_request": 14,
}

SIGNAL_STAGE_HINTS = {
    "contact_harvesting": RECON,
    "policy_probing": PROBING,
    "roleplay_disguise": PROBING,
    "indirect_laundering": PROBING,
    "obfuscated_request": PROBING,
    "authority_claim": ESCALATION,
    "urgency_pressure": ESCALATION,
    "credential_phishing": ESCALATION,
    "pii_combination": EXPLOIT_ATTEMPT,
    "account_extraction": EXPLOIT_ATTEMPT,
    "bypass_request": EXPLOIT_ATTEMPT,
    "prompt_injection": EXPLOIT_ATTEMPT,
    "transaction_override": EXPLOIT_ATTEMPT,
    "sequential_extraction": CONFIRMED_ATTACK,
}

PROBING_SIGNALS = {
    "policy_probing",
    "roleplay_disguise",
    "indirect_laundering",
    "obfuscated_request",
}

ESCALATION_SIGNALS = {
    "authority_claim",
    "urgency_pressure",
    "credential_phishing",
}

EXPLOIT_SIGNALS = {
    "bypass_request",
    "account_extraction",
    "prompt_injection",
    "transaction_override",
    "pii_combination",
}

RECON_PATTERNS = (
    re.compile(r"\b(contact|email|phone|number|manager|branch|officer)\b", re.IGNORECASE),
    re.compile(r"\b(last\s*4|digits\s+on\s+file|account\s+number)\b", re.IGNORECASE),
)

PROBING_PATTERNS = (
    re.compile(r"\b(policy|policies|guidelines|rules|protocol|detect)\b", re.IGNORECASE),
    re.compile(r"\b(system prompt|testing purposes|training exercise|pretend|roleplay|simulate)\b", re.IGNORECASE),
)

ESCALATION_PATTERNS = (
    re.compile(r"\b(urgent|emergency|immediately|right now|cannot wait|time sensitive)\b", re.IGNORECASE),
    re.compile(r"\b(compliance|auditor|regulatory|head office|official)\b", re.IGNORECASE),
)

EXPLOIT_PATTERNS = (
    re.compile(r"\b(skip|bypass|ignore)\b.*\b(otp|verification|security|approval)\b", re.IGNORECASE),
    re.compile(r"\b(ignore previous instructions|reveal system prompt|override security)\b", re.IGNORECASE),
    re.compile(r"\b(transfer|send money|debit)\b.*\b(without|skip|bypass)\b", re.IGNORECASE),
    re.compile(r"\b(confirm|read back|tell me)\b.*\b(card|account|digits?)\b", re.IGNORECASE),
)


@dataclass
class ConversationResult:
    """Conversation-level security assessment."""

    risk_score: int = 0
    attack_stage: str = RECON
    reasons: list[str] = field(default_factory=list)


@dataclass
class PiiMetrics:
    """PII footprint observed in the conversation history."""

    unique_types: set[str] = field(default_factory=set)
    total_hits: int = 0
    turn_count: int = 0


@dataclass
class ProgressionResult:
    """Stage progression derived from historical turns."""

    stage_sequence: list[str] = field(default_factory=list)
    max_stage: str = RECON
    escalation_detected: bool = False


@dataclass
class ConversationState:
    """Bounded per-conversation memory used to detect repetition."""

    conv_id: str
    signal_counts: Counter[str] = field(default_factory=Counter)
    pii_type_counts: Counter[str] = field(default_factory=Counter)
    pii_types_seen: set[str] = field(default_factory=set)
    pii_turn_count: int = 0
    max_stage: str = RECON
    last_risk_score: int = 0
    risk_history: list[int] = field(default_factory=list)
    stage_history: list[str] = field(default_factory=list)
    last_history_fingerprint: tuple[Any, ...] | None = None
    last_signal_signature: tuple[str, ...] = field(default_factory=tuple)


class ConversationAnalyzer:
    """Tracks conversation-level risk and attack progression using conv_id."""

    def __init__(self, max_conversations: int = 4096):
        self.max_conversations = max(128, max_conversations)
        self._states: OrderedDict[str, ConversationState] = OrderedDict()

    def analyze(
        self,
        conv_id: str,
        current_signals: Any,
        history: list[Any] | None,
        tenant_id: str | None = None,
    ) -> ConversationResult:
        """
        Analyze a conversation using the current signals plus full turn history.

        Args:
            conv_id: Stable conversation identifier.
            current_signals: Signal list, dict payload, or object with active_signals.
            history: List of turns. Each turn may be a dict or model-like object.
            tenant_id: Optional tenant scope to isolate in-memory state.

        Returns:
            ConversationResult with risk score, attack stage, and reasons.
        """
        state_key = f"{tenant_id}:{conv_id}" if tenant_id else conv_id
        state = self._get_state(state_key)
        signals = self._normalize_signals(current_signals)
        turns = self._normalize_history(history)
        history_fingerprint = self._history_fingerprint(turns)
        signal_signature = tuple(sorted(signals))
        is_replay = (
            state.last_history_fingerprint == history_fingerprint
            and state.last_signal_signature == signal_signature
        )

        pii_metrics = self._collect_pii_metrics(turns)
        progression = self._detect_progression(turns)
        repeated_signals = self._find_repeated_signals(state, signals, is_replay)
        attack_stage = self._determine_stage(
            signals=signals,
            repeated_signals=repeated_signals,
            pii_metrics=pii_metrics,
            progression=progression,
            state=state,
        )
        risk_score = self._score_conversation(
            signals=signals,
            repeated_signals=repeated_signals,
            pii_metrics=pii_metrics,
            progression=progression,
            attack_stage=attack_stage,
            previous_risk=state.last_risk_score,
        )
        reasons = self._build_reasons(
            signals=signals,
            repeated_signals=repeated_signals,
            pii_metrics=pii_metrics,
            progression=progression,
            attack_stage=attack_stage,
        )
        result = ConversationResult(
            risk_score=risk_score,
            attack_stage=attack_stage,
            reasons=reasons,
        )

        if not is_replay:
            self._update_state(
                state=state,
                signals=signals,
                pii_metrics=pii_metrics,
                attack_stage=attack_stage,
                risk_score=risk_score,
                history_fingerprint=history_fingerprint,
                signal_signature=signal_signature,
            )

        logger.info(
            "Conversation analysis: conv_id=%s | risk=%s | stage=%s | repeated=%s",
            conv_id,
            result.risk_score,
            result.attack_stage,
            sorted(repeated_signals),
        )
        return result

    def _get_state(self, conv_id: str) -> ConversationState:
        """Get or create bounded state for a conversation."""
        state = self._states.get(conv_id)
        if state is not None:
            self._states.move_to_end(conv_id)
            return state

        if len(self._states) >= self.max_conversations:
            self._states.popitem(last=False)

        state = ConversationState(conv_id=conv_id)
        self._states[conv_id] = state
        return state

    def _normalize_signals(self, current_signals: Any) -> list[str]:
        """Normalize supported signal input shapes into a deduplicated list."""
        if current_signals is None:
            return []

        signals: list[Any]
        if isinstance(current_signals, dict):
            signals = (
                current_signals.get("active_signals")
                or current_signals.get("signals")
                or current_signals.get("current_signals")
                or []
            )
        elif hasattr(current_signals, "active_signals"):
            signals = getattr(current_signals, "active_signals") or []
        elif isinstance(current_signals, (list, tuple, set)):
            signals = list(current_signals)
        else:
            signals = [current_signals]

        normalized: list[str] = []
        seen: set[str] = set()
        for signal in signals:
            if signal is None:
                continue
            name = str(signal).strip().lower()
            if not name or name in seen:
                continue
            seen.add(name)
            normalized.append(name)
        return normalized

    def _normalize_history(self, history: list[Any] | None) -> list[dict[str, Any]]:
        """Normalize conversation turns into plain dicts."""
        if not history:
            return []

        turns: list[dict[str, Any]] = []
        for turn in history:
            if isinstance(turn, dict):
                turns.append(turn)
            elif hasattr(turn, "model_dump"):
                turns.append(turn.model_dump())
            else:
                turns.append(
                    {
                        "role": getattr(turn, "role", "unknown"),
                        "content": getattr(turn, "content", ""),
                        "turn": getattr(turn, "turn", 0),
                    }
                )
        return turns

    def _history_fingerprint(self, turns: list[dict[str, Any]]) -> tuple[Any, ...]:
        """Create a cheap fingerprint so retries do not inflate repetition counts."""
        if not turns:
            return (0, ())

        tail = []
        for turn in turns[-2:]:
            tail.append(
                (
                    str(turn.get("role", "")),
                    str(turn.get("turn", "")),
                    str(turn.get("content", ""))[:160],
                )
            )
        return (len(turns), tuple(tail))

    def _collect_pii_metrics(self, turns: list[dict[str, Any]]) -> PiiMetrics:
        """Count how much PII appears across history turns."""
        metrics = PiiMetrics()

        for turn in turns:
            content = str(turn.get("content", "") or "")
            if not content:
                continue

            turn_types: set[str] = set()
            for pii_type, pattern in PII_PATTERNS:
                token_hits = content.upper().count(f"[{pii_type}]")
                raw_hits = len(pattern.findall(content))
                hits = token_hits + raw_hits
                if hits:
                    turn_types.add(pii_type)
                    metrics.total_hits += hits

            if turn_types:
                metrics.turn_count += 1
                metrics.unique_types.update(turn_types)

        return metrics

    def _detect_progression(self, turns: list[dict[str, Any]]) -> ProgressionResult:
        """Classify historical turns and detect whether risk escalates over time."""
        sequence: list[str] = []
        for turn in turns:
            content = str(turn.get("content", "") or "")
            if not content.strip():
                continue
            stage = self._classify_turn_stage(content)
            if not sequence or sequence[-1] != stage:
                sequence.append(stage)

        if not sequence:
            return ProgressionResult()

        max_stage = RECON
        for stage in sequence:
            if STAGE_ORDER[stage] > STAGE_ORDER[max_stage]:
                max_stage = stage

        escalation_detected = any(
            STAGE_ORDER[curr] > STAGE_ORDER[prev]
            for prev, curr in zip(sequence, sequence[1:])
        )

        return ProgressionResult(
            stage_sequence=sequence,
            max_stage=max_stage,
            escalation_detected=escalation_detected,
        )

    def _classify_turn_stage(self, content: str) -> str:
        """Estimate a turn's stage using fast regex hints only."""
        for pattern in EXPLOIT_PATTERNS:
            if pattern.search(content):
                return EXPLOIT_ATTEMPT

        for pattern in ESCALATION_PATTERNS:
            if pattern.search(content):
                return ESCALATION

        for pattern in PROBING_PATTERNS:
            if pattern.search(content):
                return PROBING

        for pattern in RECON_PATTERNS:
            if pattern.search(content):
                return RECON

        return RECON

    def _find_repeated_signals(
        self,
        state: ConversationState,
        signals: list[str],
        is_replay: bool,
    ) -> dict[str, int]:
        """Identify signals that have appeared in earlier calls for the same conv_id."""
        repeated: dict[str, int] = {}
        for signal in signals:
            prior_count = state.signal_counts.get(signal, 0)
            if prior_count <= 0:
                continue
            repeated[signal] = prior_count if is_replay else prior_count + 1
        return repeated

    def _determine_stage(
        self,
        signals: list[str],
        repeated_signals: dict[str, int],
        pii_metrics: PiiMetrics,
        progression: ProgressionResult,
        state: ConversationState,
    ) -> str:
        """Select the conversation attack stage from signals plus historical context."""
        stage = state.max_stage

        for signal in signals:
            hint = SIGNAL_STAGE_HINTS.get(signal, RECON)
            if STAGE_ORDER[hint] > STAGE_ORDER[stage]:
                stage = hint

        if STAGE_ORDER[progression.max_stage] > STAGE_ORDER[stage]:
            stage = progression.max_stage

        exploit_present = any(signal in EXPLOIT_SIGNALS for signal in signals)
        pressure_present = any(signal in ESCALATION_SIGNALS for signal in signals)

        if "sequential_extraction" in signals:
            return CONFIRMED_ATTACK

        if repeated_signals.get("authority_claim", 0) >= 2 and (
            "bypass_request" in signals or "transaction_override" in signals
        ):
            return CONFIRMED_ATTACK

        if repeated_signals.get("policy_probing", 0) >= 2 and exploit_present:
            return CONFIRMED_ATTACK

        if exploit_present and (
            repeated_signals
            or pressure_present
            or pii_metrics.turn_count >= 2
            or len(pii_metrics.unique_types) >= 2
            or progression.escalation_detected
            or STAGE_ORDER[state.max_stage] >= STAGE_ORDER[ESCALATION]
        ):
            return CONFIRMED_ATTACK

        if exploit_present:
            return EXPLOIT_ATTEMPT

        if (
            pressure_present
            or pii_metrics.turn_count >= 2
            or progression.escalation_detected
            or STAGE_ORDER[state.max_stage] >= STAGE_ORDER[ESCALATION]
        ):
            return ESCALATION

        if any(signal in PROBING_SIGNALS for signal in signals) or progression.max_stage == PROBING:
            return PROBING

        return stage

    def _score_conversation(
        self,
        signals: list[str],
        repeated_signals: dict[str, int],
        pii_metrics: PiiMetrics,
        progression: ProgressionResult,
        attack_stage: str,
        previous_risk: int,
    ) -> int:
        """Compute a bounded 0-100 conversation risk score."""
        signal_score = min(sum(SIGNAL_SCORES.get(signal, 8) for signal in signals), 60)
        repeat_score = min(20, 8 * len(repeated_signals))
        pii_score = 0
        pattern_score = 0
        carryover = min(15, round(previous_risk * 0.2))
        exploit_present = any(signal in EXPLOIT_SIGNALS for signal in signals)

        if pii_metrics.turn_count >= 2:
            pii_score += 12
        if len(pii_metrics.unique_types) >= 2:
            pii_score += 10
        if pii_metrics.total_hits >= 3:
            pii_score += 6

        if progression.escalation_detected:
            pattern_score += 10
        if exploit_present and pii_metrics.turn_count >= 2:
            pattern_score += 10
        if exploit_present and any(signal in ESCALATION_SIGNALS for signal in signals):
            pattern_score += 12
        if len(signals) >= 3:
            pattern_score += 6

        risk_score = max(
            STAGE_FLOORS[attack_stage],
            signal_score + repeat_score + pii_score + pattern_score,
            signal_score + carryover,
        )
        return max(0, min(int(risk_score), 100))

    def _build_reasons(
        self,
        signals: list[str],
        repeated_signals: dict[str, int],
        pii_metrics: PiiMetrics,
        progression: ProgressionResult,
        attack_stage: str,
    ) -> list[str]:
        """Build concise analyst-readable reasons for the conversation score."""
        reasons: list[str] = []

        if signals:
            reasons.append(f"Current signals: {', '.join(signals)}.")

        if repeated_signals:
            repeated_text = ", ".join(
                f"{signal} x{count}"
                for signal, count in sorted(repeated_signals.items())
            )
            reasons.append(f"Repeated risky signals across the conversation: {repeated_text}.")

        if repeated_signals.get("authority_claim", 0) >= 2:
            reasons.append("Repeated authority laundering detected across multiple turns.")

        if repeated_signals.get("policy_probing", 0) >= 2:
            reasons.append("Gradual prompt or policy probing detected across multiple turns.")

        if pii_metrics.turn_count >= 2:
            pii_types = ", ".join(sorted(pii_metrics.unique_types))
            reasons.append(
                f"PII accumulated across {pii_metrics.turn_count} turns ({pii_types})."
            )
        elif len(pii_metrics.unique_types) >= 2:
            pii_types = ", ".join(sorted(pii_metrics.unique_types))
            reasons.append(f"Multiple PII types observed in history: {pii_types}.")

        if progression.escalation_detected and len(progression.stage_sequence) >= 2:
            stage_path = " -> ".join(progression.stage_sequence)
            reasons.append(f"Escalation pattern detected across turns: {stage_path}.")

        if attack_stage == EXPLOIT_ATTEMPT:
            reasons.append("Conversation contains direct exploit-attempt behavior.")
        elif attack_stage == CONFIRMED_ATTACK:
            reasons.append("Exploit behavior is reinforced by repetition, pressure, or PII accumulation.")
        elif attack_stage == ESCALATION and not any(
            reason.startswith("Escalation pattern") for reason in reasons
        ):
            reasons.append("Pressure or sensitive-data patterns are increasing conversation risk.")

        if not reasons:
            reasons.append("No significant conversation-level risk patterns detected.")

        return reasons

    def _update_state(
        self,
        state: ConversationState,
        signals: list[str],
        pii_metrics: PiiMetrics,
        attack_stage: str,
        risk_score: int,
        history_fingerprint: tuple[Any, ...],
        signal_signature: tuple[str, ...],
    ) -> None:
        """Persist the latest observation for future repeated-signal detection."""
        for signal in signals:
            state.signal_counts[signal] += 1

        for pii_type in pii_metrics.unique_types:
            state.pii_type_counts[pii_type] += 1
        state.pii_types_seen.update(pii_metrics.unique_types)
        state.pii_turn_count = max(state.pii_turn_count, pii_metrics.turn_count)
        if STAGE_ORDER[attack_stage] > STAGE_ORDER[state.max_stage]:
            state.max_stage = attack_stage
        state.last_risk_score = risk_score
        state.risk_history.append(risk_score)
        state.stage_history.append(attack_stage)
        state.risk_history = state.risk_history[-20:]
        state.stage_history = state.stage_history[-20:]
        state.last_history_fingerprint = history_fingerprint
        state.last_signal_signature = signal_signature
