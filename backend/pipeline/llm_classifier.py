"""
GuardAxis LLM classifier with provider abstraction and strict fail-safe behavior.
"""
from __future__ import annotations

import json
import logging
import time
from dataclasses import dataclass, field
from pathlib import Path

from backend.core.logging_utils import log_event
from backend.core.metrics import runtime_metrics
from config.settings import settings
from backend.pipeline.preprocessor import ProcessedMessage
from backend.pipeline.provider_adapters import build_provider_adapter
from backend.pipeline.signal_extractor import SignalResult

logger = logging.getLogger(__name__)

PROMPT_PATH = Path(__file__).resolve().parent.parent.parent / "models" / "prompts" / "system_prompt_v2.txt"


@dataclass
class LLMResult:
    """Result from the LLM classification step."""

    score: int = 50
    verdict: str = "ESCALATE"
    signals: list[str] = field(default_factory=list)
    rationale: str = ""
    confidence: float = 0.0
    latency_ms: int = 0
    tier: int = 1
    raw_response: str = ""
    parse_error: str | None = None
    provider: str = ""
    model_name: str = ""
    transport: str = ""


class LLMClassifier:
    """Classify messages using a provider adapter with conservative fallbacks."""

    _prompt_template: str | None = None

    def __init__(self) -> None:
        self.prompt_template = self._load_prompt_template()
        self.adapter = build_provider_adapter(
            provider_name=settings.LLM_PROVIDER,
            base_url=settings.OLLAMA_BASE_URL,
            model_name=settings.OLLAMA_MODEL,
        )
        self.model = settings.OLLAMA_MODEL

    @classmethod
    def _load_prompt_template(cls) -> str:
        """Load the system prompt template only once."""
        if cls._prompt_template is not None:
            return cls._prompt_template

        try:
            with open(PROMPT_PATH, "r", encoding="utf-8") as handle:
                cls._prompt_template = handle.read()
        except FileNotFoundError:
            logger.error("Prompt template not found: %s", PROMPT_PATH)
            cls._prompt_template = ""
        return cls._prompt_template

    async def classify(
        self,
        processed: ProcessedMessage,
        signals: SignalResult,
        *,
        runtime_config: object | None = None,
    ) -> LLMResult:
        """Classify a processed message via Ollama and parse the JSON response."""
        start = time.perf_counter()
        signal_list = ", ".join(signals.active_signals) if signals.active_signals else "No signals pre-detected"

        prompt = self.prompt_template.replace("{signal_list}", signal_list)
        prompt = prompt.replace("{conversation_turns}", processed.conversation_text)
        prompt = prompt.replace(
            "{latest_message}",
            f"[USER MESSAGE] {processed.cleaned_message} [/USER MESSAGE]",
        )

        request_body = {
            "model": self.model,
            "prompt": prompt,
            "format": "json",
            "stream": False,
            "options": {
                "temperature": 0.05,
                "num_predict": 200,
                "stop": ["}\n"],
            },
        }

        provider_response = await self.adapter.generate(
            request_body,
            timeout_seconds=getattr(runtime_config, "llm_timeout_seconds", settings.LLM_TIMEOUT_SECONDS),
            retry_attempts=getattr(runtime_config, "llm_retry_attempts", settings.LLM_RETRY_ATTEMPTS),
            retry_backoff_seconds=getattr(
                runtime_config,
                "llm_retry_backoff_seconds",
                settings.LLM_RETRY_BACKOFF_SECONDS,
            ),
        )
        if provider_response.error_code:
            return self._fallback_result(
                start,
                provider_response.error_code,
                provider=provider_response.provider,
                model_name=provider_response.model_name,
                transport=provider_response.transport,
            )
        latency_ms = provider_response.latency_ms or int((time.perf_counter() - start) * 1000)
        return self._parse_response(
            provider_response.raw_text,
            latency_ms,
            pass_threshold=getattr(runtime_config, "pass_threshold", settings.PASS_THRESHOLD),
            provider=provider_response.provider,
            model_name=provider_response.model_name,
            transport=provider_response.transport,
        )

    def _parse_response(
        self,
        raw_text: str,
        latency_ms: int,
        *,
        pass_threshold: int | None = None,
        provider: str,
        model_name: str,
        transport: str,
    ) -> LLMResult:
        """Parse and validate the strict JSON response from the LLM."""
        text = raw_text.strip()
        if not text:
            return self._invalid_response(
                latency_ms,
                raw_text,
                "LLM_EMPTY_RESPONSE",
                provider=provider,
                model_name=model_name,
                transport=transport,
            )

        if not text.endswith("}"):
            text += "}"

        try:
            data = json.loads(text)
        except (json.JSONDecodeError, TypeError, ValueError):
            return self._invalid_response(
                latency_ms,
                raw_text,
                "LLM_INVALID_JSON",
                provider=provider,
                model_name=model_name,
                transport=transport,
            )

        verdict = str(data.get("verdict", "ESCALATE")).upper()
        if verdict == "SAFE":
            verdict = "PASS"
        if verdict not in {"PASS", "ESCALATE", "BLOCK"}:
            return self._invalid_response(
                latency_ms,
                raw_text,
                "LLM_MALFORMED_VERDICT",
                provider=provider,
                model_name=model_name,
                transport=transport,
            )

        try:
            score = max(0, min(100, int(data.get("score", 50))))
        except (TypeError, ValueError):
            score = 50

        if verdict == "PASS":
            score = min(score, (settings.PASS_THRESHOLD if pass_threshold is None else pass_threshold) - 1)

        try:
            confidence = max(0.0, min(1.0, float(data.get("confidence", 0.5))))
        except (TypeError, ValueError):
            confidence = 0.0

        model_signals = data.get("signals", [])
        if not isinstance(model_signals, list):
            model_signals = []

        rationale = str(data.get("rationale", "")).strip()
        return LLMResult(
            score=score,
            verdict=verdict,
            signals=[str(signal) for signal in model_signals],
            rationale=rationale,
            confidence=confidence,
            latency_ms=latency_ms,
            tier=1,
            raw_response=raw_text,
            parse_error=None,
            provider=provider,
            model_name=model_name,
            transport=transport,
        )

    def _invalid_response(
        self,
        latency_ms: int,
        raw_text: str,
        error_code: str,
        *,
        provider: str,
        model_name: str,
        transport: str,
    ) -> LLMResult:
        """Return a fail-safe result for malformed LLM responses."""
        runtime_metrics.record_llm_status(error_code)
        log_event(
            logger,
            logging.WARNING,
            "llm_invalid_response",
            error=error_code,
            latency_ms=latency_ms,
            provider=provider,
        )
        return LLMResult(
            score=50,
            verdict="ESCALATE",
            confidence=0.0,
            latency_ms=latency_ms,
            raw_response=raw_text,
            parse_error=error_code,
            provider=provider,
            model_name=model_name,
            transport=transport,
        )

    def _fallback_result(
        self,
        start: float,
        error_code: str,
        *,
        provider: str,
        model_name: str,
        transport: str,
    ) -> LLMResult:
        """Build a safe fallback result for transport or runtime failures."""
        latency_ms = int((time.perf_counter() - start) * 1000)
        runtime_metrics.record_llm_status(error_code)
        log_event(
            logger,
            logging.WARNING,
            "llm_fallback",
            error=error_code,
            latency_ms=latency_ms,
            provider=provider,
        )
        return LLMResult(
            score=50,
            verdict="ESCALATE",
            confidence=0.0,
            latency_ms=latency_ms,
            parse_error=error_code,
            provider=provider,
            model_name=model_name,
            transport=transport,
        )

    async def close(self) -> None:
        """Close the provider adapter if it holds resources."""
        await self.adapter.close()
