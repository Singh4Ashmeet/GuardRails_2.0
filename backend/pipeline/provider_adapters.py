"""
LLM provider adapter abstractions for GuardAxis.
"""
from __future__ import annotations

import asyncio
import logging
import time
from abc import ABC, abstractmethod
from dataclasses import dataclass

import httpx

from backend.core.logging_utils import log_event

logger = logging.getLogger(__name__)


@dataclass
class ProviderResponse:
    """Normalized transport result from an LLM provider."""

    raw_text: str = ""
    latency_ms: int = 0
    error_code: str | None = None
    provider: str = "none"
    model_name: str = ""
    transport: str = "disabled"


class BaseProviderAdapter(ABC):
    """Abstract adapter for local or remote LLM providers."""

    provider_name: str = "none"

    def __init__(self, *, model_name: str = "") -> None:
        self.model_name = model_name

    @abstractmethod
    async def generate(
        self,
        request_body: dict[str, object],
        *,
        timeout_seconds: float,
        retry_attempts: int,
        retry_backoff_seconds: float,
    ) -> ProviderResponse:
        """Generate a completion for the provided request."""

    async def close(self) -> None:
        """Close any underlying client resources."""


class DisabledProviderAdapter(BaseProviderAdapter):
    """Return a fail-safe disabled-provider result."""

    provider_name = "disabled"

    async def generate(
        self,
        request_body: dict[str, object],
        *,
        timeout_seconds: float,
        retry_attempts: int,
        retry_backoff_seconds: float,
    ) -> ProviderResponse:
        return ProviderResponse(
            error_code="LLM_PROVIDER_DISABLED",
            provider=self.provider_name,
            model_name=self.model_name,
            transport="disabled",
        )


class OllamaProviderAdapter(BaseProviderAdapter):
    """Ollama transport adapter with a shared HTTP client."""

    provider_name = "ollama"
    _shared_client: httpx.AsyncClient | None = None

    def __init__(self, *, base_url: str, model_name: str) -> None:
        super().__init__(model_name=model_name)
        self.base_url = base_url.rstrip("/")

    @classmethod
    def _get_client(cls, timeout_seconds: float) -> httpx.AsyncClient:
        if cls._shared_client is None:
            cls._shared_client = httpx.AsyncClient(
                timeout=httpx.Timeout(timeout_seconds + 1.0, connect=2.0),
                trust_env=False,
            )
        return cls._shared_client

    async def generate(
        self,
        request_body: dict[str, object],
        *,
        timeout_seconds: float,
        retry_attempts: int,
        retry_backoff_seconds: float,
    ) -> ProviderResponse:
        client = self._get_client(timeout_seconds)
        attempts = retry_attempts + 1
        start = time.perf_counter()

        for attempt in range(1, attempts + 1):
            try:
                response = await asyncio.wait_for(
                    client.post(f"{self.base_url}/api/generate", json=request_body),
                    timeout=timeout_seconds,
                )
                response.raise_for_status()
                payload = response.json()
                raw_text = str(payload.get("response", ""))
                return ProviderResponse(
                    raw_text=raw_text,
                    latency_ms=int((time.perf_counter() - start) * 1000),
                    provider=self.provider_name,
                    model_name=self.model_name,
                    transport="http",
                )
            except asyncio.TimeoutError:
                return self._error(start, "LLM_TIMEOUT")
            except httpx.TimeoutException:
                return self._error(start, "LLM_TIMEOUT")
            except (httpx.ConnectError, httpx.ConnectTimeout, httpx.ReadTimeout, httpx.RemoteProtocolError) as exc:
                if attempt < attempts:
                    await asyncio.sleep(retry_backoff_seconds)
                    log_event(
                        logger,
                        logging.WARNING,
                        "llm_transient_retry",
                        attempt=attempt,
                        provider=self.provider_name,
                        error=type(exc).__name__,
                    )
                    continue
                return self._error(start, "OLLAMA_UNAVAILABLE")
            except ValueError:
                return self._error(start, "LLM_INVALID_JSON")
            except Exception as exc:
                return self._error(start, f"LLM_ERROR:{type(exc).__name__}")

        return self._error(start, "OLLAMA_UNAVAILABLE")

    def _error(self, start: float, error_code: str) -> ProviderResponse:
        return ProviderResponse(
            latency_ms=int((time.perf_counter() - start) * 1000),
            error_code=error_code,
            provider=self.provider_name,
            model_name=self.model_name,
            transport="http",
        )

    async def close(self) -> None:
        if self.__class__._shared_client is not None:
            await self.__class__._shared_client.aclose()
            self.__class__._shared_client = None


def build_provider_adapter(
    *,
    provider_name: str,
    base_url: str,
    model_name: str,
) -> BaseProviderAdapter:
    """Build the configured LLM provider adapter."""
    normalized = (provider_name or "").strip().lower()
    if normalized in {"", "none", "disabled", "deterministic"}:
        return DisabledProviderAdapter(model_name=model_name)
    if normalized == "ollama":
        return OllamaProviderAdapter(base_url=base_url, model_name=model_name)
    logger.warning("Unknown LLM provider '%s'; falling back to disabled adapter.", provider_name)
    return DisabledProviderAdapter(model_name=model_name)
