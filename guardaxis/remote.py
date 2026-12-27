"""Small, authenticated GuardAxis platform client for application developers.

This module intentionally depends only on ``httpx`` and the standard library.
The embedded local middleware remains available as :class:`guardaxis.GuardAxis`;
this client talks to the deployed GuardAxis API using an application credential.
"""
from __future__ import annotations

import asyncio
import time
import uuid
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Any
from urllib.parse import urljoin, urlsplit

import httpx

from .models import InspectionResult, PolicySyncResult, RemoteHealth


class GuardAxisError(RuntimeError):
    """Base class for safe, predictable SDK errors."""


class GuardAxisAuthError(GuardAxisError):
    """The application credential was rejected or not authorized."""


class GuardAxisNetworkError(GuardAxisError):
    """The platform could not be reached."""


class GuardAxisTimeoutError(GuardAxisNetworkError):
    """The bounded SDK timeout elapsed."""


class GuardAxisServerError(GuardAxisError):
    """The platform returned a 5xx response."""


@dataclass(frozen=True, slots=True)
class _ClientOptions:
    timeout: float
    max_retries: int


def _validate_url(base_url: str) -> str:
    normalized = base_url.strip().rstrip("/")
    parsed = urlsplit(normalized)
    if parsed.scheme not in {"http", "https"} or not parsed.netloc:
        raise ValueError("base_url must be an http(s) URL")
    return normalized


def _error_for_response(response: httpx.Response) -> GuardAxisError:
    if response.status_code in {401, 403}:
        return GuardAxisAuthError("GuardAxis rejected the application credential.")
    if response.status_code >= 500:
        return GuardAxisServerError("GuardAxis returned a server error.")
    if response.status_code in {408, 409, 422, 429}:
        return GuardAxisError(f"GuardAxis rejected the request with HTTP {response.status_code}.")
    return GuardAxisError(f"GuardAxis request failed with HTTP {response.status_code}.")


def _inspection(payload: Mapping[str, Any]) -> InspectionResult:
    verdict = str(payload.get("verdict", "BLOCK")).upper()
    decision = {"PASS": "ALLOW", "ESCALATE": "REQUIRE_REVIEW", "BLOCK": "BLOCK"}.get(verdict, "BLOCK")
    allowed = decision == "ALLOW"
    return InspectionResult(
        decision=decision,
        verdict=verdict,
        allowed=allowed,
        score=float(payload.get("score", 0) or 0),
        confidence=float(payload.get("confidence", 0) or 0),
        reason=str(payload.get("rationale", "")),
        audit_id=str(payload.get("audit_id", "")),
        request_id=str(payload.get("request_id", "")),
        policy_version=str(payload.get("policy_version", "")),
        policy_digest=str(payload.get("policy_digest", "")),
        raw=dict(payload),
    )


class _RemoteBase:
    def __init__(self, *, api_key: str, application_id: str, base_url: str, timeout: float, max_retries: int) -> None:
        if not api_key.strip():
            raise ValueError("api_key must not be empty")
        if not application_id.strip():
            raise ValueError("application_id must not be empty")
        if timeout <= 0 or timeout > 60:
            raise ValueError("timeout must be between 0 and 60 seconds")
        if max_retries < 0 or max_retries > 3:
            raise ValueError("max_retries must be between 0 and 3")
        self.api_key = api_key
        self.application_id = application_id
        self.base_url = _validate_url(base_url)
        self._options = _ClientOptions(timeout=timeout, max_retries=max_retries)

    def _url(self, path: str) -> str:
        return urljoin(f"{self.base_url}/", path.lstrip("/"))

    def _headers(self) -> dict[str, str]:
        return {"x-api-key": self.api_key, "Accept": "application/json"}

    def _payload(self, *, user_id: str, content: str, conversation_id: str | None, history: Sequence[Mapping[str, str]], platform: str) -> dict[str, Any]:
        if not user_id.strip():
            raise ValueError("user_id must not be empty")
        if not content.strip():
            raise ValueError("input must not be empty")
        return {
            "user_id": user_id,
            "conv_id": conversation_id or uuid.uuid4().hex,
            "message": content,
            "history": [dict(turn) for turn in history],
            "platform": platform,
        }


class GuardAxisClient(_RemoteBase):
    """Synchronous client for the real GuardAxis application API.

    Inspection requests are never retried automatically because they create
    durable audit evidence. Safe GET operations may retry bounded transport
    failures.
    """

    def __init__(self, *, api_key: str, application_id: str, base_url: str = "https://guardrails-2-0.onrender.com", timeout: float = 10.0, max_retries: int = 2) -> None:
        super().__init__(api_key=api_key, application_id=application_id, base_url=base_url, timeout=timeout, max_retries=max_retries)
        self._client = httpx.Client(timeout=timeout, trust_env=False, headers=self._headers())

    def inspect(self, *, user_id: str, input: str, conversation_id: str | None = None, history: Sequence[Mapping[str, str]] = (), platform: str = "generic") -> InspectionResult:
        payload = self._payload(user_id=user_id, content=input, conversation_id=conversation_id, history=history, platform=platform)
        try:
            response = self._client.post(self._url("/api/analyze"), json=payload)
        except httpx.TimeoutException as exc:
            raise GuardAxisTimeoutError("GuardAxis inspection timed out; no retry was attempted.") from exc
        except httpx.HTTPError as exc:
            raise GuardAxisNetworkError("GuardAxis inspection could not reach the platform.") from exc
        if response.is_error:
            raise _error_for_response(response)
        try:
            return _inspection(response.json())
        except (ValueError, TypeError) as exc:
            raise GuardAxisError("GuardAxis returned an invalid inspection response.") from exc

    def health(self) -> RemoteHealth:
        response = self._safe_get("/health")
        try:
            payload = response.json()
            return RemoteHealth(status=str(payload.get("status", "unknown")), version=str(payload.get("version", "")), build_commit=str(payload.get("build_commit", "")))
        except (ValueError, TypeError) as exc:
            raise GuardAxisError("GuardAxis returned an invalid health response.") from exc

    def sync_policy(self) -> PolicySyncResult:
        response = self._safe_get("/policy/current")
        try:
            payload = response.json()
            return PolicySyncResult(
                bundle_id=str(payload["bundle_id"]),
                failure_policy_version=payload.get("failure_policy_version"),
                bundle_digest=str(payload["bundle_digest"]),
                source=str(payload.get("source", "")),
            )
        except (KeyError, ValueError, TypeError) as exc:
            raise GuardAxisError("GuardAxis returned an invalid policy response.") from exc

    def record_event(self, *, event_type: str, payload: Mapping[str, Any] | None = None, conversation_id: str | None = None) -> dict[str, Any]:
        body = {"event_id": uuid.uuid4().hex, "event_type": event_type, "occurred_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "application_id": self.application_id, "conversation_id": conversation_id, "payload": dict(payload or {})}
        try:
            response = self._client.post(self._url("/events"), json=body)
        except httpx.TimeoutException as exc:
            raise GuardAxisTimeoutError("GuardAxis event submission timed out; no retry was attempted.") from exc
        except httpx.HTTPError as exc:
            raise GuardAxisNetworkError("GuardAxis event submission could not reach the platform.") from exc
        if response.is_error:
            raise _error_for_response(response)
        return response.json()

    def close(self) -> None:
        self._client.close()

    def __enter__(self) -> "GuardAxisClient":
        return self

    def __exit__(self, *_: object) -> None:
        self.close()

    def _safe_get(self, path: str) -> httpx.Response:
        last_error: Exception | None = None
        for attempt in range(self._options.max_retries + 1):
            try:
                response = self._client.get(self._url(path))
                if response.is_error and response.status_code >= 500 and attempt < self._options.max_retries:
                    continue
                if response.is_error:
                    raise _error_for_response(response)
                return response
            except httpx.TimeoutException as exc:
                last_error = exc
                if attempt >= self._options.max_retries:
                    raise GuardAxisTimeoutError("GuardAxis GET request timed out.") from exc
            except httpx.HTTPError as exc:
                last_error = exc
                if attempt >= self._options.max_retries:
                    raise GuardAxisNetworkError("GuardAxis GET request could not reach the platform.") from exc
            time.sleep(min(0.25 * (2**attempt), 2.0))
        raise GuardAxisNetworkError("GuardAxis GET request failed.") from last_error


class AsyncGuardAxisClient(_RemoteBase):
    """Async equivalent of :class:`GuardAxisClient`."""

    def __init__(self, *, api_key: str, application_id: str, base_url: str = "https://guardrails-2-0.onrender.com", timeout: float = 10.0, max_retries: int = 2) -> None:
        super().__init__(api_key=api_key, application_id=application_id, base_url=base_url, timeout=timeout, max_retries=max_retries)
        self._client = httpx.AsyncClient(timeout=timeout, trust_env=False, headers=self._headers())

    async def inspect(self, *, user_id: str, input: str, conversation_id: str | None = None, history: Sequence[Mapping[str, str]] = (), platform: str = "generic") -> InspectionResult:
        payload = self._payload(user_id=user_id, content=input, conversation_id=conversation_id, history=history, platform=platform)
        try:
            response = await self._client.post(self._url("/api/analyze"), json=payload)
        except httpx.TimeoutException as exc:
            raise GuardAxisTimeoutError("GuardAxis inspection timed out; no retry was attempted.") from exc
        except httpx.HTTPError as exc:
            raise GuardAxisNetworkError("GuardAxis inspection could not reach the platform.") from exc
        if response.is_error:
            raise _error_for_response(response)
        try:
            return _inspection(response.json())
        except (ValueError, TypeError) as exc:
            raise GuardAxisError("GuardAxis returned an invalid inspection response.") from exc

    async def health(self) -> RemoteHealth:
        response = await self._safe_get("/health")
        try:
            payload = response.json()
            return RemoteHealth(status=str(payload.get("status", "unknown")), version=str(payload.get("version", "")), build_commit=str(payload.get("build_commit", "")))
        except (ValueError, TypeError) as exc:
            raise GuardAxisError("GuardAxis returned an invalid health response.") from exc

    async def sync_policy(self) -> PolicySyncResult:
        response = await self._safe_get("/policy/current")
        try:
            payload = response.json()
            return PolicySyncResult(bundle_id=str(payload["bundle_id"]), failure_policy_version=payload.get("failure_policy_version"), bundle_digest=str(payload["bundle_digest"]), source=str(payload.get("source", "")))
        except (KeyError, ValueError, TypeError) as exc:
            raise GuardAxisError("GuardAxis returned an invalid policy response.") from exc

    async def record_event(self, *, event_type: str, payload: Mapping[str, Any] | None = None, conversation_id: str | None = None) -> dict[str, Any]:
        body = {"event_id": uuid.uuid4().hex, "event_type": event_type, "occurred_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "application_id": self.application_id, "conversation_id": conversation_id, "payload": dict(payload or {})}
        try:
            response = await self._client.post(self._url("/events"), json=body)
        except httpx.TimeoutException as exc:
            raise GuardAxisTimeoutError("GuardAxis event submission timed out; no retry was attempted.") from exc
        except httpx.HTTPError as exc:
            raise GuardAxisNetworkError("GuardAxis event submission could not reach the platform.") from exc
        if response.is_error:
            raise _error_for_response(response)
        return response.json()

    async def close(self) -> None:
        await self._client.aclose()

    async def __aenter__(self) -> "AsyncGuardAxisClient":
        return self

    async def __aexit__(self, *_: object) -> None:
        await self.close()

    async def _safe_get(self, path: str) -> httpx.Response:
        last_error: Exception | None = None
        for attempt in range(self._options.max_retries + 1):
            try:
                response = await self._client.get(self._url(path))
                if response.is_error and response.status_code >= 500 and attempt < self._options.max_retries:
                    continue
                if response.is_error:
                    raise _error_for_response(response)
                return response
            except httpx.TimeoutException as exc:
                last_error = exc
                if attempt >= self._options.max_retries:
                    raise GuardAxisTimeoutError("GuardAxis GET request timed out.") from exc
            except httpx.HTTPError as exc:
                last_error = exc
                if attempt >= self._options.max_retries:
                    raise GuardAxisNetworkError("GuardAxis GET request could not reach the platform.") from exc
            await asyncio.sleep(min(0.25 * (2**attempt), 2.0))
        raise GuardAxisNetworkError("GuardAxis GET request failed.") from last_error
