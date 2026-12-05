"""
Optional request and response sealing for sensitive operator payloads.
"""
from __future__ import annotations

import json
import logging
from typing import Any

from fastapi import Request, Response
from fastapi.responses import JSONResponse
from starlette.middleware.base import BaseHTTPMiddleware

from backend.core.logging_utils import log_event
from backend.core.security_envelope import SecurityEnvelope, SecurityEnvelopeError
from config.settings import settings

logger = logging.getLogger(__name__)


class EncryptionMiddleware(BaseHTTPMiddleware):
    """Seal operator JSON payloads when explicitly requested by the client."""

    def _get_envelope(self) -> SecurityEnvelope:
        secret = settings.ENCRYPTION_SECRET
        if not secret.strip():
            raise ValueError("ENCRYPTION_SECRET must be configured when response encryption is enabled.")
        return SecurityEnvelope(secret, purpose="http-middleware")

    async def dispatch(self, request: Request, call_next) -> Response:
        if settings.ENABLE_RESPONSE_ENCRYPTION and request.headers.get("x-encrypted-body") == "true":
            try:
                request = await self._decrypt_request(request)
            except (SecurityEnvelopeError, json.JSONDecodeError, UnicodeDecodeError):
                return JSONResponse(
                    status_code=400,
                    content={"detail": "Invalid or unauthorized encrypted request envelope."},
                )

        response = await call_next(request)
        if not settings.ENABLE_RESPONSE_ENCRYPTION:
            return response
        if request.headers.get(settings.ENCRYPTION_HEADER_NAME, "").lower() not in {"1", "true", "yes"}:
            return response
        if response.media_type == "text/event-stream":
            return response

        return await self._encrypt_response(request, response)

    async def _decrypt_request(self, request: Request) -> Request:
        body = await request.body()
        if not body:
            return request

        envelope = json.loads(body.decode("utf-8"))
        decrypted = self._get_envelope().open_bytes(envelope)

        async def receive() -> dict[str, Any]:
            return {
                "type": "http.request",
                "body": decrypted,
                "more_body": False,
            }

        request._receive = receive  # type: ignore[attr-defined]
        request._body = decrypted  # type: ignore[attr-defined]
        log_event(logger, logging.INFO, "request_decrypted")
        return request

    async def _encrypt_response(self, request: Request, response: Response) -> Response:
        if not hasattr(response, "body_iterator"):
            return response

        body = b""
        async for chunk in response.body_iterator:
            body += chunk

        if not body:
            return response

        sealed = self._get_envelope().seal_bytes(
            body,
            aad={"path": request.url.path, "status_code": response.status_code},
        )
        headers = dict(response.headers)
        headers["X-Encrypted"] = "true"
        headers["X-Encryption-Algorithm"] = sealed["algorithm"]
        log_event(logger, logging.INFO, "response_encrypted", path=request.url.path)
        return Response(
            content=json.dumps(sealed),
            status_code=response.status_code,
            headers=headers,
            media_type="application/json",
        )
