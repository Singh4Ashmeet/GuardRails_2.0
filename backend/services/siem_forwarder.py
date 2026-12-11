"""
Durable PostgreSQL SIEM outbox and reliable delivery worker helpers.
"""
from __future__ import annotations

import asyncio
import hashlib
import ipaddress
import json
import logging
import random
import re
import socket
import ssl
import uuid
from dataclasses import asdict, dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any, Awaitable, Callable
from urllib.parse import urlsplit

import httpx
import httpcore
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from backend.core.logging_utils import log_event
from backend.core.metrics import runtime_metrics
from backend.core.security_envelope import SecurityEnvelope
from backend.db.database import async_session_factory, tenant_session, validate_tenant_id
from backend.db.audit_events import append_tenant_audit_event
from backend.db.models import AuditEvent, Organization, SIEMOutbox
from backend.services.failure_policy_registry import FailurePolicyRegistry
from backend.services.redis_manager import redis_manager
from config.settings import settings

logger = logging.getLogger(__name__)


class SIEMDestinationValidationError(RuntimeError):
    """Raised when an outbound SIEM destination is not safe to contact."""


class QueueSaturatedError(RuntimeError):
    """Raised before admission when a tenant's durable outbox is full."""


class ReplayRejectedError(RuntimeError):
    """Raised when current policy, provenance, or replay limits reject DLQ replay."""

    def __init__(self, reason: str, *, retryable: bool = False) -> None:
        super().__init__(reason)
        self.reason = reason
        self.retryable = retryable


@dataclass(frozen=True, slots=True)
class _ResolvedDestination:
    """A validated, concrete destination used for one outbound attempt."""

    hostname: str
    port: int
    address: str
    family: int
    sockaddr: tuple[Any, ...]


_HOST_LABEL_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$")


def _validated_public_address(raw_address: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address:
    """Accept only globally routable IPv4/IPv6 addresses.

    ``is_global`` intentionally rejects private, loopback, link-local,
    unspecified, multicast, reserved, documentation, and shared-address
    ranges. IPv4-mapped IPv6 addresses are normalized before validation.
    """
    if not isinstance(raw_address, str) or "%" in raw_address:
        raise SIEMDestinationValidationError("SIEM destination address is invalid.")
    try:
        address = ipaddress.ip_address(raw_address.strip("[]"))
    except ValueError as exc:
        raise SIEMDestinationValidationError("SIEM destination address is invalid.") from exc

    mapped = getattr(address, "ipv4_mapped", None)
    if mapped is not None:
        address = mapped

    special_use = (
        ipaddress.ip_network("169.254.169.254/32")  # AWS/GCP/Azure metadata endpoint
        if address.version == 4
        else ipaddress.ip_network("fd00:ec2::254/128")  # AWS IMDS IPv6 endpoint
    )
    cloud_platform = (
        address.version == 4
        and (
            address in ipaddress.ip_network("168.63.129.16/32")  # Azure WireServer/health probe
            or address in ipaddress.ip_network("100.100.100.200/32")  # Alibaba metadata
            or address in ipaddress.ip_network("169.254.170.2/32")  # AWS ECS task metadata
        )
    )

    if (
        address in special_use
        or cloud_platform
        or not address.is_global
        or address.is_private
        or address.is_loopback
        or address.is_link_local
        or address.is_unspecified
        or address.is_multicast
        or address.is_reserved
    ):
        raise SIEMDestinationValidationError("SIEM destination resolves to a prohibited address.")
    return address


def _parse_https_destination(raw_url: str) -> tuple[str, int]:
    """Parse and strictly validate an HTTPS SIEM URL before DNS resolution."""
    if not isinstance(raw_url, str) or not raw_url.strip():
        raise SIEMDestinationValidationError("SIEM HTTP destination is not configured.")
    if raw_url != raw_url.strip() or any(ord(char) < 0x20 or char.isspace() for char in raw_url):
        raise SIEMDestinationValidationError("SIEM HTTP destination is malformed.")

    try:
        parsed = urlsplit(raw_url)
        hostname = parsed.hostname
        port = parsed.port
    except ValueError as exc:
        raise SIEMDestinationValidationError("SIEM HTTP destination is malformed.") from exc

    if parsed.scheme.lower() != "https" or parsed.username or parsed.password:
        raise SIEMDestinationValidationError("SIEM HTTP destination must be HTTPS without credentials.")
    if not hostname or parsed.fragment or parsed.query:
        raise SIEMDestinationValidationError("SIEM HTTP destination is malformed.")
    if raw_url.count("#") or raw_url.count("?"):
        raise SIEMDestinationValidationError("SIEM HTTP destination is malformed.")

    hostname = hostname.rstrip(".").lower()
    try:
        literal = ipaddress.ip_address(hostname.strip("[]"))
    except ValueError:
        literal = None

    if literal is None:
        try:
            ascii_hostname = hostname.encode("idna").decode("ascii")
        except UnicodeError as exc:
            raise SIEMDestinationValidationError("SIEM HTTP destination hostname is invalid.") from exc
        if len(ascii_hostname) > 253 or any(
            not label or len(label) > 63 or not _HOST_LABEL_RE.fullmatch(label)
            for label in ascii_hostname.split(".")
        ):
            raise SIEMDestinationValidationError("SIEM HTTP destination hostname is invalid.")
        hostname = ascii_hostname
    else:
        _validated_public_address(str(literal))

    resolved_port = port if port is not None else 443
    if not 1 <= resolved_port <= 65535:
        raise SIEMDestinationValidationError("SIEM HTTP destination port is invalid.")
    return hostname, resolved_port


def _resolve_destinations(
    hostname: str,
    port: int,
    *,
    socktype: int,
    protocol: int,
    resolver: Callable[..., list[tuple[Any, ...]]] = socket.getaddrinfo,
) -> list[_ResolvedDestination]:
    """Resolve every address and reject a destination if any answer is unsafe."""
    try:
        answers = resolver(hostname, port, type=socktype, proto=protocol)
    except (OSError, socket.gaierror) as exc:
        raise SIEMDestinationValidationError("SIEM destination DNS resolution failed.") from exc

    resolved: list[_ResolvedDestination] = []
    seen: set[tuple[int, str]] = set()
    for answer in answers:
        if len(answer) < 5 or answer[0] not in (socket.AF_INET, socket.AF_INET6):
            continue
        family, _, _, _, sockaddr = answer
        if not sockaddr:
            continue
        address = _validated_public_address(str(sockaddr[0]))
        key = (family, str(address))
        if key in seen:
            continue
        seen.add(key)
        if family == socket.AF_INET6:
            pinned_sockaddr: tuple[Any, ...] = (str(address), port, 0, 0)
        else:
            pinned_sockaddr = (str(address), port)
        resolved.append(
            _ResolvedDestination(
                hostname=hostname,
                port=port,
                address=str(address),
                family=family,
                sockaddr=pinned_sockaddr,
            )
        )

    if not resolved:
        raise SIEMDestinationValidationError("SIEM destination has no usable address.")
    return resolved


class _PinnedAddressNetworkBackend(httpcore.AsyncNetworkBackend):
    """Force httpcore to connect to the address validated for this attempt."""

    def __init__(self, pinned_address: str) -> None:
        # httpcore exposes the network-backend seam publicly, but its default
        # backend constructor is private in the supported 1.0.x line. Keep
        # this one import isolated and fail closed in the transport adapter if
        # the tested httpcore interface changes.
        from httpcore._backends.auto import AutoBackend

        self._pinned_address = pinned_address
        self._backend = AutoBackend()

    async def connect_tcp(self, host: str, port: int, **kwargs: Any) -> httpcore.AsyncNetworkStream:
        return await self._backend.connect_tcp(self._pinned_address, port, **kwargs)

    async def connect_unix_socket(self, path: str, **kwargs: Any) -> httpcore.AsyncNetworkStream:
        return await self._backend.connect_unix_socket(path, **kwargs)

    async def sleep(self, seconds: float) -> None:
        await self._backend.sleep(seconds)


class _HTTPXResponseStream(httpx.AsyncByteStream):
    """Adapt the pinned httpcore response stream to httpx."""

    def __init__(self, stream: Any) -> None:
        self._stream = stream

    async def __aiter__(self):
        async for chunk in self._stream:
            yield chunk

    async def aclose(self) -> None:
        await self._stream.aclose()


class _PinnedAddressHTTPTransport(httpx.AsyncBaseTransport):
    """HTTP transport with TLS/SNI for the hostname and TCP pinned to an IP."""

    def __init__(
        self,
        pinned_address: str,
        *,
        verify: ssl.SSLContext | str | bool = True,
        network_backend: httpcore.AsyncNetworkBackend | None = None,
    ) -> None:
        if not re.fullmatch(r"1\.0\.\d+", str(getattr(httpcore, "__version__", ""))):
            raise RuntimeError("Unsupported httpcore version for pinned SIEM transport.")
        ssl_context = httpx.create_ssl_context(verify=verify, trust_env=False)
        self._pool = httpcore.AsyncConnectionPool(
            ssl_context=ssl_context,
            max_connections=1,
            max_keepalive_connections=0,
            retries=0,
            network_backend=network_backend or _PinnedAddressNetworkBackend(pinned_address),
        )

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        req = httpcore.Request(
            method=request.method,
            url=httpcore.URL(
                scheme=request.url.raw_scheme,
                host=request.url.raw_host,
                port=request.url.port,
                target=request.url.raw_path,
            ),
            headers=request.headers.raw,
            content=request.stream,
            extensions=request.extensions,
        )
        response = await self._pool.handle_async_request(req)
        return httpx.Response(
            status_code=response.status,
            headers=response.headers,
            stream=_HTTPXResponseStream(response.stream),
            extensions=response.extensions,
        )

    async def aclose(self) -> None:
        await self._pool.aclose()


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


def sanitize_siem_error(
    error: Exception | str,
    *,
    additional_secrets: tuple[str, ...] = (),
) -> str:
    """Return a bounded, secret-free error summary for outbox diagnostics."""
    raw = f"{type(error).__name__}: {error}" if isinstance(error, Exception) else str(error)
    secrets = {settings.SIEM_SPLUNK_HEC_TOKEN.strip()} if settings.SIEM_SPLUNK_HEC_TOKEN else set()
    secrets.update(secret.strip() for secret in additional_secrets if secret and secret.strip())
    for secret in sorted(secrets, key=len, reverse=True):
        raw = raw.replace(secret, "[REDACTED]")
    hec_url = (settings.SIEM_SPLUNK_HEC_URL or "").strip()
    if hec_url:
        raw = raw.replace(hec_url, "[REDACTED_URL]")
    raw = re.sub(r"https?://[^\s]+", "[REDACTED_URL]", raw, flags=re.IGNORECASE)
    raw = re.sub(r"https?://[^\s]+", "[REDACTED_URL]", raw, flags=re.IGNORECASE)
    raw = re.sub(
        r"(?i)(authorization\s*[:=]\s*)(?:[A-Za-z][\w-]*\s+)?[^\s\r\n,;]+",
        r"\1[REDACTED]",
        raw,
    )
    raw = re.sub(
        r"(?i)\b(secret[_ -]?id|password|token)\s*[:=]\s*[^\s,;]+",
        r"\1=[REDACTED]",
        raw,
    )
    return raw[:500]


def compute_backoff_seconds(
    attempt_count: int,
    *,
    base_seconds: float | None = None,
    max_seconds: float | None = None,
) -> float:
    """Compute bounded exponential backoff with jitter."""
    base = settings.SIEM_BACKOFF_BASE_SECONDS if base_seconds is None else float(base_seconds)
    cap_max = settings.SIEM_BACKOFF_MAX_SECONDS if max_seconds is None else float(max_seconds)
    if base <= 0 or cap_max <= 0:
        return 0.0
    exp = min(cap_max, base * (2 ** max(0, int(attempt_count) - 1)))
    return random.uniform(exp * 0.5, exp)


@dataclass(slots=True)
class SIEMEvent:
    """Structured SIEM event payload with globally unique idempotency key."""

    event_type: str
    conversation_id: str
    risk_score: int
    signals: list[str] = field(default_factory=list)
    analyst_action: str | None = None
    severity: str = "medium"
    source: str = "guardaxis-day3"
    tenant_id: str | None = None
    application_id: str | None = None
    event_id: str = field(default_factory=lambda: uuid.uuid4().hex)
    timestamp: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    extra: dict[str, Any] = field(default_factory=dict)

    def payload(self) -> dict[str, Any]:
        return asdict(self)


class SIEMForwarder:
    """Persist SIEM events into PostgreSQL outbox and deliver with retries/leases."""

    def __init__(
        self,
        *,
        resolver: Callable[..., list[tuple[Any, ...]]] = socket.getaddrinfo,
        http_transport_factory: Callable[[str], httpx.AsyncBaseTransport] | None = None,
    ) -> None:
        self.splunk_hec_endpoint = settings.SIEM_SPLUNK_HEC_URL
        self.api_token = settings.SIEM_SPLUNK_HEC_TOKEN
        self.syslog_host = settings.SIEM_SYSLOG_HOST
        self.syslog_port = settings.SIEM_SYSLOG_PORT
        self.enabled = settings.SIEM_ENABLED
        self._failure_policy_registry: object | None = FailurePolicyRegistry({})
        self._resolver = resolver
        self._http_transport_factory = http_transport_factory or _PinnedAddressHTTPTransport

    def configure_failure_policy(self, registry: object | None) -> None:
        self._failure_policy_registry = registry

    @staticmethod
    def _payload_envelope() -> SecurityEnvelope:
        secret = settings.SIEM_OUTBOX_ENCRYPTION_SECRET.strip()
        if not secret:
            raise RuntimeError("SIEM outbox encryption is not configured.")
        return SecurityEnvelope(secret, purpose="siem-outbox", allow_legacy_v1_decrypt=False)

    @classmethod
    def _seal_payload(cls, payload: dict[str, Any], *, tenant_id: str, event_id: str) -> dict[str, Any]:
        raw = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
        return cls._payload_envelope().seal_bytes(raw, aad={"tenant_id": tenant_id, "event_id": event_id})

    @classmethod
    def _open_payload(cls, envelope: Any, *, tenant_id: str, event_id: str) -> dict[str, Any]:
        if not isinstance(envelope, dict) or not envelope.get("ciphertext"):
            raise ReplayRejectedError("unencrypted_outbox_payload")
        aad = envelope.get("aad")
        if not isinstance(aad, dict) or aad.get("tenant_id") != tenant_id or aad.get("event_id") != event_id:
            raise ReplayRejectedError("outbox_payload_context_mismatch")
        try:
            payload = json.loads(cls._payload_envelope().open_bytes(envelope).decode("utf-8"))
        except Exception as exc:
            raise ReplayRejectedError("outbox_payload_decryption_failed") from exc
        if not isinstance(payload, dict):
            raise ReplayRejectedError("invalid_outbox_payload")
        return payload

    async def _ensure_queue_capacity(self, db: AsyncSession, tenant_id: str) -> None:
        # Unit-test doubles without a SQLAlchemy bind cannot represent the
        # durable queue. Real application sessions always expose get_bind().
        if not hasattr(db, "get_bind"):
            return
        bind = db.get_bind() if hasattr(db, "get_bind") else None
        if getattr(getattr(bind, "dialect", None), "name", None) == "postgresql":
            await db.execute(
                select(func.pg_advisory_xact_lock(func.hashtextextended(tenant_id, 0)))
            )
        queued = (
            await db.execute(
                select(func.count())
                .select_from(SIEMOutbox)
                .where(SIEMOutbox.tenant_id == tenant_id)
                .where(SIEMOutbox.status.in_(("pending", "processing")))
            )
        ).scalar_one()
        if int(queued) >= int(settings.SIEM_MAX_BUFFER):
            runtime_metrics.increment("siem_queue_saturation_rejections")
            log_event(
                logger,
                logging.WARNING,
                "siem_queue_saturated",
                tenant_id=tenant_id,
                queue_limit=int(settings.SIEM_MAX_BUFFER),
            )
            raise QueueSaturatedError("SIEM queue capacity is temporarily exhausted.")

    async def _revalidate_replay_policy(self) -> None:
        registry = self._failure_policy_registry
        if registry is None:
            raise ReplayRejectedError("failure_policy_unavailable", retryable=True)
        recover = getattr(registry, "recover", None)
        if recover is not None:
            recovery = await recover()
            if getattr(recovery, "reason", None) == "storage_unavailable":
                raise ReplayRejectedError("failure_policy_unavailable", retryable=True)
        try:
            mode = str(registry.rule("siem_forwarder").get("mode", "FAIL_CLOSED"))
        except Exception as exc:
            raise ReplayRejectedError("failure_policy_unavailable", retryable=True) from exc
        if mode != "BUFFER_AND_RETRY":
            raise ReplayRejectedError("siem_replay_not_permitted_by_current_policy")

    async def enqueue_outbox_event(
        self,
        db: AsyncSession,
        event: SIEMEvent,
        *,
        max_attempts: int | None = None,
    ) -> SIEMOutbox | None:
        """
        Insert a SIEMOutbox row inside the caller's active database transaction.

        Does NOT commit or roll back; atomicity is bound to the caller's transaction.
        """
        if event.tenant_id is None:
            bind = db.get_bind() if hasattr(db, "get_bind") else None
            if bind is not None and getattr(getattr(bind, "dialect", None), "name", None) == "postgresql":
                raise ValueError("tenant_id is required to enqueue a durable SIEM outbox event.")
            return None

        validated_tenant = validate_tenant_id(event.tenant_id)
        await self._ensure_queue_capacity(db, validated_tenant)
        now = _utcnow()
        payload = event.payload()
        row = SIEMOutbox(
            event_id=event.event_id,
            tenant_id=validated_tenant,
            application_id=event.application_id,
            event_type=event.event_type,
            conversation_id=event.conversation_id,
            payload=self._seal_payload(payload, tenant_id=validated_tenant, event_id=event.event_id),
            status="pending",
            attempt_count=0,
            max_attempts=int(max_attempts or settings.SIEM_MAX_ATTEMPTS),
            next_attempt_at=now,
            delivery_metadata={},
            created_at=now,
            updated_at=now,
        )
        db.add(row)
        if hasattr(db, "flush"):
            await db.flush()
        return row

    async def deliver_payload(
        self,
        *,
        event_id: str,
        payload: dict[str, Any],
    ) -> dict[str, Any]:
        """Deliver a single SIEM payload to configured destinations using event_id."""
        if not self.enabled:
            raise RuntimeError("SIEM delivery is disabled (SIEM_ENABLED=false).")

        destinations: list[str] = []
        errors: list[str] = []

        if self.splunk_hec_endpoint and self.api_token:
            try:
                hostname, port = _parse_https_destination(self.splunk_hec_endpoint)
                resolved = await asyncio.to_thread(
                    _resolve_destinations,
                    hostname,
                    port,
                    socktype=socket.SOCK_STREAM,
                    protocol=socket.IPPROTO_TCP,
                    resolver=self._resolver,
                )
                body = {"event": {**payload, "event_id": event_id}, "event_id": event_id}
                http_error: Exception | None = None
                for destination in resolved:
                    try:
                        transport = self._http_transport_factory(destination.address)
                        async with httpx.AsyncClient(
                            transport=transport,
                            timeout=2.0,
                            trust_env=False,
                            follow_redirects=False,
                        ) as client:
                            response = await client.post(
                                self.splunk_hec_endpoint,
                                headers={
                                    "Authorization": f"Splunk {self.api_token}",
                                    "X-Idempotency-Key": event_id,
                                },
                                json=body,
                            )
                            if 300 <= response.status_code < 400:
                                raise SIEMDestinationValidationError(
                                    "SIEM HTTP destination returned a redirect."
                                )
                            response.raise_for_status()
                        destinations.append("splunk_hec")
                        break
                    except Exception as exc:
                        http_error = exc
                if not destinations and http_error is not None:
                    raise http_error
            except Exception as exc:
                errors.append(sanitize_siem_error(exc, additional_secrets=(self.api_token,)))
                log_event(
                    logger,
                    logging.WARNING,
                    "siem_splunk_forward_failed",
                    event_id=event_id,
                    error=type(exc).__name__,
                )

        if self.syslog_host:
            try:
                resolved = await asyncio.to_thread(
                    _resolve_destinations,
                    self.syslog_host,
                    int(self.syslog_port),
                    socktype=socket.SOCK_DGRAM,
                    protocol=socket.IPPROTO_UDP,
                    resolver=self._resolver,
                )
                message = json.dumps({**payload, "event_id": event_id}).encode("utf-8")
                udp_error: Exception | None = None
                for destination in resolved:
                    try:
                        with socket.socket(destination.family, socket.SOCK_DGRAM, socket.IPPROTO_UDP) as sock:
                            sock.sendto(message, destination.sockaddr)
                        destinations.append("syslog_udp")
                        break
                    except Exception as exc:
                        udp_error = exc
                if "syslog_udp" not in destinations and udp_error is not None:
                    raise udp_error
            except Exception as exc:
                errors.append(sanitize_siem_error(exc, additional_secrets=(self.api_token,)))
                log_event(
                    logger,
                    logging.WARNING,
                    "siem_syslog_forward_failed",
                    event_id=event_id,
                    error=type(exc).__name__,
                )

        if not destinations:
            runtime_metrics.increment("siem_failed")
            raise RuntimeError(errors[0] if errors else "No SIEM destination configured.")

        runtime_metrics.increment("siem_forwarded")
        return {
            "destinations": destinations,
            "event_id": event_id,
            "delivered_at": _utcnow().isoformat(),
        }

    async def claim_outbox_batch(
        self,
        tenant_id: str,
        *,
        worker_id: str,
        batch_size: int | None = None,
        lease_seconds: int | None = None,
        base_backoff_seconds: float | None = None,
        max_backoff_seconds: float | None = None,
        session_factory=None,
    ) -> list[dict[str, Any]]:
        """
        Recover expired processing leases and claim eligible pending outbox rows.

        ``attempt_count`` tracks failed delivery attempts, including expired
        processing leases. Ordinary first claims do not increment ``attempt_count``.
        """
        validated_tenant = validate_tenant_id(tenant_id)
        limit = int(batch_size or settings.SIEM_BATCH_SIZE)
        lease_ttl = int(lease_seconds or settings.SIEM_LEASE_SECONDS)
        now = _utcnow()
        lease_until = now + timedelta(seconds=lease_ttl)

        async with tenant_session(validated_tenant, session_factory=session_factory) as session:
            # 1. Atomically recover expired processing leases using SKIP LOCKED so
            # concurrent workers cannot double-increment attempt_count.
            expired_stmt = (
                select(SIEMOutbox)
                .where(SIEMOutbox.tenant_id == validated_tenant)
                .where(SIEMOutbox.status == "processing")
                .where(SIEMOutbox.lease_expires_at.isnot(None))
                .where(SIEMOutbox.lease_expires_at <= now)
                .order_by(SIEMOutbox.lease_expires_at.asc(), SIEMOutbox.id.asc())
                .limit(limit)
                .with_for_update(skip_locked=True)
            )
            expired_rows = list((await session.execute(expired_stmt)).scalars().all())
            for row in expired_rows:
                previous_owner = row.lease_owner or "unknown"
                row.attempt_count += 1
                row.lease_owner = None
                row.lease_expires_at = None
                row.last_error = sanitize_siem_error(
                    f"LeaseExpiredError: worker lease expired (previous_owner={previous_owner})"
                )
                meta = dict(row.delivery_metadata or {})
                meta["lease_recoveries"] = int(meta.get("lease_recoveries", 0)) + 1
                meta["last_recovered_at"] = now.isoformat()
                row.delivery_metadata = meta
                row.updated_at = now
                if row.attempt_count >= row.max_attempts:
                    row.status = "dead_letter"
                    log_event(
                        logger,
                        logging.ERROR,
                        "siem_event_dead_lettered",
                        tenant_id=validated_tenant,
                        event_id=row.event_id,
                        attempt_count=row.attempt_count,
                        reason="lease_expired",
                    )
                else:
                    delay = compute_backoff_seconds(
                        row.attempt_count,
                        base_seconds=base_backoff_seconds,
                        max_seconds=max_backoff_seconds,
                    )
                    row.status = "pending"
                    row.next_attempt_at = now + timedelta(seconds=delay)
                    log_event(
                        logger,
                        logging.WARNING,
                        "siem_lease_recovered",
                        tenant_id=validated_tenant,
                        event_id=row.event_id,
                        attempt_count=row.attempt_count,
                        previous_owner=previous_owner,
                    )
            if expired_rows:
                await session.flush()

            # 2. Claim ready pending rows without incrementing attempt_count.
            stmt = (
                select(SIEMOutbox)
                .where(SIEMOutbox.tenant_id == validated_tenant)
                .where(SIEMOutbox.status == "pending")
                .where(SIEMOutbox.next_attempt_at <= now)
                .order_by(SIEMOutbox.created_at.asc(), SIEMOutbox.id.asc())
                .limit(limit)
                .with_for_update(skip_locked=True)
            )
            rows = list((await session.execute(stmt)).scalars().all())
            claimed: list[dict[str, Any]] = []
            for row in rows:
                row.status = "processing"
                row.lease_owner = worker_id
                row.lease_expires_at = lease_until
                row.updated_at = now
                claimed.append(
                    {
                        "id": row.id,
                        "event_id": row.event_id,
                        "tenant_id": row.tenant_id,
                        "application_id": row.application_id,
                        "event_type": row.event_type,
                        "payload": self._open_payload(row.payload, tenant_id=validated_tenant, event_id=row.event_id),
                        "attempt_count": row.attempt_count,
                        "max_attempts": row.max_attempts,
                    }
                )
            return claimed

    async def mark_delivered(
        self,
        tenant_id: str,
        *,
        outbox_id: str,
        worker_id: str,
        delivery_metadata: dict[str, Any],
        session_factory=None,
    ) -> bool:
        """Mark a leased outbox row delivered after downstream acknowledgment."""
        validated_tenant = validate_tenant_id(tenant_id)
        now = _utcnow()
        async with tenant_session(validated_tenant, session_factory=session_factory) as session:
            row = (
                await session.execute(
                    select(SIEMOutbox)
                    .where(SIEMOutbox.tenant_id == validated_tenant)
                    .where(SIEMOutbox.id == outbox_id)
                    .where(SIEMOutbox.status == "processing")
                    .where(SIEMOutbox.lease_owner == worker_id)
                    .with_for_update()
                )
            ).scalar_one_or_none()
            if row is None:
                return False
            row.status = "delivered"
            row.delivered_at = now
            row.lease_owner = None
            row.lease_expires_at = None
            row.last_error = None
            row.delivery_metadata = delivery_metadata
            row.updated_at = now
            return True

    async def mark_failed(
        self,
        tenant_id: str,
        *,
        outbox_id: str,
        worker_id: str,
        error: Exception | str,
        base_backoff_seconds: float | None = None,
        max_backoff_seconds: float | None = None,
        session_factory=None,
    ) -> str | None:
        """Record delivery failure, schedule exponential backoff, or move to dead_letter."""
        validated_tenant = validate_tenant_id(tenant_id)
        now = _utcnow()
        sanitized = sanitize_siem_error(error, additional_secrets=(self.api_token,))
        async with tenant_session(validated_tenant, session_factory=session_factory) as session:
            row = (
                await session.execute(
                    select(SIEMOutbox)
                    .where(SIEMOutbox.tenant_id == validated_tenant)
                    .where(SIEMOutbox.id == outbox_id)
                    .where(SIEMOutbox.status == "processing")
                    .where(SIEMOutbox.lease_owner == worker_id)
                    .with_for_update()
                )
            ).scalar_one_or_none()
            if row is None:
                return None

            row.attempt_count += 1
            row.last_error = sanitized
            row.lease_owner = None
            row.lease_expires_at = None
            row.updated_at = now
            if row.attempt_count >= row.max_attempts:
                row.status = "dead_letter"
                log_event(
                    logger,
                    logging.ERROR,
                    "siem_event_dead_lettered",
                    tenant_id=validated_tenant,
                    event_id=row.event_id,
                    attempt_count=row.attempt_count,
                )
            else:
                delay = compute_backoff_seconds(
                    row.attempt_count,
                    base_seconds=base_backoff_seconds,
                    max_seconds=max_backoff_seconds,
                )
                row.status = "pending"
                row.next_attempt_at = now + timedelta(seconds=delay)
            return row.status

    async def replay_dead_letter_event(
        self,
        db: AsyncSession,
        *,
        tenant_id: str,
        event_id: str,
        actor_id: str,
        reason: str = "",
    ) -> SIEMOutbox | None:
        """Manually requeue a dead-letter SIEM event with audit trail logging."""
        validated_tenant = validate_tenant_id(tenant_id)
        await self._revalidate_replay_policy()
        now = _utcnow()
        row = (
            await db.execute(
                select(SIEMOutbox)
                .where(SIEMOutbox.tenant_id == validated_tenant)
                .where(SIEMOutbox.event_id == event_id)
                .where(SIEMOutbox.status == "dead_letter")
                .with_for_update()
            )
        ).scalar_one_or_none()
        if row is None:
            return None

        try:
            payload = self._open_payload(row.payload, tenant_id=validated_tenant, event_id=row.event_id)
        except ReplayRejectedError:
            raise
        if payload.get("event_id") != row.event_id:
            raise ReplayRejectedError("invalid_replay_payload")
        if payload.get("tenant_id") != validated_tenant:
            raise ReplayRejectedError("replay_tenant_mismatch")
        metadata = dict(row.delivery_metadata or {})
        replay_count = int(metadata.get("replay_count", 0))
        if replay_count >= int(settings.SIEM_MAX_REPLAYS):
            raise ReplayRejectedError("replay_attempt_limit_exceeded")
        await self._ensure_queue_capacity(db, validated_tenant)

        details = {
            "event_id": event_id,
            "previous_attempts": row.attempt_count,
            "reason": reason[:200],
        }

        row.status = "pending"
        row.attempt_count = 0
        row.next_attempt_at = now
        row.lease_owner = None
        row.lease_expires_at = None
        row.last_error = None
        row.updated_at = now
        row.delivery_metadata = {
            **metadata,
            "replay_count": replay_count + 1,
            "replayed_by": actor_id,
            "replayed_at": now.isoformat(),
            "replay_reason": reason[:200],
        }
        await append_tenant_audit_event(
            db,
            tenant_id=validated_tenant,
            event_type="siem_dead_letter_replayed",
            analyst_id=actor_id,
            conversation_id=row.conversation_id,
            details=details,
        )
        return row

    async def process_outbox_cycle(
        self,
        *,
        worker_id: str,
        session_factory=None,
        batch_size: int | None = None,
        lease_seconds: int | None = None,
        base_backoff_seconds: float | None = None,
        max_backoff_seconds: float | None = None,
        deliver_fn: Callable[[str, dict[str, Any]], Awaitable[dict[str, Any]]] | None = None,
    ) -> dict[str, int]:
        """
        Process one outbox polling cycle across all active organizations.

        Claims rows in short transactions, performs network delivery outside any
        database transaction, and updates status in a separate short transaction.
        """
        stats = {"claimed": 0, "delivered": 0, "retried": 0, "dead_lettered": 0}
        active_org_ids = await self._get_active_organization_ids(session_factory=session_factory)
        deliver = deliver_fn or (lambda eid, p: self.deliver_payload(event_id=eid, payload=p))

        for org_id in active_org_ids:
            try:
                batch = await self.claim_outbox_batch(
                    org_id,
                    worker_id=worker_id,
                    batch_size=batch_size,
                    lease_seconds=lease_seconds,
                    base_backoff_seconds=base_backoff_seconds,
                    max_backoff_seconds=max_backoff_seconds,
                    session_factory=session_factory,
                )
            except Exception as exc:
                log_event(
                    logger,
                    logging.ERROR,
                    "siem_outbox_claim_failed",
                    tenant_id=org_id,
                    error=type(exc).__name__,
                )
                continue

            stats["claimed"] += len(batch)
            for item in batch:
                try:
                    if not isinstance(item.get("payload"), dict):
                        raise ValueError("Malformed outbox payload: expected dict.")
                    metadata = await deliver(item["event_id"], item["payload"])
                    await self.mark_delivered(
                        org_id,
                        outbox_id=item["id"],
                        worker_id=worker_id,
                        delivery_metadata=metadata,
                        session_factory=session_factory,
                    )
                    stats["delivered"] += 1
                except Exception as exc:
                    resulting_status = await self.mark_failed(
                        org_id,
                        outbox_id=item["id"],
                        worker_id=worker_id,
                        error=exc,
                        base_backoff_seconds=base_backoff_seconds,
                        max_backoff_seconds=max_backoff_seconds,
                        session_factory=session_factory,
                    )
                    if resulting_status == "dead_letter":
                        stats["dead_lettered"] += 1
                    else:
                        stats["retried"] += 1

        return stats

    async def migrate_legacy_redis_events_to_outbox(
        self,
        *,
        session_factory=None,
    ) -> int:
        """Drain legacy Redis tenant queues into PostgreSQL siem_outbox without losing events."""
        migrated = 0
        active_org_ids = await self._get_active_organization_ids(session_factory=session_factory)
        for org_id in active_org_ids:
            raw = await redis_manager.drain_siem_events(settings.SIEM_BATCH_SIZE, tenant_id=org_id)
            if not raw:
                continue
            async with tenant_session(org_id, session_factory=session_factory) as session:
                for item in raw:
                    if not isinstance(item, dict):
                        continue
                    item_tenant = item.get("tenant_id")
                    if item_tenant not in {None, org_id}:
                        continue
                    event = SIEMEvent(
                        event_type=str(item.get("event_type", "legacy_event")),
                        conversation_id=str(item.get("conversation_id", "")),
                        risk_score=int(item.get("risk_score", 0)),
                        signals=list(item.get("signals") or []),
                        analyst_action=item.get("analyst_action"),
                        severity=str(item.get("severity", "medium")),
                        source=str(item.get("source", "guardaxis-legacy-redis")),
                        tenant_id=org_id,
                        application_id=item.get("application_id"),
                        event_id=str(item.get("event_id") or uuid.uuid4().hex),
                        timestamp=str(item.get("timestamp") or _utcnow().isoformat()),
                        extra=dict(item.get("extra") or {}),
                    )
                    await self.enqueue_outbox_event(session, event)
                    migrated += 1
        return migrated

    async def forward_event(self, event: SIEMEvent) -> None:
        """Legacy direct-forward helper retained for backwards compatibility in tests."""
        if event.tenant_id is not None:
            validate_tenant_id(event.tenant_id)
        payload = event.payload()
        if not self.enabled:
            if settings.is_local_env:
                await redis_manager.enqueue_siem_event(payload, tenant_id=event.tenant_id)
            return

        try:
            await self.deliver_payload(event_id=event.event_id, payload=payload)
        except Exception:
            if settings.is_local_env:
                await redis_manager.enqueue_siem_event(payload, tenant_id=event.tenant_id)

    async def _get_active_organization_ids(self, session_factory=None) -> list[str]:
        """Enumerate active organizations from trusted DB state (organizations is non-RLS)."""
        factory = session_factory or async_session_factory
        async with factory() as session:
            result = await session.execute(
                select(Organization.id)
                .where(Organization.status == "active")
                .order_by(Organization.id.asc())
            )
            return [str(org_id) for org_id in result.scalars().all()]

    async def _is_organization_active(self, tenant_id: str, session_factory=None) -> bool:
        """Verify that ``tenant_id`` corresponds to an active persisted organization."""
        factory = session_factory or async_session_factory
        async with factory() as session:
            row = (
                await session.execute(
                    select(Organization.id)
                    .where(Organization.id == tenant_id)
                    .where(Organization.status == "active")
                    .limit(1)
                )
            ).scalar_one_or_none()
            return row is not None

    async def _drain_tenant_queue(self, tenant_id: str) -> int:
        raw = await redis_manager.drain_siem_events(
            settings.SIEM_BATCH_SIZE,
            tenant_id=tenant_id,
        )
        sent = 0
        for item in raw:
            event = SIEMEvent(**item)
            if event.tenant_id not in {None, tenant_id}:
                continue
            event.tenant_id = tenant_id
            await self.forward_event(event)
            sent += 1
        return sent

    async def batch_forward_events(
        self,
        events: list[SIEMEvent] | None = None,
        *,
        tenant_id: str | None = None,
        session_factory=None,
    ) -> int:
        """Compatibility wrapper; prefer ``process_outbox_cycle`` for durable delivery."""
        if tenant_id is not None:
            validate_tenant_id(tenant_id)

        if events is not None:
            sent = 0
            for event in events:
                if tenant_id is not None and event.tenant_id not in {None, tenant_id}:
                    continue
                await self.forward_event(event)
                sent += 1
            return sent

        if tenant_id is not None:
            if not await self._is_organization_active(tenant_id, session_factory=session_factory):
                return 0
            return await self._drain_tenant_queue(tenant_id)

        sent = 0
        active_org_ids = await self._get_active_organization_ids(session_factory=session_factory)
        for org_id in active_org_ids:
            try:
                sent += await self._drain_tenant_queue(org_id)
            except Exception as exc:
                log_event(
                    logger,
                    logging.ERROR,
                    "siem_tenant_drain_failed",
                    tenant_id=org_id,
                    error=type(exc).__name__,
                )
        return sent


siem_forwarder = SIEMForwarder()
