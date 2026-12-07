"""
Compliance report and evidence export helpers.
"""
from __future__ import annotations

import hashlib
import io
import json
import secrets
import uuid
import zipfile
from datetime import datetime, timezone
from typing import Any, Callable

import httpx
from sqlalchemy import func, select
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.dialects.sqlite import insert as sqlite_insert
from sqlalchemy.ext.asyncio import AsyncSession

from backend.core.security_envelope import (
    DecryptionError,
    KeyMismatchError,
    MalformedEnvelopeError,
    SecurityEnvelope,
)
from backend.services.openbao_binding_resolver import (
    DatabaseTenantBindingResolver,
    SecretFileCredentialProvider,
)
from backend.services.openbao_client import (
    AuthenticatedTenantContext,
    OpenBaoAuthorizationError,
    OpenBaoConfig,
    OpenBaoTransitClient,
    OpenBaoValidationError,
)
from backend.services.tenant_envelope import TenantEnvelopeService, V3_ENVELOPE_VERSION
from backend.db.audit import get_audit_trail
from backend.db.analytics import collect_metrics_payload
from backend.db.database import filter_supported_kwargs, set_tenant_context
from backend.db.history import fetch_conversation_history
from backend.db.models import (
    AnalystAction,
    AnalystUser,
    AuditEvent,
    AuditLog,
    ComplianceExport,
    Conversation,
    HistoricalKeyReference,
    OrganizationMembership,
)
from config.settings import settings


def _escape_pdf_text(value: str) -> str:
    return value.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")


def _build_minimal_pdf(lines: list[str]) -> bytes:
    content_stream = "BT /F1 10 Tf 50 780 Td 12 TL\n"
    for line in lines[:80]:
        content_stream += f"({_escape_pdf_text(line[:110])}) Tj T*\n"
    content_stream += "ET"
    objects = [
        "1 0 obj << /Type /Catalog /Pages 2 0 R >> endobj",
        "2 0 obj << /Type /Pages /Kids [3 0 R] /Count 1 >> endobj",
        "3 0 obj << /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 4 0 R >> >> /Contents 5 0 R >> endobj",
        "4 0 obj << /Type /Font /Subtype /Type1 /BaseFont /Courier >> endobj",
        f"5 0 obj << /Length {len(content_stream.encode('utf-8'))} >> stream\n{content_stream}\nendstream endobj",
    ]
    output = io.StringIO()
    output.write("%PDF-1.4\n")
    offsets = [0]
    for obj in objects:
        offsets.append(output.tell())
        output.write(obj)
        output.write("\n")
    xref_position = output.tell()
    output.write(f"xref\n0 {len(objects) + 1}\n")
    output.write("0000000000 65535 f \n")
    for offset in offsets[1:]:
        output.write(f"{offset:010d} 00000 n \n")
    output.write(
        f"trailer << /Size {len(objects) + 1} /Root 1 0 R >>\nstartxref\n{xref_position}\n%%EOF"
    )
    return output.getvalue().encode("utf-8")


def _reject_json_constant(val: str) -> Any:
    raise MalformedEnvelopeError(f"Unsupported JSON constant in envelope: {val!r}.")


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    obj: dict[str, Any] = {}
    for key, value in pairs:
        if key in obj:
            raise MalformedEnvelopeError(f"Duplicate JSON key in envelope: {key!r}.")
        obj[key] = value
    return obj


def canonical_v3_envelope_bytes(envelope: dict[str, Any]) -> bytes:
    """
    Canonicalize a v3 envelope dictionary to deterministic UTF-8 JSON bytes
    for SHA-256 content_digest calculation and verification.

    Contract:
    - Rejects non-dict inputs and non-finite numbers (NaN/Infinity via allow_nan=False).
    - Preserves all fields and Unicode characters losslessly (ensure_ascii=False).
    - Sorts object keys deterministically with compact separators (',', ':').
    """
    if not isinstance(envelope, dict):
        raise MalformedEnvelopeError("Envelope must be a JSON object.")
    try:
        return json.dumps(
            envelope,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
            allow_nan=False,
        ).encode("utf-8")
    except (TypeError, ValueError) as exc:
        raise MalformedEnvelopeError("Envelope contains unsupported JSON value types.") from exc


class _session_context:
    """Tiny context manager adapter for reusing an existing session."""

    def __init__(self, session: AsyncSession) -> None:
        self.session = session

    async def __aenter__(self) -> AsyncSession:
        return self.session

    async def __aexit__(self, exc_type, exc, tb) -> bool:
        return False


class ComplianceExporter:
    """Generate audit-friendly exports for pilot deployments."""

    def __init__(
        self,
        *,
        openbao_config: OpenBaoConfig | None = None,
        binding_resolver: DatabaseTenantBindingResolver | None = None,
        openbao_transport: httpx.BaseTransport | None = None,
        tenant_envelope_service: TenantEnvelopeService | None = None,
        client_factory: Callable[..., OpenBaoTransitClient] | None = None,
    ) -> None:
        self._openbao_config = openbao_config
        self._binding_resolver = binding_resolver
        self._openbao_transport = openbao_transport
        self._tenant_envelope_service = tenant_envelope_service or TenantEnvelopeService()
        self._client_factory = client_factory or OpenBaoTransitClient

    @property
    def envelope(self) -> SecurityEnvelope:
        secret = settings.EXPORT_ENCRYPTION_SECRET
        if not settings.is_local_env and not secret.strip():
            raise ValueError("EXPORT_ENCRYPTION_SECRET must be configured in non-local environments.")
        return SecurityEnvelope(secret, purpose="compliance-export")

    def _use_openbao_v3(self) -> bool:
        return bool(
            settings.OPENBAO_ENABLED
            or self._openbao_config is not None
            or self._binding_resolver is not None
        )

    def _resolve_openbao_config(self) -> OpenBaoConfig:
        if self._openbao_config is not None:
            return self._openbao_config
        return OpenBaoConfig(
            base_url=settings.OPENBAO_BASE_URL,
            environment=settings.OPENBAO_ENVIRONMENT,
            ca_cert_path=settings.OPENBAO_CA_CERT_PATH,
        )

    def _resolve_binding_resolver(self) -> DatabaseTenantBindingResolver:
        if self._binding_resolver is not None:
            return self._binding_resolver
        secret_file = settings.OPENBAO_APPROLE_SECRET_FILE or ""
        return DatabaseTenantBindingResolver(SecretFileCredentialProvider(secret_file))

    async def generate_audit_report(
        self,
        session: AsyncSession,
        *,
        start_date: datetime,
        end_date: datetime,
        analyst_id: str | None = None,
        tenant_id: str | None = None,
    ) -> io.BytesIO:
        metrics = await collect_metrics_payload(
            lambda: _session_context(session),
            **filter_supported_kwargs(collect_metrics_payload, tenant_id=tenant_id),
        )
        stmt = (
            select(AuditLog)
            .where(AuditLog.created_at >= start_date)
            .where(AuditLog.created_at <= end_date)
            .order_by(AuditLog.created_at.desc())
        )
        if tenant_id is not None:
            stmt = stmt.where(AuditLog.tenant_id == tenant_id)
        if analyst_id:
            stmt = stmt.where(AuditLog.analyst_id == analyst_id)

        result = await session.execute(stmt)
        incidents = list(result.scalars().all())
        if tenant_id is not None:
            historical_actor_subq = (
                select(AuditLog.analyst_id)
                .where(AuditLog.tenant_id == tenant_id)
                .where(AuditLog.analyst_id.isnot(None))
            )
            analyst_stmt = (
                select(AnalystUser)
                .join(OrganizationMembership, OrganizationMembership.analyst_id == AnalystUser.id)
                .where(OrganizationMembership.tenant_id == tenant_id)
                .where(
                    (
                        OrganizationMembership.is_active.is_(True)
                        & (OrganizationMembership.status == "active")
                    )
                    | AnalystUser.id.in_(historical_actor_subq)
                )
                .order_by(AnalystUser.email.asc())
            )
        else:
            analyst_stmt = select(AnalystUser).order_by(AnalystUser.email.asc())
        analyst_result = await session.execute(analyst_stmt)
        analysts = list(analyst_result.scalars().all())

        lines = [
            "GuardAxis RBI Audit Report",
            f"Generated: {datetime.now(timezone.utc).isoformat()}",
            f"Window: {start_date.isoformat()} to {end_date.isoformat()}",
            "",
            f"Total decisions: {metrics.get('total', 0)}",
            f"PASS: {metrics.get('pass_count', 0)}",
            f"ESCALATE: {metrics.get('escalate_count', 0)}",
            f"BLOCK: {metrics.get('block_count', 0)}",
            f"Average latency: {metrics.get('avg_latency_ms', 0)} ms",
            "",
            "Incidents:",
        ]
        for incident in incidents[:25]:
            preview = (incident.rationale or "")[:80]
            lines.append(
                f"{incident.created_at.isoformat() if incident.created_at else 'n/a'} | {incident.conv_id} | {incident.verdict} | {preview}"
            )
        lines.extend(["", "Analyst Roster:"])
        for analyst in analysts:
            lines.append(f"{analyst.email} | {analyst.status} | active={analyst.is_active}")
        lines.extend(
            [
                "",
                "Compliance Checklist:",
                "RBI CSF 2023 - audit logging, analyst review, operator accountability",
                "PCI DSS - privileged access control, monitoring, retention",
                "ISO 27001 - event logging, incident handling, least privilege",
            ]
        )
        return io.BytesIO(_build_minimal_pdf(lines))

    async def export_conversation_evidence(
        self,
        session: AsyncSession,
        *,
        conversation_id: str,
        tenant_id: str | None = None,
        created_by_analyst_id: str | None = None,
        retention_until: datetime | None = None,
        retention_state: str = "active",
    ) -> io.BytesIO:
        if self._use_openbao_v3():
            if not tenant_id:
                raise OpenBaoValidationError("Authenticated tenant_id is required for v3 OpenBao export.")
            if not isinstance(created_by_analyst_id, str) or not created_by_analyst_id.strip():
                raise OpenBaoValidationError("created_by_analyst_id is required for v3 compliance export manifest.")
            if not isinstance(retention_until, datetime) or retention_until.tzinfo is None:
                raise OpenBaoValidationError("Timezone-aware retention_until is required for v3 compliance export manifest.")
            if retention_state not in ("active", "retention_hold"):
                raise OpenBaoValidationError("Invalid retention_state for new compliance export.")
            await set_tenant_context(session, tenant_id)
        if tenant_id is not None:
            conv_exists = (
                await session.execute(
                    select(Conversation.id)
                    .where(Conversation.conv_id == conversation_id)
                    .where(Conversation.tenant_id == tenant_id)
                    .limit(1)
                )
            ).scalar_one_or_none()
            audit_exists = (
                await session.execute(
                    select(AuditLog.id)
                    .where(AuditLog.conv_id == conversation_id)
                    .where(AuditLog.tenant_id == tenant_id)
                    .limit(1)
                )
            ).scalar_one_or_none()
            if conv_exists is None and audit_exists is None:
                raise LookupError(f"Conversation '{conversation_id}' not found in tenant.")

        transcript = await fetch_conversation_history(
            session,
            conversation_id,
            **filter_supported_kwargs(fetch_conversation_history, tenant_id=tenant_id),
        )
        audit_trail = await get_audit_trail(
            session,
            conversation_id,
            **filter_supported_kwargs(get_audit_trail, tenant_id=tenant_id),
        )
        action_stmt = (
            select(AnalystAction)
            .join(AuditLog, AuditLog.audit_id == AnalystAction.audit_id)
            .where(AuditLog.conv_id == conversation_id)
            .order_by(AnalystAction.created_at.asc())
        )
        if tenant_id is not None:
            action_stmt = action_stmt.where(
                AnalystAction.tenant_id == tenant_id,
                AuditLog.tenant_id == tenant_id,
            )
        action_result = await session.execute(action_stmt)
        actions = list(action_result.scalars().all())
        event_stmt = (
            select(AuditEvent)
            .where(AuditEvent.conversation_id == conversation_id)
            .order_by(AuditEvent.created_at.asc())
        )
        if tenant_id is not None:
            event_stmt = event_stmt.where(AuditEvent.tenant_id == tenant_id)
        event_result = await session.execute(event_stmt)
        events = list(event_result.scalars().all())

        raw_zip = io.BytesIO()
        with zipfile.ZipFile(raw_zip, "w", compression=zipfile.ZIP_DEFLATED) as handle:
            handle.writestr("transcript.json", json.dumps(transcript, indent=2))
            handle.writestr("audit_trail.json", json.dumps(audit_trail, indent=2))
            handle.writestr(
                "analyst_actions.json",
                json.dumps(
                    [
                        {
                            "analyst_id": action.analyst_id,
                            "action": action.action,
                            "comment": action.comment,
                            "is_false_positive": action.is_false_positive,
                            "created_at": action.created_at.isoformat() if action.created_at else None,
                        }
                        for action in actions
                    ],
                    indent=2,
                ),
            )
            handle.writestr(
                "audit_events.json",
                json.dumps(
                    [
                        {
                            "event_type": event.event_type,
                            "analyst_id": event.analyst_id,
                            "conversation_id": event.conversation_id,
                            "details": event.details,
                            "content_hash": event.content_hash,
                            "created_at": event.created_at.isoformat() if event.created_at else None,
                        }
                        for event in events
                    ],
                    indent=2,
                ),
            )
        raw_bytes = raw_zip.getvalue()
        if self._use_openbao_v3():
            if not tenant_id:
                raise OpenBaoValidationError("Authenticated tenant_id is required for v3 OpenBao export.")
            cfg = self._resolve_openbao_config()
            resolver = self._resolve_binding_resolver()
            context = AuthenticatedTenantContext(tenant_id=tenant_id, environment=cfg.environment)
            export_id = uuid.uuid4().hex
            try:
                binding = await resolver.resolve_active_binding(
                    session,
                    context,
                    **filter_supported_kwargs(resolver.resolve_active_binding, lock_for_share=True),
                )
                cred_provider = resolver.build_credential_provider(binding)
                with self._client_factory(cfg, cred_provider, transport=self._openbao_transport) as client:
                    sealed = self._tenant_envelope_service.seal_bytes(
                        raw_bytes,
                        context=context,
                        binding=binding,
                        transit_client=client,
                        export_id=export_id,
                        purpose="compliance-export",
                        aad={"conversation_id": conversation_id},
                    )
                serialized_bytes = json.dumps(sealed, indent=2, ensure_ascii=False).encode("utf-8")
                content_digest = hashlib.sha256(canonical_v3_envelope_bytes(sealed)).hexdigest()
                now = datetime.now(timezone.utc)
                key_version = int(sealed["transit_key_version"])

                session.add(
                    ComplianceExport(
                        id=export_id,
                        tenant_id=context.tenant_id,
                        conversation_id=conversation_id,
                        envelope_version=V3_ENVELOPE_VERSION,
                        binding_id=binding.binding_id,
                        cluster_id=binding.cluster_id,
                        transit_key_name=binding.transit_key_name,
                        transit_key_version=key_version,
                        purpose="compliance-export",
                        content_digest=content_digest,
                        delivery_mode="streamed",
                        artifact_storage_reference=None,
                        retention_state=retention_state,
                        retention_until=retention_until,
                        rewrap_state="none",
                        rewrapped_at=None,
                        supersedes_export_id=None,
                        created_by_analyst_id=created_by_analyst_id.strip(),
                        created_at=now,
                    )
                )
                # Flush manifest first so duplicate export_id fails before touching HistoricalKeyReference
                await session.flush()

                custody_state = "active_custody" if retention_state == "active" else "retention_hold"
                ref_values = {
                    "id": uuid.uuid4().hex,
                    "tenant_id": context.tenant_id,
                    "binding_id": binding.binding_id,
                    "cluster_id": binding.cluster_id,
                    "transit_key_name": binding.transit_key_name,
                    "transit_key_version": key_version,
                    "active_export_count": 1,
                    "max_retention_until": retention_until,
                    "custody_state": custody_state,
                    "legacy_untracked_hold": False,
                    "last_reconciled_at": now,
                    "created_at": now,
                    "updated_at": now,
                }
                bind = session.get_bind() if hasattr(session, "get_bind") else None
                dialect_name = bind.dialect.name if bind is not None else ""
                if dialect_name == "postgresql":
                    upsert_stmt = (
                        pg_insert(HistoricalKeyReference)
                        .values(**ref_values)
                        .on_conflict_do_update(
                            constraint="uq_hist_key_refs_tenant_binding_ver",
                            set_={
                                "active_export_count": HistoricalKeyReference.active_export_count + 1,
                                "max_retention_until": func.greatest(
                                    func.coalesce(HistoricalKeyReference.max_retention_until, retention_until),
                                    retention_until,
                                ),
                                "updated_at": now,
                            },
                        )
                    )
                    await session.execute(upsert_stmt)
                else:
                    upsert_stmt = (
                        sqlite_insert(HistoricalKeyReference)
                        .values(**ref_values)
                        .on_conflict_do_update(
                            index_elements=["tenant_id", "binding_id", "transit_key_version"],
                            set_={
                                "active_export_count": HistoricalKeyReference.active_export_count + 1,
                                "max_retention_until": func.max(
                                    func.coalesce(HistoricalKeyReference.max_retention_until, retention_until),
                                    retention_until,
                                ),
                                "updated_at": now,
                            },
                        )
                    )
                    await session.execute(upsert_stmt)

                await session.flush()
                await session.commit()
            except Exception:
                await session.rollback()
                raise
            return io.BytesIO(serialized_bytes)

        sealed = self.envelope.seal_bytes(raw_bytes, aad={"conversation_id": conversation_id})
        return io.BytesIO(json.dumps(sealed, indent=2).encode("utf-8"))

    async def open_evidence_envelope(
        self,
        session: AsyncSession,
        envelope: dict[str, Any] | bytes | str,
        *,
        tenant_id: str | None = None,
    ) -> bytes:
        """Decrypt an evidence envelope using explicit version routing (v1/v2 legacy vs v3 OpenBao)."""
        parsed: Any = envelope
        if isinstance(envelope, (bytes, bytearray)):
            try:
                parsed = json.loads(
                    bytes(envelope).decode("utf-8"),
                    parse_constant=_reject_json_constant,
                    object_pairs_hook=_reject_duplicate_keys,
                )
            except MalformedEnvelopeError:
                raise
            except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                raise MalformedEnvelopeError("Envelope bytes do not contain valid UTF-8 JSON.") from exc
        elif isinstance(envelope, str):
            try:
                parsed = json.loads(
                    envelope,
                    parse_constant=_reject_json_constant,
                    object_pairs_hook=_reject_duplicate_keys,
                )
            except MalformedEnvelopeError:
                raise
            except json.JSONDecodeError as exc:
                raise MalformedEnvelopeError("Envelope string does not contain valid JSON.") from exc

        if isinstance(parsed, dict) and parsed.get("version") == V3_ENVELOPE_VERSION:
            if not tenant_id:
                raise OpenBaoValidationError("Authenticated tenant_id is required to decrypt v3 export.")
            await set_tenant_context(session, tenant_id)
            cfg = self._resolve_openbao_config()
            resolver = self._resolve_binding_resolver()
            context = AuthenticatedTenantContext(tenant_id=tenant_id, environment=cfg.environment)
            export_id = parsed.get("export_id")
            env_tenant = parsed.get("tenant_id")
            binding_id = parsed.get("binding_id")
            cluster_id = parsed.get("cluster_id")
            transit_key_name = parsed.get("transit_key_name")
            transit_key_version = parsed.get("transit_key_version")
            purpose = parsed.get("purpose")
            if (
                not isinstance(export_id, str)
                or not export_id.strip()
                or not isinstance(env_tenant, str)
                or not env_tenant.strip()
                or not isinstance(binding_id, str)
                or not binding_id.strip()
                or not isinstance(cluster_id, str)
                or not cluster_id.strip()
                or not isinstance(transit_key_name, str)
                or not transit_key_name.strip()
                or isinstance(transit_key_version, bool)
                or not isinstance(transit_key_version, int)
                or not isinstance(purpose, str)
                or not purpose.strip()
            ):
                raise MalformedEnvelopeError("v3 envelope missing required binding or export metadata.")
            if env_tenant != context.tenant_id:
                raise KeyMismatchError("Envelope tenant_id does not match authenticated tenant.")

            manifest = (
                await session.execute(
                    select(ComplianceExport)
                    .where(ComplianceExport.id == export_id.strip())
                    .where(ComplianceExport.tenant_id == context.tenant_id)
                )
            ).scalar_one_or_none()
            if manifest is None:
                raise KeyMismatchError("Compliance export manifest not found for authenticated tenant.")
            if manifest.retention_state == "revoked":
                raise OpenBaoAuthorizationError("Compliance export has been revoked.")
            if (
                manifest.tenant_id != context.tenant_id
                or manifest.envelope_version != V3_ENVELOPE_VERSION
                or manifest.binding_id != binding_id.strip()
                or manifest.cluster_id != cluster_id.strip()
                or manifest.transit_key_name != transit_key_name.strip()
                or manifest.transit_key_version != transit_key_version
                or manifest.purpose != purpose.strip()
            ):
                raise KeyMismatchError("Envelope provenance does not match registered manifest.")

            actual_digest = hashlib.sha256(canonical_v3_envelope_bytes(parsed)).hexdigest()
            if not secrets.compare_digest(actual_digest, manifest.content_digest):
                raise DecryptionError("Compliance export content_digest mismatch.")

            binding = await resolver.resolve_binding_for_decrypt(
                session,
                context,
                binding_id=manifest.binding_id,
                cluster_id=manifest.cluster_id,
                transit_key_name=manifest.transit_key_name,
            )
            cred_provider = resolver.build_credential_provider(binding)
            with self._client_factory(cfg, cred_provider, transport=self._openbao_transport) as client:
                return self._tenant_envelope_service.open_any_version(
                    parsed,
                    legacy_envelope=self.envelope,
                    context=context,
                    binding=binding,
                    transit_client=client,
                    expected_export_id=manifest.id,
                    expected_purpose=manifest.purpose,
                )
        return self._tenant_envelope_service.open_any_version(
            parsed,
            legacy_envelope=self.envelope,
            expected_purpose="compliance-export",
        )


compliance_exporter = ComplianceExporter()
