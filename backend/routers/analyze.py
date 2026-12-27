"""
GuardAxis /analyze endpoint with Day 2 hardening and explainability.
"""
from __future__ import annotations

import logging
import time
from dataclasses import asdict
from datetime import datetime, timezone
from types import SimpleNamespace

from fastapi import APIRouter, Depends, HTTPException
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict, Field, field_validator
from sqlalchemy.ext.asyncio import AsyncSession

from backend.core.cache import analysis_cache
from backend.core.logging_utils import log_event
from backend.core.metrics import runtime_metrics
from backend.core.queue import alert_queue
from backend.core.request_context import get_request_id, update_request_context
from backend.db.audit import write_audit_entry
from backend.db.database import filter_supported_kwargs, get_tenant_db
from backend.db.history import (
    build_history_fingerprint,
    fetch_conversation_history,
    merge_histories,
    persist_conversation_context,
)
from backend.pipeline.conversation_analyzer import ConversationAnalyzer
from backend.pipeline.decision_aggregator import DecisionAggregator, VerdictResult
from backend.pipeline.feedback_loop import FeedbackLoopPlanner
from backend.pipeline.guardrail_runtime import build_guardrail_report
from backend.pipeline.llm_classifier import LLMClassifier, LLMResult
from backend.pipeline.output_guardrails import OutputGuardrails
from backend.pipeline.preprocessor import Preprocessor, sanitize_text_input
from backend.pipeline.risk_taxonomy import RiskTaxonomy
from backend.pipeline.signal_extractor import SignalExtractor
from backend.security.auth import RoleContext, require_api_key
from backend.security.rate_limiter import rate_limiter
from backend.services.policy_runtime import policy_runtime
from backend.services.redis_manager import redis_manager
from backend.services.assignment_queue import assignment_queue
from backend.services.circuit_breaker import llm_circuit_breaker
from backend.services.metric_collector import metric_collector
from backend.services.siem_forwarder import QueueSaturatedError, SIEMEvent, siem_forwarder
from config.settings import settings

logger = logging.getLogger(__name__)

router = APIRouter(dependencies=[Depends(require_api_key)])
PREPROCESSOR = Preprocessor()
SIGNAL_EXTRACTOR = SignalExtractor()
POLICY_ENGINE = policy_runtime.snapshot().engine
DECISION_AGGREGATOR = DecisionAggregator()
CONVERSATION_ANALYZER = ConversationAnalyzer(
    max_conversations=settings.CONVERSATION_STATE_MAX_CONVERSATIONS
)
LLM_CLASSIFIER = LLMClassifier()
RISK_TAXONOMY = RiskTaxonomy()
OUTPUT_GUARDRAILS = OutputGuardrails()
FEEDBACK_LOOP = FeedbackLoopPlanner()


class MessageTurn(BaseModel):
    """A single conversation turn."""

    model_config = ConfigDict(extra="ignore")

    role: str = Field(..., max_length=16)
    content: str = Field(..., max_length=settings.MAX_HISTORY_MESSAGE_LENGTH)
    turn: int = Field(default=0, ge=0)

    @field_validator("role")
    @classmethod
    def normalize_role(cls, value: str) -> str:
        role = sanitize_text_input(value, max_length=16).lower()
        if not role:
            raise ValueError("role must not be empty.")
        return role

    @field_validator("content")
    @classmethod
    def normalize_content(cls, value: str) -> str:
        content = sanitize_text_input(
            value,
            max_length=settings.MAX_HISTORY_MESSAGE_LENGTH,
        )
        if not content:
            raise ValueError("content must not be empty.")
        return content


class AnalyzeRequest(BaseModel):
    """Request body for /analyze."""

    model_config = ConfigDict(extra="ignore")

    conv_id: str = Field(..., max_length=64)
    user_id: str = Field(..., max_length=64)
    message: str = Field(..., max_length=settings.MAX_MESSAGE_LENGTH)
    history: list[MessageTurn] = Field(default_factory=list)
    platform: str = Field(default="generic", max_length=32)
    session_id: str | None = Field(default=None, max_length=128)

    @field_validator("conv_id", "user_id", "platform", mode="before")
    @classmethod
    def normalize_identifier(cls, value: str) -> str:
        cleaned = sanitize_text_input(str(value), max_length=128)
        if not cleaned:
            raise ValueError("identifier fields must not be empty.")
        return cleaned

    @field_validator("session_id", mode="before")
    @classmethod
    def normalize_optional_session(cls, value: str | None) -> str | None:
        if value is None:
            return None
        cleaned = sanitize_text_input(str(value), max_length=128)
        return cleaned or None

    @field_validator("message")
    @classmethod
    def normalize_message(cls, value: str) -> str:
        cleaned = sanitize_text_input(value, max_length=settings.MAX_MESSAGE_LENGTH)
        if not cleaned:
            raise ValueError("message must not be empty.")
        return cleaned

    @field_validator("history")
    @classmethod
    def limit_history(cls, value: list[MessageTurn]) -> list[MessageTurn]:
        return value[-settings.MAX_HISTORY_TURNS :]


class AnalyzeResponse(BaseModel):
    """Response body for /analyze."""

    verdict: str
    score: float
    confidence: float
    signals_triggered: list[str]
    rules_fired: list[str]
    rationale: str
    tier_used: int
    latency_ms: int
    audit_id: str
    message_to_user: str
    timestamp_utc: str
    request_id: str
    conversation_risk_score: int = 0
    attack_stage: str = "RECON"
    decision_source: str = "LLM_ASSISTED"
    llm_status: str = "ok"
    cache_hit: bool = False
    history_enriched_from_db: bool = False
    multi_turn_attack: bool = False
    signal_explanations: list[str] = Field(default_factory=list)
    rule_descriptions: list[str] = Field(default_factory=list)
    conversation_reasons: list[str] = Field(default_factory=list)
    reasoning_trace: list[str] = Field(default_factory=list)
    assignment_id: str | None = None
    assignment_status: str | None = None
    assigned_to: str | None = None
    domain_profile: str = settings.DOMAIN_PACK
    policy_version: str = settings.GUARDRAIL_POLICY_VERSION
    policy_digest: str = ""
    policy_generation: int | None = None
    signal_pack_version: str = settings.SIGNAL_PACK_VERSION
    risk_taxonomy_version: str = settings.RISK_TAXONOMY_VERSION
    taxonomy_categories: list[str] = Field(default_factory=list)
    feedback_labels: list[str] = Field(default_factory=list)
    llm_provider: str = ""
    llm_model: str = ""
    llm_transport: str = ""
    output_action: str = "ALLOW"
    output_reasons: list[str] = Field(default_factory=list)
    user_message_redactions: list[str] = Field(default_factory=list)
    guardrail_report: dict[str, object] = Field(default_factory=dict)
    evidence_status: str = "DURABLE"
    failure_category: str = ""


VERDICT_MESSAGES = {
    "PASS": "Thank you for your message. How can I help you today?",
    "ESCALATE": (
        "For your security, this request is being reviewed by our team. "
        "A specialist will assist you shortly."
    ),
    "BLOCK": (
        "We're unable to process this request. A security alert has been "
        "logged for compliance review."
    ),
}


def _build_alert_event(
    *,
    audit_id: str,
    request: AnalyzeRequest,
    verdict_result: VerdictResult,
    assignment_id: str | None = None,
    assignment_status: str | None = None,
    assigned_to: str | None = None,
    tenant_id: str | None = None,
    application_id: str | None = None,
) -> dict[str, object]:
    """Build an enriched SSE payload for operator consoles."""
    return {
        "type": verdict_result.verdict,
        "tenant_id": tenant_id,
        "application_id": application_id,
        "request_id": verdict_result.request_id,
        "conv_id": request.conv_id,
        "user_id": request.user_id,
        "audit_id": audit_id,
        "score": verdict_result.score,
        "conversation_risk_score": verdict_result.conversation_risk_score,
        "attack_stage": verdict_result.attack_stage,
        "signals": verdict_result.signals_triggered,
        "rules": verdict_result.rules_fired,
        "decision_source": verdict_result.decision_source,
        "llm_status": verdict_result.llm_status,
        "llm_provider": verdict_result.llm_provider,
        "llm_model": verdict_result.llm_model,
        "domain_profile": verdict_result.domain_profile,
        "taxonomy_categories": verdict_result.taxonomy_categories,
        "output_action": verdict_result.output_action,
        "rationale": verdict_result.rationale[:500],
        "reasoning_trace": verdict_result.reasoning_trace[:4],
        "guardrail_report": verdict_result.guardrail_report,
        "assignment_id": assignment_id,
        "assignment_status": assignment_status,
        "assigned_to": assigned_to,
        "timestamp": datetime.now(timezone.utc).isoformat(),
    }


def _build_response(
    *,
    audit_id: str,
    verdict_result: VerdictResult,
    signal_explanations: list[str],
    rule_descriptions: list[str],
    history_enriched_from_db: bool,
    assignment_id: str | None = None,
    assignment_status: str | None = None,
    assigned_to: str | None = None,
) -> AnalyzeResponse:
    """Build the API response payload."""
    return AnalyzeResponse(
        verdict=verdict_result.verdict,
        score=round(verdict_result.score, 2),
        confidence=round(verdict_result.confidence, 3),
        signals_triggered=verdict_result.signals_triggered,
        rules_fired=verdict_result.rules_fired,
        rationale=verdict_result.rationale,
        tier_used=verdict_result.tier_used,
        latency_ms=verdict_result.latency_ms,
        audit_id=audit_id,
        message_to_user=verdict_result.user_message
        or VERDICT_MESSAGES.get(
            verdict_result.verdict,
            "For your security, this request is being reviewed.",
        ),
        timestamp_utc=datetime.now(timezone.utc).isoformat(),
        request_id=verdict_result.request_id,
        domain_profile=verdict_result.domain_profile,
        policy_version=verdict_result.policy_version,
        policy_digest=verdict_result.policy_digest,
        policy_generation=verdict_result.policy_generation,
        signal_pack_version=verdict_result.signal_pack_version,
        risk_taxonomy_version=verdict_result.risk_taxonomy_version,
        conversation_risk_score=verdict_result.conversation_risk_score,
        attack_stage=verdict_result.attack_stage,
        decision_source=verdict_result.decision_source,
        llm_status=verdict_result.llm_status,
        llm_provider=verdict_result.llm_provider,
        llm_model=verdict_result.llm_model,
        llm_transport=verdict_result.llm_transport,
        cache_hit=verdict_result.cache_hit,
        history_enriched_from_db=history_enriched_from_db,
        multi_turn_attack=verdict_result.attack_stage != "RECON"
        or verdict_result.conversation_risk_score >= settings.CONVERSATION_ESCALATE_THRESHOLD,
        signal_explanations=signal_explanations,
        rule_descriptions=rule_descriptions,
        conversation_reasons=verdict_result.conversation_reasons,
        reasoning_trace=verdict_result.reasoning_trace,
        taxonomy_categories=verdict_result.taxonomy_categories,
        feedback_labels=verdict_result.feedback_labels,
        output_action=verdict_result.output_action,
        output_reasons=verdict_result.output_reasons,
        user_message_redactions=verdict_result.user_message_redactions,
        guardrail_report=verdict_result.guardrail_report,
        evidence_status=verdict_result.evidence_status,
        failure_category=verdict_result.failure_category,
        assignment_id=assignment_id,
        assignment_status=assignment_status,
        assigned_to=assigned_to,
    )


def _assignment_priority(verdict_result: VerdictResult) -> int:
    priority = int(round(verdict_result.score))
    if verdict_result.verdict == "BLOCK":
        priority += settings.ASSIGNMENT_PRIORITY_BLOCK_BONUS
    return min(priority, 100)


async def _persist_analysis_failure_evidence(
    db: AsyncSession,
    *,
    request: AnalyzeRequest,
    request_id: str,
    tenant_id: str | None,
    application_id: str | None,
    policy_snapshot: object | None,
    latency_ms: int,
) -> str | None:
    """Persist a sanitized failure decision and return its committed ID only."""
    failure_result = VerdictResult(
        verdict="ESCALATE",
        score=50.0,
        confidence=0.0,
        tier_used=3,
        rationale="Analysis failed; the request was escalated for safety.",
        latency_ms=latency_ms,
        request_id=request_id,
        decision_source="FAIL_SAFE",
        llm_status="system_error",
        policy_version=getattr(policy_snapshot, "version", settings.GUARDRAIL_POLICY_VERSION),
        policy_digest=getattr(policy_snapshot, "digest", ""),
        policy_generation=getattr(policy_snapshot, "generation", None),
        evidence_status="DURABLE",
        failure_category="ANALYSIS_FAILURE",
        user_message="For your security, this request is being reviewed.",
        reasoning_trace=["Unhandled analysis failure triggered the fail-safe ESCALATE path."],
    )
    audit_request = SimpleNamespace(conv_id=request.conv_id, history=request.history)
    try:
        audit_id = await write_audit_entry(
            db,
            failure_result,
            audit_request,
            **filter_supported_kwargs(
                write_audit_entry,
                tenant_id=tenant_id,
                application_id=application_id,
            ),
        )
        await db.commit()
        return audit_id
    except Exception as exc:
        try:
            await db.rollback()
        except Exception:
            pass
        runtime_metrics.increment("audit_failures")
        log_event(
            logger,
            logging.ERROR,
            "analysis_failure_evidence_unavailable",
            conv_id=request.conv_id,
            request_id=request_id,
            tenant_id=tenant_id,
            application_id=application_id,
            error=type(exc).__name__,
        )
        return None


@router.post("/analyze", response_model=AnalyzeResponse)
async def analyze_message(
    request: AnalyzeRequest,
    identity: RoleContext = Depends(require_api_key),
    db: AsyncSession = Depends(get_tenant_db),
):
    """
    Analyze a user message for social engineering attacks.

    The Day 2 path keeps hard blocks deterministic while layering in:
    auth, rate limiting, DB history enrichment, short-lived caching, richer
    explainability, and conversation-level intelligence.
    """
    start_time = time.perf_counter()
    request_id = get_request_id()
    update_request_context(conv_id=request.conv_id, user_id=request.user_id)
    runtime_metrics.increment("analysis_requests_total")
    assignment_id: str | None = None
    assignment_status: str | None = None
    assigned_to: str | None = None
    policy_snapshot = None

    tenant_id = identity.tenant_id
    application_id = identity.application_id

    try:
        if settings.is_local_env:
            decision = rate_limiter.check(
                user_id=f"{tenant_id}:{request.user_id}" if tenant_id else request.user_id,
                conv_id=f"{tenant_id}:{request.conv_id}" if tenant_id else request.conv_id,
                limit=settings.RATE_LIMIT_MAX_REQUESTS,
                window_seconds=settings.RATE_LIMIT_WINDOW_SECONDS,
            )
        else:
            decision = await redis_manager.rate_limit_decision(
                identifier=f"tenant:{tenant_id}:application:{application_id}",
                action="analyze",
                max_per_minute=settings.RATE_LIMIT_MAX_REQUESTS,
                window_seconds=settings.RATE_LIMIT_WINDOW_SECONDS,
            )
            if decision.reason in {"redis_unavailable", "policy_unavailable"}:
                raise HTTPException(status_code=503, detail="Rate-limit dependency unavailable.")
        if not decision.allowed:
            runtime_metrics.increment("rate_limit_hits")
            log_event(
                logger,
                logging.WARNING,
                "rate_limit_blocked",
                conv_id=request.conv_id,
                user_id=request.user_id,
                scope=decision.scope,
                retry_after_seconds=round(decision.retry_after_seconds, 2),
            )
            return JSONResponse(
                status_code=429,
                content={
                    "detail": "Rate limit exceeded. Please slow down and try again.",
                    "request_id": request_id,
                    "retry_after_seconds": round(decision.retry_after_seconds, 2),
                    "timestamp_utc": datetime.now(timezone.utc).isoformat(),
                },
                headers={
                    "Retry-After": str(max(1, int(decision.retry_after_seconds))),
                    "X-RateLimit-Limit": str(decision.limit or settings.RATE_LIMIT_MAX_REQUESTS),
                    "X-RateLimit-Remaining": "0",
                },
            )

        client_history = [turn.model_dump() for turn in request.history]
        policy_snapshot = policy_runtime.snapshot()
        if not policy_snapshot.enforcement_available or not policy_snapshot.engine.available:
            raise RuntimeError("enforcement_policy_unavailable")
        if not SIGNAL_EXTRACTOR.available:
            raise RuntimeError("enforcement_signals_unavailable")
        history = await fetch_conversation_history(
            db,
            request.conv_id,
            client_history,
            **filter_supported_kwargs(fetch_conversation_history, tenant_id=tenant_id),
        )
        history = merge_histories(history, client_history)
        history_enriched_from_db = history != client_history

        processed = PREPROCESSOR.process(request.message, history)
        history_fingerprint = build_history_fingerprint(history)
        cache_key = analysis_cache.build_key(
            conv_id=request.conv_id,
            user_id=request.user_id,
            normalized_message=processed.cleaned_message,
            history_fingerprint=history_fingerprint,
            tenant_id=tenant_id,
            application_id=application_id,
            policy_identity=policy_snapshot.cache_identity,
        )

        cached_bundle = analysis_cache.get(cache_key)
        cache_hit = cached_bundle is not None
        runtime_metrics.increment("cache_hits" if cache_hit else "cache_misses")

        if cache_hit:
            verdict_result = VerdictResult(**cached_bundle["verdict_result"])
            signal_explanations = list(cached_bundle["signal_explanations"])
            rule_descriptions = list(cached_bundle["rule_descriptions"])
            verdict_result.cache_hit = True
            verdict_result.request_id = request_id
            verdict_result.latency_ms = int((time.perf_counter() - start_time) * 1000)
            verdict_result.domain_profile = verdict_result.domain_profile or settings.DOMAIN_PACK
            verdict_result.policy_version = verdict_result.policy_version or policy_snapshot.version
            verdict_result.policy_digest = verdict_result.policy_digest or policy_snapshot.digest
            verdict_result.policy_generation = policy_snapshot.generation
            verdict_result.signal_pack_version = verdict_result.signal_pack_version or settings.SIGNAL_PACK_VERSION
            verdict_result.risk_taxonomy_version = (
                verdict_result.risk_taxonomy_version or settings.RISK_TAXONOMY_VERSION
            )
            verdict_result.user_message = verdict_result.user_message or VERDICT_MESSAGES.get(
                verdict_result.verdict,
                "For your security, this request is being reviewed.",
            )
            log_event(
                logger,
                logging.INFO,
                "analysis_cache_hit",
                conv_id=request.conv_id,
                user_id=request.user_id,
                verdict=verdict_result.verdict,
            )
        else:
            signals = SIGNAL_EXTRACTOR.extract(processed, history)
            rules_result = policy_snapshot.engine.check(processed, signals)
            conversation_result = CONVERSATION_ANALYZER.analyze(
                request.conv_id,
                signals.active_signals,
                history + [
                    {
                        "role": "user",
                        "content": request.message,
                        "turn": len(history) + 1,
                    }
                ],
                tenant_id=tenant_id,
            )

            if rules_result.highest_verdict == "BLOCK":
                llm_result = LLMResult(
                    score=100,
                    verdict="BLOCK",
                    signals=signals.active_signals,
                    rationale="LLM skipped because a hard BLOCK policy rule already fired.",
                    confidence=1.0,
                    latency_ms=0,
                    tier=2,
                    raw_response="",
                    parse_error="LLM_SKIPPED_HARD_BLOCK",
                )
            else:
                llm_result = await llm_circuit_breaker.classify(
                    LLM_CLASSIFIER,
                    processed,
                    signals,
                    runtime_config=policy_snapshot.decision_config,
                )

            total_latency = int((time.perf_counter() - start_time) * 1000)
            verdict_result = DECISION_AGGREGATOR.aggregate(
                llm_result,
                signals,
                rules_result,
                total_latency,
                conversation=conversation_result,
                runtime_config=policy_snapshot.decision_config,
            )
            verdict_result.request_id = request_id
            verdict_result.cache_hit = False
            signal_explanations = SIGNAL_EXTRACTOR.explain(signals.active_signals)
            rule_descriptions = policy_snapshot.engine.explain(rules_result.fired_rules)
            runtime_metrics.increment(
                f"llm_provider_{(llm_result.provider or 'unknown').lower()}_calls"
            )

            taxonomy_result = RISK_TAXONOMY.classify(
                signals.active_signals,
                conversation_result.attack_stage,
                conversation_result.reasons,
            )
            feedback_candidate = FEEDBACK_LOOP.build(
                domain_profile=settings.DOMAIN_PACK,
                verdict=verdict_result.verdict,
                attack_stage=verdict_result.attack_stage,
                decision_source=verdict_result.decision_source,
                llm_status=verdict_result.llm_status,
                taxonomy_categories=taxonomy_result.categories,
                conversation_risk_score=verdict_result.conversation_risk_score,
            )
            output_result = OUTPUT_GUARDRAILS.validate(
                verdict=verdict_result.verdict,
                message_to_user=VERDICT_MESSAGES.get(
                    verdict_result.verdict,
                    "For your security, this request is being reviewed.",
                ),
                rationale=verdict_result.rationale,
                taxonomy_categories=taxonomy_result.categories,
            )
            guardrail_report = build_guardrail_report(
                processed=processed,
                signals=signals,
                rules=rules_result,
                llm=llm_result,
                verdict=verdict_result,
                conversation=conversation_result,
                taxonomy=taxonomy_result,
                output=output_result,
                feedback=feedback_candidate,
                history_turns=len(history),
            )

            verdict_result.domain_profile = settings.DOMAIN_PACK
            verdict_result.policy_version = policy_snapshot.version
            verdict_result.policy_digest = policy_snapshot.digest
            verdict_result.policy_generation = policy_snapshot.generation
            verdict_result.signal_pack_version = settings.SIGNAL_PACK_VERSION
            verdict_result.risk_taxonomy_version = settings.RISK_TAXONOMY_VERSION
            verdict_result.taxonomy_categories = list(taxonomy_result.categories)
            verdict_result.feedback_labels = list(feedback_candidate.labels)
            verdict_result.output_action = output_result.action
            verdict_result.output_reasons = list(output_result.reasons)
            verdict_result.user_message = output_result.safe_message
            verdict_result.user_message_redactions = list(output_result.redactions_applied)
            verdict_result.guardrail_report = guardrail_report.to_dict()

            if taxonomy_result.summaries:
                verdict_result.reasoning_trace.extend(taxonomy_result.summaries[:2])
            if output_result.reasons:
                verdict_result.reasoning_trace.append(output_result.reasons[0])

            if output_result.redactions_applied:
                runtime_metrics.increment("output_redactions")
            if output_result.action == "REPLACE":
                runtime_metrics.increment("output_replacements")
            if feedback_candidate.ready:
                runtime_metrics.increment("feedback_candidates")

            analysis_cache.set(
                cache_key,
                {
                    "verdict_result": asdict(verdict_result),
                    "signal_explanations": signal_explanations,
                    "rule_descriptions": rule_descriptions,
                },
                tenant_id=tenant_id,
            )
            log_event(
                logger,
                logging.INFO,
                "analysis_cache_miss",
                conv_id=request.conv_id,
                user_id=request.user_id,
                verdict=verdict_result.verdict,
            )

        await persist_conversation_context(
            db,
            conv_id=request.conv_id,
            user_id=request.user_id,
            platform=request.platform,
            history=history,
            current_message=request.message,
            **filter_supported_kwargs(
                persist_conversation_context,
                tenant_id=tenant_id,
                application_id=application_id,
            ),
        )

        audit_request = SimpleNamespace(conv_id=request.conv_id, history=history)
        audit_id = await write_audit_entry(
            db,
            verdict_result,
            audit_request,
            **filter_supported_kwargs(
                write_audit_entry,
                tenant_id=tenant_id,
                application_id=application_id,
            ),
        )

        if verdict_result.verdict in {"ESCALATE", "BLOCK"}:
            assignment = await assignment_queue.assign_conversation(
                db,
                conv_id=request.conv_id,
                audit_id=audit_id,
                priority=_assignment_priority(verdict_result),
                reasoning_summary=" | ".join(verdict_result.reasoning_trace[:2])[:500],
                **filter_supported_kwargs(
                    assignment_queue.assign_conversation,
                    tenant_id=tenant_id,
                ),
            )
            if assignment is not None:
                assignment_id = assignment.id
                assignment_status = assignment.status
                assigned_to = assignment.assigned_to

        if not cache_hit and verdict_result.verdict in {"ESCALATE", "BLOCK"}:
            try:
                await siem_forwarder.enqueue_outbox_event(
                    db,
                    SIEMEvent(
                        event_type="conversation_blocked"
                        if verdict_result.verdict == "BLOCK"
                        else "alert_escalated",
                        conversation_id=request.conv_id,
                        risk_score=verdict_result.conversation_risk_score or int(verdict_result.score),
                        signals=verdict_result.signals_triggered,
                        severity="critical" if verdict_result.verdict == "BLOCK" else "high",
                        tenant_id=tenant_id,
                        application_id=application_id,
                        extra={
                            "audit_id": audit_id,
                            "decision_source": verdict_result.decision_source,
                            "assignment_id": assignment_id,
                            "domain_profile": verdict_result.domain_profile,
                            "taxonomy_categories": verdict_result.taxonomy_categories,
                            "llm_provider": verdict_result.llm_provider,
                        },
                    ),
                )
            except QueueSaturatedError as exc:
                raise HTTPException(
                    status_code=503,
                    detail="SIEM delivery queue is temporarily saturated.",
                    headers={"Retry-After": str(max(1, int(settings.SIEM_POLL_INTERVAL_SECONDS)))},
                ) from exc

        await db.commit()

        if verdict_result.llm_status != "ok":
            metric_collector.record_llm_fallback(tenant_id=tenant_id)
        metric_collector.record_verdict(
            verdict_result.verdict,
            verdict_result.latency_ms,
            tenant_id=tenant_id,
        )

        if not cache_hit and verdict_result.verdict in {"ESCALATE", "BLOCK"}:
            try:
                alert_queue.put_nowait(
                    _build_alert_event(
                    audit_id=audit_id,
                    request=request,
                    verdict_result=verdict_result,
                    assignment_id=assignment_id,
                    assignment_status=assignment_status,
                    assigned_to=assigned_to,
                    tenant_id=tenant_id,
                    application_id=application_id,
                    )
                )
            except asyncio.QueueFull:
                runtime_metrics.increment("alert_queue_saturation_rejections")
                log_event(logger, logging.ERROR, "alert_queue_saturated", tenant_id=tenant_id, audit_id=audit_id)

        response = _build_response(
            audit_id=audit_id,
            verdict_result=verdict_result,
            signal_explanations=signal_explanations,
            rule_descriptions=rule_descriptions,
            history_enriched_from_db=history_enriched_from_db,
            assignment_id=assignment_id,
            assignment_status=assignment_status,
            assigned_to=assigned_to,
        )

        log_event(
            logger,
            logging.INFO,
            "analysis_completed",
            conv_id=request.conv_id,
            user_id=request.user_id,
            verdict=response.verdict,
            score=response.score,
            rules_fired=response.rules_fired,
            signals_triggered=response.signals_triggered,
            cache_hit=response.cache_hit,
            llm_status=response.llm_status,
            llm_provider=response.llm_provider,
            taxonomy_categories=response.taxonomy_categories,
            output_action=response.output_action,
            rate_limit_status="allowed",
            latency_ms=response.latency_ms,
            assignment_id=response.assignment_id,
            assignment_status=response.assignment_status,
        )
        return response

    except HTTPException:
        try:
            await db.rollback()
        except Exception:
            pass
        raise
    except Exception as exc:
        try:
            await db.rollback()
        except Exception:
            pass
        runtime_metrics.increment("db_failures")
        latency_ms = int((time.perf_counter() - start_time) * 1000)
        log_event(
            logger,
            logging.ERROR,
            "analysis_failed_safe",
            conv_id=request.conv_id,
            user_id=request.user_id,
            error=type(exc).__name__,
            latency_ms=latency_ms,
        )
        failure_audit_id = await _persist_analysis_failure_evidence(
            db,
            request=request,
            request_id=request_id,
            tenant_id=tenant_id,
            application_id=application_id,
            policy_snapshot=policy_snapshot,
            latency_ms=latency_ms,
        )
        evidence_status = "DURABLE" if failure_audit_id else "UNAVAILABLE"
        failure_response = AnalyzeResponse(
            verdict="ESCALATE",
            score=50.0,
            confidence=0.0,
            signals_triggered=[],
            rules_fired=[],
            rationale="Analysis failed; the request was escalated for safety.",
            tier_used=3,
            latency_ms=latency_ms,
            audit_id=failure_audit_id or "",
            message_to_user="For your security, this request is being reviewed.",
            timestamp_utc=datetime.now(timezone.utc).isoformat(),
            request_id=request_id,
            policy_version=getattr(policy_snapshot, "version", settings.GUARDRAIL_POLICY_VERSION),
            policy_digest=getattr(policy_snapshot, "digest", ""),
            policy_generation=getattr(policy_snapshot, "generation", None),
            conversation_risk_score=0,
            attack_stage="RECON",
            decision_source="FAIL_SAFE",
            llm_status="system_error",
            cache_hit=False,
            history_enriched_from_db=False,
            multi_turn_attack=False,
            signal_explanations=[],
            rule_descriptions=[],
            conversation_reasons=[],
            reasoning_trace=["Unhandled exception triggered the fail-safe ESCALATE path."],
            assignment_id=None,
            assignment_status=None,
            assigned_to=None,
            evidence_status=evidence_status,
            failure_category="ANALYSIS_FAILURE",
        )
        if failure_audit_id:
            failure_response.rationale = "Analysis failed; the request was escalated for safety."
            return failure_response
        failure_response.rationale = (
            "Analysis could not be completed; the request remains escalated, "
            "but audit storage is temporarily unavailable."
        )
        return JSONResponse(
            status_code=503,
            content=failure_response.model_dump(mode="json"),
        )
