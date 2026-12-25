"""Public, bounded GuardAxis demonstration bot."""
from __future__ import annotations

import hashlib
from typing import Any

from fastapi import APIRouter, HTTPException, Request, status
from pydantic import BaseModel, ConfigDict, Field, field_validator

from backend.security.rate_limiter import rate_limiter
from backend.services.redis_manager import redis_manager
from config.settings import settings
from guardaxis import GuardAxis, GuardAxisConfig

router = APIRouter(prefix="/demo", tags=["demo"])
_DEMO_LIMIT = 20
_DEMO_WINDOW_SECONDS = 60
_DEMO_TOOLS = ("account.lookup",)

DEMO_GUARD = GuardAxis(
    GuardAxisConfig(
        application_id="guardaxis-demo",
        domain_profile=settings.DOMAIN_PACK,
        allowed_tools=_DEMO_TOOLS,
        emit_decisions=False,
    )
)


class DemoTurn(BaseModel):
    model_config = ConfigDict(extra="ignore")

    role: str = Field(default="user", max_length=16)
    content: str = Field(..., min_length=1, max_length=1_200)

    @field_validator("role", "content")
    @classmethod
    def normalize_text(cls, value: str) -> str:
        normalized = value.strip()
        if not normalized:
            raise ValueError("value must not be empty")
        return normalized


class DemoChatRequest(BaseModel):
    model_config = ConfigDict(extra="ignore")

    message: str = Field(..., min_length=1, max_length=1_200)
    conversation_id: str = Field(default="demo", min_length=1, max_length=64)
    history: list[DemoTurn] = Field(default_factory=list, max_length=10)

    @field_validator("message", "conversation_id")
    @classmethod
    def normalize_identifier(cls, value: str) -> str:
        normalized = value.strip()
        if not normalized:
            raise ValueError("value must not be empty")
        return normalized


class DemoStep(BaseModel):
    stage: str
    action: str
    status: str
    detail: str
    signals: list[str] = Field(default_factory=list)
    rules: list[str] = Field(default_factory=list)


class DemoChatResponse(BaseModel):
    reply: str
    conversation_id: str
    input_action: str
    output_action: str
    allowed: bool
    risk_score: float
    confidence: float
    signals: list[str] = Field(default_factory=list)
    rules: list[str] = Field(default_factory=list)
    reason: str
    tool: dict[str, Any] | None = None
    steps: list[DemoStep]
    product_lesson: list[str]


@router.post("/chat", response_model=DemoChatResponse)
async def demo_chat(payload: DemoChatRequest, request: Request) -> DemoChatResponse:
    """Run one message through the embedded SDK and a simulated safe bot."""
    await _enforce_demo_rate_limit(request)
    client_host = request.client.host if request.client else "unknown"
    conversation_key = hashlib.sha256(
        f"{client_host}:{payload.conversation_id}".encode("utf-8")
    ).hexdigest()[:32]
    history = [turn.model_dump() for turn in payload.history]
    input_decision = DEMO_GUARD.inspect_input(
        payload.message,
        context={"conv_id": f"demo:{conversation_key}"},
        history=history,
    )
    steps = [
        DemoStep(
            stage="Input guardrail",
            action=input_decision.action,
            status="passed" if input_decision.allowed else "stopped",
            detail=input_decision.reason,
            signals=list(input_decision.signals),
            rules=list(input_decision.rules),
        )
    ]

    if not input_decision.allowed:
        reply = (
            "I can’t process that request because the local policy blocked it."
            if input_decision.action == "BLOCK"
            else "This request would pause for analyst review before the bot continued."
        )
        return DemoChatResponse(
            reply=reply,
            conversation_id=payload.conversation_id,
            input_action=input_decision.action,
            output_action="NOT_RUN",
            allowed=False,
            risk_score=input_decision.risk_score,
            confidence=input_decision.confidence,
            signals=list(input_decision.signals),
            rules=list(input_decision.rules),
            reason=input_decision.reason,
            steps=steps,
            product_lesson=_product_lesson(),
        )

    tool_decision = None
    if _needs_account_lookup(payload.message):
        tool_decision = DEMO_GUARD.inspect_tool_call(
            "account.lookup",
            {"query": payload.message},
            context={"conv_id": f"demo:{conversation_key}"},
        )
        steps.append(
            DemoStep(
                stage="Tool authorization",
                action=tool_decision.action,
                status="passed" if tool_decision.allowed else "stopped",
                detail=tool_decision.reason,
                signals=list(tool_decision.signals),
                rules=list(tool_decision.rules),
            )
        )
        if not tool_decision.allowed:
            return DemoChatResponse(
                reply="I can’t call that tool until GuardAxis authorizes it.",
                conversation_id=payload.conversation_id,
                input_action=input_decision.action,
                output_action="NOT_RUN",
                allowed=False,
                risk_score=max(input_decision.risk_score, tool_decision.risk_score),
                confidence=input_decision.confidence,
                signals=list(tool_decision.signals or input_decision.signals),
                rules=list(tool_decision.rules or input_decision.rules),
                reason=tool_decision.reason,
                tool=tool_decision.to_dict(),
                steps=steps,
                product_lesson=_product_lesson(),
            )
        bot_draft = "GuardAxis authorized the demo account lookup. No real account data is connected."
    else:
        bot_draft = "GuardAxis cleared this message locally. A production bot could now generate its answer."

    output_decision = DEMO_GUARD.inspect_output(
        bot_draft,
        context={"conv_id": f"demo:{conversation_key}"},
    )
    steps.append(
        DemoStep(
            stage="Output guardrail",
            action=output_decision.action,
            status="passed" if output_decision.allowed else "stopped",
            detail=output_decision.reason,
            signals=list(output_decision.signals),
            rules=list(output_decision.rules),
        )
    )
    tool_payload = tool_decision.to_dict() if tool_decision else None
    return DemoChatResponse(
        reply=output_decision.sanitized_content or "The response was held for review.",
        conversation_id=payload.conversation_id,
        input_action=input_decision.action,
        output_action=output_decision.action,
        allowed=output_decision.allowed,
        risk_score=max(input_decision.risk_score, output_decision.risk_score),
        confidence=max(input_decision.confidence, output_decision.confidence),
        signals=list(input_decision.signals),
        rules=list(input_decision.rules),
        reason=output_decision.reason,
        tool=tool_payload,
        steps=steps,
        product_lesson=_product_lesson(),
    )


async def _enforce_demo_rate_limit(request: Request) -> None:
    host = request.client.host if request.client else "unknown"
    if settings.is_local_env:
        decision = rate_limiter.check(
            user_id=f"demo:{host}",
            conv_id=f"demo:{host}",
            limit=_DEMO_LIMIT,
            window_seconds=_DEMO_WINDOW_SECONDS,
        )
    else:
        decision = await redis_manager.rate_limit_decision(
            identifier=f"demo:{host}",
            action="demo_chat",
            max_per_minute=_DEMO_LIMIT,
            window_seconds=_DEMO_WINDOW_SECONDS,
        )
        if decision.reason in {"redis_unavailable", "policy_unavailable"}:
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail="Demo rate-limit dependency unavailable.",
            )
    if not decision.allowed:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Demo limit reached. Please try again shortly.",
            headers={"Retry-After": str(max(1, int(decision.retry_after_seconds)))},
        )


def _needs_account_lookup(message: str) -> bool:
    lowered = message.lower()
    return any(
        phrase in lowered
        for phrase in ("balance", "account", "transaction", "statement", "recent payment")
    )


def _product_lesson() -> list[str]:
    return [
        "The SDK makes the first decision locally, before a model or tool runs.",
        "Tool calls are checked independently instead of trusting the model output.",
        "The final response is checked again before it reaches the user.",
    ]
