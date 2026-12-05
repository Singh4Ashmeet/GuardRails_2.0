"""
Conversation history persistence and retrieval helpers.
"""
from __future__ import annotations

import hashlib
import json
import logging
from datetime import datetime, timezone
from typing import Any

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from backend.core.logging_utils import log_event
from backend.db.models import Conversation, Message
from config.settings import settings

logger = logging.getLogger(__name__)


def normalize_history(history: list[Any] | None) -> list[dict[str, Any]]:
    """Normalize client or DB history payloads into plain dicts."""
    if not history:
        return []

    normalized: list[dict[str, Any]] = []
    for index, turn in enumerate(history, start=1):
        if isinstance(turn, dict):
            role = str(turn.get("role", "user"))
            content = str(turn.get("content", ""))
            turn_number = int(turn.get("turn", index) or index)
        elif hasattr(turn, "model_dump"):
            dumped = turn.model_dump()
            role = str(dumped.get("role", "user"))
            content = str(dumped.get("content", ""))
            turn_number = int(dumped.get("turn", index) or index)
        else:
            role = str(getattr(turn, "role", "user"))
            content = str(getattr(turn, "content", ""))
            turn_number = int(getattr(turn, "turn", index) or index)

        normalized.append(
            {
                "role": role[:16],
                "content": content[: settings.MAX_HISTORY_MESSAGE_LENGTH],
                "turn": max(1, turn_number),
            }
        )

    return normalized[-settings.MAX_HISTORY_TURNS :]


def merge_histories(
    db_history: list[dict[str, Any]] | None,
    client_history: list[dict[str, Any]] | None,
) -> list[dict[str, Any]]:
    """Merge DB and client histories while preferring DB continuity."""
    merged: list[dict[str, Any]] = []
    seen: set[tuple[int, str, str]] = set()

    for source in (normalize_history(db_history), normalize_history(client_history)):
        for turn in source:
            key = (int(turn["turn"]), str(turn["role"]), str(turn["content"]))
            if key in seen:
                continue
            seen.add(key)
            merged.append(turn)

    merged.sort(key=lambda item: (int(item["turn"]), str(item["role"])))
    return merged[-settings.MAX_HISTORY_TURNS :]


def build_history_fingerprint(history: list[dict[str, Any]]) -> str:
    """Create a lightweight fingerprint for cache and observability use."""
    tail = [
        {
            "turn": int(turn.get("turn", 0)),
            "role": str(turn.get("role", "")),
            "content": str(turn.get("content", ""))[:120],
        }
        for turn in history[-8:]
    ]
    encoded = json.dumps(tail, sort_keys=True).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


async def fetch_conversation_history(
    session: AsyncSession,
    conv_id: str,
    client_history: list[dict[str, Any]] | None = None,
    *,
    tenant_id: str | None = None,
) -> list[dict[str, Any]]:
    """Fetch conversation history from DB and merge it with client-supplied turns."""
    fallback = normalize_history(client_history)
    try:
        stmt = (
            select(Message)
            .where(Message.conv_id == conv_id)
            .order_by(Message.turn.asc(), Message.created_at.asc())
        )
        if tenant_id:
            stmt = stmt.where(Message.tenant_id == tenant_id)
        result = await session.execute(stmt)
        rows = result.scalars().all()
        db_history = [
            {
                "role": row.role,
                "content": row.content,
                "turn": row.turn,
            }
            for row in rows[-settings.DB_HISTORY_LOOKBACK_TURNS :]
        ]
        merged = merge_histories(db_history, fallback)
        return merged
    except Exception as exc:
        log_event(
            logger,
            logging.WARNING,
            "conversation_history_fetch_failed",
            conv_id=conv_id,
            error=type(exc).__name__,
        )
        return fallback


async def persist_conversation_context(
    session: AsyncSession,
    *,
    conv_id: str,
    user_id: str,
    platform: str,
    history: list[dict[str, Any]],
    current_message: str,
    tenant_id: str | None = None,
    application_id: str | None = None,
) -> None:
    """
    Upsert the conversation row and persist missing turns within the caller's transaction.
    """
    try:
        stmt = select(Conversation).where(Conversation.conv_id == conv_id)
        if tenant_id:
            stmt = stmt.where(Conversation.tenant_id == tenant_id)
        result = await session.execute(stmt)
        conversation = result.scalar_one_or_none()
        if conversation is None:
            conversation = Conversation(
                tenant_id=tenant_id,
                application_id=application_id,
                conv_id=conv_id,
                user_id=user_id,
                platform=platform,
            )
            session.add(conversation)
        else:
            conversation.user_id = user_id
            conversation.platform = platform
            conversation.updated_at = datetime.now(timezone.utc)

        existing_stmt = (
            select(Message.turn, Message.role, Message.content)
            .where(Message.conv_id == conv_id)
            .order_by(Message.turn.asc())
        )
        if tenant_id:
            existing_stmt = existing_stmt.where(Message.tenant_id == tenant_id)
        existing_result = await session.execute(existing_stmt)
        existing_rows = existing_result.all()
        existing_keys = {
            (int(turn), str(role), str(content))
            for turn, role, content in existing_rows
        }
        max_turn = max((int(turn) for turn, _, _ in existing_rows), default=0)

        for turn in normalize_history(history):
            key = (int(turn["turn"]), str(turn["role"]), str(turn["content"]))
            if key in existing_keys:
                continue
            session.add(
                Message(
                    tenant_id=tenant_id,
                    conv_id=conv_id,
                    turn=int(turn["turn"]),
                    role=str(turn["role"]),
                    content=str(turn["content"]),
                )
            )
            existing_keys.add(key)
            max_turn = max(max_turn, int(turn["turn"]))

        current_turn = max_turn + 1
        current_key = (current_turn, "user", current_message)
        if current_message and current_key not in existing_keys:
            session.add(
                Message(
                    tenant_id=tenant_id,
                    conv_id=conv_id,
                    turn=current_turn,
                    role="user",
                    content=current_message[: settings.MAX_MESSAGE_LENGTH],
                )
            )
        await session.flush()
    except Exception as exc:
        log_event(
            logger,
            logging.WARNING,
            "conversation_context_persist_failed",
            conv_id=conv_id,
            error=type(exc).__name__,
        )
        raise
