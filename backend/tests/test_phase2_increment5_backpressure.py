"""Increment 5 bounded durable outbox admission tests."""
from __future__ import annotations

import pytest
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from backend.db.database import Base
from backend.services.siem_forwarder import QueueSaturatedError, SIEMEvent, SIEMForwarder
from config.settings import settings


@pytest.mark.asyncio
async def test_sqlite_outbox_admission_is_bounded_and_recoverable(monkeypatch, tmp_path):
    engine = create_async_engine(f"sqlite+aiosqlite:///{(tmp_path / 'queue.db').as_posix()}")
    factory = async_sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)
    monkeypatch.setattr(settings, "SIEM_MAX_BUFFER", 2)
    forwarder = SIEMForwarder()
    try:
        async with engine.begin() as conn:
            await conn.run_sync(Base.metadata.create_all)

        async with factory() as session:
            for index in range(2):
                await forwarder.enqueue_outbox_event(
                    session,
                    SIEMEvent(
                        event_id=f"queue-{index}",
                        event_type="alert_escalated",
                        conversation_id=f"conv-{index}",
                        risk_score=80,
                        tenant_id="tenant_queue",
                        application_id="app_queue",
                    ),
                )
            await session.commit()

        async with factory() as session:
            with pytest.raises(QueueSaturatedError):
                await forwarder.enqueue_outbox_event(
                    session,
                    SIEMEvent(
                        event_id="queue-rejected",
                        event_type="alert_escalated",
                        conversation_id="conv-rejected",
                        risk_score=80,
                        tenant_id="tenant_queue",
                        application_id="app_queue",
                    ),
                )
            await session.rollback()

        async with factory() as session:
            rows = await forwarder.claim_outbox_batch(
                "tenant_queue",
                worker_id="queue-test-worker",
                batch_size=1,
                session_factory=factory,
            )
            assert len(rows) == 1
            assert await forwarder.mark_delivered(
                "tenant_queue",
                outbox_id=rows[0]["id"],
                worker_id="queue-test-worker",
                delivery_metadata={"test": True},
                session_factory=factory,
            )

        async with factory() as session:
            accepted = await forwarder.enqueue_outbox_event(
                session,
                SIEMEvent(
                    event_id="queue-recovered",
                    event_type="alert_escalated",
                    conversation_id="conv-recovered",
                    risk_score=80,
                    tenant_id="tenant_queue",
                    application_id="app_queue",
                ),
            )
            assert accepted is not None
            await session.commit()
    finally:
        await engine.dispose()
