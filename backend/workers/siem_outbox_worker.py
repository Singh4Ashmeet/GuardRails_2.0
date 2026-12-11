"""
Standalone GuardAxis SIEM outbox delivery worker.

Run independently from the FastAPI API process:
    python -m backend.workers.siem_outbox_worker
"""
from __future__ import annotations

import argparse
import asyncio
import logging
import os
import signal
import socket
import uuid
from typing import Any

from sqlalchemy import text

from backend.core.logging_utils import log_event
from backend.db.database import async_session_factory
from backend.services.siem_forwarder import siem_forwarder
from config.settings import settings

logger = logging.getLogger(__name__)


def build_worker_id() -> str:
    """Return a unique worker identifier for lease ownership."""
    return f"{socket.gethostname()}:{os.getpid()}:{uuid.uuid4().hex[:8]}"


async def check_worker_readiness(session_factory=async_session_factory) -> bool:
    """Verify PostgreSQL/DB connectivity before polling."""
    try:
        async with session_factory() as session:
            await session.execute(text("SELECT 1"))
        return True
    except Exception as exc:
        log_event(
            logger,
            logging.ERROR,
            "siem_worker_db_unavailable",
            error=type(exc).__name__,
        )
        return False


async def run_worker(
    *,
    worker_id: str | None = None,
    poll_interval_seconds: float | None = None,
    batch_size: int | None = None,
    lease_seconds: int | None = None,
    once: bool = False,
    stop_event: asyncio.Event | None = None,
    session_factory=async_session_factory,
    forwarder=None,
) -> dict[str, Any]:
    """Poll the PostgreSQL SIEM outbox until stopped or after one cycle if ``once=True``."""
    wid = worker_id or build_worker_id()
    delivery_forwarder = forwarder or siem_forwarder
    interval = float(poll_interval_seconds or settings.SIEM_POLL_INTERVAL_SECONDS)
    shutdown_event = stop_event or asyncio.Event()
    total_stats = {"cycles": 0, "claimed": 0, "delivered": 0, "retried": 0, "dead_lettered": 0}

    log_event(
        logger,
        logging.INFO,
        "siem_worker_started",
        worker_id=wid,
        poll_interval_seconds=interval,
        batch_size=int(batch_size or settings.SIEM_BATCH_SIZE),
        lease_seconds=int(lease_seconds or settings.SIEM_LEASE_SECONDS),
    )

    while not shutdown_event.is_set():
        ready = await check_worker_readiness(session_factory=session_factory)
        if ready:
            try:
                stats = await delivery_forwarder.process_outbox_cycle(
                    worker_id=wid,
                    session_factory=session_factory,
                    batch_size=batch_size,
                    lease_seconds=lease_seconds,
                    deliver_fn=lambda event_id, payload: delivery_forwarder.deliver_payload(
                        event_id=event_id,
                        payload=payload,
                    ),
                )
                total_stats["cycles"] += 1
                for key in ("claimed", "delivered", "retried", "dead_lettered"):
                    total_stats[key] += stats[key]
                if stats["claimed"] > 0:
                    log_event(
                        logger,
                        logging.INFO,
                        "siem_worker_cycle_completed",
                        worker_id=wid,
                        **stats,
                    )
            except Exception as exc:
                log_event(
                    logger,
                    logging.ERROR,
                    "siem_worker_cycle_failed",
                    worker_id=wid,
                    error=type(exc).__name__,
                )

        if once:
            break

        try:
            await asyncio.wait_for(shutdown_event.wait(), timeout=interval)
        except asyncio.TimeoutError:
            continue

    log_event(
        logger,
        logging.INFO,
        "siem_worker_stopped",
        worker_id=wid,
        **total_stats,
    )
    return total_stats


def _install_signal_handlers(stop_event: asyncio.Event) -> None:
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGINT, signal.SIGTERM):
        try:
            loop.add_signal_handler(sig, stop_event.set)
        except NotImplementedError:
            # Windows ProactorEventLoop does not support add_signal_handler.
            signal.signal(sig, lambda *_args: stop_event.set())


def main() -> None:
    logging.basicConfig(
        level=getattr(logging, settings.LOG_LEVEL.upper(), logging.INFO),
        format="%(asctime)s %(levelname)s [%(name)s] %(message)s",
    )
    parser = argparse.ArgumentParser(description="GuardAxis durable SIEM outbox worker.")
    parser.add_argument("--once", action="store_true", help="Run a single polling cycle and exit.")
    parser.add_argument("--poll-interval", type=float, default=None, help="Polling interval in seconds.")
    parser.add_argument("--batch-size", type=int, default=None, help="Max events claimed per tenant per cycle.")
    parser.add_argument("--lease-seconds", type=int, default=None, help="Claim lease duration in seconds.")
    args = parser.parse_args()

    async def _runner() -> None:
        stop_event = asyncio.Event()
        _install_signal_handlers(stop_event)
        await run_worker(
            poll_interval_seconds=args.poll_interval,
            batch_size=args.batch_size,
            lease_seconds=args.lease_seconds,
            once=args.once,
            stop_event=stop_event,
        )

    asyncio.run(_runner())


if __name__ == "__main__":
    main()
