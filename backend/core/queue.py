"""
GuardAxis shared state — module-level alert queue for SSE streaming.
"""
import asyncio
from config.settings import settings

# Single shared alert queue for SSE streaming
alert_queue: asyncio.Queue = asyncio.Queue(maxsize=settings.ALERT_QUEUE_MAX_SIZE)
