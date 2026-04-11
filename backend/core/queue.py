"""
GuardAxis shared state — module-level alert queue for SSE streaming.
"""
import asyncio

# Single shared alert queue for SSE streaming
alert_queue: asyncio.Queue = asyncio.Queue()
