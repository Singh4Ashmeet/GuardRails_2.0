"""
GuardAxis shared state — module-level alert queue for SSE streaming.
Imported by both analyze.py and alerts.py to avoid circular imports.
"""
from backend.core.queue import alert_queue

__all__ = ["alert_queue"]
