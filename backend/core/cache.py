"""
Short-lived in-memory cache for repeated analysis requests.
"""
from __future__ import annotations

import hashlib
import json
import threading
import time
from collections import OrderedDict
from copy import deepcopy
from dataclasses import dataclass
from typing import Any

from config.settings import settings


@dataclass
class CacheEntry:
    """A cached analysis payload with an absolute expiry time."""

    value: dict[str, Any]
    expires_at: float
    tenant_id: str | None = None


class AnalysisCache:
    """TTL cache keyed by message and context fingerprint."""

    def __init__(self, ttl_seconds: int, max_entries: int):
        self.ttl_seconds = ttl_seconds
        self.max_entries = max_entries
        self._entries: OrderedDict[str, CacheEntry] = OrderedDict()
        self._lock = threading.RLock()

    def build_key(
        self,
        *,
        conv_id: str,
        user_id: str,
        normalized_message: str,
        history_fingerprint: str,
        tenant_id: str | None = None,
        application_id: str | None = None,
        policy_identity: str | None = None,
    ) -> str:
        """Build a stable cache key for an analysis request."""
        payload = {
            "tenant_id": tenant_id or "",
            "application_id": application_id or "",
            "conv_id": conv_id,
            "user_id": user_id,
            "message_sha256": hashlib.sha256(
                normalized_message.encode("utf-8")
            ).hexdigest(),
            "history_fingerprint": history_fingerprint,
            "policy_identity": policy_identity or "",
        }
        encoded = json.dumps(payload, sort_keys=True).encode("utf-8")
        return hashlib.sha256(encoded).hexdigest()

    def get(self, key: str) -> dict[str, Any] | None:
        """Return a cached payload if still fresh."""
        with self._lock:
            self._evict_expired()
            entry = self._entries.get(key)
            if entry is None:
                return None
            self._entries.move_to_end(key)
            return deepcopy(entry.value)

    def set(
        self,
        key: str,
        value: dict[str, Any],
        *,
        tenant_id: str | None = None,
    ) -> None:
        """Store an analysis payload in the cache."""
        with self._lock:
            self._evict_expired()
            self._entries[key] = CacheEntry(
                value=deepcopy(value),
                expires_at=time.monotonic() + self.ttl_seconds,
                tenant_id=tenant_id,
            )
            self._entries.move_to_end(key)
            while len(self._entries) > self.max_entries:
                self._entries.popitem(last=False)

    def clear_tenant(self, tenant_id: str) -> int:
        """Remove only cache entries belonging to ``tenant_id``."""
        if not tenant_id:
            raise ValueError("tenant_id is required for tenant-scoped cache invalidation.")
        with self._lock:
            keys = [
                key
                for key, entry in self._entries.items()
                if entry.tenant_id == tenant_id
            ]
            for key in keys:
                self._entries.pop(key, None)
            return len(keys)

    def clear(self) -> None:
        """Reset the cache for tests or maintenance."""
        with self._lock:
            self._entries.clear()

    def _evict_expired(self) -> None:
        """Drop stale entries from the front of the ordered cache."""
        now = time.monotonic()
        expired_keys = [
            key
            for key, entry in self._entries.items()
            if entry.expires_at <= now
        ]
        for key in expired_keys:
            self._entries.pop(key, None)


analysis_cache = AnalysisCache(
    ttl_seconds=settings.ANALYSIS_CACHE_TTL_SECONDS,
    max_entries=settings.ANALYSIS_CACHE_MAX_ENTRIES,
)
