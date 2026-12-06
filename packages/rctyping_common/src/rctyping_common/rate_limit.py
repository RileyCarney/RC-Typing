"""Shared sliding-window rate limiter and client IP extraction."""

from __future__ import annotations

import threading
import time
from collections import defaultdict, deque


class RateLimiter:
    """Thread-safe sliding-window rate limiter with bounded key storage."""

    def __init__(self, max_requests: int, window_seconds: int, max_keys: int = 10000) -> None:
        self.max_requests = max_requests
        self.window_seconds = window_seconds
        self.max_keys = max_keys
        self._hits: dict[str, deque[float]] = defaultdict(deque)
        self._lock = threading.Lock()

    def _prune_expired(self, cutoff: float) -> None:
        expired_keys: list[str] = []
        for k, q in self._hits.items():
            while q and q[0] < cutoff:
                q.popleft()
            if not q:
                expired_keys.append(k)
        for k in expired_keys:
            del self._hits[k]

    def allow(self, key: str) -> bool:
        """Record a hit for key if under the limit, returning True if allowed."""
        now = time.monotonic()
        cutoff = now - self.window_seconds
        with self._lock:
            if key in self._hits:
                q = self._hits[key]
                while q and q[0] < cutoff:
                    q.popleft()
                if not q:
                    del self._hits[key]

            if len(self._hits) >= self.max_keys and key not in self._hits:
                self._prune_expired(cutoff)
                if len(self._hits) >= self.max_keys:
                    oldest_key = next(iter(self._hits))
                    del self._hits[oldest_key]

            q = self._hits[key]
            if len(q) >= self.max_requests:
                return False
            q.append(now)
            return True


def extract_client_ip(
    client_host: str | None,
    x_forwarded_for: str | None,
    trust_proxy_headers: bool = False,
) -> str:
    """Return client IP, only trusting X-Forwarded-For when explicitly enabled."""
    if trust_proxy_headers and x_forwarded_for:
        first = x_forwarded_for.split(",", 1)[0].strip()
        if first:
            return first
    return client_host or "unknown"
