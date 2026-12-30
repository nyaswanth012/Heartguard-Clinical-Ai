"""Thread-safe sliding-window rate limiter with Retry-After reporting."""

from __future__ import annotations

import threading
import time
from collections import deque
from dataclasses import dataclass


@dataclass(frozen=True)
class RateLimitResult:
    allowed: bool
    remaining: int
    retry_after_seconds: int


class SlidingWindowRateLimiter:
    """In-memory sliding-window rate limiter suitable for single-node deployments.

    For multi-replica horizontal scaling behind a load balancer, swap this
    store with Redis while preserving the same ``check()`` / ``reset()`` API.
    """

    def __init__(self, max_buckets: int = 20000) -> None:
        self._lock = threading.Lock()
        self._buckets: dict[str, deque[float]] = {}
        self._max_buckets = max_buckets
        self._last_prune = time.monotonic()

    def _prune(self, now: float, max_age: float = 3600.0) -> None:
        if now - self._last_prune < 60.0 and len(self._buckets) < self._max_buckets:
            return
        self._last_prune = now
        stale_keys = [
            key
            for key, hits in self._buckets.items()
            if not hits or (now - hits[-1]) > max_age
        ]
        for key in stale_keys:
            self._buckets.pop(key, None)

        if len(self._buckets) > self._max_buckets:
            # Drop oldest buckets if still over cap (memory DoS guard)
            sorted_keys = sorted(
                self._buckets.keys(),
                key=lambda k: self._buckets[k][-1] if self._buckets[k] else 0.0,
            )
            for key in sorted_keys[: len(self._buckets) - self._max_buckets]:
                self._buckets.pop(key, None)

    def check(self, bucket_key: str, limit: int, window_seconds: int) -> RateLimitResult:
        now = time.monotonic()
        cutoff = now - window_seconds
        with self._lock:
            self._prune(now)
            hits = self._buckets.get(bucket_key)
            if hits is None:
                hits = deque()
                self._buckets[bucket_key] = hits
            while hits and hits[0] <= cutoff:
                hits.popleft()
            if len(hits) >= limit:
                oldest = hits[0]
                retry_after = max(1, int(window_seconds - (now - oldest)) + 1)
                return RateLimitResult(allowed=False, remaining=0, retry_after_seconds=retry_after)
            hits.append(now)
            remaining = max(0, limit - len(hits))
            return RateLimitResult(allowed=True, remaining=remaining, retry_after_seconds=0)

    def reset(self, bucket_key: str | None = None) -> None:
        with self._lock:
            if bucket_key is None:
                self._buckets.clear()
            else:
                self._buckets.pop(bucket_key, None)


rate_limiter = SlidingWindowRateLimiter()
