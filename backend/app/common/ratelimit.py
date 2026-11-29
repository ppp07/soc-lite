"""Small in-memory sliding-window rate limiter (single process, per ADR-0002).

State lives in the process: it resets on restart and is not shared between workers. That is
acceptable for this deployment model; a shared store would be needed to scale out.
"""

import math
import time
from collections import deque
from collections.abc import Callable

_MAX_KEYS = 10_000  # memory bound: evict idle keys when exceeded


class RateLimiter:
    def __init__(
        self,
        limit: int,
        window_seconds: float = 60.0,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self.limit = limit
        self.window = window_seconds
        self._clock = clock
        self._hits: dict[str, deque[float]] = {}

    def check(self, key: str, cost: int = 1) -> int | None:
        """Record ``cost`` hits. Returns None if allowed, else seconds until retry."""
        now = self._clock()
        if len(self._hits) > _MAX_KEYS:
            self._evict(now)
        hits = self._hits.setdefault(key, deque())
        while hits and now - hits[0] >= self.window:
            hits.popleft()
        if len(hits) + cost > self.limit:
            remaining = self.window - (now - hits[0]) if hits else self.window
            return max(math.ceil(remaining), 1)
        hits.extend([now] * cost)
        return None

    def peek(self, key: str) -> int | None:
        """Seconds until retry if ``key`` is already at its limit, without recording a hit."""
        now = self._clock()
        hits = self._hits.get(key)
        if not hits:
            return None
        while hits and now - hits[0] >= self.window:
            hits.popleft()
        if len(hits) >= self.limit:
            return max(math.ceil(self.window - (now - hits[0])), 1)
        return None

    def reset(self, key: str) -> None:
        self._hits.pop(key, None)

    def _evict(self, now: float) -> None:
        stale = [k for k, h in self._hits.items() if not h or now - h[-1] >= self.window]
        for key in stale:
            del self._hits[key]
