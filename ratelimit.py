"""
In-process rate limiting and daily spend caps (no external dependency).

- SlidingWindowLimiter: N requests per window per key (request throttling).
- DailyBudget: per-key and global unit counters that reset at UTC midnight
  (spend caps on paid / quota-limited providers: VirusTotal, Claude).

State is per-process and in memory: it resets on restart and is NOT shared
between replicas. That matches the current single-instance Render/Cloud Run
deployment; moving to multiple replicas needs a shared store.
"""
from __future__ import annotations

import logging
import os
import threading
import time
from collections import deque
from datetime import datetime, timezone

logger = logging.getLogger("meisentis.ratelimit")

_SWEEP_EVERY_S = 60.0


def env_int(name: str, default: int) -> int:
    try:
        return int(os.getenv(name, str(default)))
    except ValueError:
        logger.warning("Invalid integer for %s; using default %d", name, default)
        return default


class SlidingWindowLimiter:
    def __init__(self, clock=time.monotonic):
        self._clock = clock
        self._hits: dict[str, deque] = {}
        self._lock = threading.Lock()
        self._last_sweep = clock()

    def hit(self, key: str, limit: int, window_s: float) -> tuple[bool, int]:
        """Record a hit. Returns (allowed, retry_after_seconds). limit <= 0 disables."""
        if limit <= 0:
            return True, 0
        now = self._clock()
        with self._lock:
            self._maybe_sweep(now, window_s)
            q = self._hits.setdefault(key, deque())
            while q and now - q[0] >= window_s:
                q.popleft()
            if len(q) >= limit:
                retry = max(1, int(window_s - (now - q[0])) + 1)
                return False, retry
            q.append(now)
            return True, 0

    def _maybe_sweep(self, now: float, window_s: float) -> None:
        if now - self._last_sweep < _SWEEP_EVERY_S:
            return
        self._last_sweep = now
        for k in [k for k, q in self._hits.items() if not q or now - q[-1] >= window_s]:
            del self._hits[k]

    def reset(self) -> None:
        with self._lock:
            self._hits.clear()


def _utc_day() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%d")


class DailyBudget:
    """Per-key + global daily unit caps for one provider."""

    GLOBAL = "__global__"

    def __init__(self, name: str, day_fn=_utc_day):
        self.name = name
        self._day_fn = day_fn
        self._day = day_fn()
        self._used: dict[str, int] = {}
        self._lock = threading.Lock()

    def _roll(self) -> None:
        today = self._day_fn()
        if today != self._day:
            self._day = today
            self._used.clear()

    def try_consume(self, key: str, units: int, per_key_limit: int, global_limit: int) -> bool:
        """Atomically consume units if both caps allow it. Limits <= 0 disable that cap."""
        with self._lock:
            self._roll()
            used_key = self._used.get(key, 0)
            used_global = self._used.get(self.GLOBAL, 0)
            if per_key_limit > 0 and used_key + units > per_key_limit:
                logger.warning("%s daily cap reached for %s", self.name, key)
                return False
            if global_limit > 0 and used_global + units > global_limit:
                logger.warning("%s global daily cap reached", self.name)
                return False
            self._used[key] = used_key + units
            self._used[self.GLOBAL] = used_global + units
            return True

    def used(self, key: str) -> int:
        with self._lock:
            self._roll()
            return self._used.get(key, 0)

    def reset(self) -> None:
        with self._lock:
            self._used.clear()
