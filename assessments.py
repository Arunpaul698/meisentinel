"""
In-memory, tenant-scoped store of completed scan assessments.

Used so server-side artefacts (PDF reports) are generated from data the
server itself produced, never from client-supplied JSON.

Same state model as the Workspace OAuth sessions: per-process, TTL-bound,
lost on restart/spin-down (acceptable: the user re-runs the scan). Not
shared between replicas.

Isolation rules for get():
- the assessment's tenant must equal the caller's tenant, and
- for the anonymous tenant, the caller's rate_key (hashed client IP) must
  also match, so anonymous users can't read each other's results even if
  an id leaks.
Ids are 192-bit random tokens. A miss and a foreign assessment look
identical to the caller (None → 404).
"""
from __future__ import annotations

import copy
import secrets
import threading
import time
from collections import OrderedDict
from typing import Optional

from identity import Identity


class AssessmentStore:
    def __init__(self, ttl_s: int = 3600, max_items: int = 1000, clock=time.time):
        self._ttl = ttl_s
        self._max = max_items
        self._clock = clock
        self._items: "OrderedDict[str, dict]" = OrderedDict()
        self._lock = threading.Lock()

    def _evict(self, now: float) -> None:
        for k in [k for k, v in self._items.items() if now - v["created"] > self._ttl]:
            del self._items[k]
        while len(self._items) > self._max:
            self._items.popitem(last=False)   # oldest first

    def put(self, ident: Identity, data: dict) -> str:
        aid = secrets.token_urlsafe(24)
        now = self._clock()
        with self._lock:
            self._items[aid] = {
                "tenant_id": ident.tenant_id,
                "owner": ident.rate_key,
                "anonymous": ident.is_anonymous,
                "created": now,
                "data": copy.deepcopy(data),
            }
            self._evict(now)
        return aid

    def get(self, assessment_id: str, ident: Identity) -> Optional[dict]:
        now = self._clock()
        with self._lock:
            self._evict(now)
            rec = self._items.get(assessment_id)
            if rec is None or rec["tenant_id"] != ident.tenant_id:
                return None
            if rec["anonymous"] and rec["owner"] != ident.rate_key:
                return None
            return copy.deepcopy(rec["data"])

    def __len__(self) -> int:
        with self._lock:
            return len(self._items)

    def clear(self) -> None:
        with self._lock:
            self._items.clear()
