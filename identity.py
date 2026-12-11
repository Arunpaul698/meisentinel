"""
Minimal API-key identity layer.

Tenants and their keys come from MEISENTIS_API_KEYS:

    MEISENTIS_API_KEYS="acme:key-for-acme,globex:key-for-globex"

Callers send their key in the `X-API-Key` header. Requests without a key are
the anonymous tenant: they keep working (the public web portal has no key)
but get stricter rate limits / spend caps and only see shared data.

A request that presents an UNKNOWN key is rejected (401) instead of being
silently downgraded to anonymous, so misconfigured clients fail loudly.

This is deliberately not user auth (no accounts, no sessions): it exists so
every stored object and every metered call can be attributed to a tenant.
"""
from __future__ import annotations

import hashlib
import logging
import os
import re
import secrets
from dataclasses import dataclass
from typing import Optional

from fastapi import HTTPException, Request

logger = logging.getLogger("meisentis.identity")

ANONYMOUS_TENANT = "anonymous"
GLOBAL_TENANT = "global"          # shared RAG corpus, readable by every tenant
_RESERVED_TENANTS = {ANONYMOUS_TENANT, GLOBAL_TENANT, "admin"}
TENANT_ID_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,63}$")
API_KEY_HEADER = "X-API-Key"


@dataclass(frozen=True)
class Identity:
    tenant_id: str
    authenticated: bool
    # Key used for rate limits / spend caps. Tenant for keyed callers,
    # client IP for anonymous ones.
    rate_key: str

    @property
    def is_anonymous(self) -> bool:
        return not self.authenticated


def parse_api_keys(raw: Optional[str]) -> dict[str, str]:
    """Parse "tenant:key,tenant:key" → {key: tenant}. Invalid entries are skipped."""
    keys: dict[str, str] = {}
    if not raw:
        return keys
    for entry in raw.split(","):
        entry = entry.strip()
        if not entry:
            continue
        tenant, sep, key = entry.partition(":")
        tenant, key = tenant.strip().lower(), key.strip()
        if not sep or not key or not TENANT_ID_RE.match(tenant) or tenant in _RESERVED_TENANTS:
            logger.warning("Ignoring invalid MEISENTIS_API_KEYS entry for tenant %r", tenant[:64])
            continue
        if len(key) < 16:
            logger.warning("Ignoring MEISENTIS_API_KEYS entry for tenant %r: key shorter than 16 chars", tenant)
            continue
        keys[key] = tenant
    return keys


_API_KEYS: dict[str, str] = parse_api_keys(os.getenv("MEISENTIS_API_KEYS"))


def configure_api_keys(raw: Optional[str]) -> None:
    """Replace the key table (used by tests)."""
    global _API_KEYS
    _API_KEYS = parse_api_keys(raw)


def _lookup_tenant(presented: str) -> Optional[str]:
    # Constant-time compare against every configured key.
    found = None
    for key, tenant in _API_KEYS.items():
        if secrets.compare_digest(presented.encode(), key.encode()):
            found = tenant
    return found


def _trusted_proxy_hops() -> int:
    try:
        return max(0, int(os.getenv("MEISENTIS_TRUSTED_PROXY_HOPS", "1")))
    except ValueError:
        return 1


def client_ip(request: Request) -> str:
    """Best-effort client IP.

    Behind Render / Cloud Run the platform proxy APPENDS the real client IP to
    X-Forwarded-For, so with N trusted hops the client is the N-th entry from
    the right. Anything further left is client-controlled and ignored.
    """
    hops = _trusted_proxy_hops()
    xff = request.headers.get("x-forwarded-for", "")
    if hops and xff:
        parts = [p.strip() for p in xff.split(",") if p.strip()]
        if len(parts) >= hops:
            return parts[-hops]
    return request.client.host if request.client else "unknown"


def get_identity(request: Request) -> Identity:
    """FastAPI dependency: resolve the calling tenant."""
    presented = request.headers.get(API_KEY_HEADER)
    if presented:
        tenant = _lookup_tenant(presented.strip())
        if tenant is None:
            raise HTTPException(status_code=401, detail="Invalid API key")
        return Identity(tenant_id=tenant, authenticated=True, rate_key=f"tenant:{tenant}")
    ip_digest = hashlib.sha256(client_ip(request).encode()).hexdigest()[:16]
    return Identity(tenant_id=ANONYMOUS_TENANT, authenticated=False, rate_key=f"anon:{ip_digest}")
