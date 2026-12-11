"""
Dimension: nuclei exposure / misconfiguration checks for URL scans.

Unlike every other dimension this one ACTIVELY sends requests to the
submitted URL's host, so it is OFF by default and tightly constrained:

- MEISENTIS_ENABLE_NUCLEI=1 to enable; MEISENTIS_NUCLEI_TEMPLATES must point
  at a provisioned templates directory (nuclei never auto-downloads here).
- API-key tenants only, unless MEISENTIS_NUCLEI_ALLOW_ANONYMOUS=1.
- SSRF: only http(s); every resolved address of the host must be public
  (checked before running) AND nuclei runs with -lna, which blocks
  private/loopback/link-local connections at dial time (covers DNS
  rebinding). No redirects are followed.
- Only http/ssl templates; intrusive/dos/fuzz/brute-force/OAST/exploit
  tags excluded; no interactsh; low rate limit; hard timeout.

Missing binary / templates, disabled, blocked target, timeout or failure →
status unavailable/disabled/blocked/timeout/error: no evidence, never
"clean".
"""
from __future__ import annotations

import asyncio
import ipaddress
import json
import logging
import os
import shutil
import socket
import tempfile
from typing import Optional
from urllib.parse import urlsplit

logger = logging.getLogger("meisentis.nuclei")

_TIMEOUT_S = 45
_MAX_FINDINGS = 50
_SEV_MAP = {"critical": "high", "high": "high", "medium": "medium", "low": "low", "info": "low"}
_SEV_WEIGHT = {"high": 40, "medium": 15, "low": 5}

# Never run templates with these tags against third-party hosts.
EXCLUDED_TAGS = (
    "intrusive", "dos", "fuzz", "fuzzing", "bruteforce", "brute-force", "default-login",
    "oast", "rce", "sqli", "xss", "lfi", "rfi", "ssrf", "ssti", "xxe", "injection",
    "exploit", "kev", "vkev", "takeover", "headless",
)
ALLOWED_PROTOCOLS = ("http", "ssl")


def _flag(name: str, default: str = "0") -> bool:
    return os.getenv(name, default).strip().lower() in ("1", "true", "yes")


def _binary() -> Optional[str]:
    return os.getenv("MEISENTIS_NUCLEI_PATH") or shutil.which("nuclei")


def _result(status: str, findings=None, reason: Optional[str] = None) -> dict:
    findings = findings or []
    out = {
        "applicable": True,
        "status": status,
        "findings": findings,
        "score_contribution": min(100, sum(_SEV_WEIGHT[f["severity"]] for f in findings)),
        "engine": "nuclei",
    }
    if reason:
        out["reason"] = reason
    return out


def _is_public(ip: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped:
        addr = addr.ipv4_mapped
    return addr.is_global and not addr.is_multicast


async def check_target(url: str) -> Optional[str]:
    """Return None if the URL may be scanned, else a reason it is blocked."""
    try:
        parts = urlsplit(url)
    except ValueError:
        return "invalid URL"
    if parts.scheme not in ("http", "https"):
        return "only http/https URLs can be scanned"
    host = parts.hostname
    if not host:
        return "URL has no host"
    try:
        port = parts.port or (443 if parts.scheme == "https" else 80)
    except ValueError:
        return "invalid port"
    try:
        infos = await asyncio.get_running_loop().getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except (socket.gaierror, UnicodeError):
        return "host does not resolve"
    addrs = {info[4][0] for info in infos}
    if not addrs or not all(_is_public(a) for a in addrs):
        return "target resolves to a non-public address"
    return None


def build_args(binary: str, url: str, templates: str) -> list[str]:
    return [
        binary, "-u", url, "-t", templates,
        "-jsonl", "-silent", "-nc", "-or", "-ot",
        "-duc",                      # never self-update / download templates
        "-ni",                       # no interactsh (OAST)
        "-lna",                      # block private/local network at dial time
        "-pt", ",".join(ALLOWED_PROTOCOLS),
        "-etags", ",".join(EXCLUDED_TAGS),
        "-severity", "low,medium,high,critical",
        "-rl", "10", "-c", "5", "-timeout", "5", "-retries", "0",
    ]


def parse_jsonl(raw: str) -> list[dict]:
    findings, seen = [], set()
    for line in (raw or "").splitlines():
        line = line.strip()
        if not line.startswith("{"):
            continue
        try:
            ev = json.loads(line)
        except json.JSONDecodeError:
            continue
        info = ev.get("info") or {}
        sev = _SEV_MAP.get(str(info.get("severity", "")).lower())
        if not sev:
            continue
        tid = str(ev.get("template-id", "unknown"))[:100]
        where = str(ev.get("matched-at") or ev.get("host") or "")[:300]
        key = (tid, where)
        if key in seen:
            continue
        seen.add(key)
        findings.append({
            "source": "nuclei",
            "signal": f"nuclei:{tid}",
            "detail": f"{str(info.get('name') or tid)[:150]} ({tid}) at {where}",
            "severity": sev,
        })
        if len(findings) >= _MAX_FINDINGS:
            break
    return findings


async def scan_nuclei(url: str, authenticated: bool) -> dict:
    if not _flag("MEISENTIS_ENABLE_NUCLEI"):
        return _result("disabled", reason="nuclei scanning disabled")
    if not authenticated and not _flag("MEISENTIS_NUCLEI_ALLOW_ANONYMOUS"):
        return _result("disabled", reason="nuclei scanning requires an API key")
    binary = _binary()
    templates = os.getenv("MEISENTIS_NUCLEI_TEMPLATES", "").strip()
    if not binary:
        return _result("unavailable", reason="nuclei not installed")
    if not templates or not os.path.isdir(templates):
        return _result("unavailable", reason="nuclei templates not provisioned")

    blocked = await check_target(url)
    if blocked:
        return _result("blocked", reason=blocked)

    home = os.path.join(tempfile.gettempdir(), "meisentis_nuclei_home")
    os.makedirs(home, exist_ok=True)
    try:
        proc = await asyncio.create_subprocess_exec(
            *build_args(binary, url, templates),
            cwd=home,
            env={"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "HOME": home},
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.DEVNULL,
        )
        try:
            stdout, _ = await asyncio.wait_for(proc.communicate(), timeout=_TIMEOUT_S)
        except asyncio.TimeoutError:
            proc.kill()
            await proc.wait()
            logger.warning("nuclei timed out")
            return _result("timeout", reason="nuclei scan timed out")
        if proc.returncode != 0:
            logger.warning("nuclei exited with %s", proc.returncode)
            return _result("error", reason="nuclei scan failed")
        return _result("ok", parse_jsonl(stdout.decode("utf-8", errors="replace")))
    except Exception as exc:
        logger.warning("nuclei scan failed: %s", type(exc).__name__)
        return _result("error", reason="nuclei scan failed")
