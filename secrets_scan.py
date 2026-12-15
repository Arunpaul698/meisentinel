"""
Dimension: secret detection (gitleaks).

Scans an uploaded file (and archives inside it, up to 2 levels deep) for
hard-coded credentials using the gitleaks binary. Optional: if gitleaks is
not installed, or disabled with MEISENTIS_ENABLE_GITLEAKS=0, the dimension
reports status "unavailable"/"disabled" and contributes no evidence.

Safety:
- Secrets are NEVER returned or logged: gitleaks runs with --redact and we
  only read RuleID / file / line from its report, never Match or Secret.
- The scan runs in a private temp dir with a minimal environment, an empty
  ignore dir and --ignore-gitleaks-allow, so neither our environment
  (GITLEAKS_CONFIG...) nor the uploaded content can change the rule set.
"""
from __future__ import annotations

import asyncio
import json
import logging
import os
import re
import shutil
import tempfile

logger = logging.getLogger("meisentis.secrets")

_TIMEOUT_S = 20
_MAX_BYTES = 50 * 1024 * 1024
_MAX_FINDINGS = 50
_SAFE_NAME_RE = re.compile(r"[^A-Za-z0-9._-]")


# Installed by scripts/install_gitleaks.sh (Render native runtime build).
BUNDLED_GITLEAKS = os.path.join(os.path.dirname(os.path.abspath(__file__)), "bin", "gitleaks")


def _binary() -> str | None:
    explicit = os.getenv("MEISENTIS_GITLEAKS_PATH")
    if explicit:
        return explicit
    if os.path.isfile(BUNDLED_GITLEAKS) and os.access(BUNDLED_GITLEAKS, os.X_OK):
        return BUNDLED_GITLEAKS
    return shutil.which("gitleaks")


def _enabled() -> bool:
    return os.getenv("MEISENTIS_ENABLE_GITLEAKS", "1").strip().lower() not in ("0", "false", "no")


def _result(status: str, findings=None, reason: str | None = None) -> dict:
    findings = findings or []
    out = {
        "applicable": True,
        "status": status,
        "findings": findings,
        "score_contribution": min(100, 40 + 15 * (len(findings) - 1)) if findings else 0,
        "engine": "gitleaks",
    }
    if reason:
        out["reason"] = reason
    return out


def _safe_filename(filename: str) -> str:
    base = os.path.basename(filename or "upload") or "upload"
    return (_SAFE_NAME_RE.sub("_", base)[:100]).lstrip(".") or "upload"


def _parse_report(raw: str, src_dir_name: str) -> list[dict]:
    try:
        leaks = json.loads(raw or "[]") or []
    except json.JSONDecodeError:
        raise ValueError("unparseable gitleaks report")
    findings, seen = [], set()
    for leak in leaks:
        rule = str(leak.get("RuleID", "unknown"))[:80]
        path = str(leak.get("File", ""))
        if path.startswith(src_dir_name + "/"):
            path = path[len(src_dir_name) + 1:]
        line = leak.get("StartLine")
        key = (rule, path, line)
        if key in seen:
            continue
        seen.add(key)
        # Only rule id + location — never leak["Match"] / leak["Secret"].
        findings.append({
            "source": "gitleaks",
            "signal": f"secret:{rule}",
            "detail": f"Possible hard-coded secret ({rule}) in {path[:200]} line {line}",
            "severity": "medium",
        })
        if len(findings) >= _MAX_FINDINGS:
            break
    return findings


async def scan_secrets(file_bytes: bytes, filename: str) -> dict:
    if not _enabled():
        return _result("disabled", reason="secret scanning disabled")
    binary = _binary()
    if not binary:
        return _result("unavailable", reason="gitleaks not installed")
    if len(file_bytes) > _MAX_BYTES:
        return _result("unavailable", reason="file too large for secret scan")

    work = tempfile.mkdtemp(prefix="meisentis_gitleaks_")
    try:
        src = os.path.join(work, "src")
        empty = os.path.join(work, "empty")
        os.makedirs(src)
        os.makedirs(empty)
        target = os.path.join(src, _safe_filename(filename))
        with open(target, "wb") as f:
            f.write(file_bytes)
        report = os.path.join(work, "report.json")

        proc = await asyncio.create_subprocess_exec(
            binary, "dir", os.path.relpath(target, work),
            "--redact", "--no-banner", "--exit-code", "0", "--log-level", "error",
            "-i", "empty", "--ignore-gitleaks-allow",
            "--max-archive-depth", "2", "--max-target-megabytes", "50",
            "-f", "json", "-r", "report.json",
            cwd=work,
            env={"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "HOME": work},
            stdout=asyncio.subprocess.DEVNULL,
            stderr=asyncio.subprocess.PIPE,
        )
        try:
            _, stderr = await asyncio.wait_for(proc.communicate(), timeout=_TIMEOUT_S)
        except asyncio.TimeoutError:
            proc.kill()
            await proc.wait()
            logger.warning("gitleaks timed out")
            return _result("timeout", reason="secret scan timed out")
        if proc.returncode != 0:
            # stderr is redacted by gitleaks, but don't log content anyway
            logger.warning("gitleaks exited with %s", proc.returncode)
            return _result("error", reason="secret scanner failed")
        with open(report) as f:
            findings = _parse_report(f.read(), "src")
        return _result("ok", findings)
    except Exception as exc:
        logger.warning("Secret scan failed: %s", type(exc).__name__)
        return _result("error", reason="secret scanner failed")
    finally:
        shutil.rmtree(work, ignore_errors=True)
