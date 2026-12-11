"""
Risk scoring — Option B (safety-first). Pure functions, no I/O.

Design (decided in the gaps fix plan, Phase 2):

1. Every dimension reports whether it produced USABLE evidence. A provider
   that errored, timed out, was unavailable, or (for VirusTotal) has never
   seen the file contributes nothing. It does not count as "clean".
2. The blend is RENORMALIZED over dimensions with usable evidence:
       score = sum(w_i * s_i) / sum(w_i)   for usable i
   so missing or not-applicable dimensions no longer dilute the score, and
   URL / hash scans (2 dimensions) can reach HIGH.
3. VirusTotal sub-score is LOGARITHMIC in detections, so 1/70 and 70/70
   differ, but a single detection still matters.
4. Floors (applied after the blend):
     - the four original hard floors → ≥ 35 (MEDIUM)
     - any VirusTotal malicious detection → ≥ 35 (MEDIUM)
     - majority-vendor consensus (malicious > half of the engines that
       returned a verdict) → ≥ 70 (HIGH)
     - any HIGH-severity nuclei finding → ≥ 35 (MEDIUM)
5. INCONCLUSIVE is a fourth verdict, returned when:
     - no dimension produced usable evidence, or
     - the result would be LOW but VirusTotal (the reputation backbone)
       produced no usable evidence. A clean-looking result with no AV
       reputation is "we don't know", not "safe".
   Positive risk evidence (MEDIUM/HIGH) is always reported, even without VT.

Tier thresholds (35 / 70) and the original weights are unchanged.
"""
from __future__ import annotations

import math
from typing import Optional

TIER_MEDIUM = 35
TIER_HIGH = 70

# Original weights unchanged; new dimensions added. Renormalization means a
# weight only matters relative to the other dimensions that have evidence.
WEIGHTS: dict[str, float] = {
    "virustotal":      0.50,
    "static_analysis": 0.18,
    "threat_intel":    0.14,
    "code_signing":    0.08,
    "sca":             0.10,
    "secrets":         0.10,   # gitleaks
    "nuclei":          0.15,   # URL scans only
}

# Detections at which the VT sub-score saturates at 100.
VT_SATURATION = 20
# VT stats keys that represent an engine actually returning a verdict
# ("type-unsupported", "timeout", "failure", ... do not).
VT_VERDICT_KEYS = ("malicious", "suspicious", "harmless", "undetected")

VERDICTS = ("LOW", "MEDIUM", "HIGH", "INCONCLUSIVE")
_LABELS = {
    "LOW":          ("LOW RISK",     "#34c759", "GREEN"),
    "MEDIUM":       ("MEDIUM RISK",  "#ff9500", "YELLOW"),
    "HIGH":         ("HIGH RISK",    "#ff3b30", "RED"),
    "INCONCLUSIVE": ("INCONCLUSIVE", "#8e8e93", "INCONCLUSIVE"),
}

USED = "used"
NOT_APPLICABLE = "not_applicable"
UNAVAILABLE = "unavailable"


# ── VirusTotal ────────────────────────────────────────────────────────────────

def vt_engines(stats: Optional[dict]) -> int:
    if not stats:
        return 0
    return sum(int(stats.get(k, 0) or 0) for k in VT_VERDICT_KEYS)


def vt_subscore(stats: Optional[dict]) -> Optional[int]:
    """Logarithmic VT sub-score 0–100, or None if VT returned no verdicts."""
    if vt_engines(stats) == 0:
        return None
    malicious = int(stats.get("malicious", 0) or 0)
    suspicious = int(stats.get("suspicious", 0) or 0)
    weighted = malicious + 0.5 * suspicious
    if weighted <= 0:
        return 0
    return min(100, round(100 * math.log1p(weighted) / math.log1p(VT_SATURATION)))


def vt_majority(stats: Optional[dict]) -> bool:
    engines = vt_engines(stats)
    return engines > 0 and int(stats.get("malicious", 0) or 0) * 2 > engines


# ── Per-dimension evidence ────────────────────────────────────────────────────

def _status_of(result: Optional[dict]) -> Optional[str]:
    return (result or {}).get("status")


def _dimension(name: str, result: Optional[dict], vt_status: Optional[str] = None,
               vt_stats: Optional[dict] = None) -> tuple[str, Optional[int], str]:
    """Return (state, subscore, reason) for one dimension."""
    if name == "virustotal":
        if vt_status not in (None, "ok"):
            return UNAVAILABLE, None, vt_status
        sub = vt_subscore(vt_stats)
        if sub is None:
            return UNAVAILABLE, None, "no engine verdicts"
        return USED, sub, ""

    if result is None:
        return NOT_APPLICABLE, None, "not run"
    status = _status_of(result)
    if status == "disabled":
        # Operator turned the provider off: no evidence expected, not a failure.
        return NOT_APPLICABLE, None, result.get("reason") or "disabled"
    if status in ("error", "unavailable", "timeout", "blocked"):
        return UNAVAILABLE, None, result.get("reason") or status
    if result.get("applicable") is False or status == "not_applicable":
        return NOT_APPLICABLE, None, "not applicable"

    if name == "static_analysis":
        engines = result.get("engines_available") or {}
        if engines and not any(engines.values()):
            return UNAVAILABLE, None, "no analysis engine available"
    if name == "code_signing" and result.get("signed") and result.get("verified") is None:
        return UNAVAILABLE, None, "signature could not be verified"
    if name == "threat_intel" and status == "partial" and not result.get("findings"):
        return UNAVAILABLE, None, "some threat-intel lookups failed"

    return USED, int(result.get("score_contribution", 0) or 0), ""


# ── Assessment ────────────────────────────────────────────────────────────────

def assess_risk(
    *,
    vt_stats: Optional[dict] = None,
    vt_status: Optional[str] = None,
    static: Optional[dict] = None,
    threat: Optional[dict] = None,
    signing: Optional[dict] = None,
    sca: Optional[dict] = None,
    secrets: Optional[dict] = None,
    nuclei: Optional[dict] = None,
) -> dict:
    """Score one scan. Dimensions passed as None were not run.

    vt_status: "ok" | "unknown" (hash never seen) | "error" | "timeout" |
    "skipped". None means "ok if stats are present" (legacy callers).
    """
    inputs = {
        "virustotal": None, "static_analysis": static, "threat_intel": threat,
        "code_signing": signing, "sca": sca, "secrets": secrets, "nuclei": nuclei,
    }
    used: dict[str, int] = {}
    unavailable: dict[str, str] = {}
    for name, result in inputs.items():
        if name == "virustotal" and vt_stats is None and vt_status is None:
            continue  # VT not part of this scan
        state, sub, reason = _dimension(name, result, vt_status, vt_stats)
        if state == USED:
            used[name] = sub
        elif state == UNAVAILABLE:
            unavailable[name] = reason

    total_w = sum(WEIGHTS[n] for n in used)
    score = round(sum(WEIGHTS[n] * s for n, s in used.items()) / total_w) if total_w else 0

    # ── Floors ──
    floors: list[str] = []

    def floor(level: int, reason: str):
        nonlocal score
        floors.append(reason)
        score = max(score, level)

    if threat and threat.get("findings"):
        floor(TIER_MEDIUM, "threat_intel_hit")
    if static and any(f.get("severity") == "high" for f in static.get("findings", [])):
        floor(TIER_MEDIUM, "static_high_finding")
    if signing and signing.get("signed") and signing.get("verified") is False:
        floor(TIER_MEDIUM, "invalid_signature")
    if sca and "sca" in used and any(f.get("severity") == "high" for f in sca.get("findings", [])):
        floor(TIER_MEDIUM, "high_severity_cve")
    if nuclei and "nuclei" in used and any(f.get("severity") == "high" for f in nuclei.get("findings", [])):
        floor(TIER_MEDIUM, "nuclei_high_finding")
    if "virustotal" in used and int((vt_stats or {}).get("malicious", 0) or 0) > 0:
        floor(TIER_MEDIUM, "vt_malicious_detection")
        if vt_majority(vt_stats):
            floor(TIER_HIGH, "vt_majority_consensus")

    score = min(100, score)

    if score >= TIER_HIGH:
        verdict = "HIGH"
    elif score >= TIER_MEDIUM:
        verdict = "MEDIUM"
    elif not used or "virustotal" not in used:
        verdict = "INCONCLUSIVE"
    else:
        verdict = "LOW"

    label, color, tier = _LABELS[verdict]
    return {
        "risk_score": score,
        "verdict": verdict,
        "risk_label": label,
        "risk_color": color,
        "risk_tier": tier,
        "dimensions_used": sorted(used),
        "dimensions_unavailable": unavailable,
        "floors_applied": floors,
    }


def label_for_score(score: int) -> tuple[str, str]:
    """Legacy (label, color) for a bare score — no INCONCLUSIVE knowledge."""
    if score >= TIER_HIGH:
        return _LABELS["HIGH"][:2]
    if score >= TIER_MEDIUM:
        return _LABELS["MEDIUM"][:2]
    return _LABELS["LOW"][:2]
