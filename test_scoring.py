"""
Phase 2 scoring tests (Option B, safety-first).

Run:  python -m unittest test_scoring
No external API calls.
"""
import asyncio
import os
import tempfile
import unittest
from unittest.mock import AsyncMock, patch

os.environ.setdefault("MEISENTIS_RAG_DB_PATH",
                      os.path.join(tempfile.mkdtemp(prefix="meisentis_scoring_test_"), "rag.db"))

import httpx  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402

import main  # noqa: E402
import scoring  # noqa: E402
import sca  # noqa: E402
import threat_intel  # noqa: E402

ORIGINAL_LLM_SUMMARY = main.llm_summary


def vt(malicious=0, suspicious=0, total=70):
    harmless = max(0, total - malicious - suspicious)
    return {"malicious": malicious, "suspicious": suspicious, "harmless": harmless,
            "undetected": 0, "type-unsupported": 5, "timeout": 1}


CLEAN_THREAT = {"findings": [], "score_contribution": 0, "status": "ok"}
FAILED_THREAT = {"findings": [], "score_contribution": 0, "status": "error", "reason": "lookup failed"}
HIT_THREAT = {"findings": [{"source": "MalwareBazaar", "signal": "known_malware_hash",
                            "detail": "x", "severity": "high"}], "score_contribution": 80, "status": "ok"}
CLEAN_STATIC = {"file_type": "UNKNOWN", "findings": [], "score_contribution": 0,
                "engines_available": {"pefile": True, "yara": True}, "status": "ok"}
NA = {"applicable": False, "findings": [], "score_contribution": 0, "status": "not_applicable"}


class TestVtSubscore(unittest.TestCase):
    def test_logarithmic_and_monotonic(self):
        scores = [scoring.vt_subscore(vt(m)) for m in range(0, 71)]
        self.assertEqual(scores[0], 0)
        self.assertTrue(all(a <= b for a, b in zip(scores, scores[1:])))
        # concave: first detection moves the score more than the 20th
        self.assertGreater(scores[1] - scores[0], scores[20] - scores[19])
        self.assertEqual(scores[scoring.VT_SATURATION], 100)

    def test_no_verdicts_is_none_not_zero(self):
        self.assertIsNone(scoring.vt_subscore({}))
        self.assertIsNone(scoring.vt_subscore({"type-unsupported": 70}))

    def test_one_vs_all_detections_differ(self):
        self.assertLess(scoring.vt_subscore(vt(1)), scoring.vt_subscore(vt(70)))


class TestAssessRisk(unittest.TestCase):
    # ── required by the plan ──
    def test_all_providers_down_is_inconclusive(self):
        a = scoring.assess_risk(
            vt_stats={}, vt_status="error",
            static={**CLEAN_STATIC, "engines_available": {"pefile": False, "yara": False},
                    "status": "unavailable"},
            threat=FAILED_THREAT,
            signing={"applicable": True, "signed": True, "verified": None, "findings": [],
                     "score_contribution": 4},
            sca={"applicable": True, "findings": [{"signal": "sca_error", "detail": "x", "severity": "low"}],
                 "score_contribution": 3, "status": "error"},
        )
        self.assertEqual(a["verdict"], "INCONCLUSIVE")
        self.assertEqual(a["risk_tier"], "INCONCLUSIVE")
        self.assertEqual(a["dimensions_used"], [])
        self.assertEqual(set(a["dimensions_unavailable"]),
                         {"virustotal", "static_analysis", "threat_intel", "code_signing", "sca"})

    def test_one_of_seventy_is_at_least_medium(self):
        for extra in ({}, {"static": CLEAN_STATIC, "signing": NA, "sca": NA}):
            with self.subTest(extra=bool(extra)):
                a = scoring.assess_risk(vt_stats=vt(1), vt_status="ok", threat=CLEAN_THREAT, **extra)
                self.assertGreaterEqual(a["risk_score"], scoring.TIER_MEDIUM)
                self.assertIn(a["verdict"], ("MEDIUM", "HIGH"))
                self.assertIn("vt_malicious_detection", a["floors_applied"])

    def test_majority_consensus_is_at_least_high(self):
        for m in (36, 50, 70):
            with self.subTest(malicious=m):
                a = scoring.assess_risk(vt_stats=vt(m), vt_status="ok", static=CLEAN_STATIC,
                                        threat=CLEAN_THREAT, signing=NA, sca=NA)
                self.assertGreaterEqual(a["risk_score"], scoring.TIER_HIGH)
                self.assertEqual(a["verdict"], "HIGH")
                self.assertIn("vt_majority_consensus", a["floors_applied"])

    def test_exactly_half_is_not_majority(self):
        self.assertFalse(scoring.vt_majority(vt(35)))
        self.assertTrue(scoring.vt_majority(vt(36)))

    def test_majority_ignores_unsupported_engines(self):
        stats = {"malicious": 6, "harmless": 4, "undetected": 0, "type-unsupported": 60}
        self.assertTrue(scoring.vt_majority(stats))

    def test_url_scan_can_reach_high(self):
        a = scoring.assess_risk(vt_stats=vt(70), vt_status="ok", threat=CLEAN_THREAT)
        self.assertEqual(a["verdict"], "HIGH")
        # even without the floor, the renormalized blend alone gets there
        b = scoring.assess_risk(vt_stats=vt(20), vt_status="ok", threat=HIT_THREAT)
        self.assertGreaterEqual(b["risk_score"], scoring.TIER_HIGH)
        self.assertNotIn("vt_majority_consensus", b["floors_applied"])

    def test_hash_scan_can_reach_high(self):
        a = scoring.assess_risk(vt_stats=vt(60), vt_status="ok", threat=HIT_THREAT)
        self.assertEqual(a["verdict"], "HIGH")

    def test_one_vs_seventy_scores_differ(self):
        one = scoring.assess_risk(vt_stats=vt(1), vt_status="ok", threat=CLEAN_THREAT)
        seventy = scoring.assess_risk(vt_stats=vt(70), vt_status="ok", threat=CLEAN_THREAT)
        self.assertLess(one["risk_score"], seventy["risk_score"])
        self.assertNotEqual(one["verdict"], seventy["verdict"])

    # ── INCONCLUSIVE edge cases ──
    def test_unknown_hash_and_clean_intel_is_inconclusive(self):
        a = scoring.assess_risk(vt_stats={}, vt_status="unknown", threat=CLEAN_THREAT)
        self.assertEqual(a["verdict"], "INCONCLUSIVE")
        self.assertEqual(a["dimensions_unavailable"]["virustotal"], "unknown")

    def test_positive_evidence_reported_even_without_vt(self):
        a = scoring.assess_risk(vt_stats={}, vt_status="unknown", threat=HIT_THREAT)
        # Renormalized: threat intel is the only evidence, so its sub-score (80) stands.
        self.assertIn(a["verdict"], ("MEDIUM", "HIGH"))
        self.assertGreaterEqual(a["risk_score"], 35)

    def test_vt_clean_is_low(self):
        a = scoring.assess_risk(vt_stats=vt(0), vt_status="ok", static=CLEAN_STATIC,
                                threat=CLEAN_THREAT, signing=NA, sca=NA)
        self.assertEqual(a["verdict"], "LOW")
        self.assertEqual(a["risk_tier"], "GREEN")

    def test_vt_timeout_is_unavailable(self):
        a = scoring.assess_risk(vt_stats={}, vt_status="timeout", static=CLEAN_STATIC, threat=CLEAN_THREAT)
        self.assertEqual(a["verdict"], "INCONCLUSIVE")

    def test_partial_threat_intel_without_hits_is_unavailable(self):
        partial = {**CLEAN_THREAT, "status": "partial", "reason": "lookup failed: URLhaus"}
        a = scoring.assess_risk(vt_stats=vt(0), vt_status="ok", threat=partial)
        self.assertIn("threat_intel", a["dimensions_unavailable"])
        self.assertEqual(a["verdict"], "LOW")  # VT still clean

    # ── renormalization ──
    def test_not_applicable_dimensions_do_not_dilute(self):
        static_hit = {**CLEAN_STATIC, "findings": [{"severity": "medium"}], "score_contribution": 60}
        a = scoring.assess_risk(vt_stats=vt(0), vt_status="ok", static=static_hit,
                                threat=CLEAN_THREAT, signing=NA, sca=NA)
        expected = round((0 * 0.50 + 60 * 0.18 + 0 * 0.14) / (0.50 + 0.18 + 0.14))
        self.assertEqual(a["risk_score"], expected)
        self.assertEqual(a["dimensions_used"], ["static_analysis", "threat_intel", "virustotal"])

    def test_failed_dimension_does_not_dilute(self):
        ok = scoring.assess_risk(vt_stats=vt(5), vt_status="ok", threat=CLEAN_THREAT)
        failed = scoring.assess_risk(vt_stats=vt(5), vt_status="ok", threat=FAILED_THREAT)
        self.assertGreater(failed["risk_score"], ok["risk_score"])
        self.assertEqual(failed["risk_score"], scoring.vt_subscore(vt(5)))

    # ── original hard floors preserved ──
    def test_original_hard_floors_preserved(self):
        base = dict(vt_stats=vt(0), vt_status="ok", threat=CLEAN_THREAT, signing=NA, sca=NA,
                    static=CLEAN_STATIC)
        cases = {
            "threat_intel_hit": dict(threat=HIT_THREAT),
            "static_high_finding": dict(static={**CLEAN_STATIC, "findings": [{"severity": "high"}],
                                                "score_contribution": 25}),
            "invalid_signature": dict(signing={"applicable": True, "signed": True, "verified": False,
                                               "findings": [], "score_contribution": 40}),
            "high_severity_cve": dict(sca={"applicable": True, "status": "ok", "score_contribution": 40,
                                           "findings": [{"severity": "high"}]}),
        }
        for name, override in cases.items():
            with self.subTest(name):
                a = scoring.assess_risk(**{**base, **override})
                self.assertGreaterEqual(a["risk_score"], 35)
                self.assertIn(name, a["floors_applied"])

    def test_thresholds_and_weights_unchanged(self):
        self.assertEqual((scoring.TIER_MEDIUM, scoring.TIER_HIGH), (35, 70))
        for k, w in {"virustotal": 0.50, "static_analysis": 0.18, "threat_intel": 0.14,
                     "code_signing": 0.08, "sca": 0.10}.items():
            self.assertEqual(scoring.WEIGHTS[k], w)


class TestProviderStatus(unittest.TestCase):
    """Providers must distinguish 'failed' from 'clean'."""

    def _client_factory(self, handler):
        real = httpx.AsyncClient

        def make(*a, **k):
            k.pop("transport", None)
            return real(*a, transport=httpx.MockTransport(handler), **k)
        return make

    def test_threat_intel_all_failed_is_error(self):
        def boom(request):
            return httpx.Response(503)
        with patch.object(threat_intel.httpx, "AsyncClient", self._client_factory(boom)):
            r = asyncio.run(threat_intel.lookup_url("https://example.com"))
        self.assertEqual(r["status"], "error")
        self.assertEqual(r["findings"], [])

    def test_threat_intel_partial(self):
        def handler(request):
            if "urlhaus" in request.url.host:
                return httpx.Response(500)
            return httpx.Response(200, json={"query_status": "no_result"})
        with patch.object(threat_intel.httpx, "AsyncClient", self._client_factory(handler)):
            r = asyncio.run(threat_intel.lookup_url("https://example.com"))
        self.assertEqual(r["status"], "partial")
        self.assertEqual(r["sources_failed"], ["URLhaus"])

    def test_threat_intel_ok(self):
        def handler(request):
            return httpx.Response(200, json={"query_status": "no_result"})
        with patch.object(threat_intel.httpx, "AsyncClient", self._client_factory(handler)):
            r = asyncio.run(threat_intel.lookup_hash("a" * 64))
        self.assertEqual(r["status"], "ok")

    def test_sca_osv_failure_is_error(self):
        def boom(request):
            return httpx.Response(502)
        with patch.object(sca.httpx, "AsyncClient", self._client_factory(boom)):
            r = asyncio.run(sca.scan_sca(b"django==2.2.0\n", "requirements.txt"))
        self.assertEqual(r["status"], "error")

    def test_vt_lookup_hash_404_vs_error(self):
        with patch.object(main.httpx, "AsyncClient",
                          self._client_factory(lambda r: httpx.Response(404))):
            stats, status = asyncio.run(main.vt_run(main.vt_lookup_hash("a" * 64), "unknown"))
        self.assertEqual((stats, status), ({}, "unknown"))
        with patch.object(main.httpx, "AsyncClient",
                          self._client_factory(lambda r: httpx.Response(500))):
            stats, status = asyncio.run(main.vt_run(main.vt_lookup_hash("a" * 64), "unknown"))
        self.assertEqual((stats, status), ({}, "error"))


class TestEndpointsVerdicts(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.client = TestClient(main.app)

    def setUp(self):
        main._limiter.reset()
        main.VT_BUDGET.reset()
        main.CLAUDE_BUDGET.reset()
        real_sleep = asyncio.sleep
        for target, val in [
            ("VIRUSTOTAL_API_KEY", "vt-test"),
            ("llm_summary", AsyncMock(return_value="summary")),
        ]:
            p = patch.object(main, target, val)
            p.start()
            self.addCleanup(p.stop)
        p = patch("asyncio.sleep", new=lambda *_a, **_k: real_sleep(0))
        p.start()
        self.addCleanup(p.stop)

    def _patch(self, **kw):
        for k, v in kw.items():
            p = patch.object(main, k, v)
            p.start()
            self.addCleanup(p.stop)

    @staticmethod
    def _last(resp):
        import json
        return json.loads([l for l in resp.text.splitlines() if l.strip()][-1])

    def test_url_scan_all_providers_down_is_inconclusive(self):
        self._patch(vt_scan_url=AsyncMock(side_effect=httpx.ConnectError("down")),
                    lookup_url=AsyncMock(return_value=FAILED_THREAT))
        r = self.client.post("/scan/url", data={"url": "https://example.com"})
        self.assertEqual(r.status_code, 200)
        body = self._last(r)
        self.assertNotIn("error", body)
        self.assertEqual(body["verdict"], "INCONCLUSIVE")
        self.assertEqual(body["risk_label"], "INCONCLUSIVE")
        self.assertEqual(body["vt_status"], "error")

    def test_url_scan_reaches_high(self):
        self._patch(vt_scan_url=AsyncMock(return_value=vt(60)),
                    lookup_url=AsyncMock(return_value=CLEAN_THREAT))
        body = self._last(self.client.post("/scan/url", data={"url": "https://example.com"}))
        self.assertEqual(body["verdict"], "HIGH")
        self.assertGreaterEqual(body["risk_score"], 70)

    def test_file_scan_unknown_hash_is_inconclusive(self):
        self._patch(vt_lookup_hash=AsyncMock(return_value={}),
                    lookup_hash=AsyncMock(return_value=CLEAN_THREAT))
        r = self.client.post("/scan/file", files={"file": ("a.txt", b"hello")})
        body = self._last(r)
        self.assertEqual(body["verdict"], "INCONCLUSIVE")
        self.assertEqual(body["dimensions_unavailable"]["virustotal"], "unknown")

    def test_mcp_hash_reaches_high_and_unknown_is_inconclusive(self):
        self._patch(vt_lookup_hash=AsyncMock(return_value=vt(55)),
                    lookup_hash=AsyncMock(return_value=CLEAN_THREAT))
        r = self.client.post("/mcp/scan/hash", json={"sha256": "a" * 64})
        self.assertEqual(r.status_code, 200, r.text)
        self.assertEqual(r.json()["risk_tier"], "RED")
        self.assertEqual(r.json()["verdict"], "HIGH")
        self._patch(vt_lookup_hash=AsyncMock(return_value={}))
        r = self.client.post("/mcp/scan/hash", json={"sha256": "b" * 64})
        self.assertEqual(r.json()["risk_tier"], "INCONCLUSIVE")
        self.assertFalse(r.json()["known_to_vt"])

    def test_mcp_url_inconclusive_when_down(self):
        self._patch(vt_scan_url=AsyncMock(side_effect=httpx.ReadTimeout("slow")),
                    lookup_url=AsyncMock(return_value=FAILED_THREAT))
        r = self.client.post("/mcp/scan/url", json={"url": "https://example.com"})
        self.assertEqual(r.status_code, 200, r.text)
        self.assertEqual(r.json()["verdict"], "INCONCLUSIVE")

    def test_summary_told_about_inconclusive(self):
        prompts = []

        class FakeClient:
            def __init__(self, *a, **k): pass
            async def __aenter__(self): return self
            async def __aexit__(self, *a): return False
            async def post(self, url, headers=None, json=None):
                prompts.append(json["messages"][0]["content"])
                return httpx.Response(200, json={"content": [{"text": "ok"}]},
                                      request=httpx.Request("POST", url))

        # main.llm_summary is mocked in setUp; call the original.
        with patch.object(main, "ANTHROPIC_API_KEY", "k"), \
             patch.object(main.httpx, "AsyncClient", FakeClient), \
             patch.object(main.rag_system, "retrieve", AsyncMock(return_value=[])):
            asyncio.run(ORIGINAL_LLM_SUMMARY("t", {}, 0, verdict="INCONCLUSIVE"))
        self.assertIn("INCONCLUSIVE", prompts[0])
        self.assertIn("Do NOT describe the target as safe", prompts[0])


if __name__ == "__main__":
    unittest.main()
