"""
Security regression tests (Phase 0).

Run:  python -m unittest test_security
Does not call any external API.
"""
import hashlib
import json
import os
import shutil
import sqlite3
import tempfile
import unittest
import unittest.mock
from unittest.mock import AsyncMock, patch

# Isolate the RAG DB and configure auth/CORS BEFORE importing main, since
# main reads these at import time.
_TMP = tempfile.mkdtemp(prefix="meisentis_sec_test_")
os.environ["MEISENTIS_RAG_DB_PATH"] = os.path.join(_TMP, "rag.db")
os.environ.setdefault("MEISENTIS_ADMIN_TOKEN", "test-admin-token")
os.environ.pop("MEISENTIS_CORS_ORIGINS", None)

from fastapi.testclient import TestClient  # noqa: E402

import main  # noqa: E402
import rag  # noqa: E402
import remediation  # noqa: E402
import identity  # noqa: E402
import ratelimit  # noqa: E402
import assessments  # noqa: E402

REAL_LLM_SUMMARY = main.llm_summary

APP_DIR = os.path.dirname(os.path.abspath(main.__file__))


def tearDownModule():
    shutil.rmtree(_TMP, ignore_errors=True)


class TestStaticMount(unittest.TestCase):
    """Only allowlisted public frontend files may be served."""

    @classmethod
    def setUpClass(cls):
        cls.client = TestClient(main.app)

    def test_public_pages_served(self):
        for path in ["/", "/index.html", "/landing.html", "/portal.html",
                     "/oauth.html", "/dashboard.html", "/rag.html", "/shared.js"]:
            with self.subTest(path=path):
                self.assertEqual(self.client.get(path).status_code, 200)

    def test_non_public_files_not_served(self):
        for path in ["/main.py", "/rag.py", "/remediation.py", "/requirements.txt",
                     "/.env", "/.env.example", "/.gitignore", "/.git/config",
                     "/.git/HEAD", "/AGENTS.md", "/SPEC.md", "/README.md",
                     "/Dockerfile", "/Procfile", "/deploy-gcp.sh", "/rules/static.yar",
                     "/test_security.py", "/meisentis_rag.db",
                     "/Meisentis%20Landing%20Page%20_Standalone_.html",
                     "/__pycache__/main.cpython-311.pyc"]:
            with self.subTest(path=path):
                self.assertIn(self.client.get(path).status_code, (403, 404))

    def test_path_traversal_not_served(self):
        for path in ["/..%2fmain.py", "/%2e%2e/etc/passwd", "/landing.html/../main.py",
                     "/./main.py"]:
            with self.subTest(path=path):
                r = self.client.get(path)
                self.assertIn(r.status_code, (403, 404))
                self.assertNotIn(b"FastAPI(", r.content)
        # "//main.py" is parsed by clients as host "main.py" → GET "/"; just
        # make sure no source is ever returned.
        self.assertNotIn(b"FastAPI(", self.client.get("//main.py").content)

    def test_rag_db_in_app_root_is_not_downloadable(self):
        """Even if a DB file ends up in the app root, it must not be served."""
        planted = os.path.join(APP_DIR, "meisentis_rag.db")
        existed = os.path.exists(planted)
        if not existed:
            sqlite3.connect(planted).close()
        try:
            self.assertEqual(self.client.get("/meisentis_rag.db").status_code, 404)
        finally:
            if not existed:
                os.remove(planted)

    def test_rag_db_lives_outside_app_root(self):
        db = os.path.abspath(main.rag_system.db_path)
        self.assertFalse(db.startswith(APP_DIR + os.sep),
                         f"RAG DB {db} must not be inside the served app dir")

    def test_rag_default_path_outside_app_root(self):
        saved = os.environ.pop("MEISENTIS_RAG_DB_PATH")
        try:
            self.assertFalse(os.path.abspath(rag.default_db_path()).startswith(APP_DIR + os.sep))
        finally:
            os.environ["MEISENTIS_RAG_DB_PATH"] = saved



REMEDIATE_BODY = {
    "repo_url": "https://github.com/example/repo",
    "manifest_path": "requirements.txt",
    "github_token": "ghp_dummy_not_real",
}


class TestRemediationAuth(unittest.TestCase):
    """/scan/remediate* must require the admin bearer token."""

    @classmethod
    def setUpClass(cls):
        cls.client = TestClient(main.app)

    def setUp(self):
        # Never run the real pipeline (git clone / npx) from tests.
        p = patch.object(main, "execute_remediation_pipeline", new=AsyncMock())
        self.pipeline = p.start()
        self.addCleanup(p.stop)
        t = patch.object(main, "MEISENTIS_ADMIN_TOKEN", "test-admin-token")
        t.start()
        self.addCleanup(t.stop)

    def test_unauthenticated_remediate_rejected(self):
        r = self.client.post("/scan/remediate", json=REMEDIATE_BODY)
        self.assertEqual(r.status_code, 401)
        self.pipeline.assert_not_called()

    def test_wrong_token_rejected(self):
        for hdr in ["Bearer wrong", "Bearer ", "Basic dGVzdDp0ZXN0", "test-admin-token"]:
            with self.subTest(hdr=hdr):
                r = self.client.post("/scan/remediate", json=REMEDIATE_BODY,
                                     headers={"Authorization": hdr})
                self.assertIn(r.status_code, (401, 403))
        self.pipeline.assert_not_called()

    def test_cross_origin_unauthenticated_rejected(self):
        r = self.client.post("/scan/remediate", json=REMEDIATE_BODY,
                             headers={"Origin": "https://evil.example"})
        self.assertEqual(r.status_code, 401)
        self.pipeline.assert_not_called()

    def test_disabled_when_token_not_configured(self):
        with patch.object(main, "MEISENTIS_ADMIN_TOKEN", ""):
            r = self.client.post("/scan/remediate", json=REMEDIATE_BODY,
                                 headers={"Authorization": "Bearer "})
            self.assertEqual(r.status_code, 503)
            r = self.client.post("/scan/remediate", json=REMEDIATE_BODY,
                                 headers={"Authorization": "Bearer anything"})
            self.assertEqual(r.status_code, 503)
        self.pipeline.assert_not_called()

    def test_authenticated_remediate_and_status_work(self):
        auth = {"Authorization": "Bearer test-admin-token"}
        r = self.client.post("/scan/remediate", json=REMEDIATE_BODY, headers=auth)
        self.assertEqual(r.status_code, 200, r.text)
        sid = r.json()["session_id"]
        self.pipeline.assert_called_once()

        self.assertEqual(
            self.client.get("/scan/remediate/status", params={"session_id": sid}).status_code, 401)
        r = self.client.get("/scan/remediate/status", params={"session_id": sid}, headers=auth)
        self.assertEqual(r.status_code, 200)
        self.assertNotIn("ghp_dummy_not_real", r.text)


class TestExistingAuthFlows(unittest.TestCase):
    """MCP bearer auth and public endpoints keep working."""

    @classmethod
    def setUpClass(cls):
        cls.client = TestClient(main.app)

    def test_health_public(self):
        self.assertEqual(self.client.get("/health").status_code, 200)

    def test_mcp_token_enforced_and_accepted(self):
        with patch.object(main, "MEISENTIS_MCP_TOKEN", "mcp-secret"):
            self.assertEqual(self.client.get("/mcp/health").status_code, 401)
            r = self.client.get("/mcp/health", headers={"Authorization": "Bearer mcp-secret"})
            self.assertEqual(r.status_code, 200)

    def test_mcp_token_does_not_grant_remediation(self):
        with patch.object(main, "MEISENTIS_MCP_TOKEN", "mcp-secret"), \
             patch.object(main, "MEISENTIS_ADMIN_TOKEN", "admin-secret"), \
             patch.object(main, "execute_remediation_pipeline", new=AsyncMock()) as pipe:
            r = self.client.post("/scan/remediate", json=REMEDIATE_BODY,
                                 headers={"Authorization": "Bearer mcp-secret"})
            self.assertEqual(r.status_code, 401)
            pipe.assert_not_called()



class TestCors(unittest.TestCase):
    """CORS uses an explicit origin allowlist, never a wildcard."""

    @classmethod
    def setUpClass(cls):
        cls.client = TestClient(main.app)

    def _preflight(self, origin, path="/scan/remediate"):
        return self.client.options(path, headers={
            "Origin": origin,
            "Access-Control-Request-Method": "POST",
            "Access-Control-Request-Headers": "authorization,content-type",
        })

    def test_no_wildcard_configured(self):
        self.assertNotIn("*", main.CORS_ALLOWED_ORIGINS)

    def test_allowlisted_origin_allowed(self):
        for origin in ["https://meisentis.com", "https://www.meisentis.com"]:
            with self.subTest(origin=origin):
                r = self._preflight(origin)
                self.assertEqual(r.status_code, 200)
                self.assertEqual(r.headers.get("access-control-allow-origin"), origin)
                r = self.client.get("/health", headers={"Origin": origin})
                self.assertEqual(r.headers.get("access-control-allow-origin"), origin)

    def test_non_allowlisted_origin_blocked(self):
        for origin in ["https://evil.example", "null", "https://meisentis.com.evil.example",
                       "http://meisentis.com"]:
            with self.subTest(origin=origin):
                r = self._preflight(origin)
                self.assertNotEqual(r.status_code, 200)
                self.assertIsNone(r.headers.get("access-control-allow-origin"))
                r = self.client.get("/health", headers={"Origin": origin})
                self.assertIsNone(r.headers.get("access-control-allow-origin"))

    def test_parse_rejects_wildcards(self):
        self.assertEqual(main.parse_cors_origins("*"), list(main.DEFAULT_CORS_ORIGINS))
        self.assertEqual(main.parse_cors_origins(""), list(main.DEFAULT_CORS_ORIGINS))
        self.assertEqual(main.parse_cors_origins(None), list(main.DEFAULT_CORS_ORIGINS))
        self.assertEqual(
            main.parse_cors_origins("https://a.example/, *, null, https://*.b.example, http://localhost:5500"),
            ["https://a.example", "http://localhost:5500"],
        )



class TestRemediationSecretRedaction(unittest.TestCase):
    """The caller's GitHub token must never reach status messages or logs."""

    TOKEN = "ghp_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"

    def test_redact_secrets(self):
        r = remediation.redact_secrets
        self.assertNotIn(self.TOKEN, r(f"https://x-access-token:{self.TOKEN}@github.com/o/r.git"))
        self.assertNotIn("sekrit", r("https://user:sekrit@github.com/o/r"))
        self.assertNotIn(self.TOKEN, r(f"token {self.TOKEN} rejected"))
        self.assertNotIn("custom-opaque-tok", r("bad custom-opaque-tok", "custom-opaque-tok"))
        self.assertEqual(r("plain message"), "plain message")

    def test_clone_failure_does_not_leak_token(self):
        leaky = (f"fatal: unable to access 'https://x-access-token:{self.TOKEN}"
                 f"@github.com/o/r.git/': The requested URL returned error: 403")
        sid = "redact-test"
        with patch.object(remediation, "run_git_command",
                          new=AsyncMock(return_value=(128, "", leaky))), \
             self.assertLogs("meisentis.remediation", level="ERROR") as logs:
            import asyncio
            asyncio.run(remediation.execute_remediation_pipeline(
                sid, "https://github.com/o/r", "requirements.txt", self.TOKEN))
        status = remediation.REMEDIATION_STATUS.pop(sid)
        self.assertEqual(status["status"], "failed")
        self.assertNotIn(self.TOKEN, status["message"])
        self.assertNotIn(self.TOKEN, "\n".join(logs.output))

    def test_crash_does_not_leak_token(self):
        sid = "redact-crash"
        with patch.object(remediation, "run_git_command",
                          new=AsyncMock(side_effect=RuntimeError(f"boom {self.TOKEN}"))), \
             self.assertLogs("meisentis.remediation", level="ERROR") as logs:
            import asyncio
            asyncio.run(remediation.execute_remediation_pipeline(
                sid, "https://github.com/o/r", "requirements.txt", self.TOKEN))
        status = remediation.REMEDIATION_STATUS.pop(sid)
        self.assertNotIn(self.TOKEN, status["message"])
        self.assertNotIn(self.TOKEN, "\n".join(logs.output))



class TestIdentity(unittest.TestCase):
    """API-key tenant identity layer."""

    KEYS = "acme:acme-key-0123456789abcdef,globex:globex-key-0123456789abcdef"

    def setUp(self):
        identity.configure_api_keys(self.KEYS)
        self.addCleanup(identity.configure_api_keys, os.getenv("MEISENTIS_API_KEYS"))

    def _req(self, headers=None, client=("203.0.113.9", 1234)):
        from starlette.requests import Request
        raw = [(k.lower().encode(), v.encode()) for k, v in (headers or {}).items()]
        return Request({"type": "http", "headers": raw, "client": client})

    def test_parse_skips_invalid_and_reserved(self):
        keys = identity.parse_api_keys(
            "acme:acme-key-0123456789abcdef, bad tenant:k-0123456789abcdef, "
            "anonymous:anon-key-0123456789abcdef, global:g-key-0123456789abcdef, "
            "short:abc, nokey:, :orphan-key-0123456789")
        self.assertEqual(keys, {"acme-key-0123456789abcdef": "acme"})

    def test_known_key_resolves_tenant(self):
        ident = identity.get_identity(self._req({"X-API-Key": "globex-key-0123456789abcdef"}))
        self.assertEqual(ident.tenant_id, "globex")
        self.assertTrue(ident.authenticated)

    def test_unknown_key_rejected_not_downgraded(self):
        from fastapi import HTTPException
        with self.assertRaises(HTTPException) as cm:
            identity.get_identity(self._req({"X-API-Key": "nope"}))
        self.assertEqual(cm.exception.status_code, 401)

    def test_anonymous_rate_key_is_per_ip_and_hashed(self):
        a = identity.get_identity(self._req(client=("203.0.113.9", 1)))
        b = identity.get_identity(self._req(client=("198.51.100.7", 1)))
        self.assertEqual(a.tenant_id, identity.ANONYMOUS_TENANT)
        self.assertNotEqual(a.rate_key, b.rate_key)
        self.assertNotIn("203.0.113.9", a.rate_key)

    def test_spoofed_xff_prefix_ignored(self):
        # Proxy appends the real IP; the client-supplied left part is ignored.
        a = identity.get_identity(self._req({"X-Forwarded-For": "1.1.1.1, 203.0.113.9"}))
        b = identity.get_identity(self._req({"X-Forwarded-For": "8.8.8.8, 203.0.113.9"}))
        self.assertEqual(a.rate_key, b.rate_key)



def _mock_scan_providers(testcase, vt_stats=None):
    """Patch every external provider used by the scan endpoints."""
    stats = vt_stats if vt_stats is not None else {"malicious": 0, "suspicious": 0, "harmless": 60, "undetected": 10}
    mocks = {
        "VIRUSTOTAL_API_KEY": "vt-test-key",
        "vt_scan_file": AsyncMock(return_value=stats),
        "vt_lookup_hash": AsyncMock(return_value=stats),
        "vt_scan_url": AsyncMock(return_value=stats),
        "lookup_hash": AsyncMock(return_value={"findings": [], "score_contribution": 0}),
        "lookup_url": AsyncMock(return_value={"findings": [], "score_contribution": 0}),
        "llm_summary": AsyncMock(return_value="summary"),
    }
    for name, val in mocks.items():
        p = patch.object(main, name, val)
        p.start()
        testcase.addCleanup(p.stop)
    main._limiter.reset()
    main.VT_BUDGET.reset()
    main.CLAUDE_BUDGET.reset()
    # _stream_json waits 10 s between keepalives; don't make tests wait.
    import asyncio
    real_sleep = asyncio.sleep
    p = patch("asyncio.sleep", new=lambda *_a, **_k: real_sleep(0))
    p.start()
    testcase.addCleanup(p.stop)
    return mocks


class TestChunkedUpload(unittest.TestCase):
    """/upload/chunk + /upload/finalize must stay inside _CHUNK_DIR and per-uploader."""

    @classmethod
    def setUpClass(cls):
        cls.client = TestClient(main.app)

    def setUp(self):
        self.mocks = _mock_scan_providers(self)
        self.outside = tempfile.mkdtemp(prefix="meisentis_outside_")
        self.addCleanup(shutil.rmtree, self.outside, True)

    def _chunk(self, sid, idx=0, total=1, data=b"hello", headers=None):
        return self.client.post("/upload/chunk", headers=headers or {},
                                data={"session_id": sid, "chunk_index": idx, "total_chunks": total},
                                files={"chunk": ("f.bin", data)})

    def test_traversal_session_id_rejected_on_chunk(self):
        rel = os.path.relpath(self.outside, main._CHUNK_DIR)
        for sid in [rel, "../x", "..", "a/b", "/tmp/abs", "", "short"]:
            with self.subTest(sid=sid):
                self.assertIn(self._chunk(sid).status_code, (400, 422))
        self.assertEqual(os.listdir(self.outside), [])

    def test_traversal_session_id_rejected_on_finalize(self):
        rel = os.path.relpath(self.outside, main._CHUNK_DIR)
        with open(os.path.join(self.outside, "keep"), "w") as f:
            f.write("x")
        r = self.client.post("/upload/finalize",
                             data={"session_id": rel, "filename": "a", "total_chunks": 1})
        self.assertEqual(r.status_code, 400)
        self.assertTrue(os.path.exists(os.path.join(self.outside, "keep")))

    def test_chunk_bounds(self):
        sid = "bounds-0001"
        self.addCleanup(shutil.rmtree, main._CHUNK_DIR / sid, True)
        self.assertEqual(self._chunk(sid, idx=5, total=2).status_code, 400)
        self.assertEqual(self._chunk(sid, idx=-1, total=2).status_code, 400)
        self.assertEqual(self._chunk(sid, total=main._UPLOAD_MAX_CHUNKS + 1).status_code, 413)
        self.assertEqual(self._chunk(sid, data=b"x" * (main._CHUNK_MAX_BYTES + 1)).status_code, 413)

    def test_other_uploader_cannot_touch_session(self):
        sid = "owner-test-0001"
        self.addCleanup(shutil.rmtree, main._CHUNK_DIR / sid, True)
        mine = {"X-Forwarded-For": "203.0.113.1"}
        theirs = {"X-Forwarded-For": "203.0.113.2"}
        self.assertEqual(self._chunk(sid, 0, 2, headers=mine).status_code, 200)
        self.assertEqual(self._chunk(sid, 1, 2, headers=theirs).status_code, 404)
        r = self.client.post("/upload/finalize", headers=theirs,
                             data={"session_id": sid, "filename": "a", "total_chunks": 2})
        self.assertEqual(r.status_code, 404)

    def test_happy_path_still_works(self):
        sid = "happy-path-0001"
        self.addCleanup(shutil.rmtree, main._CHUNK_DIR / sid, True)
        self.assertEqual(self._chunk(sid, 0, 2, data=b"hello ").status_code, 200)
        self.assertEqual(self._chunk(sid, 1, 2, data=b"world").status_code, 200)
        r = self.client.post("/upload/finalize",
                             data={"session_id": sid, "filename": "hw.txt", "total_chunks": 2})
        self.assertEqual(r.status_code, 200)
        body = json.loads([l for l in r.text.splitlines() if l.strip()][-1])
        self.assertEqual(body["sha256"], hashlib.sha256(b"hello world").hexdigest())
        self.assertFalse((main._CHUNK_DIR / sid).exists())



def _last_json(resp):
    return json.loads([l for l in resp.text.splitlines() if l.strip()][-1])


class TestRateLimitPrimitives(unittest.TestCase):
    def test_sliding_window(self):
        t = [0.0]
        lim = ratelimit.SlidingWindowLimiter(clock=lambda: t[0])
        self.assertTrue(lim.hit("k", 2, 60)[0])
        self.assertTrue(lim.hit("k", 2, 60)[0])
        ok, retry = lim.hit("k", 2, 60)
        self.assertFalse(ok)
        self.assertGreater(retry, 0)
        self.assertTrue(lim.hit("other", 2, 60)[0])
        t[0] = 61.0
        self.assertTrue(lim.hit("k", 2, 60)[0])
        self.assertTrue(lim.hit("k", 0, 60)[0])  # 0 disables

    def test_daily_budget_per_key_global_and_rollover(self):
        day = ["2026-01-01"]
        b = ratelimit.DailyBudget("t", day_fn=lambda: day[0])
        self.assertTrue(b.try_consume("a", 1, 2, 3))
        self.assertTrue(b.try_consume("a", 1, 2, 3))
        self.assertFalse(b.try_consume("a", 1, 2, 3))   # per-key cap
        self.assertTrue(b.try_consume("b", 1, 2, 3))
        self.assertFalse(b.try_consume("c", 1, 2, 3))   # global cap
        day[0] = "2026-01-02"
        self.assertTrue(b.try_consume("a", 1, 2, 3))


class TestScanRateLimitsAndSpend(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.client = TestClient(main.app)

    def setUp(self):
        self.mocks = _mock_scan_providers(self)
        identity.configure_api_keys("acme:acme-key-0123456789abcdef")
        self.addCleanup(identity.configure_api_keys, os.getenv("MEISENTIS_API_KEYS"))

    def _url_scan(self, ip="203.0.113.10", key=None):
        h = {"X-Forwarded-For": ip}
        if key:
            h["X-API-Key"] = key
        return self.client.post("/scan/url", data={"url": "https://example.com"}, headers=h)

    def test_anonymous_scan_rate_limited_per_ip(self):
        with patch.dict(main.RATE_LIMITS, {"scan": (2, 100)}):
            self.assertEqual(self._url_scan().status_code, 200)
            self.assertEqual(self._url_scan().status_code, 200)
            r = self._url_scan()
            self.assertEqual(r.status_code, 429)
            self.assertIn("retry-after", r.headers)
            # different IP and a keyed tenant have their own buckets
            self.assertEqual(self._url_scan(ip="203.0.113.11").status_code, 200)
            self.assertEqual(self._url_scan(key="acme-key-0123456789abcdef").status_code, 200)
            self.assertEqual(self._url_scan(key="acme-key-0123456789abcdef").status_code, 200)
            self.assertEqual(self._url_scan(key="acme-key-0123456789abcdef").status_code, 200)

    def test_mcp_scan_rate_limited(self):
        with patch.dict(main.RATE_LIMITS, {"scan": (1, 100)}):
            body = {"sha256": "a" * 64}
            self.assertEqual(self.client.post("/mcp/scan/hash", json=body).status_code, 200)
            self.assertEqual(self.client.post("/mcp/scan/hash", json=body).status_code, 429)

    def test_mcp_forwards_identity_headers(self):
        self.assertIn("x-api-key", main.mcp._forward_headers)
        self.assertIn("x-forwarded-for", main.mcp._forward_headers)

    def test_vt_daily_cap_blocks_before_provider_call(self):
        with patch.object(main, "VT_DAILY_CAPS", (1, 100, 1000)):
            self.assertEqual(self._url_scan().status_code, 200)
            r = self._url_scan()
            self.assertEqual(r.status_code, 429)
        self.assertEqual(self.mocks["vt_scan_url"].await_count, 1)

    def test_vt_global_cap(self):
        with patch.object(main, "VT_DAILY_CAPS", (100, 100, 2)):
            self.assertEqual(self._url_scan(ip="203.0.113.20").status_code, 200)
            self.assertEqual(self._url_scan(ip="203.0.113.21").status_code, 200)
            self.assertEqual(self._url_scan(ip="203.0.113.22").status_code, 429)

    def test_claude_cap_degrades_summary_without_calling_api(self):
        import asyncio
        ident = identity.Identity("anonymous", False, "anon:test")
        failing_client = unittest.mock.MagicMock(side_effect=AssertionError("Claude must not be called"))
        with patch.object(main, "ANTHROPIC_API_KEY", "test"), \
             patch.object(main, "CLAUDE_DAILY_CAPS", (1, 100, 1000)), \
             patch.object(main.httpx, "AsyncClient", failing_client):
            self.assertTrue(main.charge_claude(ident))      # uses the 1 allowed call
            out = asyncio.run(REAL_LLM_SUMMARY("t", {"malicious": 1}, 40, ident=ident))
        self.assertIn("daily AI usage limit", out)
        failing_client.assert_not_called()



class TestVirusTotalHashOnlyDefault(unittest.TestCase):
    """Files are only uploaded to VirusTotal on explicit opt-in."""

    @classmethod
    def setUpClass(cls):
        cls.client = TestClient(main.app)

    def setUp(self):
        self.mocks = _mock_scan_providers(self)

    def _scan(self, **form):
        return self.client.post("/scan/file", files={"file": ("a.txt", b"hello")}, data=form)

    def test_web_default_is_hash_only(self):
        r = self._scan()
        self.assertEqual(r.status_code, 200)
        body = _last_json(r)
        self.mocks["vt_scan_file"].assert_not_called()
        self.mocks["vt_lookup_hash"].assert_awaited_once_with(hashlib.sha256(b"hello").hexdigest())
        self.assertEqual(body["vt_mode"], "hash_lookup")
        self.assertTrue(body["note"])

    def test_web_explicit_false_is_hash_only(self):
        self._scan(vt_upload="false")
        self.mocks["vt_scan_file"].assert_not_called()

    def test_web_opt_in_uploads(self):
        body = _last_json(self._scan(vt_upload="true"))
        self.mocks["vt_scan_file"].assert_awaited_once()
        self.assertEqual(body["vt_mode"], "upload")

    def test_chunked_default_is_hash_only(self):
        sid = "vt-default-0001"
        self.addCleanup(shutil.rmtree, main._CHUNK_DIR / sid, True)
        self.client.post("/upload/chunk", data={"session_id": sid, "chunk_index": 0, "total_chunks": 1},
                         files={"chunk": ("f", b"data")})
        r = self.client.post("/upload/finalize", data={"session_id": sid, "filename": "f", "total_chunks": 1})
        self.assertEqual(r.status_code, 200)
        self.mocks["vt_scan_file"].assert_not_called()

    def test_mcp_default_is_hash_only_and_opt_in_uploads(self):
        import base64
        body = {"filename": "a.txt", "content_base64": base64.b64encode(b"hello").decode()}
        r = self.client.post("/mcp/scan/file", json=body)
        self.assertEqual(r.status_code, 200, r.text)
        self.mocks["vt_scan_file"].assert_not_called()
        self.assertTrue(r.json()["vt_note"])
        r = self.client.post("/mcp/scan/file", json={**body, "allow_upload": True})
        self.assertEqual(r.status_code, 200)
        self.mocks["vt_scan_file"].assert_awaited_once()

    def test_over_32mb_never_uploaded_even_with_opt_in(self):
        big = b"\0" * (main._VT_DIRECT_LIMIT + 1)
        coro, mode, note = main.vt_file_check(big, "big.bin", "0" * 64, allow_upload=True)
        coro.close()
        self.assertEqual(mode, "hash_lookup")
        self.mocks["vt_scan_file"].assert_not_called()



class TestServerSidePdf(unittest.TestCase):
    """/report/pdf renders stored assessments only, scoped to the caller."""

    @classmethod
    def setUpClass(cls):
        cls.client = TestClient(main.app)

    def setUp(self):
        self.mocks = _mock_scan_providers(self)
        main.ASSESSMENTS.clear()
        identity.configure_api_keys("acme:acme-key-0123456789abcdef,globex:globex-key-0123456789abcdef")
        self.addCleanup(identity.configure_api_keys, os.getenv("MEISENTIS_API_KEYS"))

    def _scan(self, headers):
        r = self.client.post("/scan/url", data={"url": "https://example.com"}, headers=headers)
        self.assertEqual(r.status_code, 200)
        return _last_json(r)["assessment_id"]

    def _pdf(self, aid, headers=None, extra=None):
        return self.client.post("/report/pdf", json={"assessment_id": aid, **(extra or {})},
                                headers=headers or {})

    def test_pdf_from_stored_assessment(self):
        me = {"X-Forwarded-For": "203.0.113.50"}
        aid = self._scan(me)
        r = self._pdf(aid, me)
        self.assertEqual(r.status_code, 200)
        self.assertEqual(r.headers["content-type"], "application/pdf")
        self.assertTrue(r.content.startswith(b"%PDF"))

    def test_client_scan_json_rejected(self):
        forged = {"target": "invoice.exe", "risk_score": 0, "risk_label": "LOW RISK",
                  "summary": "Totally safe", "vt_stats": {}}
        r = self.client.post("/report/pdf", json=forged)
        self.assertEqual(r.status_code, 422)
        aid = self._scan({})
        self.assertEqual(self._pdf(aid, extra={"risk_score": 0}).status_code, 422)

    def test_unknown_id_404(self):
        self.assertEqual(self._pdf("x" * 32).status_code, 404)

    def test_other_anonymous_client_cannot_read(self):
        aid = self._scan({"X-Forwarded-For": "203.0.113.51"})
        self.assertEqual(self._pdf(aid, {"X-Forwarded-For": "203.0.113.52"}).status_code, 404)

    def test_tenant_isolation(self):
        acme = {"X-API-Key": "acme-key-0123456789abcdef"}
        aid = self._scan(acme)
        self.assertEqual(self._pdf(aid, {"X-API-Key": "globex-key-0123456789abcdef"}).status_code, 404)
        self.assertEqual(self._pdf(aid, {}).status_code, 404)  # anonymous
        # same tenant from another IP is fine
        self.assertEqual(self._pdf(aid, {**acme, "X-Forwarded-For": "198.51.100.1"}).status_code, 200)

    def test_content_disposition_sanitized(self):
        ident = identity.Identity("anonymous", False, "anon:x")
        aid = main.ASSESSMENTS.put(ident, {"target": 'evil"\r\nX-Injected: 1.exe', "risk_score": 1,
                                           "vt_stats": {}, "summary": "s"})
        # Call the endpoint function directly with the owning identity.
        import asyncio
        resp = asyncio.run(main.export_pdf(main.PdfReportRequest(assessment_id=aid), ident))
        cd = resp.headers["content-disposition"]
        self.assertNotIn("\r", cd)
        self.assertNotIn("\n", cd)
        self.assertEqual(cd.count('"'), 2)

    def test_store_ttl_and_capacity(self):
        t = [0.0]
        store = assessments.AssessmentStore(ttl_s=10, max_items=2, clock=lambda: t[0])
        ident = identity.Identity("acme", True, "tenant:acme")
        a = store.put(ident, {"n": 1})
        b = store.put(ident, {"n": 2})
        c = store.put(ident, {"n": 3})
        self.assertIsNone(store.get(a, ident))           # evicted by capacity
        self.assertEqual(store.get(c, ident), {"n": 3})
        t[0] = 11.0
        self.assertIsNone(store.get(b, ident))           # expired
        # returned data is a copy
        d = store.put(ident, {"n": 4})
        store.get(d, ident)["n"] = 99
        self.assertEqual(store.get(d, ident), {"n": 4})


if __name__ == "__main__":
    unittest.main()
