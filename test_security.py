"""
Security regression tests (Phase 0).

Run:  python -m unittest test_security
Does not call any external API.
"""
import os
import shutil
import sqlite3
import tempfile
import unittest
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


if __name__ == "__main__":
    unittest.main()
