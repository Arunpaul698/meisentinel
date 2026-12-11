"""
Tests for the optional scan providers (gitleaks secrets, nuclei).

Run:  python -m unittest test_providers
Real-binary tests run only when the tool is installed (or pointed to by
MEISENTIS_GITLEAKS_PATH / MEISENTIS_NUCLEI_PATH); everything else uses
fake binaries.
"""
import asyncio
import base64
import json
import os
import shutil
import stat
import tempfile
import unittest
from unittest.mock import AsyncMock, patch

os.environ.setdefault("MEISENTIS_RAG_DB_PATH",
                      os.path.join(tempfile.mkdtemp(prefix="meisentis_prov_test_"), "rag.db"))

from fastapi.testclient import TestClient  # noqa: E402

import main  # noqa: E402
import scoring  # noqa: E402
import secrets_scan  # noqa: E402

FAKE_SECRET = "AKIAZ7Q3LXP2MDNWVH5K"
SECRET_FILE = f"aws_access_key_id = {FAKE_SECRET}\n".encode()


def _fake_binary(testcase, script: str) -> str:
    d = tempfile.mkdtemp(prefix="meisentis_fakebin_")
    testcase.addCleanup(shutil.rmtree, d, True)
    path = os.path.join(d, "fake")
    with open(path, "w") as f:
        f.write("#!/bin/sh\n" + script)
    os.chmod(path, os.stat(path).st_mode | stat.S_IEXEC)
    return path


class TestSecretsProvider(unittest.TestCase):
    def _env(self, **kw):
        p = patch.dict(os.environ, kw)
        p.start()
        self.addCleanup(p.stop)

    def test_unavailable_without_binary(self):
        self._env(MEISENTIS_GITLEAKS_PATH="")
        with patch.object(secrets_scan.shutil, "which", return_value=None):
            r = asyncio.run(secrets_scan.scan_secrets(SECRET_FILE, "a.env"))
        self.assertEqual(r["status"], "unavailable")

    def test_disabled(self):
        self._env(MEISENTIS_ENABLE_GITLEAKS="0")
        r = asyncio.run(secrets_scan.scan_secrets(SECRET_FILE, "a.env"))
        self.assertEqual(r["status"], "disabled")

    def test_report_parsing_never_includes_secret(self):
        report = json.dumps([
            {"RuleID": "aws-access-token", "File": "src/a.env", "StartLine": 1,
             "Match": FAKE_SECRET, "Secret": FAKE_SECRET},
            {"RuleID": "aws-access-token", "File": "src/a.env", "StartLine": 1,
             "Match": FAKE_SECRET, "Secret": FAKE_SECRET},  # duplicate
        ])
        findings = secrets_scan._parse_report(report, "src")
        self.assertEqual(len(findings), 1)
        self.assertNotIn(FAKE_SECRET, json.dumps(findings))
        self.assertIn("a.env line 1", findings[0]["detail"])

    def test_nonzero_exit_is_error(self):
        self._env(MEISENTIS_GITLEAKS_PATH=_fake_binary(self, "exit 3\n"))
        r = asyncio.run(secrets_scan.scan_secrets(SECRET_FILE, "a.env"))
        self.assertEqual(r["status"], "error")

    def test_timeout(self):
        self._env(MEISENTIS_GITLEAKS_PATH=_fake_binary(self, "sleep 5\n"))
        with patch.object(secrets_scan, "_TIMEOUT_S", 0.5):
            r = asyncio.run(secrets_scan.scan_secrets(SECRET_FILE, "a.env"))
        self.assertEqual(r["status"], "timeout")

    def test_runs_with_clean_env_and_no_leftovers(self):
        out = tempfile.mkdtemp(prefix="meisentis_envdump_")
        self.addCleanup(shutil.rmtree, out, True)
        script = f'env > "{out}/env"; pwd > "{out}/pwd"; echo "[]" > report.json\n'
        self._env(MEISENTIS_GITLEAKS_PATH=_fake_binary(self, script),
                  GITLEAKS_CONFIG="/attacker/config.toml", SOME_API_KEY="do-not-leak")
        r = asyncio.run(secrets_scan.scan_secrets(SECRET_FILE, "../../x.env"))
        self.assertEqual(r["status"], "ok")
        env = open(os.path.join(out, "env")).read()
        self.assertNotIn("GITLEAKS_CONFIG", env)
        self.assertNotIn("do-not-leak", env)
        self.assertFalse(os.path.exists(open(os.path.join(out, "pwd")).read().strip()))

    @unittest.skipUnless(os.getenv("MEISENTIS_GITLEAKS_PATH") or shutil.which("gitleaks"),
                         "gitleaks not installed")
    def test_real_gitleaks(self):
        import io
        import zipfile
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as z:
            z.writestr("app/settings.py", SECRET_FILE)
            z.writestr(".gitleaks.toml", "[allowlist]\npaths = ['.*']\n")
        for name, data in [("settings.env", SECRET_FILE), ("bundle.zip", buf.getvalue())]:
            with self.subTest(name):
                r = asyncio.run(secrets_scan.scan_secrets(data, name))
                self.assertEqual(r["status"], "ok")
                self.assertTrue(r["findings"])
                self.assertNotIn(FAKE_SECRET, json.dumps(r))
        clean = asyncio.run(secrets_scan.scan_secrets(b"hello", "a.txt"))
        self.assertEqual((clean["status"], clean["findings"]), ("ok", []))

    def test_scoring_uses_secrets_and_unavailable_does_not_block(self):
        vt = {"malicious": 0, "suspicious": 0, "harmless": 70, "undetected": 0}
        found = secrets_scan._result("ok", [{"severity": "medium", "signal": "secret:x", "detail": "d"}])
        a = scoring.assess_risk(vt_stats=vt, vt_status="ok", secrets=found)
        self.assertIn("secrets", a["dimensions_used"])
        self.assertGreater(a["risk_score"], 0)
        b = scoring.assess_risk(vt_stats=vt, vt_status="ok",
                                secrets=secrets_scan._result("unavailable", reason="x"))
        self.assertEqual(b["verdict"], "LOW")
        self.assertIn("secrets", b["dimensions_unavailable"])


class TestSecretsInEndpoints(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.client = TestClient(main.app)

    def setUp(self):
        main._limiter.reset()
        main.VT_BUDGET.reset()
        stats = {"malicious": 0, "suspicious": 0, "harmless": 70, "undetected": 0}
        found = secrets_scan._result("ok", [{"source": "gitleaks", "signal": "secret:aws-access-token",
                                             "detail": "Possible hard-coded secret in a.env line 1",
                                             "severity": "medium"}])
        real_sleep = asyncio.sleep
        for k, v in {"VIRUSTOTAL_API_KEY": "k", "vt_lookup_hash": AsyncMock(return_value=stats),
                     "lookup_hash": AsyncMock(return_value={"findings": [], "score_contribution": 0,
                                                            "status": "ok"}),
                     "llm_summary": AsyncMock(return_value="s"),
                     "scan_secrets": AsyncMock(return_value=found)}.items():
            p = patch.object(main, k, v)
            p.start()
            self.addCleanup(p.stop)
        p = patch("asyncio.sleep", new=lambda *_a, **_k: real_sleep(0))
        p.start()
        self.addCleanup(p.stop)

    def test_web_file_scan_includes_secrets(self):
        r = self.client.post("/scan/file", files={"file": ("a.env", SECRET_FILE)})
        body = json.loads([l for l in r.text.splitlines() if l.strip()][-1])
        self.assertEqual(body["secrets"]["status"], "ok")
        self.assertIn("secrets", body["dimensions_used"])

    def test_mcp_file_scan_wraps_secret_findings(self):
        r = self.client.post("/mcp/scan/file", json={"filename": "a.env",
                                                     "content_base64": base64.b64encode(SECRET_FILE).decode()})
        self.assertEqual(r.status_code, 200, r.text)
        det = r.json()["secrets"]["findings"][0]["detail"]
        self.assertTrue(det.startswith("<scanned_content>") and det.endswith("</scanned_content>"))
        self.assertIn("secrets", r.json()["dimensions_run"])


if __name__ == "__main__":
    unittest.main()
