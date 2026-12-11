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

# Isolate the RAG DB and configure auth/CORS BEFORE importing main, since
# main reads these at import time.
_TMP = tempfile.mkdtemp(prefix="meisentis_sec_test_")
os.environ["MEISENTIS_RAG_DB_PATH"] = os.path.join(_TMP, "rag.db")
os.environ.setdefault("MEISENTIS_ADMIN_TOKEN", "test-admin-token")
os.environ.pop("MEISENTIS_CORS_ORIGINS", None)

from fastapi.testclient import TestClient  # noqa: E402

import main  # noqa: E402
import rag  # noqa: E402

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


if __name__ == "__main__":
    unittest.main()
