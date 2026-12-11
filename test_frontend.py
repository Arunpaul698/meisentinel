"""
Browser regression tests for portal.html / dashboard.html rendering.

Covers: scan targets and labels are rendered as text (no HTML injection),
and an INCONCLUSIVE verdict is never shown as clean / auto-resolved.

Run:  python -m unittest test_frontend
Skipped when Playwright (or its Chromium) is not available; it is a dev
tool only and is not in requirements.txt.
"""
import functools
import http.server
import json
import os
import threading
import unittest

try:
    from playwright.sync_api import sync_playwright
except ImportError:  # pragma: no cover
    sync_playwright = None

ROOT = os.path.dirname(os.path.abspath(__file__))
XSS_TARGET = '<img src=x onerror="window.__pwned=1">evil.exe'
XSS_LABEL = '<img src=y onerror="window.__pwned=2">'


class TestSiteCopy(unittest.TestCase):
    """Claims the service cannot back up must not appear in public pages."""
    PAGES = ("index.html", "landing.html", "portal.html", "dashboard.html", "oauth.html", "rag.html")

    def test_no_zero_data_retention_claim(self):
        import re
        pat = re.compile(r"data\s+retained|zero\s+data\s+retention|0\s+data\s+retained|no\s+data\s+(is\s+)?retained", re.I)
        for page in self.PAGES:
            with self.subTest(page):
                text = re.sub(r"<[^>]+>", " ", open(os.path.join(ROOT, page), encoding="utf-8").read())
                self.assertIsNone(pat.search(text))


@unittest.skipIf(sync_playwright is None, "playwright not installed")
class TestFrontendRendering(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        class Quiet(http.server.SimpleHTTPRequestHandler):
            def log_message(self, *a):
                pass

        handler = functools.partial(Quiet, directory=ROOT)
        cls.srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler)
        threading.Thread(target=cls.srv.serve_forever, daemon=True).start()
        cls.base = f"http://127.0.0.1:{cls.srv.server_address[1]}"
        cls.pw = sync_playwright().start()
        try:
            cls.browser = cls.pw.chromium.launch(args=["--no-proxy-server"])
        except Exception as exc:  # pragma: no cover
            cls.pw.stop()
            cls.srv.shutdown()
            raise unittest.SkipTest(f"chromium unavailable: {exc}")

    @classmethod
    def tearDownClass(cls):
        cls.browser.close()
        cls.pw.stop()
        cls.srv.shutdown()

    def _page(self):
        ctx = self.browser.new_context()
        self.addCleanup(ctx.close)
        # Block all off-origin requests (fonts, the real backend).
        ctx.route("**/*", lambda r: r.continue_() if r.request.url.startswith(self.base) else r.abort())
        page = ctx.new_page()
        errors = []
        page.on("pageerror", lambda e: errors.append(str(e)))
        self.addCleanup(lambda: self.assertEqual(errors, []))
        return page

    def _render(self, page, data):
        page.goto(f"{self.base}/portal.html")
        page.evaluate("d => renderResult(d)", data)
        page.wait_for_timeout(100)

    def test_portal_target_and_label_rendered_as_text(self):
        page = self._page()
        self._render(page, {"target": XSS_TARGET, "type": "file", "risk_score": 80,
                            "risk_label": XSS_LABEL, "verdict": "HIGH", "vt_stats": {}})
        self.assertIsNone(page.evaluate("window.__pwned"))
        self.assertEqual(page.locator("#result-card img").count(), 0)
        self.assertIn(XSS_TARGET, page.locator("#res-target").inner_text())
        self.assertIn(XSS_LABEL, page.locator("#res-badge").inner_text())

    def test_portal_inconclusive_is_not_auto_resolved(self):
        page = self._page()
        self._render(page, {"target": "x.exe", "type": "file", "risk_score": 0,
                            "risk_label": "INCONCLUSIVE", "verdict": "INCONCLUSIVE", "vt_stats": {}})
        text = page.locator("#verdict-label").inner_text()
        self.assertIn("INCONCLUSIVE", text)
        self.assertNotIn("AUTO-RESOLVED", page.locator("#res-verdict").inner_text())
        self.assertIn("inconc", page.locator("#res-badge").get_attribute("class"))
        saved = json.loads(page.evaluate("localStorage.getItem('meisentis_scans')"))
        self.assertEqual(saved[0]["verdict"], "INCONCLUSIVE")

    def test_portal_low_still_auto_resolved(self):
        page = self._page()
        self._render(page, {"target": "ok.txt", "type": "file", "risk_score": 3,
                            "risk_label": "LOW RISK", "verdict": "LOW", "vt_stats": {}})
        self.assertEqual(page.locator("#verdict-label").inner_text(), "AUTO-RESOLVED")

    def test_dashboard_escapes_history_and_counts_inconclusive_for_review(self):
        page = self._page()
        page.goto(f"{self.base}/dashboard.html")
        now = "2026-01-01T00:00:00.000Z"
        scans = [
            {"id": 1, "target": XSS_TARGET, "type": '<img src=z onerror="window.__pwned=3">',
             "score": 0, "label": "INCONCLUSIVE", "verdict": "INCONCLUSIVE", "timestamp": now},
            {"id": 2, "target": "clean.txt", "type": "FILE", "score": 2, "label": "LOW RISK",
             "verdict": "LOW", "timestamp": now},
        ]
        scans = [dict(s, timestamp=page.evaluate("new Date().toISOString()")) for s in scans]
        page.evaluate("s => localStorage.setItem('meisentis_scans', JSON.stringify(s))", scans)
        page.reload()
        page.wait_for_timeout(1500)  # KPI count-up animation
        self.assertIsNone(page.evaluate("window.__pwned"))
        self.assertEqual(page.locator("#scan-tbody img, #activity-feed img").count(), 0)
        self.assertIn(XSS_TARGET[:30], page.locator("#scan-tbody").inner_text())
        self.assertEqual(page.locator("#scan-tbody .s-inconc").count(), 1)
        self.assertEqual(page.locator("#kpi-auto").inner_text(), "1")
        self.assertEqual(page.locator("#kpi-review").inner_text(), "1")


if __name__ == "__main__":
    unittest.main()
