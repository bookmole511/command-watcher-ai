"""Offline browser regressions. Set WATCHER_TEST_CHROMIUM to a local executable.

Run with project-local Playwright and python -m pytest tests/test_analyst_console.py.
Intercept every browser request and dispatch it to the SQLite FastAPI test app.
"""
import os
from unittest import TestCase, skipUnless
from urllib.parse import urlsplit

from tests import test_d02_investigation as alerts
from tests import test_d05_reports as reports
from src.access.schema import index_metadata

CHROMIUM = os.getenv("WATCHER_TEST_CHROMIUM")


@skipUnless(CHROMIUM, "opt-in local Chromium + Playwright")
class ConsoleTests(TestCase):
    def open_console(self, fixture, username):
        from playwright.sync_api import sync_playwright, expect

        fixture.setUp()
        self.addCleanup(fixture.doCleanups)
        fixture.client.headers.pop("authorization", None)
        self.fixture = fixture
        driver = sync_playwright().start()
        self.addCleanup(driver.stop)
        browser = driver.chromium.launch(executable_path=CHROMIUM)
        self.addCleanup(browser.close)
        page = browser.new_page()
        errors = []
        self.addCleanup(self.assertEqual, errors, [])
        page.on("pageerror", lambda error: errors.append(str(error)))

        def handle(route):
            req = route.request
            url = urlsplit(req.url)
            if url.netloc != "testserver":
                errors.append("unexpected external request")
                route.abort()
                return
            response = fixture.client.request(
                req.method, req.url, content=req.post_data_buffer,
                headers={k: v for k, v in req.headers.items()
                         if k in ("authorization", "content-type", "if-match")})
            route.fulfill(status=response.status_code, body=response.content,
                          headers={k: v for k, v in response.headers.items()
                                   if k in ("content-type", "content-security-policy")})

        page.route("**/*", handle)
        page.goto("http://testserver/")
        page.fill("#username", username)
        page.fill("#password", alerts.PASSWORD)
        page.click("#login-form button")
        expect(page.locator("#app-card")).to_be_visible()
        self.page = page
        self.expect = expect

    def test_alert_to_case(self):
        self.open_console(alerts.D02InvestigationTests(), "alice")
        page = self.page
        page.locator("#alert-rows tr").filter(has_text="al-dup").locator("button").click()
        self.expect(page.locator("#detail")).to_contain_text("al-dup")
        # Full masked command with args, not just the command name.
        self.expect(page.locator("#detail")).to_contain_text("useradd -m bob")
        page.fill("#triage-notes", "<img src=x onerror=alert(1)>")
        page.select_option("#triage-status", "assigned")
        page.click("#triage-form button")
        self.expect(page.locator("#status")).to_contain_text("저장")
        self.expect(page.locator("#detail img")).to_have_count(0)
        page.fill("#case-summary", "합성 경보 확인")
        page.click("#case-form button")
        self.expect(page.locator("#case-result")).to_contain_text("근거")

    def test_scoped_queries_search_reports_and_expiry(self):
        from src.access.index_worker import run
        from src.tools.chroma_retriever import InvestigationIndex, LocalEmbedder
        from tests.test_e01_index import MemoryCollection
        from unittest.mock import Mock

        self.open_console(reports.Reports(), "reader")
        fixture = self.fixture
        index_metadata.create_all(fixture.engine)
        vectors = Mock()
        vectors.get_or_create_collection.return_value = MemoryCollection()
        fixture.app.state.investigation_index = InvestigationIndex(vectors, LocalEmbedder(), create=True)
        run(fixture.engine, fixture.app.state.investigation_index)
        page = self.page
        result = page.locator("#results")
        page.click('[data-view="analysis"]')
        page.fill("#query", "어제 로그")
        page.click("#run")
        self.expect(result).to_contain_text("first")
        self.expect(result).not_to_contain_text("hidden")
        self.expect(result).not_to_contain_text("other")
        page.fill("#query", "어제 오늘 로그")
        page.click("#run")
        self.expect(result).to_contain_text("해석")
        page.fill("#query", "2020-01-01 로그")
        page.click("#run")
        self.expect(result).to_contain_text("결과가 없습니다")
        page.click('[data-view="reports"]')
        page.fill("#from", "2026-03-01")
        page.fill("#until", "2026-03-02")
        page.click("#run")
        self.expect(result).to_contain_text("준수 점수")
        self.expect(result.locator("td").first).to_have_text("75")
        page.select_option("#kind", label="추천")
        page.click("#run")
        self.expect(result).to_contain_text("66.7%")
        self.expect(result).not_to_contain_text(reports.LEAK)
        page.set_viewport_size({"width": 390, "height": 844})
        self.assertTrue(page.evaluate("document.documentElement.scrollWidth <= innerWidth"))
        page.click('[data-view="search"]')
        page.fill("#query", "ls")
        page.fill("#scope", "b")
        page.click("#run")
        self.expect(result).to_contain_text("권한")
        page.fill("#scope", "a")
        page.click("#run")
        self.expect(result).to_contain_text("유사도")
        self.expect(result).not_to_contain_text("hidden")
        fixture.app.state.investigation_index.candidates = Mock(side_effect=RuntimeError(reports.LEAK))
        page.click("#run")
        self.expect(result).to_contain_text("판정할 수 없습니다")
        self.expect(result).not_to_contain_text(reports.LEAK)
        page.route("**/investigations/search", lambda route: route.fulfill(status=401, json={}))
        page.click("#run")
        self.expect(page.locator("#login-card")).to_be_visible()
        self.expect(result).to_be_empty()
        self.expect(page.locator("#query")).to_have_value("")


class FullCommandRenderingTests(TestCase):
    """Alert detail must show the full masked command like command analysis."""

    @classmethod
    def setUpClass(cls):
        from pathlib import Path
        cls.js = Path("src/api/static/app.js").read_text(encoding="utf-8")

    def test_detail_uses_full_command(self):
        self.assertIn("fullCommand(event)", self.js)
        self.assertNotIn("event.command_redacted || event.raw_text_redacted", self.js)

    def test_raw_text_preferred_then_argv_then_name(self):
        body = self.js.split("function fullCommand(event) {", 1)[1].split("}", 1)[0]
        self.assertLess(body.index("raw_text_redacted"), body.index("argv_redacted"))
        self.assertIn("Array.isArray(event.argv_redacted)", body)
        self.assertIn('return event.command_redacted || "";', self.js)

    def test_args_quoted_and_text_only(self):
        self.assertIn("quoteArg", self.js)
        self.assertNotIn("innerHTML", self.js.split("function fullCommand")[1].split("function renderDetail")[0])
