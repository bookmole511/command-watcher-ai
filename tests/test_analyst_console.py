"""Offline browser regressions. Set WATCHER_TEST_CHROMIUM to a local executable.

Run with project-local Playwright and python -m pytest tests/test_analyst_console.py.
Intercept every browser request and dispatch it to the SQLite FastAPI test app.
"""
import os
from pathlib import Path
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
        page.locator("#alert-rows tr").filter(has_text="useradd -m bob").locator("button").click()
        self.expect(page.locator("#detail")).to_contain_text("al-dup")
        self.expect(page.locator("#detail")).to_contain_text("탐지 점수 91%")
        self.expect(page.locator("#detail")).to_contain_text("판정은 경보로 기록됐")
        page.fill("#triage-notes", "<img src=x onerror=alert(1)>")
        page.select_option("#triage-status", "assigned")
        page.click("#triage-form button")
        self.expect(page.locator("#status")).to_contain_text("저장")
        self.expect(page.locator("#detail img")).to_have_count(0)
        page.fill("#case-summary", "합성 경보 확인")
        page.click("#case-form button")
        self.expect(page.locator("#case-result")).to_contain_text("근거")
        self.expect(page.locator("#case-close-form")).to_be_visible()
        page.fill("#case-conclusion", "합성 경보로 결론")
        page.click("#case-close-form button")
        self.expect(page.locator("#case-result")).to_contain_text("결론 등록 완료")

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


class StaticConsoleTests(TestCase):
    """Source-level regressions that run without Chromium."""

    @classmethod
    def setUpClass(cls):
        root = Path(__file__).resolve().parent.parent
        cls.html = (root / "templates" / "index.html").read_text(encoding="utf-8")
        cls.js = (root / "src" / "api" / "static" / "app.js").read_text(encoding="utf-8")
        cls.setup = (root / "tools" / "web-use-test" / "setup_accounts.sh").read_text(
            encoding="utf-8")

    def test_score_filter_and_sort_controls_and_params(self):
        self.assertIn('id="filter-score"', self.html)
        self.assertIn("60% 이상", self.html)
        self.assertIn("30% 미만 규칙 경보", self.html)
        self.assertIn('id="filter-sort"', self.html)
        self.assertIn('<option value="recent">최신순</option>', self.html)
        self.assertIn('<option value="score">점수 높은 순</option>', self.html)
        self.assertIn('params.set("score_min", "0.6")', self.js)
        self.assertIn('params.set("score_max", "0.2999")', self.js)
        self.assertIn('params.set("sort"', self.js)

    def test_alert_list_host_command_columns(self):
        self.assertIn(
            "<tr><th>호스트</th><th>명령</th><th>실행 시각</th><th>점수</th>"
            "<th>심각도</th><th>상태</th><th>근거</th></tr>", self.html)
        self.assertIn("item.host_id", self.js)
        self.assertIn("item.command", self.js)
        self.assertIn("item.occurred_at", self.js)
        self.assertIn("scorePercent(item.score)", self.js)
        # Scope/alert_id/version are detail-only, not list columns.
        self.assertNotIn("textNode(\"td\", item.scope_id)", self.js)
        self.assertNotIn("textNode(\"td\", item.alert_id)", self.js)
        self.assertNotIn("textNode(\"td\", item.version)", self.js)
        self.assertIn('"범위 " + alert.scope_id', self.js)

    def test_detail_score_guidance_strings(self):
        # No threshold is stored with a detection, so guidance derives
        # from the stored decision/rule hits and asserts no cutoff or
        # forced-alert cause.
        for text in (
                "탐지 점수 ",
                "판정은 경보로 기록됐고 규칙 적중이 함께 있습니다",
                "점수만으로 경보 사유를 확정할 수 없습니다",
                "저장된 근거만으로 점수 기준을 확인할 수 없습니다",
                "규칙 적중이 기록됐습니다",
                "저장된 판정·규칙 근거를 확인하세요",
                "심각도는 적중 규칙의 위험 등급이라 점수와 따로 정해집니다",
                "누락 신호: "):
            self.assertIn(text, self.js)
        self.assertIn("detection.missing_signals", self.js)
        self.assertIn('detection.decision === "alert"', self.js)
        self.assertNotIn("임계값", self.js)
        self.assertNotIn("강제 경보", self.js)
        self.assertNotIn("score >= 0.6", self.js)

    def test_help_text_and_case_close_form(self):
        self.assertIn(
            "정상 확인이면 메모 남기고 해결로. 비정상이면 사건 등록하면 "
            "경보가 자동으로 조사 중이 됩니다.", self.html)
        self.assertIn(
            "사건 등록은 근거를 고정하는 정식 조사 기록입니다. "
            "결론을 등록하면 경보가 자동으로 해결됩니다.", self.html)
        self.assertIn('id="case-close-form"', self.html)
        self.assertIn('id="case-close-id"', self.html)
        self.assertIn('id="case-conclusion"', self.html)
        self.assertIn("사건 결론 등록", self.html)
        self.assertIn('"/api/v2/cases/" + encodeURIComponent(currentCaseId)', self.js)
        self.assertIn('method: "PATCH"', self.js)
        self.assertIn('status: "closed"', self.js)
        self.assertIn('summary: $("case-conclusion").value', self.js)
        # The conclusion PATCH carries the case version seen at creation,
        # so a stale conclusion is rejected instead of overwriting.
        self.assertIn("currentCaseVersion = created.version", self.js)
        self.assertIn("expected_version: currentCaseVersion", self.js)
        self.assertIn("created.alert_state", self.js)
        self.assertIn("closed.alert_states", self.js)

    def test_write_403_keeps_list_and_detail(self):
        # Clearing is gated on GET; write 403s surface via errorText instead.
        self.assertIn(
            'response.status === 403 && (options.method || "GET")'
            '.toUpperCase() === "GET"', self.js)
        self.assertIn(
            "권한이 없습니다. 상태 변경은 assigner, 사건 등록은 "
            "investigator 역할이 필요합니다.", self.js)
        self.assertIn("function errorText(err, fallback)", self.js)
        for caller in ("saveTriage", "registerCase", "openAlert", "changePage"):
            self.assertIn(caller, self.js)
        self.assertGreaterEqual(self.js.count("errorText(err,"), 4)

    def test_setup_accounts_grants_assigner(self):
        self.assertIn(
            "grant admin1   --scope \"$SCOPE\" --role assigner"
            "     --all-hosts --all-actors", self.setup)
        self.assertIn(
            "grant analyst1 --scope \"$SCOPE\" --role assigner"
            "     --all-hosts --all-actors", self.setup)
