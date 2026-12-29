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


class UnavailableReasonRenderingTests(TestCase):
    """Static checks: unavailable reports must show why, not a generic error."""

    @classmethod
    def setUpClass(cls):
        from pathlib import Path
        cls.js = Path("src/api/static/app.js").read_text(encoding="utf-8")
        start = cls.js.index("function renderUnavailable")
        end = cls.js.index("function renderResults")
        cls.segment = cls.js[start:end]

    def test_collection_gap_reason_in_korean(self):
        self.assertIn("수집 구간에 빈 곳이 있어 판정할 수 없습니다.", self.js)

    def test_missing_source_reasons(self):
        for text in ("수집 상태를 확인할 수 없어", "이벤트 자료를 조회할 수 없어",
                     "규칙 적중 자료를 조회할 수 없어"):
            self.assertIn(text, self.js)

    def test_unavailable_status_rendered_not_thrown(self):
        branch = self.js.index('data.status === "unavailable"')
        throw = self.js.index('!["complete", "empty"].includes(data.status)')
        self.assertLess(branch, throw)
        self.assertIn("renderUnavailable(data)", self.js)

    def test_partial_counts_labeled_reference_without_score(self):
        self.assertIn("참고 수치 (판정 불가)", self.segment)
        self.assertNotIn('"score"', self.segment)
        self.assertNotIn("success_rate_display", self.segment)


@skipUnless(__import__("shutil").which("node"), "node required for JS behavior test")
class Unavailable503BehaviorTests(TestCase):
    """Execute app.js under a DOM stub: a 503 structured unavailable report
    must render its reason, not fall into the generic-error catch.

    Regression: api() threw on the 503 before renderResults/renderUnavailable
    could run, so collection_gap showed only the generic message. The
    static checks above could not catch that ordering bug.
    """

    HARNESS = r"""
const fs = require("fs");
const source = fs.readFileSync(process.argv[2], "utf8");
class El {
  constructor(tag) {
    this.tag = tag; this.children = []; this._text = ""; this.value = "";
    this.hidden = false; this.disabled = false; this.dataset = {};
    this.classList = {toggle() {}, add() {}, remove() {}};
  }
  appendChild(child) { this.children.push(child); return child; }
  replaceChildren(...children) { this.children = children; this._text = ""; }
  set textContent(value) { this._text = value == null ? "" : String(value); this.children = []; }
  get textContent() {
    return this._text + this.children.map(child => child.textContent).join(" ");
  }
  addEventListener(event, fn) { this["on_" + event] = fn; }
  setAttribute() {}
  reset() {}
  focus() {}
  createTHead() { return new El("thead"); }
  createTBody() { const body = new El("tbody"); this.children.push(body); return body; }
  insertRow() { const row = new El("tr"); this.children.push(row); return row; }
  insertCell() { const cell = new El("td"); this.children.push(cell); return cell; }
}
async function run(body) {
  const elements = {};
  let domReady = null;
  global.document = {
    getElementById(id) { return elements[id] || (elements[id] = new El("div")); },
    createElement(tag) { return new El(tag); },
    querySelectorAll() { return []; },
    addEventListener(event, fn) { if (event === "DOMContentLoaded") domReady = fn; }
  };
  global.fetch = async () => ({ok: false, status: 503, json: async () => body});
  eval(source);
  domReady();
  document.getElementById("query").value = "감사";
  await document.getElementById("request").on_submit({preventDefault() {}});
  return document.getElementById("results").textContent;
}
(async () => {
  const scenarios = {
    audit_gap: {status: "unavailable", score: null, compliance: {
      incomplete_sources: ["collection_gap"], total_events: 10,
      matched_events: 1, rule_hit_count: 2, quarantined_events: 0, score: 55}},
    recommendation_gap: {status: "unavailable", recommendation: {
      incomplete_sources: ["collection_gap"],
      summary_stats: {total_events: 10, success_count: 7,
                      failure_count: 1, unknown: 2}}},
    generic_503: {status: "unavailable", score: null,
                  code: "WORKFLOW_UNAVAILABLE", retryable: true,
                  message: "Request failed."},
    unknown_code: {status: "unavailable", compliance: {
      incomplete_sources: ["evil_code_xyz"], total_events: 10}},
    mixed_codes: {status: "unavailable", compliance: {
      incomplete_sources: ["collection_gap", "evil_code_xyz"],
      total_events: 10}}
  };
  const out = {};
  for (const [name, body] of Object.entries(scenarios)) out[name] = await run(body);
  console.log(JSON.stringify(out));
})().catch(error => { console.error(error); process.exit(1); });
"""

    @classmethod
    def setUpClass(cls):
        import json
        import subprocess
        import tempfile
        from pathlib import Path
        with tempfile.NamedTemporaryFile(
                "w", suffix=".js", delete=False, encoding="utf-8") as harness:
            harness.write(cls.HARNESS)
            harness_path = harness.name
        try:
            result = subprocess.run(
                ["node", harness_path, "src/api/static/app.js"],
                capture_output=True, text=True, timeout=60)
        finally:
            Path(harness_path).unlink(missing_ok=True)
        if result.returncode != 0:
            raise AssertionError("node harness failed: " + result.stderr)
        cls.text = json.loads(result.stdout)

    def test_503_audit_collection_gap_reason_rendered(self):
        text = self.text["audit_gap"]
        self.assertIn("판정 불가", text)
        self.assertIn("수집 구간에 빈 곳이 있어 판정할 수 없습니다.", text)
        self.assertIn("참고 수치 (판정 불가)", text)
        self.assertNotIn("잠시 후 다시 시도하세요", text)
        self.assertNotIn("준수 점수", text)
        self.assertNotIn("55", text)

    def test_503_recommendation_collection_gap_reason_rendered(self):
        text = self.text["recommendation_gap"]
        self.assertIn("수집 구간에 빈 곳이 있어 판정할 수 없습니다.", text)
        self.assertNotIn("잠시 후 다시 시도하세요", text)
        self.assertNotIn("성공률", text)

    def test_generic_503_stays_generic_failure(self):
        text = self.text["generic_503"]
        self.assertIn("잠시 후 다시 시도하세요", text)
        self.assertNotIn("수집 구간", text)

    def test_unknown_reason_code_not_rendered(self):
        for name in ("unknown_code", "mixed_codes"):
            self.assertNotIn("evil_code_xyz", self.text[name], name)
        self.assertIn("잠시 후 다시 시도하세요", self.text["unknown_code"])
        self.assertIn("수집 구간에 빈 곳", self.text["mixed_codes"])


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
