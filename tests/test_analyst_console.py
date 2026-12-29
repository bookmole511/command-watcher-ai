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
        detail = page.locator("#detail")
        self.expect(detail).to_contain_text("명령 성공")
        self.expect(detail).to_contain_text("KST")
        self.assertNotIn("al-dup", detail.inner_text())
        detail.locator("summary").first.click()
        self.expect(detail).to_contain_text("al-dup")
        self.expect(detail).to_contain_text("수신 시각")
        detail.locator("summary").first.click()
        # Full masked command with args, not just the command name.
        self.expect(page.locator("#detail")).to_contain_text("useradd -m bob")
        self.expect(page.locator("#detail")).to_contain_text("탐지 점수 91%")
        self.expect(page.locator("#detail")).to_contain_text("판정은 경보로 기록됐")
        page.fill("#triage-notes", "<img src=x onerror=alert(1)>")
        page.select_option("#triage-status", "assigned")
        page.select_option("#investigator", "alice")
        page.click("#triage-form button")
        self.expect(page.locator("#status")).to_contain_text("저장")
        self.expect(page.locator("#detail img")).to_have_count(0)
        page.select_option("#triage-status", "investigating")
        page.click("#triage-form button")
        detail = page.locator("#detail")
        self.expect(detail).to_contain_text("진행 중인 사건 있음")
        for label in ("정상", "비정상"):
            page.select_option("#triage-status", "resolved")
            if label == "정상":
                page.fill("#case-conclusion", "합성 경보로 결론")
            page.select_option("#feedback", "normal" if label == "정상" else "abnormal")
            page.click("#triage-form button")
            self.expect(detail).to_contain_text(" · " + label + " (")
            self.expect(detail).not_to_contain_text("진행 중인 사건 있음")
            if label == "정상":
                page.select_option("#triage-status", "reopened")
                page.click("#triage-form button")
                self.expect(detail).to_contain_text("재개 1회")
        self.expect(detail).to_contain_text("alice · 재개 → 종결")
        self.expect(detail).to_contain_text("계정 생성 명령")
        self.assertNotIn("POL-020", detail.inner_text())

    def test_sixty_alerts_pagination_and_representative_score(self):
        class Sixty(alerts.D02InvestigationTests):
            def setUp(self):
                super().setUp()
                with self.engine.begin() as conn:
                    for i in range(60):
                        key = f"row-{i}"
                        self._event(conn, event_id=key, scope="a", host="h1", actor="x",
                                    session=None, source=key,
                                    occurred=alerts.NOW.replace(tzinfo=None))
                        self._alert_bundle(
                            conn, scope="a", event_id=key, detection_id=key, alert_id=key,
                            publication=key if i else "pub.evt-dup.g-1",
                            grouping=key, score=i / 100 if i else 0.34)

        self.open_console(Sixty(), "alice")
        page = self.page
        rows = page.locator("#alert-rows tr")
        self.expect(page.locator("#alert-count")).to_have_text("60")
        page.select_option("#filter-sort", "score")
        self.expect(rows.first.locator("td").nth(3)).to_have_text("91%")
        scores = []
        for count in (50, 10):
            self.expect(rows).to_have_count(count)
            for row in rows.all():
                cells = row.locator("td").all_text_contents()
                self.assertEqual(cells[:2], ["h1", "useradd -m bob"])
                self.assertIn("UTC", cells[2])
                scores.append(int(cells[3].rstrip("%")))
            if count == 50:
                page.click("#next")
        self.assertEqual(scores, [91] + list(range(59, 0, -1)))
        page.select_option("#filter-score", "high")
        self.expect(rows).to_have_count(1)
        rows.first.locator("button").click()
        self.expect(page.locator("#detail h2")).to_contain_text("91%")
        self.expect(page.locator("#detail .card").first).to_contain_text("91%")
        self.assertNotIn("34%", page.locator("#detail").inner_text())
        page.get_by_text("관련 근거 1건").click()
        self.expect(page.locator("#detail")).to_contain_text("34%")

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
        self.assertNotIn("first", result.inner_text())
        self.assertIn("실패(1)", result.inner_text())
        self.assertIn("KST", result.inner_text())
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
        self.expect(result).to_contain_text("직전 동일 길이 기간")
        self.expect(result).to_contain_text("대표 사례")
        page.select_option("#kind", label="추천")
        page.click("#run")
        self.expect(result).to_contain_text("66.7%")
        self.expect(result).not_to_contain_text(reports.LEAK)
        page.set_viewport_size({"width": 390, "height": 844})
        self.assertTrue(page.evaluate("document.documentElement.scrollWidth <= innerWidth"))
        page.click('[data-view="search"]')
        page.fill("#query", "ls")
        self.expect(page.locator("#scope-field")).to_be_hidden()
        denied = page.evaluate("""async () => {
          const select = document.getElementById("scope");
          select.add(new Option("b", "b")); select.value = "b"; return select.value;
        }""")
        self.assertEqual(denied, "b")
        page.click("#run")
        self.expect(result).to_contain_text("권한")
        page.eval_on_selector("#scope", "el => el.value = 'a'")
        page.click("#run")
        self.expect(result).to_contain_text("유사도")
        self.expect(page.locator("#index-state")).to_contain_text("KST")
        self.expect(result).to_contain_text("경보와 맥락")
        result.get_by_text("경보와 맥락", exact=True).first.click()
        self.expect(result).to_contain_text("연결된 경보")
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
        cls.css = (root / "src" / "api" / "static" / "app.css").read_text(encoding="utf-8")
        cls.setup = (root / "tools" / "web-use-test" / "setup_accounts.sh").read_text(
            encoding="utf-8")

    def test_score_filter_and_sort_controls_and_params(self):
        self.assertIn('id="filter-score"', self.html)
        self.assertIn("60% 이상", self.html)
        self.assertIn("30% 미만 (낮은 점수 · 규칙 확인)", self.html)
        self.assertIn('id="filter-sort"', self.html)
        self.assertIn('<option value="recent">최신순</option>', self.html)
        self.assertIn('<option value="score">점수 높은 순</option>', self.html)
        self.assertIn('params.set("score_min", "0.6")', self.js)
        self.assertIn('params.set("score_max", "0.2999")', self.js)
        self.assertIn('params.set("sort"', self.js)

    def test_alert_list_host_command_columns(self):
        self.assertIn(
            "<tr><th>호스트</th><th>명령</th><th>실행 시각</th><th>점수</th>"
            "<th>심각도</th><th>상태</th><th>적중 규칙</th><th>담당자</th><th id=\"scope-column\" hidden>범위</th><th>근거</th></tr>", self.html)
        self.assertIn("assigneeLabel(item)", self.js)
        self.assertIn("item.host_id", self.js)
        self.assertIn("item.command", self.js)
        self.assertIn("item.occurred_at", self.js)
        self.assertIn("scorePercent(item.score)", self.js)
        # Scope/alert_id/version are detail-only, not list columns.
        self.assertNotIn("textNode(\"td\", item.scope_id)", self.js)
        self.assertNotIn("textNode(\"td\", item.alert_id)", self.js)
        self.assertNotIn("textNode(\"td\", item.version)", self.js)
        self.assertNotIn('"범위 " + alert.scope_id', self.js)

    def test_alert_list_button_and_host_stay_on_one_line(self):
        # The detail button label must not wrap ("상세 보/기") when the
        # evidence column is squeezed; nowrap makes the column take the
        # button's min-content width and flexible text columns shrink.
        self.assertIn("td button { white-space: nowrap; }", self.css)
        self.assertIn("#alert-rows td:first-child { white-space: nowrap; }", self.css)
        # Korean rule phrases wrap between words, not inside a word.
        self.assertIn("td { word-break: keep-all; }", self.css)
        self.assertIn('button.textContent = "상세 보기";', self.js)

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

    def test_single_versioned_form(self):
        self.assertEqual(self.html.count('id="triage-form"'), 1)
        self.assertNotIn('id="case-form"', self.html)
        self.assertIn('id="case-conclusion"', self.html)
        self.assertIn('case_versions: selected.case_versions', self.js)
        self.assertIn('expected_version: selected.version', self.js)

    def test_write_403_keeps_list_and_detail(self):
        # Clearing is gated on GET; write 403s surface via errorText instead.
        self.assertIn(
            'response.status === 403 && (options.method || "GET")'
            '.toUpperCase() === "GET"', self.js)
        self.assertIn(
            "권한이 없습니다. 상태 변경은 assigner, 사건 등록은 "
            "investigator 역할이 필요합니다.", self.js)
        self.assertIn("function errorText(err, fallback)", self.js)
        for caller in ("saveTriage", "openAlert", "changePage"):
            self.assertIn(caller, self.js)
        self.assertGreaterEqual(self.js.count("errorText(err,"), 3)

    def test_setup_accounts_grants_assigner(self):
        self.assertIn(
            "grant admin1   --scope \"$SCOPE\" --role assigner"
            "     --all-hosts --all-actors", self.setup)
        self.assertIn(
            "grant analyst1 --scope \"$SCOPE\" --role assigner"
            "     --all-hosts --all-actors", self.setup)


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


@skipUnless(__import__("shutil").which("node"), "node required for JS behavior test")
class TriageTransitionAndAssigneeTests(TestCase):
    """Items 9+10: the state select offers only server-allowed transitions
    (reopened only from resolved), and assignee / last changer are shown
    with the signed-in user marked "(나)"."""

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
}
const flush = async () => { for (let i = 0; i < 5; i++)
  await new Promise(resolve => setImmediate(resolve)); };
async function run(state, history) {
  const elements = {};
  let domReady = null;
  global.document = {
    getElementById(id) { return elements[id] || (elements[id] = new El("div")); },
    createElement(tag) { return new El(tag); },
    querySelectorAll() { return []; },
    addEventListener(event, fn) { if (event === "DOMContentLoaded") domReady = fn; }
  };
  const item = assignee => ({alert_id: "al-1", scope_id: "s1", host_id: "h1",
    command: "id", occurred_at: "2026-12-29T00:00:00+00:00", score: 0.9,
    severity: "High", state, assignee});
  global.fetch = async path => {
    let body;
    if (path.includes("/auth/login")) body = {access_token: "t"};
    else if (path.includes("/auth/me")) body = {username: "alice", roles: ["assigner"]};
    else if (path.includes("/alerts?")) body = {items: [item("alice"), item(null)], total: 2};
    else body = {alert_id: "al-1", scope_id: "s1", severity: "High", state,
      assignee: "bob", version: 3, notes: "", score: 0.9, history,
      case_versions: {}, evidence: []};
    return {ok: true, status: 200, json: async () => body};
  };
  eval(source);
  domReady();
  document.getElementById("username").value = "alice";
  document.getElementById("password").value = "pw";
  await document.getElementById("login-form").on_submit({preventDefault() {}});
  await flush();
  const list = document.getElementById("alert-rows").textContent;
  const row = document.getElementById("alert-rows").children[0];
  row.children[row.children.length - 1].children[0].on_click();
  await flush();
  const select = document.getElementById("triage-status");
  return {list,
    options: select.children.map(o => [o.value, o.textContent]),
    current: document.getElementById("triage-current").textContent,
    detail: document.getElementById("detail").textContent};
}
(async () => {
  const history = [
    {previous: "open", state: "assigned", by: "alice",
     at: "2026-12-29T01:02:03+00:00", feedback: null},
    {previous: "assigned", state: "investigating", by: "bob",
     at: "2026-12-29T02:03:04+00:00", feedback: null}];
  const out = {};
  for (const state of ["open", "assigned", "investigating", "resolved", "reopened"])
    out[state] = await run(state, history);
  out.no_history = await run("open", []);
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
        cls.out = json.loads(result.stdout)

    def test_only_allowed_transitions_offered(self):
        expected = {
            "open": ["assigned", "investigating", "resolved"],
            "assigned": ["investigating", "resolved", "open"],
            "investigating": ["resolved", "assigned", "open"],
            "resolved": ["reopened"],
            "reopened": ["assigned", "investigating", "resolved"],
        }
        for state, targets in expected.items():
            values = [value for value, _ in self.out[state]["options"]]
            self.assertEqual(values, [""] + targets, state)

    def test_reopened_only_from_resolved_and_return_label(self):
        for state in ("open", "assigned", "investigating", "reopened"):
            values = [value for value, _ in self.out[state]["options"]]
            self.assertNotIn("reopened", values, state)
        texts = [text for _, text in self.out["assigned"]["options"]]
        self.assertIn("신규로 되돌리기", texts)
        self.assertIn("상태 변경 없음", texts[0])

    def test_assignee_and_last_changer_with_self_marked(self):
        result = self.out["investigating"]
        self.assertIn("alice (나)", result["list"])       # own assignment
        self.assertIn("기록 없음 (배정 상태인데 담당자 미기록)", result["list"])
        self.assertIn("담당자 bob", result["current"])     # other assignee
        self.assertIn("마지막 변경 bob", result["current"])
        self.assertIn("2026-12-29 02:03:04 UTC", result["current"])
        self.assertIn("담당자 bob", result["detail"])
        self.assertIn("alice (나)", result["detail"])      # own history entry

    def test_no_history_says_so(self):
        self.assertIn("마지막 변경 기록 없음", self.out["no_history"]["current"])
