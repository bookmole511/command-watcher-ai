(function () {
  let scopes = [];
  function timestamp(value) {
    if (!value) return "시각 기록 없음";
    const d = new Date(value);
    if (!Number.isFinite(d.getTime())) return "시각 형식 확인 필요";
    const fmt = date => date.toISOString().slice(0, 19).replace("T", " ");
    return fmt(new Date(d.getTime() + 32400000));
  }

  function exitLabel(code) {
    return code == null ? "종료 코드 미수집" : code === 0 ? "명령 성공" : "명령 실패";
  }

  function account(name, id) {
    return typeof name === "string" && name.trim() && name !== id &&
      !/^(?:unknown|[a-f0-9-]{32,}|sha\d+:.*)$/i.test(name) ? name : "계정명 확인 불가";
  }

  function fold(root, title) {
    const box = document.createElement("details");
    box.appendChild(textNode("summary", title));
    root.appendChild(box);
    return box;
  }

  function ruleName(id) {
    return /^POL-\d{3}$/.test(id) && policy[Number(id.slice(4))] || "등록된 정책 규칙 적중";
  }

  async function showIndex() {
    const current = sessionGen;
    const node = $("index-state");
    node.textContent = "색인 확인 중…";
    try {
      const status = await api("/api/v2/console/index", {headers: authHeaders()});
      if (view !== "search" || current !== sessionGen || !token) return;
      node.textContent = status.last_indexed
        ? "허용 범위의 마지막 색인 반영 · " + timestamp(status.last_indexed)
        : "열람 가능한 색인 기록 없음 · 색인 실행과 수집 상태를 확인하세요.";
    } catch (err) {
      if (view === "search" && current === sessionGen) node.textContent = "색인 상태 확인 불가";
    }
  }

  function contextButton(root, scope, eventId, title) {
    if (!scope || !eventId) return;
    const button = textNode("button", title);
    button.type = "button";
    root.appendChild(button);
    const panel = document.createElement("div");
    root.appendChild(panel);
    button.onclick = async () => {
      panel.replaceChildren();
      button.disabled = true;
      try {
        const data = await api("/api/v2/console/context?" +
          new URLSearchParams({scope_id: scope, event_id: eventId}), {headers: authHeaders()});
        panel.appendChild(textNode("p", account(data.actor_name) + " · " + (data.command || "명령 기록 없음")));
        if (!data.timeline.length) panel.appendChild(textNode("p", "같은 세션에서 확인 가능한 전후 기록 없음"));
        for (const item of data.timeline) panel.appendChild(textNode("p",
          (item.before ? "이전 " : "이후 ") + timestamp(item.at) + " · " + (item.command || "명령 기록 없음")));
        for (const [key, heading] of [["linked", "연결된 경보"], ["previous", "같은 계정·호스트의 이전 경보"]]) {
          panel.appendChild(textNode("h4", heading + (data[key].length ? " (최대 5건)" : " · 조회 가능한 기록 없음")));
          for (const ref of data[key]) {
            const link = textNode("button", stateLabel(ref) + " · " + timestamp(ref.at));
            link.type = "button";
            link.onclick = () => { selectView("alerts"); openAlert(ref.alert_id, scope); };
            link.className = "context-link"; panel.appendChild(link);
          }
        }
      } catch (err) {
        panel.textContent = errorText(err, "삭제 또는 권한 변경 등으로 근거를 확인할 수 없습니다.");
      } finally { button.disabled = false; }
    };
  }

  var token = null;
  var currentUser = null;
  var selected = null;
  var sessionGen = 0;
  var resetting = false;
  var controller = typeof AbortController !== "undefined" ? new AbortController() : null;

  const labels = {
    complete: "판정 완료", partial: "일부 근거로 판정", undetermined: "판정 보류",
    open: "신규", assigned: "배정", investigating: "조사 중", resolved: "종결", reopened: "재개",
    Low: "낮음", Medium: "보통", High: "높음", Critical: "긴급",
    generated: "AI 설명", queued: "대기", running: "생성 중", unavailable: "사용 불가",
    deferred_capacity: "용량 보류 · 고정 근거", busy: "처리 지연 · 고정 근거",
    fallback: "고정 근거 설명 (AI 설명 미사용)", dead: "재시도 종료 · 고정 근거"
  };

  function label(value) {
    return Object.hasOwn(labels, value) ? labels[value] : value;
  }

  // Server-enforced transitions (investigation.py ALERT_TRANSITIONS).
  // The select offers only these targets; "reopened" appears solely from
  // "resolved". Order follows the screen-information design table.
  const transitions = {
    open: ["assigned", "investigating", "resolved"],
    assigned: ["investigating", "resolved", "open"],
    investigating: ["resolved", "assigned", "open"],
    resolved: ["reopened"],
    reopened: ["assigned", "investigating", "resolved"]
  };

  function transitionLabel(from, to) {
    return to === "open" && from !== "open" ? "신규로 되돌리기" : label(to);
  }

  // Assignee / changer display. The signed-in user is marked "(나)" so
  // "my turn" is visible without comparing names by eye.
  function personLabel(name, emptyText) {
    if (!name) return emptyText;
    return name === currentUser ? name + " (나)" : name;
  }

  function lastChangeText(history) {
    if (!history.length) return "마지막 변경 기록 없음";
    const last = history[history.length - 1];
    const at = last.at ? " · " + String(last.at).replace("T", " ")
      .replace("+00:00", " UTC") : "";
    return "마지막 변경 " + personLabel(last.by, "변경자 미상") + at;
  }

  function stateLabel(alert) {
    if (alert.state !== "resolved") return label(alert.state);
    return alert.outcome === "abnormal" ? "종결 · 문제 확정" :
      alert.outcome === "normal" ? "종결 · 정상" :
      alert.outcome === "unknown" ? "종결 · 판단 불가" : "종결 · 판단 기록 없음";
  }
  function assigneeLabel(alert) {
    if (alert.assignee) return personLabel(alert.assignee, "없음");
    return ["assigned","investigating"].includes(alert.state) ? "기록 없음 (배정 상태인데 담당자 미기록)" : "없음";
  }
  function currentSummary(alert, history) {
    return "현재: " + stateLabel(alert) + " · 담당자 " + assigneeLabel(alert) + " · " + lastChangeText(history);
  }

  function populateTransitions(alert) {
    const select = $("triage-status");
    const keep = textNode("option",
      "상태 변경 없음 (현재: " + label(alert.state) + ")");
    keep.value = "";
    const options = [keep];
    for (const target of transitions[alert.state] || []) {
      const option = textNode("option", transitionLabel(alert.state, target));
      option.value = target;
      options.push(option);
    }
    select.replaceChildren(...options);
    select.value = "";
  }

  function effectiveStatus() {
    return $("triage-status").value || (selected && selected.state);
  }

  let view = "alerts";
  let requestId = 0;
  let offset = 0;
  let listId = 0;
  let detailId = 0;
  const titles = {
    analysis: ["명령 분석", "기간과 조회 대상을 적으세요. 날짜는 UTC 기준입니다.", "분석할 질문"],
    search: ["의미 검색", "권한이 있는 이벤트 중 유사한 명령을 최대 6건 표시합니다.", "검색어"],
    reports: ["감사·추천", "기간을 지정하지 않으면 최근 30일을 조회합니다.", ""]
  };
  const columns = {
    occurred_at: "실행 시각", timestamp: "시각", scope_id: "범위",
    host_id: "호스트", user_name: "사용자", total_uses: "사용 횟수", command: "명령",
    exit_code: "종료 코드", event_count: "건수", user_count: "사용자 수",
    unknown_exit: "종료 미상", excluded_raw_text: "문자열 제외", failed_count: "실패",
    command_count: "명령 수", client_ip: "접속 IP", access_count: "접속 수",
    rule_id: "규칙", severity: "심각도", total_events: "전체", matched_events: "적중 이벤트",
    rule_hit_count: "규칙 적중", score: "준수 점수", quarantined_events: "격리",
    success_count: "성공", failure_count: "실패", unknown: "미상",
    success_rate_display: "성공률", similarity: "유사도", linked: "처리 내역"
  };

  function selectView(name) {
    view = name;
    requestId++;
    $("request").reset();
    $("run").disabled = false;
    $("results").replaceChildren();
    $("examples").replaceChildren();
    setStatus("");
    document.querySelectorAll("[data-view]").forEach(button => {
      button.setAttribute("aria-pressed", String(button.dataset.view === name));
    });
    $("alerts").hidden = name !== "alerts";
    $("workspace").hidden = name === "alerts";
    $("index-state").hidden = name !== "search";
    if (name === "alerts") return;
    if (name === "search") showIndex();
    const report = name === "reports";
    $("report-fields").hidden = !report;
    $("question").hidden = report;
    $("query").required = !report;
    $("scope-field").hidden = name !== "search" || scopes.length <= 1;
    [$("heading").textContent, $("hint").textContent, $("prompt").textContent] = titles[name];
    if (name === "analysis") {
      $("examples").appendChild(textNode("p", "기간 + 대상 계정 + 명령 + 결과 조건으로 질문하세요. 계열 추측 대신 구체적인 명령을 사용하세요."));
      for (const sample of ["어제 실패 건수", "최근 7일 로그", "종료 코드 미상"]) {
        const button = textNode("button", sample);
        button.type = "button";
        button.className = "secondary";
        button.onclick = () => { $("query").value = sample; $("query").focus(); };
        $("examples").appendChild(button);
      }
    }
  }

  // Only documented public columns. Never render arbitrary response objects.
  function table(rows, keys = Object.keys(columns), target = $("results")) {
    if (!rows.length) return;
    const fields = keys.filter(key => (key !== "scope_id" || scopes.length > 1) && rows.some(row => Object.hasOwn(row, key)));
    if (!fields.length) return;
    const wrap = document.createElement("div");
    wrap.className = "table-wrap";
    const grid = document.createElement("table");
    const header = grid.createTHead().insertRow();
    for (const key of fields) header.appendChild(textNode("th", columns[key]));
    const body = grid.createTBody();
    for (const row of rows) {
      const tr = body.insertRow();
      for (const key of fields) {
        const val = row[key];
        const cell = tr.insertCell();
        if (key === "linked") contextButton(cell, row.scope_id, row.event_id, "경보와 맥락");
        else if (key === "exit_code") cell.textContent = exitLabel(val);
        else if (key === "timestamp" || key === "occurred_at") cell.textContent = timestamp(val);
        else if (key === "user_name") cell.textContent = account(val, row.actor_id);
        else cell.textContent = val == null || typeof val === "object" ? "기록 없음" : String(val);
      }
    }
    wrap.appendChild(grid);
    target.appendChild(wrap);
  }

  const unavailableReasons = {
    collection_gap: "수집 구간에 빈 곳이 있어 판정할 수 없습니다.",
    collection: "수집 상태를 확인할 수 없어 판정할 수 없습니다.",
    events: "이벤트 자료를 조회할 수 없어 판정할 수 없습니다.",
    rule_hits: "규칙 적중 자료를 조회할 수 없어 판정할 수 없습니다."
  };

  // A structured unavailable report is the only 503 body whose reasons may
  // be shown, and only allowlisted reason codes are ever rendered. A
  // generic 503 (code/message only, no report) stays a generic failure.
  function structuredUnavailable(data) {
    if (!data || typeof data !== "object") return false;
    if (data.status !== "unavailable" && data.status !== "partial") return false;
    const report = data.compliance || data.recommendation;
    if (!report || typeof report !== "object") return false;
    return Array.isArray(report.incomplete_sources)
      && report.incomplete_sources.some(code => Object.hasOwn(unavailableReasons, code));
  }

  function renderUnavailable(data) {
    const root = $("results");
    const report = data.compliance || data.recommendation || {};
    root.appendChild(textNode("h2", "판정 불가"));
    const codes = Array.isArray(report.incomplete_sources)
      ? [...new Set(report.incomplete_sources.filter(
          code => Object.hasOwn(unavailableReasons, code)))] : [];
    if (codes.length) {
      for (const code of codes) {
        root.appendChild(textNode("p", unavailableReasons[code]));
      }
    } else {
      root.appendChild(textNode("p", "자료를 확인할 수 없어 판정할 수 없습니다."));
    }
    // Partial counts are reference only; never present a score or rate
    // derived from incomplete sources as a verdict.
    const audit = data.compliance;
    const rec = data.recommendation;
    if (audit && audit.total_events != null) {
      const ref = fold(root, "참고 수치 (판정 불가) · 판정에 쓸 수 없음");
      table([audit], ["total_events", "matched_events", "rule_hit_count", "quarantined_events"], ref);
    } else if (rec && rec.summary_stats && rec.summary_stats.total_events != null) {
      const ref = fold(root, "참고 수치 (판정 불가) · 판정에 쓸 수 없음");
      table([rec.summary_stats], ["total_events", "success_count", "failure_count", "unknown"], ref);
    }
  }

  function renderResults(data) {
    const root = $("results");
    root.replaceChildren();
    if (data.status === "clarification_needed") {
      root.textContent = "질문을 해석하지 못했습니다. 기간과 조회 대상을 구체적으로 지정하세요.";
      return;
    }
    if (data.status === "unavailable" || data.status === "partial") {
      renderUnavailable(data);
      return;
    }
    if (!["complete", "empty"].includes(data.status)) throw new Error();
    root.appendChild(textNode("h2", data.status === "empty" ? "조건에 맞는 결과가 없습니다." :
      "조회 결과 · " + data.result_count + "건"));
    if (data.start_utc && data.end_utc_exclusive) {
      root.appendChild(textNode("p", timestamp(data.start_utc) + " ~ " + timestamp(data.end_utc_exclusive) + " (종료 시각 제외)"));
    }
    if (data.analysis_id) fold(root, "분석 식별자").appendChild(textNode("p", "결과 재조회 번호 · " + data.analysis_id));
    if (data.conditions) {
      const c = data.conditions;
      const filters = [c.user_name && "계정 " + account(c.user_name), c.host_id && "호스트 " + c.host_id,
        c.command_filter && "명령 필터 적용", c.exit_code != null && exitLabel(c.exit_code),
        ({success:"성공", failure:"실패", unknown:"종료 코드 미수집"})[c.outcome],
        c.limit && "최대 " + c.limit + "건"].filter(Boolean);
      root.appendChild(textNode("p", "조회 조건 · " + (filters.join(" · ") || "허용 범위 전체")));
    }
    if (data.collection === "gap" || data.collection === "unknown")
      root.appendChild(textNode("p", data.collection === "gap" ?
        "수집 공백이 있어 일부 자료만 포함될 수 있습니다." : "수집 구간의 완전성을 확인할 수 없습니다."));
    const audit = data.compliance;
    const rec = data.recommendation;
    if (audit || rec) {
      root.appendChild(textNode("p", data.summary));
      const stats = (audit || rec).summary_stats;
      if (audit) {
        table([audit], ["score", "total_events", "matched_events", "rule_hit_count", "quarantined_events"]);
        root.appendChild(textNode("p", "준수 점수는 격리 제외 전체 이벤트 중 규칙에 적중하지 않은 비율입니다. 한 이벤트의 여러 적중은 한 번만 셉니다."));
        if (audit.score != null) root.appendChild(textNode("p", data.previous_score == null ?
          "직전 동일 길이 기간은 비교 자료가 부족하거나 판정할 수 없습니다." :
          "직전 동일 길이 기간 " + data.previous_score + "점 · 변화 " +
          (audit.score - data.previous_score).toFixed(2) + "점"));
        const violations = new Map();
        for (const hit of audit.violations || []) {
          if (!violations.has(hit.rule_id)) violations.set(hit.rule_id, {hit, count:0});
          violations.get(hit.rule_id).count++;
        }
        for (const [id, {hit, count}] of violations) {
          root.appendChild(textNode("p", ruleName(id) + " · " + count + "건"));
          contextButton(root, hit.scope_id, hit.event_id, "대표 사례");
          fold(root, "규칙 식별자").appendChild(textNode("p", "정책 조회 코드 · " + id));
        }
      } else {
        table([stats], ["total_events", "success_count", "failure_count", "unknown", "success_rate_display"]);
        root.appendChild(textNode("h3", "허용 범위의 추천 명령"));
        if (!rec.global_top_reliable.length) root.appendChild(textNode("p", "추천 기준에 맞는 명령이 없습니다."));
        root.appendChild(textNode("p", "조회 기간 내 허용 범위 전체에서 종료 코드가 있는 시도 2건 이상, 성공률 70% 이상인 읽기 전용 명령입니다."));
        table(rec.global_top_reliable, ["command", "total_uses", "success_rate_display", "unknown"]);
      }
    } else if (view === "search") {
      table(data.items.map(item => {
        const {scope_id, event_id, occurred_at_ts} = item.metadata;
        const similarity = item.similarity_score;
        return {scope_id, event_id, host_id:item.metadata.host_id, user_name:item.user_name,
          command:item.content, linked:true, occurred_at:new Date(occurred_at_ts * 1000).toISOString(),
          similarity:similarity.toFixed(3) + (similarity >= 0.8 ? " (높음)" : " (보통)")};
      }));
      root.appendChild(textNode("p", "높음은 유사도 0.8 이상을 구분하는 화면 표시이며 위험도와 무관합니다."));
      const ids = fold(root, "검색 기록 식별자");
      data.items.forEach((item, i) => ids.appendChild(textNode("p", (i + 1) + "행의 원본 이벤트 번호 · " + item.metadata.event_id)));
    } else {
      table(data.items);
      const withIds = data.items.filter(item => item.event_id);
      if (withIds.length) {
        const ids = fold(root, "명령 기록 식별자");
        withIds.forEach((item, i) => ids.appendChild(textNode("p", (i+1) + "행 원본 번호 · " + item.event_id)));
      }
    }
  }

  async function submitRequest(event) {
    event.preventDefault();
    const id = ++requestId;
    const root = $("results");
    const search = view === "search";
    const payload = {query: $("query").value.trim()};
    if (view === "reports") {
      const start = $("from").value, end = $("until").value;
      if ((start && !end) || (!start && end) || start > end) {
        root.textContent = "시작일과 종료일을 순서대로 모두 지정하세요.";
        return;
      }
      payload.query = (start ? start + " ~ " + end + " " : "") + $("kind").value;
    }
    if (!payload.query) {
      root.textContent = "조회할 내용을 입력하세요.";
      return;
    }
    if (search && $("scope").value.trim()) payload.scope_id = $("scope").value.trim();
    root.textContent = "조회 중…";
    $("run").disabled = true;
    try {
      const data = await api(search ? "/api/v2/investigations/search" : "/api/v2/analyses", {
        method: "POST", headers: authHeaders({"Content-Type": "application/json"}),
        body: JSON.stringify(payload)
      });
      if (id === requestId) renderResults(data);
    } catch (err) {
      if (id !== requestId || ignoreFailure(err)) return;
      // Unavailable reports arrive as HTTP 503 with a structured body;
      // render their allowlisted reasons instead of the generic failure.
      // Any other 503 is a generic failure and shows no report reasons.
      if (err.status === 503 && structuredUnavailable(err.body)) {
        root.replaceChildren();
        renderUnavailable(err.body);
        return;
      }
      root.textContent = err.status === 403 ? "조회 권한이 없습니다." :
        err.status === 422 ? "입력 형식을 확인하세요." :
        "자료를 확인할 수 없어 판정할 수 없습니다. 잠시 후 다시 시도하세요.";
    } finally {
      if (id === requestId) $("run").disabled = false;
    }
  }

  function $(id) { return document.getElementById(id); }

  function setStatus(message, isError) {
    var el = $("status");
    el.textContent = message || "";
    el.className = isError ? "error" : "muted";
  }

  function bumpSession() {
    sessionGen += 1;
    if (controller) controller.abort();
    controller = typeof AbortController !== "undefined" ? new AbortController() : null;
    return sessionGen;
  }

  function staleError() {
    var error = new Error("stale");
    error.stale = true;
    return error;
  }

  function authHeaders(extra) {
    var headers = extra || {};
    if (token) headers.Authorization = "Bearer " + token;
    return headers;
  }

  function resetOnUnauthorized() {
    if (resetting) return;
    resetting = true;
    try {
      bumpSession();
      token = null;
      selected = null;
      clearSessionUi();
      setStatus("로그인이 필요합니다.", true);
    } finally {
      resetting = false;
    }
  }

  async function api(path, options) {
    var gen = sessionGen;
    options = options || {};
    options.cache = "no-store";
    if (controller) options.signal = controller.signal;
    var response;
    try {
      response = await fetch(path, options);
    } catch (err) {
      if (err && err.name === "AbortError") throw staleError();
      throw err;
    }
    if (gen !== sessionGen) throw staleError();
    var body = null;
    try { body = await response.json(); } catch (err) { body = null; }
    if (gen !== sessionGen) throw staleError();
    if (response.status === 401) {
      resetOnUnauthorized();
      var unauthorized = new Error(body && body.message ? body.message : "로그인이 필요합니다.");
      unauthorized.status = 401;
      unauthorized.code = body && body.code;
      throw unauthorized;
    }
    // A read 403 means the visible list/detail may exceed the caller's
    // scope, so clear them. A write 403 (e.g. triage without the assigner
    // role) must keep the list and detail the user is working on.
    if (response.status === 403 && (options.method || "GET").toUpperCase() === "GET") {
      clearReviews();
      clearDetail();
      $("alert-rows").replaceChildren();
      $("alert-count").textContent = "—";
    }
    if (!response.ok) {
      var message = body && body.message ? body.message : "Request failed.";
      var error = new Error(message);
      error.status = response.status;
      error.code = body && body.code;
      error.body = body;
      throw error;
    }
    return body;
  }

  function showApp(visible) {
    $("welcome").hidden = visible;
    $("login-card").classList.toggle("hidden", visible);
    $("app-card").classList.toggle("hidden", !visible);
    $("session-actions").classList.toggle("hidden", !visible);
  }

  function clearDetail() {
    detailId++;
    selected = null;
    $("actions").hidden = true;
    $("case-conclusion").value = "";
    $("investigator").replaceChildren();
    $("feedback").value = "";
    $("detail").replaceChildren();
    var empty = document.createElement("p");
    empty.className = "muted";
    empty.textContent = "경보 목록에서 상세 보기를 선택하면 근거가 표시됩니다.";
    $("detail").appendChild(empty);
  }

  let reviewRevision = 0;
  function clearReviews() {
    reviewRevision++;
    const root = $("review-results");
    if (root) root.replaceChildren();
  }

  async function showReviews(decision) {
    clearReviews();
    const revision = reviewRevision;
    const root = $("review-results");
    try {
      if (decision) await api("/api/v2/feedback", {
        method: "POST", headers: authHeaders({"Content-Type": "application/json"}),
        body: JSON.stringify(decision)
      });
      if (revision !== reviewRevision) return;
      const report = await api("/api/v2/feedback", {headers: authHeaders()});
      if (revision !== reviewRevision) return;
      function link(item, title) {
        const b = textNode("button", title);
        b.type = "button";
        b.onclick = () => openAlert(item.alert_id, item.scope_id);
        root.appendChild(b);
      }
      root.appendChild(textNode("h3", "승인된 유사 경보 묶음 · " + report.groups.length + "개"));
      for (const group of report.groups) {
        root.appendChild(textNode("p", (group.priority ? "우선 검토" : "승인 예외 참고") +
          " · " + group.host + " · " + group.command + " · " + group.alert_ids.length + "건"));
        group.alert_ids.forEach((alert_id, i) => link({alert_id, scope_id: group.scope_id}, "경보 " + (i+1)));
      }
      root.appendChild(textNode("h3", "규칙 적중 경보 중 정상 확정 비율"));
      root.appendChild(textNode("p", "현재 조회 가능한 전체 적중 경보 기준입니다. 미해결도 분모에 포함하며 승인 여부와 별도로 집계합니다."));
      for (const r of report.rates) {
        const name = /^POL-\d{3}$/.test(r.rule) && policy[Number(r.rule.slice(4))];
        root.appendChild(textNode("p", r.scope_id + " · " + (name || "정책 규칙") +
          " (" + r.rule + " / " + r.rule_version + ") · " + r.normal + "/" + r.total +
          "건 · " + (100*r.normal/r.total).toFixed(1) + "%"));
      }
      root.appendChild(textNode("h3", "판단 검토 · " + report.candidates.length + "건"));
      for (const c of report.candidates) {
        const status = {pending:"검토 대기", approved:"승인", rejected:"반려", expired:"적용 종료"};
        root.appendChild(textNode("p", (c.feedback === "normal" ? "정상 · 예외 제안" : "비정상 · 우선 검토 제안") +
          " · " + c.scope_id + " · " + c.host + " · " + (c.command || "명령 기록 없음") +
          " · 제안 " + c.proposer + " · " + status[c.decision] +
          (c.reviewer ? " · 검토 " + c.reviewer + " " + c.reviewed_at : "") +
          (c.evidence_count > 1 ? " · 복수 근거로 묶음 제외" : "")));
        link(c, "근거 확인");
        if (!c.can_review) continue;
        for (const result of ["approved", "rejected"]) {
          const btn = textNode("button", status[result]);
          btn.type = "button";
          btn.onclick = () => {
            const {alert_id, scope_id, version, evidence_key} = c;
            showReviews({alert_id, scope_id, version, evidence_key, decision: result});
          };
          root.appendChild(btn);
        }
      }
    } catch (err) {
      if (revision === reviewRevision && !ignoreFailure(err))
        root.textContent = errorText(err, "검토 결과를 확인할 수 없습니다. 목록을 다시 조회하세요.");
    }
  }

  function clearSessionUi() {
    clearReviews();
    token = null;
    offset = 0;
    listId++;
    selectView("alerts");
    $("page").textContent = "";
    $("who").textContent = "";
    scopes = [];
    $("scope").replaceChildren();
    $("filter-assignment").value = "";
    $("index-state").textContent = "";
    $("password").value = "";
    $("alert-rows").replaceChildren();
    $("alert-count").textContent = "0";
    $("filter-status").value = "";
    $("filter-severity").value = "";
    $("filter-score").value = "";
    $("filter-sort").value = "recent";
    $("triage-notes").value = "";
    currentUser = null;
    $("triage-status").replaceChildren();
    $("triage-current").textContent = "";
    clearDetail();
    showApp(false);
  }

  function textNode(tag, value) {
    var el = document.createElement(tag);
    el.textContent = value == null ? "" : String(value);
    return el;
  }

  function alertUrl(alertId, scopeId) {
    var path = "/api/v2/alerts/" + encodeURIComponent(alertId);
    if (scopeId) path += "?scope_id=" + encodeURIComponent(scopeId);
    return path;
  }

  function ignoreFailure(err) {
    return err && (err.stale || err.status === 401);
  }

  // Korean, actionable error text. Server messages are shown only when they
  // are already Korean; anything else falls back to the caller's message.
  function errorText(err, fallback) {
    if (err && err.status === 403) {
      var text = "권한이 없습니다. 상태 변경은 assigner, 사건 등록은 investigator 역할이 필요합니다.";
      return err.code ? text + " (" + err.code + ")" : text;
    }
    if (err && err.status === 412) return "경보가 변경됐습니다. 다시 불러오세요.";
    if (err && err.status === 422) return "입력 형식을 확인하세요.";
    if (err && err.message && /[가-힣]/.test(err.message)) return err.message;
    return fallback;
  }

  function scorePercent(score) {
    return typeof score === "number" && isFinite(score)
      ? Math.round(score * 100) + "%" : "점수 기록 없음";
  }

  async function login(event) {
    event.preventDefault();
    bumpSession();
    try {
      var result = await api("/api/v2/auth/login", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          username: $("username").value,
          password: $("password").value
        })
      });
      token = result.access_token;
      $("password").value = "";
      $("alert-rows").replaceChildren();
      $("alert-count").textContent = "0";
      $("triage-notes").value = "";
      clearDetail();
      var me = await api("/api/v2/auth/me", { headers: authHeaders() });
      currentUser = me.username;
      $("who").textContent = me.username + " (" + me.roles.join(", ") + ")";
      scopes = me.scopes || [];
      $("scope-column").hidden = scopes.length < 2;
      for (const scope of ["", ...scopes]) {
        const option = textNode("option", scope || "허용 범위 전체");
        option.value = scope;
        $("scope").appendChild(option);
      }
      showApp(true);
      setStatus("로그인했습니다.");
      try { await refreshAlerts(); } catch (err) {
        if (!ignoreFailure(err)) setStatus("경보 목록을 불러오지 못했습니다.", true);
      }
    } catch (err) {
      if (ignoreFailure(err)) return;
      clearSessionUi();
      setStatus("요청을 처리할 수 없습니다. 권한과 연결 상태를 확인하세요.", true);
    }
  }

  async function logout() {
    var previous = token;
    var gen = bumpSession();
    clearSessionUi();
    $("username").value = "";
    var failed = false;
    var message = "로그아웃했습니다.";
    try {
      if (previous) {
        var response = await fetch("/api/v2/auth/logout", {
          method: "POST",
          headers: { Authorization: "Bearer " + previous }
        });
        if (!response.ok) {
          failed = true;
          message = "서버 로그아웃에 실패해 화면에서 세션을 지웠습니다. Sign out failed. Local session cleared.";
        }
      }
    } catch (err) {
      failed = true;
      message = "서버 로그아웃에 실패해 화면에서 세션을 지웠습니다. Sign out failed. Local session cleared.";
    }
    if (gen !== sessionGen) return;
    setStatus(message, failed);
  }

  async function refreshAlerts() {
    const current = ++listId;
    var params = new URLSearchParams({limit: 50, offset});
    $("alert-rows").replaceChildren();
    $("alert-count").textContent = "—";
    $("page").textContent = "";
    $("prev").disabled = $("next").disabled = true;
    if ($("filter-assignment").value) params.set("assignment", $("filter-assignment").value);
    if ($("filter-status").value) params.set("status", $("filter-status").value);
    if ($("filter-severity").value) params.set("severity", $("filter-severity").value);
    if ($("filter-score").value === "high") params.set("score_min", "0.6");
    if ($("filter-score").value === "rule") params.set("score_max", "0.2999");
    params.set("sort", $("filter-sort").value || "recent");
    var data = await api("/api/v2/alerts?" + params.toString(), { headers: authHeaders() });
    if (current !== listId) return;
    if (data.items.some(item => ["host_id", "command", "occurred_at", "score"].some(
      key => !Object.hasOwn(item, key)))) {
      throw new Error("경보 요약이 누락됐습니다. API와 화면 버전을 확인하고 다시 조회하세요.");
    }
    $("prev").disabled = offset === 0;
    $("next").disabled = offset >= 10000 || offset + 50 >= data.total;
    $("page").textContent = data.items.length ? (offset / 50 + 1) + "쪽" : "조회된 경보 없음";
    var body = $("alert-rows");
    body.replaceChildren();
    $("alert-count").textContent = String(data.total);
    data.items.forEach(function (item) {
      var tr = document.createElement("tr");
      tr.appendChild(textNode("td", item.host_id || "호스트 기록 없음"));
      tr.appendChild(textNode("td", item.command || "명령 기록 없음"));
      tr.appendChild(textNode("td", timestamp(item.occurred_at)));
      tr.appendChild(textNode("td", scorePercent(item.score)));
      tr.appendChild(textNode("td", label(item.severity)));
      tr.appendChild(textNode("td", stateLabel(item) + (item.reopen_count ? " · 재개 " + item.reopen_count + "회" : "")));
      tr.appendChild(textNode("td", (item.rule_ids || []).map(ruleName).join(", ") || "적중 기록 없음"));
      tr.appendChild(textNode("td", assigneeLabel(item)));
      if (scopes.length > 1) tr.appendChild(textNode("td", String(item.scope_id)));
      var action = document.createElement("td");
      var button = document.createElement("button");
      button.type = "button";
      button.className = "secondary";
      button.textContent = "상세 보기";
      button.addEventListener("click", function () { openAlert(item.alert_id, item.scope_id); });
      action.appendChild(button);
      tr.appendChild(action);
      body.appendChild(tr);
    });
  }

  async function openAlert(alertId, scopeId) {
    clearDetail();
    const id = detailId;
    try {
      const detail = await api(alertUrl(alertId, scopeId), { headers: authHeaders() });
      if (id !== detailId) return;
      selected = detail;
      $("actions").hidden = false;
      $("detail").focus();
      renderDetail(selected);
      setStatus("경보를 불러왔습니다.");
    } catch (err) {
      if (ignoreFailure(err)) return;
      setStatus(errorText(err, "경보를 불러오지 못했습니다. 잠시 후 다시 시도하세요."), true);
    }
  }

  function renderExplanation(explanation) {
    // Detector explanation display states. Only "generated" may show model
    // text; fallback states show fallback_text; queued/running/unavailable
    // show neither, even if a payload carried text. textContent only.
    var fallbackStates = ["fallback", "deferred_capacity", "busy", "dead"];
    var knownStates = fallbackStates.concat(
      ["generated", "queued", "running", "unavailable"]);
    var status = explanation && knownStates.indexOf(explanation.status) !== -1
      ? explanation.status : "unavailable";
    var block = document.createElement("div");
    block.className = "explanation";
    block.appendChild(textNode("p", "설명 상태 · " + label(status)));
    var body = null;
    if (status === "generated") body = explanation.text;
    else if (fallbackStates.indexOf(status) !== -1) body = explanation.fallback_text;
    if (body) block.appendChild(textNode("p", body));
    if (explanation && explanation.error_code) {
      const code = String(explanation.error_code);
      block.appendChild(textNode("p", code.includes("model_mismatch")
        ? "AI 설명은 모델 이름이 설정과 달라 제외됐습니다. 위 고정 근거로 판단하세요. 새 경보부터는 설정 이름이 자동 적용됩니다."
        : "생성된 설명을 사용할 수 없습니다. 판정 근거를 확인하세요."));
    }
    return block;
  }

  function quoteArg(arg) {
    var value = String(arg);
    if (value && !/[\s'"\\]/.test(value)) return value;
    return "'" + value.replace(/'/g, "'\\''") + "'";
  }

  // Full masked command, matching command analysis: raw text when stored,
  // otherwise the masked argv (argv[0] is the command name). Falls back to
  // the command name when argv is null/missing.
  function fullCommand(event) {
    if (event.raw_text_redacted) return event.raw_text_redacted;
    if (Array.isArray(event.argv_redacted) && event.argv_redacted.length) {
      return event.argv_redacted.map(quoteArg).join(" ");
    }
    return event.command_redacted || "";
  }

  // Detector rules/catalog.py. Describe the match, not an inferred outcome.
  const policy = [
    "", "시스템 루트 삭제 시도", "홈 디렉터리 삭제 시도", "전체 쓰기 권한 부여",
    "하위 파일까지 전체 권한 부여", "다운로드 후 셸 실행", "다운로드 후 셸 실행",
    "다운로드 후 셸 실행", "다운로드 후 셸 실행", "출력을 셸로 전달", "출력을 셸로 전달",
    "암호 정보 파일 참조", "관리자 권한 설정 파일 참조", "네트워크 명령 실행",
    "네트워크 명령 실행", "외부 연결 셸 패턴", "파일 시스템 생성", "디스크 덮어쓰기",
    "프로세스 대량 생성 패턴", "명령 이력 삭제", "계정 생성 명령", "관리자 권한 설정 편집"
  ];

  function updateResolution() {
    $("assignment-target").hidden = $("triage-status").value !== "assigned";
    const resolving = effectiveStatus() === "resolved";
    const closing = resolving && selected && Object.keys(selected.case_versions || {}).length > 0;
    $("resolution").hidden = !resolving;
    $("conclusion-field").hidden = !closing;
    $("case-conclusion").required = Boolean(closing); $("feedback").required = Boolean(resolving);
    $("transition-help").textContent = closing ? "결론을 저장하면 사건이 종료됩니다." :
      $("triage-status").value === "investigating" ? "열린 사건이 없으면 새 사건을 등록합니다." :
      resolving ? "해결 판단을 기록합니다. 자동 학습되지 않습니다." : "상태와 메모를 저장합니다.";
  }

  function renderDetail(alert) {
    var root = $("detail");
    root.replaceChildren();
    root.appendChild(textNode("h2", "경보 상세 · 최고 점수 " + scorePercent(alert.score)));
    root.appendChild(textNode("p", "심각도 " + label(alert.severity) + " · 상태 " + stateLabel(alert)));
    if (alert.account_confirmed_count) root.appendChild(textNode("p", "이 계정 최근 30일 문제 확정 " + alert.account_confirmed_count + "건"));
    const history = alert.history || [];
    root.appendChild(textNode("p", currentSummary(alert, history)));
    $("triage-current").textContent = currentSummary(alert, history);
    const related = [];
    const ordered = [...(alert.evidence || [])].reverse().sort((a, b) =>
      (b.detection.score ?? -1) - (a.detection.score ?? -1));
    ordered.forEach(function (item, index) {
      var block = document.createElement("div");
      block.className = "card";
      var event = item.event || {};
      var detection = item.detection || {};
      block.appendChild(textNode("h3", index ? "관련 근거" : "대표 근거 · 최고 점수 기준"));
      block.appendChild(textNode("p", "호스트 " + event.host_id + " · 계정 " +
        account(event.actor_name, event.actor_id) + " · " + timestamp(event.occurred_at)));
      block.appendChild(textNode("p", fullCommand(event) || "마스킹 명령 기록 없음"));
      block.appendChild(textNode("p", exitLabel(event.exit_code) + " · " +
        (labels[detection.status] || "판정 상태 확인 불가")));
      const rules = Array.isArray(detection.rule_ids) ? detection.rule_ids :
        (item.rule_hits || []).map(hit => hit.rule_id);
      block.appendChild(textNode("p", rules.map(ruleName).join(", ") || "일치 규칙 기록 없음"));
      // Score guidance from stored fields only. No threshold or
      // per-signal contribution is stored with the detection, so the
      // text reports the stored decision and rule hits without
      // asserting a numeric cutoff or a forced-alert cause.
      var score = detection.score;
      var hasRuleHits = (item.rule_hits || []).length > 0;
      block.appendChild(textNode("p", "탐지 점수 " + scorePercent(score) +
        (score == null ? " · 점수 기록 없음" : " · 높을수록 이례적인 패턴을 뜻하며 발생 확률이 아닙니다.")));
      block.appendChild(textNode("p",
        detection.decision === "alert" && hasRuleHits
          ? "판정은 경보로 기록됐고 규칙 적중이 함께 있습니다. 점수만으로 경보 사유를 확정할 수 없습니다" :
        detection.decision === "alert"
          ? "판정은 경보로 기록됐습니다. 저장된 근거만으로 점수 기준을 확인할 수 없습니다" :
        hasRuleHits
          ? "규칙 적중이 기록됐습니다. 저장된 판정과 규칙 근거를 함께 확인하세요" :
          "저장된 판정·규칙 근거를 확인하세요"));
      block.appendChild(textNode("p",
        "심각도는 적중 규칙의 위험 등급이라 점수와 따로 정해집니다"));
      var missing = detection.missing_signals || [];
      if (missing.length) {
        block.appendChild(textNode("p", "누락 신호: " + missing.length + "개 · 일부 근거로 판정했습니다."));
      }
      block.appendChild(renderExplanation(item.explanation));
      contextButton(block, event.scope_id, event.event_id, "같은 세션 전후 명령과 이전 경보");
      const ids = fold(block, "기술 식별자 보기");
      for (const [field, value] of [
        ["경보 · 장애 문의 시 사용할 고유 번호", alert.alert_id],
        ["이벤트 · 원본 명령 실행 기록 번호", event.event_id],
        ["판정 · 탐지 판단의 고유 번호", detection.detection_id],
        ["계정 식별자 · 계정명과 구분하는 내부 값", event.actor_id],
        ["세션 · 같은 접속의 실행 묶음", event.session_id],
        ["기준선 세대 · 비교한 평소 패턴의 버전", detection.generation],
        ["규칙 코드 · 위 정책 설명의 내부 번호", rules.join(", ")],
        ["수신 시각 · 실행 시각과 비교해 지연 확인", timestamp(event.received_at)],
        ["규칙 버전 · 판정에 사용한 규칙 집합", detection.rule_version]
      ]) ids.appendChild(textNode("p", field + " — " + (value || "기록 없음")));
      if (index === 0) root.appendChild(block);
      else related.push(block);
    });
    const reopened = history.filter(h => h.state === "reopened" ||
      (h.previous === "resolved" && h.state === "investigating")).length;
    root.appendChild(textNode("h3", "처리 이력 · 기록 시작 이후 재개 " + reopened + "회"));
    if (!history.length) root.appendChild(textNode("p", "기록된 변경 없음"));
    history.forEach(h => {
      const feedback = h.feedback === "normal" ? " · 종결 결과: 정상" : h.feedback === "abnormal" ? " · 종결 결과: 문제 확정" : h.feedback === "unknown" ? " · 종결 결과: 판단 불가" : "";
      root.appendChild(textNode("p", timestamp(h.at) +
        " · " + personLabel(h.by, "변경자 미상") + " · " + label(h.previous) + " → " + label(h.state) + feedback));
    });
    if (Object.keys(alert.case_versions || {}).length) root.appendChild(textNode("p", "진행 중인 사건 있음"));
    if (alert.notes) {
      var notes = document.createElement("div");
      notes.className = "card";
      WatcherSafe.setSafeMarkdown(notes, alert.notes);
      root.appendChild(notes);
    }
    for (const c of alert.conclusions || []) {
      root.appendChild(textNode("p", "사건 결론 · " + timestamp(c.at) + " · " + (c.summary || "기록 없음")));
    }
    if (Object.keys(alert.case_versions || {}).length > 1 || alert.state === "resolved") {
      for (const [id, version] of Object.entries(alert.case_versions || {})) {
        const section = fold(root, "열린 사건의 결론 등록");
        const title = textNode("p", "사건 정보 확인 중");
        section.appendChild(title);
        const url = "/api/v2/cases/" + encodeURIComponent(id);
        const input = document.createElement("textarea");
        input.setAttribute("aria-label", "개별 사건 결론");
        input.maxLength = 4096;
        const save = textNode("button", "이 사건 종료 및 연결 경보 해결");
        save.disabled = true;
        section.appendChild(input);
        section.appendChild(save);
        api(url + "?" + new URLSearchParams({scope_id:alert.scope_id}), {headers:authHeaders()})
          .then(c => {
            title.textContent = c.title + " · " + timestamp(c.created_at);
            save.disabled = c.version !== version;
          }).catch(() => { title.textContent = "사건을 다시 조회하세요."; });
        save.onclick = async () => {
          if (!input.value.trim() || selected !== alert) return;
          save.disabled = true;
          try {
            await api(url, {method:"PATCH", headers:authHeaders({"Content-Type":"application/json"}),
              body:JSON.stringify({scope_id:alert.scope_id, expected_version:version,
                summary:input.value.trim(), status:"closed"})});
            if (selected !== alert) return;
            await openAlert(alert.alert_id, alert.scope_id);
            await refreshAlerts();
          } catch (err) {
            if (!ignoreFailure(err)) setStatus(errorText(err, "사건 상태를 다시 확인하세요."), true);
          }
        };
      }
    }
    if (related.length) {
      const group = fold(root, "관련 근거 " + related.length + "건");
      related.forEach(block => group.appendChild(block));
    }
    $("investigator").replaceChildren();
    const choices = alert.eligible_investigators || [];
    for (const name of ["", ...choices]) {
      const option = textNode("option", name || (choices.length ? "변경하지 않음" : "배정 가능한 조사자 없음"));
      option.value = name;
      $("investigator").appendChild(option);
    }
    populateTransitions(alert);
    $("feedback").value = "";
    $("case-conclusion").value = "";
    updateResolution();
    $("triage-notes").value = alert.notes || "";
  }

  async function saveTriage(event) {
    event.preventDefault();
    if (!selected) return;
    if (!selected.case_versions || !Array.isArray(selected.history)) {
      setStatus("서버가 통합 처리를 지원하지 않습니다. API 버전을 확인하세요.", true);
      return;
    }
    if (effectiveStatus() === "resolved" && Object.keys(selected.case_versions).length > 1) {
      setStatus("진행 중인 사건이 여러 건입니다. 각 사건에서 결론을 등록하세요.", true);
      return;
    }
    try {
      const id = detailId;
      const updated = await api(alertUrl(selected.alert_id, selected.scope_id), {
        method: "PATCH",
        headers: authHeaders({
          "Content-Type": "application/json",
          "If-Match": '"' + selected.version + '"'
        }),
        body: JSON.stringify({
          expected_version: selected.version,
          workflow: true,
          assignee: $("triage-status").value === "assigned" ? $("investigator").value || null : null,
          case_versions: selected.case_versions,
          conclusion: $("case-conclusion").required ? $("case-conclusion").value : null,
          feedback: $("resolution").hidden ? null : $("feedback").value || null,
          status: effectiveStatus(),
          notes: $("triage-notes").value
        })
      });
      if (id !== detailId) return;
      clearReviews();
      selected = updated;
      renderDetail(selected);
      await refreshAlerts();
      setStatus("상태를 저장했습니다.");
    } catch (err) {
      if (ignoreFailure(err)) return;
      setStatus(errorText(err, "상태를 저장하지 못했습니다. 잠시 후 다시 시도하세요."), true);
    }
  }

  document.addEventListener("DOMContentLoaded", function () {
    if ($("review-refresh")) $("review-refresh").onclick = () => showReviews();
    $("login-form").addEventListener("submit", login);
    $("logout").addEventListener("click", logout);
    $("request").addEventListener("submit", submitRequest);
    document.querySelectorAll("[data-view]").forEach(button => {
      button.onclick = () => selectView(button.dataset.view);
    });
    $("prev").onclick = () => changePage(offset - 50);
    $("next").onclick = () => changePage(offset + 50);
    $("triage-status").onchange = updateResolution;
    ["filter-assignment", "filter-status", "filter-severity", "filter-score", "filter-sort"].forEach(key => {
      $(key).onchange = () => changePage(0);
    });
    $("refresh").onclick = () => changePage(0);
    function changePage(start) {
      offset = start;
      clearDetail();
      setStatus("");
      refreshAlerts().catch(function (err) {
        if (!ignoreFailure(err)) {
          setStatus(errorText(err, "경보 목록을 불러오지 못했습니다. 잠시 후 다시 시도하세요."), true);
        }
      });
    }
    $("triage-form").addEventListener("submit", saveTriage);
    clearSessionUi();
  });
})();
