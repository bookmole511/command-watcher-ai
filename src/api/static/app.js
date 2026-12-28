(function () {
  var token = null;
  var selected = null;
  var sessionGen = 0;
  var resetting = false;
  var controller = typeof AbortController !== "undefined" ? new AbortController() : null;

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
      setStatus("Authentication required.", true);
    } finally {
      resetting = false;
    }
  }

  async function api(path, options) {
    var gen = sessionGen;
    options = options || {};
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
      var unauthorized = new Error(body && body.message ? body.message : "Authentication required.");
      unauthorized.status = 401;
      unauthorized.code = body && body.code;
      throw unauthorized;
    }
    if (!response.ok) {
      var message = body && body.message ? body.message : "Request failed.";
      var error = new Error(message);
      error.status = response.status;
      error.code = body && body.code;
      throw error;
    }
    return body;
  }

  function showApp(visible) {
    $("login-card").classList.toggle("hidden", visible);
    $("app-card").classList.toggle("hidden", !visible);
    $("session-actions").classList.toggle("hidden", !visible);
  }

  function clearDetail() {
    selected = null;
    $("detail").replaceChildren();
    var empty = document.createElement("p");
    empty.className = "muted";
    empty.textContent = "Select an alert to inspect evidence.";
    $("detail").appendChild(empty);
  }

  function clearSessionUi() {
    token = null;
    $("who").textContent = "";
    $("password").value = "";
    $("alert-rows").replaceChildren();
    $("alert-count").textContent = "0";
    $("filter-status").value = "";
    $("filter-severity").value = "";
    $("triage-notes").value = "";
    $("triage-status").value = "open";
    $("case-title").value = "";
    $("case-summary").value = "";
    $("case-result").textContent = "";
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
      $("case-result").textContent = "";
      $("triage-notes").value = "";
      $("case-title").value = "";
      $("case-summary").value = "";
      clearDetail();
      var me = await api("/api/v2/auth/me", { headers: authHeaders() });
      $("who").textContent = me.username + " (" + me.roles.join(", ") + ")";
      showApp(true);
      await refreshAlerts();
      setStatus("Signed in.");
    } catch (err) {
      if (ignoreFailure(err)) return;
      clearSessionUi();
      setStatus(err.message, true);
    }
  }

  async function logout() {
    var previous = token;
    var gen = bumpSession();
    clearSessionUi();
    $("username").value = "";
    var failed = false;
    var message = "Signed out.";
    try {
      if (previous) {
        var response = await fetch("/api/v2/auth/logout", {
          method: "POST",
          headers: { Authorization: "Bearer " + previous }
        });
        if (!response.ok) {
          failed = true;
          message = "Sign out failed. Local session cleared.";
        }
      }
    } catch (err) {
      failed = true;
      message = "Sign out failed. Local session cleared.";
    }
    if (gen !== sessionGen) return;
    setStatus(message, failed);
  }

  async function refreshAlerts() {
    var params = new URLSearchParams();
    if ($("filter-status").value) params.set("status", $("filter-status").value);
    if ($("filter-severity").value) params.set("severity", $("filter-severity").value);
    var data = await api("/api/v2/alerts?" + params.toString(), { headers: authHeaders() });
    var body = $("alert-rows");
    body.replaceChildren();
    $("alert-count").textContent = String(data.total);
    data.items.forEach(function (item) {
      var tr = document.createElement("tr");
      tr.appendChild(textNode("td", item.alert_id));
      tr.appendChild(textNode("td", item.severity));
      tr.appendChild(textNode("td", item.state));
      tr.appendChild(textNode("td", item.version));
      var action = document.createElement("td");
      var button = document.createElement("button");
      button.type = "button";
      button.className = "secondary";
      button.textContent = "Open";
      button.addEventListener("click", function () { openAlert(item.alert_id, item.scope_id); });
      action.appendChild(button);
      tr.appendChild(action);
      body.appendChild(tr);
    });
  }

  async function openAlert(alertId, scopeId) {
    try {
      selected = await api(alertUrl(alertId, scopeId), { headers: authHeaders() });
      renderDetail(selected);
      setStatus("Alert loaded.");
    } catch (err) {
      if (ignoreFailure(err)) return;
      setStatus(err.message, true);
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
    block.appendChild(textNode("p", "Explanation: " + status));
    var body = null;
    if (status === "generated") body = explanation.text;
    else if (fallbackStates.indexOf(status) !== -1) body = explanation.fallback_text;
    if (body) block.appendChild(textNode("p", body));
    if (explanation && explanation.error_code) {
      block.appendChild(textNode("p", "Explanation error: " + explanation.error_code));
    }
    return block;
  }

  function renderDetail(alert) {
    var root = $("detail");
    root.replaceChildren();
    root.appendChild(textNode("h2", "Alert " + alert.alert_id));
    root.appendChild(textNode("p", "Scope " + alert.scope_id + " · state " + alert.state + " · severity " + alert.severity + " · version " + alert.version));
    if (alert.notes) {
      var notes = document.createElement("div");
      notes.className = "card";
      WatcherSafe.setSafeMarkdown(notes, alert.notes);
      root.appendChild(notes);
    }
    (alert.evidence || []).forEach(function (item) {
      var block = document.createElement("div");
      block.className = "card";
      var event = item.event || {};
      var detection = item.detection || {};
      block.appendChild(textNode("p", "Event " + event.event_id + " · host " + event.host_id + " · actor " + event.actor_id + " · session " + (event.session_id || "unknown")));
      block.appendChild(textNode("p", event.command_redacted || event.raw_text_redacted || ""));
      block.appendChild(textNode("p", "Detection " + detection.detection_id + " · " + detection.status + " · generation " + detection.generation));
      var hits = (item.rule_hits || []).map(function (hit) { return hit.rule_id; }).join(", ");
      block.appendChild(textNode("p", hits ? "Rules: " + hits : "Rules: none"));
      block.appendChild(renderExplanation(item.explanation));
      root.appendChild(block);
    });
    $("triage-status").value = alert.state;
    $("triage-notes").value = alert.notes || "";
    $("case-title").value = "Case for " + alert.alert_id;
  }

  async function saveTriage(event) {
    event.preventDefault();
    if (!selected) return;
    try {
      selected = await api(alertUrl(selected.alert_id, selected.scope_id), {
        method: "PATCH",
        headers: authHeaders({
          "Content-Type": "application/json",
          "If-Match": '"' + selected.version + '"'
        }),
        body: JSON.stringify({
          expected_version: selected.version,
          status: $("triage-status").value,
          notes: $("triage-notes").value
        })
      });
      renderDetail(selected);
      await refreshAlerts();
      setStatus("Alert updated.");
    } catch (err) {
      if (ignoreFailure(err)) return;
      setStatus(err.status === 412 ? "Stale version. Reload the alert." : err.message, true);
    }
  }

  async function registerCase(event) {
    event.preventDefault();
    if (!selected) return;
    try {
      var created = await api("/api/v2/cases", {
        method: "POST",
        headers: authHeaders({ "Content-Type": "application/json" }),
        body: JSON.stringify({
          alert_id: selected.alert_id,
          scope_id: selected.scope_id,
          title: $("case-title").value,
          summary: $("case-summary").value
        })
      });
      $("case-result").textContent = "Registered " + created.case_id + " with " + created.evidence.length + " evidence snapshot(s).";
      setStatus("Case registered.");
    } catch (err) {
      if (ignoreFailure(err)) return;
      setStatus(err.message, true);
    }
  }

  document.addEventListener("DOMContentLoaded", function () {
    $("login-form").addEventListener("submit", login);
    $("logout").addEventListener("click", logout);
    $("refresh").addEventListener("click", function () {
      refreshAlerts().catch(function (err) {
        if (!ignoreFailure(err)) setStatus(err.message, true);
      });
    });
    $("triage-form").addEventListener("submit", saveTriage);
    $("case-form").addEventListener("submit", registerCase);
    clearSessionUi();
  });
})();
