(function () {
  var token = null;
  var selected = null;

  function $(id) { return document.getElementById(id); }

  function setStatus(message, isError) {
    var el = $("status");
    el.textContent = message || "";
    el.className = isError ? "error" : "muted";
  }

  function authHeaders(extra) {
    var headers = extra || {};
    if (token) headers.Authorization = "Bearer " + token;
    return headers;
  }

  async function api(path, options) {
    var response = await fetch(path, options || {});
    var body = null;
    try { body = await response.json(); } catch (err) { body = null; }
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

  async function login(event) {
    event.preventDefault();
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
      clearSessionUi();
      setStatus(err.message, true);
    }
  }

  async function logout() {
    try {
      if (token) await api("/api/v2/auth/logout", { method: "POST", headers: authHeaders() });
    } catch (err) {}
    clearSessionUi();
    $("username").value = "";
    setStatus("Signed out.");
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
      button.addEventListener("click", function () { openAlert(item.alert_id); });
      action.appendChild(button);
      tr.appendChild(action);
      body.appendChild(tr);
    });
  }

  async function openAlert(alertId) {
    try {
      selected = await api("/api/v2/alerts/" + encodeURIComponent(alertId), { headers: authHeaders() });
      renderDetail(selected);
      setStatus("Alert loaded.");
    } catch (err) {
      setStatus(err.message, true);
    }
  }

  function renderDetail(alert) {
    var root = $("detail");
    root.replaceChildren();
    root.appendChild(textNode("h2", "Alert " + alert.alert_id));
    root.appendChild(textNode("p", "State " + alert.state + " · severity " + alert.severity + " · version " + alert.version));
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
      selected = await api("/api/v2/alerts/" + encodeURIComponent(selected.alert_id), {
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
          title: $("case-title").value,
          summary: $("case-summary").value
        })
      });
      $("case-result").textContent = "Registered " + created.case_id + " with " + created.evidence.length + " evidence snapshot(s).";
      setStatus("Case registered.");
    } catch (err) {
      setStatus(err.message, true);
    }
  }

  document.addEventListener("DOMContentLoaded", function () {
    $("login-form").addEventListener("submit", login);
    $("logout").addEventListener("click", logout);
    $("refresh").addEventListener("click", function () { refreshAlerts().catch(function (err) { setStatus(err.message, true); }); });
    $("triage-form").addEventListener("submit", saveTriage);
    $("case-form").addEventListener("submit", registerCase);
    clearSessionUi();
  });
})();
