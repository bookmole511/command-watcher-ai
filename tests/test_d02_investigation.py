"""D02 alert triage, case registration, scope isolation and UI safety."""
from datetime import datetime, timedelta, timezone
from pathlib import Path
import os
import tempfile
import threading
import unittest

from fastapi.testclient import TestClient
from sqlalchemy import create_engine, delete, event, insert, select, update
from sqlalchemy.exc import DatabaseError, OperationalError
from unittest.mock import patch

from src.access.schema import (
    AUTH_SCHEMA, alert_events, alert_notes, alerts, auth_metadata, case_evidence,
    detections, ensure_case_evidence_immutable, event_metadata, events, rule_hits,
)
from src.api.access import AccessStore
from src.api.main import create_app

PASSWORD = "synthetic test password"
NOW = datetime(2026, 1, 1, tzinfo=timezone.utc)
ROOT = Path(__file__).resolve().parents[1]
XSS = '<img src=x onerror=alert(1)><script>alert(1)</script>'


class D02InvestigationTests(unittest.TestCase):
    def setUp(self):
        # File-backed SQLite so concurrent PATCH uses separate connections.
        # In-memory StaticPool shares one connection and is not thread-safe.
        handle, self._db_path = tempfile.mkstemp(suffix=".sqlite")
        os.close(handle)
        self.engine = create_engine(
            "sqlite:///" + self._db_path,
            connect_args={"check_same_thread": False, "timeout": 30},
            execution_options={"schema_translate_map": {AUTH_SCHEMA: None}})

        @event.listens_for(self.engine, "connect")
        def _sqlite_pragmas(dbapi_conn, _record):
            dbapi_conn.execute("PRAGMA foreign_keys=ON")
            dbapi_conn.execute("PRAGMA journal_mode=WAL")
            dbapi_conn.execute("PRAGMA busy_timeout=30000")

        auth_metadata.create_all(self.engine)
        event_metadata.create_all(self.engine)
        ensure_case_evidence_immutable(self.engine)
        self.now = NOW
        self.store = AccessStore(self.engine, clock=lambda: self.now, session_seconds=60)
        self.alice = self.store.create_user("alice", PASSWORD)
        self.bob = self.store.create_user("bob", PASSWORD)
        self.carol = self.store.create_user("carol", PASSWORD)
        self.g_alice_analyst = self.store.grant(
            self.alice, scope_id="a", host_id="h1", actor_id="x", role="analyst")
        self.store.grant(self.alice, scope_id="a", host_id="h1", actor_id="x", role="assigner")
        self.store.grant(self.alice, scope_id="a", host_id="h1", actor_id="x", role="investigator")
        self.store.grant(self.bob, scope_id="b", host_id=None, actor_id=None, role="analyst")
        self.store.grant(self.bob, scope_id="b", host_id=None, actor_id=None, role="assigner")
        self.store.grant(self.bob, scope_id="b", host_id=None, actor_id=None, role="investigator")
        self.store.grant(self.carol, scope_id="a", host_id="h2", actor_id="y", role="analyst")
        self.store.grant(self.carol, scope_id="a", host_id="h2", actor_id="y", role="investigator")
        self._seed_duplicate_alert()
        self._seed_adjacent_and_foreign()
        self.client = TestClient(create_app(self.store), raise_server_exceptions=False)
        self.addCleanup(self.engine.dispose)
        self.addCleanup(self.client.close)
        def _cleanup_db():
            for suffix in ("", "-wal", "-shm"):
                path = self._db_path + suffix
                if os.path.exists(path):
                    os.unlink(path)
        self.addCleanup(_cleanup_db)

    def _event(self, conn, *, event_id, scope, host, actor, session, source, occurred):
        conn.execute(insert(events).values(
            event_id=event_id, scope_id=scope, host_id=host, actor_id=actor, actor_name=actor,
            session_id=session, source_event_id=source, collector_id="c1",
            occurred_at=occurred, received_at=occurred, command_redacted="useradd -m bob",
            command_representation="argv", argv_redacted=["useradd", "-m", "bob"],
            ingest_status="processed", exit_code=0))

    def _alert_bundle(self, conn, *, scope, event_id, detection_id, alert_id, publication,
                      grouping, severity="High", score=0.91):
        if conn.scalar(select(detections.c.detection_id).where(
                detections.c.scope_id == scope, detections.c.detection_id == detection_id)) is None:
            conn.execute(insert(detections).values(
                scope_id=scope, detection_id=detection_id, event_id=event_id, generation="g-1",
                rule_version="1", status="complete", score=score, decision="alert",
                rule_ids=["POL-020"], missing_signals=[], evidence_ids=[event_id],
                created_at=NOW.replace(tzinfo=None)))
        existing = conn.scalar(select(alerts.c.alert_id).where(
            alerts.c.scope_id == scope, alerts.c.publication_key == publication))
        if existing is None:
            conn.execute(insert(alerts).values(
                scope_id=scope, alert_id=alert_id, severity=severity, state="open",
                lock_version=1, grouping_key=grouping, publication_key=publication,
                created_at=NOW.replace(tzinfo=None), updated_at=NOW.replace(tzinfo=None)))
            existing = alert_id
        link = conn.scalar(select(alert_events.c.detection_id).where(
            alert_events.c.scope_id == scope, alert_events.c.alert_id == existing,
            alert_events.c.detection_id == detection_id))
        if link is None:
            conn.execute(insert(alert_events).values(
                scope_id=scope, alert_id=existing, detection_id=detection_id,
                created_at=NOW.replace(tzinfo=None)))
        hit_id = "hit-" + detection_id
        if conn.scalar(select(rule_hits.c.rule_hit_id).where(
                rule_hits.c.scope_id == scope, rule_hits.c.rule_hit_id == hit_id)) is None:
            conn.execute(insert(rule_hits).values(
                scope_id=scope, rule_hit_id=hit_id, event_id=event_id,
                rule_id="POL-020", rule_version="1", severity=severity, source="detection",
                created_at=NOW.replace(tzinfo=None)))
        return existing

    def _seed_duplicate_alert(self):
        occurred = NOW.replace(tzinfo=None)
        with self.engine.begin() as conn:
            # Retransmission of the same source keeps one event, detection and alert.
            self._event(conn, event_id="evt-dup", scope="a", host="h1", actor="x",
                        session="s-1", source="src-dup", occurred=occurred)
            first = self._alert_bundle(conn, scope="a", event_id="evt-dup",
                                       detection_id="det-dup", alert_id="al-dup",
                                       publication="pub.evt-dup.g-1", grouping="grp.evt-dup")
            second = self._alert_bundle(conn, scope="a", event_id="evt-dup",
                                        detection_id="det-dup", alert_id="al-dup-again",
                                        publication="pub.evt-dup.g-1", grouping="grp.evt-dup")
            self.assertEqual(first, second)
            self.assertEqual(conn.scalar(select(alerts.c.alert_id).where(
                alerts.c.publication_key == "pub.evt-dup.g-1")), "al-dup")

    def _seed_adjacent_and_foreign(self):
        later = (NOW + timedelta(minutes=1)).replace(tzinfo=None)
        with self.engine.begin() as conn:
            self._event(conn, event_id="evt-adj", scope="a", host="h2", actor="y",
                        session="s-2", source="src-adj", occurred=later)
            self._alert_bundle(conn, scope="a", event_id="evt-adj", detection_id="det-adj",
                               alert_id="al-adj", publication="pub.evt-adj.g-1",
                               grouping="grp.evt-adj", severity="Medium")
            self._event(conn, event_id="evt-b", scope="b", host="h1", actor="x",
                        session="s-b", source="src-b", occurred=NOW.replace(tzinfo=None))
            self._alert_bundle(conn, scope="b", event_id="evt-b", detection_id="det-b",
                               alert_id="al-b", publication="pub.evt-b.g-1",
                               grouping="grp.evt-b")
            # Same alert_id in another scope must not resolve across tenants.
            self._event(conn, event_id="evt-dup", scope="b", host="h1", actor="x",
                        session="s-b2", source="src-dup-b", occurred=NOW.replace(tzinfo=None))
            self._alert_bundle(conn, scope="b", event_id="evt-dup", detection_id="det-dup-b",
                               alert_id="al-dup", publication="pub.evt-dup-b.g-1",
                               grouping="grp.evt-dup-b")

    def login(self, name="alice"):
        response = self.client.post("/api/v2/auth/login", json={"username": name, "password": PASSWORD})
        self.assertEqual(response.status_code, 200, response.text)
        return response.json()["access_token"]

    def headers(self, token):
        return {"Authorization": "Bearer " + token}

    def test_workflow_requires_both_grants_and_rolls_back(self):
        from src.access.schema import grants
        with self.engine.connect() as conn:
            grant_id = conn.scalar(select(grants.c.grant_id).where(
                grants.c.user_id == self.alice, grants.c.role == "investigator"))
        self.store.revoke_grant(grant_id)
        h = self.headers(self.login())
        url = "/api/v2/alerts/al-dup?scope_id=a"
        result = self.client.patch(url, headers=h, json={
            "expected_version": 1, "workflow": True, "status": "investigating"})
        self.assertEqual(result.status_code, 403)
        detail = self.client.get(url, headers=h).json()
        self.assertEqual((detail["version"], detail["history"], detail["case_versions"]),
                         (1, [], {}))

    def test_investigation_context_gaps_and_deletion(self):
        from src.access.schema import index_metadata, index_deletions, index_members
        index_metadata.create_all(self.engine)
        stamp = NOW.replace(tzinfo=None)
        with self.engine.begin() as conn:
            for key, session, minutes in (("same", "s-1", 1), ("apart", "s-1", 31),
                                          ("unknown", None, 2), ("diff", "s-2", 3)):
                self._event(conn, event_id=key, scope="a", host="h1", actor="x",
                            session=session, source=key, occurred=stamp + timedelta(minutes=minutes))
            conn.execute(insert(index_members).values(scope_id="a", event_id="evt-dup", indexed_at=stamp))
        h = self.headers(self.login())
        url = "/api/v2/console/context?scope_id=a&event_id="
        self.assertEqual(self.client.get(url+"evt-adj", headers=h).status_code, 404)
        self.assertEqual(self.client.get(url+"evt-dup").status_code, 401)
        self.assertIsNotNone(self.client.get("/api/v2/console/index", headers=h).json()["last_indexed"])
        context = self.client.get(url+"evt-dup", headers=h).json()
        self.assertEqual(len(context["timeline"]), 1)
        self.assertEqual(context["linked"][0]["alert_id"], "al-dup")
        self.assertEqual(self.client.get(url+"unknown", headers=h).json()["timeline"], [])
        with self.engine.begin() as conn:
            conn.execute(insert(index_deletions).values(scope_id="a", event_id="evt-dup",
                                                         requested_at=stamp))
        self.assertEqual(self.client.get(url+"evt-dup", headers=h).status_code, 404)
        self.assertIsNone(self.client.get("/api/v2/console/index", headers=h).json()["last_indexed"])

    def test_scope_eligible_assignments_and_filters(self):
        h = self.headers(self.login())
        url = "/api/v2/alerts/al-dup?scope_id=a"
        def listing(which):
            return self.client.get("/api/v2/alerts?assignment=" + which, headers=h).json()
        def assign(name):
            return self.client.patch(url, headers=h, json=dict(expected_version=1,
                status="assigned", workflow=True, assignee=name))
        self.assertEqual(listing("unassigned")["total"], 1)
        self.assertEqual(self.client.get(url, headers=h).json()["eligible_investigators"], ["alice"])
        self.assertEqual(assign("carol").status_code, 403)
        self.assertEqual(assign("alice").status_code, 200)
        self.assertEqual(listing("unassigned")["total"], 0)
        self.assertEqual(listing("mine")["items"][0]["rule_ids"], ["POL-020"])
        for version, state in enumerate(["resolved", "reopened"], 2):
            self.assertEqual(self.client.patch(url, headers=h, json={
                "status":state, "expected_version":version}).status_code, 200)
        self.assertEqual(listing("mine")["items"][0]["reopen_count"], 1)

    def test_workflow_atomic_close_and_version_fence(self):
        url = "/api/v2/alerts/al-dup?scope_id=a"
        h = self.headers(self.login())
        def patch(version, status, **kw):
            return self.client.patch(url, headers=h, json=dict(
                workflow=True, expected_version=version, status=status, **kw))
        detail = patch(1, "investigating").json()
        cases = detail["case_versions"]
        self.assertEqual(len(cases), 1)
        self.assertEqual(patch(1, "investigating").status_code, 412)
        self.assertEqual(patch(2, "resolved", case_versions=cases).status_code, 422)
        self.assertEqual(patch(2, "resolved", conclusion="done").status_code, 412)
        self.assertEqual(self.client.get(url, headers=h).json(), detail)
        result = patch(2, "resolved", conclusion="done", case_versions=cases, feedback="normal")
        self.assertEqual(result.status_code, 200)
        case = self.client.get("/api/v2/cases/" + next(iter(cases)), headers=h).json()
        self.assertEqual((case["status"], case["summary"]), ("closed", "done"))
        self.assertEqual([x["state"] for x in result.json()["history"]],
                         ["investigating", "resolved"])

    def test_e2e_duplicate_event_single_alert_triage_and_case(self):
        token = self.login()
        h = self.headers(token)
        listed = self.client.get("/api/v2/alerts", headers=h)
        self.assertEqual(listed.status_code, 200, listed.text)
        ids = [item["alert_id"] for item in listed.json()["items"]]
        self.assertEqual(ids, ["al-dup"])
        self.assertEqual(listed.json()["total"], 1)
        detail = self.client.get("/api/v2/alerts/al-dup", headers=h)
        self.assertEqual(detail.status_code, 200, detail.text)
        body = detail.json()
        self.assertEqual(body["version"], 1)
        self.assertEqual(detail.headers["etag"], '"1"')
        self.assertEqual(len(body["evidence"]), 1)
        self.assertEqual(body["evidence"][0]["event"]["event_id"], "evt-dup")
        # Detail payload carries masked args so the UI can show full command.
        self.assertEqual(body["evidence"][0]["event"]["argv_redacted"],
                         ["useradd", "-m", "bob"])
        self.assertIn("raw_text_redacted", body["evidence"][0]["event"])
        self.assertEqual(body["evidence"][0]["detection"]["generation"], "g-1")
        self.assertEqual(body["evidence"][0]["rule_hits"][0]["rule_id"], "POL-020")
        patched = self.client.patch("/api/v2/alerts/al-dup", headers={**h, "If-Match": '"1"'},
                                    json={"status": "investigating", "notes": "checked " + XSS})
        self.assertEqual(patched.status_code, 200, patched.text)
        self.assertEqual(patched.json()["state"], "investigating")
        self.assertEqual(patched.json()["version"], 2)
        created = self.client.post("/api/v2/cases", headers=h, json={
            "alert_id": "al-dup", "title": "Duplicate useradd", "summary": "synthetic demo"})
        self.assertEqual(created.status_code, 201, created.text)
        case = created.json()
        self.assertEqual(len(case["evidence"]), 1)
        snapshot = case["evidence"][0]["snapshot"]
        self.assertEqual(snapshot["event"]["event_id"], "evt-dup")
        self.assertEqual(snapshot["detection"]["detection_id"], "det-dup")
        self.assertNotIn("evt-adj", str(snapshot))
        with self.engine.begin() as conn:
            conn.execute(update(events).where(events.c.event_id == "evt-dup",
                                              events.c.scope_id == "a").values(
                command_redacted="mutated after snapshot"))
        reread = self.client.get("/api/v2/cases/" + case["case_id"], headers=h)
        self.assertEqual(reread.status_code, 200, reread.text)
        self.assertEqual(reread.json()["evidence"][0]["snapshot"]["event"]["command_redacted"],
                         "useradd -m bob")
        listed_cases = self.client.get("/api/v2/cases", headers=h)
        self.assertEqual(listed_cases.json()["total"], 1)

    def test_stale_and_concurrent_patch_returns_412(self):
        token = self.login()
        h = self.headers(token)
        first = self.client.patch("/api/v2/alerts/al-dup", headers=h,
                                  json={"expected_version": 1, "status": "assigned"})
        self.assertEqual(first.status_code, 200, first.text)
        stale = self.client.patch("/api/v2/alerts/al-dup", headers={**h, "If-Match": '"1"'},
                                  json={"status": "investigating"})
        self.assertEqual(stale.status_code, 412, stale.text)
        self.assertEqual(stale.json()["code"], "PRECONDITION_FAILED")
        missing = self.client.patch("/api/v2/alerts/al-dup", headers=h, json={"status": "resolved"})
        self.assertEqual(missing.status_code, 422)

        results = []

        def worker():
            response = self.client.patch("/api/v2/alerts/al-dup", headers=h,
                                         json={"expected_version": 2, "status": "investigating"})
            results.append(response.status_code)

        threads = [threading.Thread(target=worker) for _ in range(2)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
        self.assertEqual(sorted(results), [200, 412])

    def test_scope_auth_isolation_and_revocation(self):
        alice = self.headers(self.login("alice"))
        bob = self.headers(self.login("bob"))
        carol = self.headers(self.login("carol"))
        self.assertEqual(self.client.get("/api/v2/alerts").status_code, 401)
        self.assertEqual({item["alert_id"] for item in self.client.get("/api/v2/alerts", headers=bob).json()["items"]},
                         {"al-b", "al-dup"})
        self.assertEqual(self.client.get("/api/v2/alerts/al-dup", headers=bob).json()["scope_id"], "b")
        self.assertEqual(self.client.get("/api/v2/alerts/al-dup?scope_id=a", headers=bob).status_code, 404)
        self.assertEqual(self.client.get("/api/v2/alerts/al-adj", headers=alice).status_code, 404)
        self.assertEqual(self.client.get("/api/v2/alerts?scope_id=b", headers=alice).json()["items"], [])
        self.assertEqual(self.client.get("/api/v2/alerts", headers=carol).json()["items"][0]["alert_id"], "al-adj")
        self.assertEqual(self.client.patch("/api/v2/alerts/al-b", headers=alice,
                                           json={"expected_version": 1, "status": "assigned"}).status_code, 404)
        self.assertEqual(self.client.patch("/api/v2/alerts/al-adj", headers=carol,
                                           json={"expected_version": 1, "status": "assigned"}).status_code, 403)
        self.assertEqual(self.client.post("/api/v2/cases", headers=alice, json={
            "alert_id": "al-b", "title": "cross", "summary": "no"}).status_code, 404)
        self.assertEqual(self.client.post("/api/v2/cases", headers=carol, json={
            "alert_id": "al-dup", "title": "cross", "summary": "no"}).status_code, 404)
        created = self.client.post("/api/v2/cases", headers=alice, json={
            "alert_id": "al-dup", "title": "owned", "summary": "ok"})
        self.assertEqual(created.status_code, 201, created.text)
        case_id = created.json()["case_id"]
        self.assertEqual(self.client.get("/api/v2/cases/" + case_id, headers=bob).status_code, 404)
        self.assertEqual(self.client.get("/api/v2/cases", headers=bob).json()["total"], 0)
        token = self.login("alice")
        self.store.revoke_grant(self.g_alice_analyst)
        # Remaining assigner/investigator grants still cover host h1 actor x.
        self.assertEqual(self.client.get("/api/v2/alerts/al-dup", headers=self.headers(token)).status_code, 200)
        for grant_id in self._alice_grants():
            self.store.revoke_grant(grant_id)
        self.assertEqual(self.client.get("/api/v2/alerts", headers=self.headers(token)).status_code, 403)
        self.assertEqual(self.client.get("/api/v2/cases/" + case_id, headers=self.headers(token)).status_code, 403)
        token = self.login("alice")
        self.store.set_enabled(self.alice, False)
        self.assertEqual(self.client.get("/api/v2/alerts/al-dup", headers=self.headers(token)).status_code, 401)
        self.store.set_enabled(self.alice, True)
        self.assertEqual(self.client.get("/api/v2/alerts/al-dup", headers=self.headers(token)).status_code, 401)

    def _alice_grants(self):
        from src.access.schema import grants
        with self.engine.connect() as conn:
            return list(conn.scalars(select(grants.c.grant_id).where(
                grants.c.user_id == self.alice, grants.c.enabled.is_(True))))

    def test_adjacent_different_actor_host_session_are_not_auto_linked(self):
        token = self.login("alice")
        created = self.client.post("/api/v2/cases", headers=self.headers(token), json={
            "alert_id": "al-dup", "title": "isolated", "summary": "AT-09"})
        self.assertEqual(created.status_code, 201, created.text)
        event_ids = {item["event_id"] for item in created.json()["evidence"]}
        self.assertEqual(event_ids, {"evt-dup"})
        listed = self.client.get("/api/v2/alerts", headers=self.headers(token)).json()
        self.assertEqual({item["alert_id"] for item in listed["items"]}, {"al-dup"})

    def test_ui_has_no_cdn_history_debug_or_raw_xss_vectors(self):
        home = self.client.get("/")
        self.assertEqual(home.status_code, 200)
        html = home.text
        for blob in (html, (ROOT / "templates" / "index.html").read_text(encoding="utf-8"),
                     (ROOT / "src" / "api" / "static" / "app.js").read_text(encoding="utf-8"),
                     (ROOT / "src" / "api" / "static" / "sanitize.js").read_text(encoding="utf-8")):
            self.assertNotIn("cdn.", blob.lower())
            self.assertNotIn("https://", blob.lower())
            self.assertNotIn("http://", blob.lower())
            self.assertNotIn("localStorage", blob)
            self.assertNotIn("indexedDB", blob)
            self.assertNotIn("tool_results", blob)
            self.assertNotIn("debug-json", blob)
        app_js = (ROOT / "src" / "api" / "static" / "app.js").read_text(encoding="utf-8")
        sanitize = (ROOT / "src" / "api" / "static" / "sanitize.js").read_text(encoding="utf-8")
        self.assertNotIn("innerHTML", app_js)
        self.assertNotIn("innerHTML", sanitize)
        self.assertIn("textContent", app_js)
        self.assertIn("clearSessionUi", app_js)
        self.assertIn('id="session-actions"', html)
        self.assertIn("hidden", html)
        self.assertIn("escapeText", sanitize)
        self.assertIn("setSafeMarkdown", sanitize)
        token = self.login()
        patched = self.client.patch("/api/v2/alerts/al-dup", headers={
            **self.headers(token), "If-Match": '"1"'},
            json={"status": "assigned", "notes": XSS})
        self.assertEqual(patched.status_code, 200, patched.text)
        self.assertEqual(patched.json()["notes"], XSS)
        detail = self.client.get("/api/v2/alerts/al-dup", headers=self.headers(token))
        self.assertEqual(detail.json()["notes"], XSS)
        self.assertNotIn("<script>", home.text)
        self.assertNotIn(XSS, home.text)
        css = self.client.get("/static/app.css")
        js = self.client.get("/static/sanitize.js")
        self.assertEqual(css.status_code, 200)
        self.assertEqual(js.status_code, 200)
        self.assertIn("default-src 'self'", home.headers.get("content-security-policy", ""))
        # Query safety from D01 remains: authenticated /query has no unscoped fallback.
        query = self.client.post("/query", headers=self.headers(token), json={"query": "show all"})
        # W3/W7: clarification response, no unscoped fallback data.
        self.assertEqual(query.status_code, 200)
        self.assertFalse(query.json()["success"])
        self.assertEqual(query.json()["status"], "clarification_needed")
        self.assertIsNone(query.json()["tool_results"])

    def test_filters_pagination_and_watcher_tables_are_not_detector_owned(self):
        token = self.headers(self.login("bob"))
        page = self.client.get("/api/v2/alerts?severity=High&status=open&limit=1", headers=token)
        self.assertEqual(page.status_code, 200, page.text)
        self.assertEqual(page.json()["limit"], 1)
        self.assertGreaterEqual(page.json()["total"], 1)
        owned = {table.name for table in auth_metadata.tables.values()}
        self.assertNotIn("alerts", owned)
        self.assertNotIn("detections", owned)
        self.assertIn("watcher_cases", owned)
        self.assertIn("watcher_case_evidence", owned)
        self.assertIn("watcher_alert_notes", owned)
        with self.engine.connect() as conn:
            self.assertEqual(conn.scalar(select(case_evidence.c.evidence_id)), None)

    def _seed_mixed_alert(self):
        occurred = NOW.replace(tzinfo=None)
        with self.engine.begin() as conn:
            conn.execute(insert(alert_notes).values(
                scope_id="a", alert_id="al-mix", notes="secret-mixed-notes",
                updated_by=self.alice, updated_at=occurred))
            self._alert_bundle(conn, scope="a", event_id="evt-dup", detection_id="det-dup",
                               alert_id="al-mix", publication="pub.al-mix", grouping="grp.al-mix")
            self._alert_bundle(conn, scope="a", event_id="evt-adj", detection_id="det-adj",
                               alert_id="al-mix", publication="pub.al-mix", grouping="grp.al-mix",
                               severity="Medium")

    def test_cross_scope_write_requires_matching_grant(self):
        dana = self.store.create_user("dana", PASSWORD)
        self.store.grant(dana, scope_id="a", host_id="h1", actor_id="x", role="analyst")
        self.store.grant(dana, scope_id="a", host_id="h1", actor_id="x", role="assigner")
        self.store.grant(dana, scope_id="a", host_id="h1", actor_id="x", role="investigator")
        self.store.grant(dana, scope_id="b", host_id=None, actor_id=None, role="analyst")
        headers = self.headers(self.login("dana"))
        self.assertEqual(self.client.get("/api/v2/alerts/al-b?scope_id=b", headers=headers).status_code, 200)
        patch = self.client.patch("/api/v2/alerts/al-b?scope_id=b", headers=headers,
                                  json={"expected_version": 1, "status": "assigned"})
        self.assertIn(patch.status_code, (403, 404), patch.text)
        created = self.client.post("/api/v2/cases", headers=headers, json={
            "alert_id": "al-b", "scope_id": "b", "title": "cross-write", "summary": "no"})
        self.assertIn(created.status_code, (403, 404), created.text)
        allowed = self.client.patch("/api/v2/alerts/al-dup?scope_id=a", headers=headers,
                                    json={"expected_version": 1, "status": "assigned"})
        self.assertEqual(allowed.status_code, 200, allowed.text)

    def test_mixed_permission_alert_fails_closed(self):
        self._seed_mixed_alert()
        headers = self.headers(self.login("alice"))
        listed = self.client.get("/api/v2/alerts", headers=headers).json()
        self.assertNotIn("al-mix", {item["alert_id"] for item in listed["items"]})
        self.assertNotIn("secret-mixed-notes", str(listed))
        detail = self.client.get("/api/v2/alerts/al-mix?scope_id=a", headers=headers)
        self.assertEqual(detail.status_code, 404, detail.text)
        self.assertNotIn("secret-mixed-notes", detail.text)
        patched = self.client.patch("/api/v2/alerts/al-mix?scope_id=a", headers=headers,
                                    json={"expected_version": 1, "status": "assigned",
                                          "notes": "overwrite"})
        self.assertEqual(patched.status_code, 404, patched.text)
        created = self.client.post("/api/v2/cases", headers=headers, json={
            "alert_id": "al-mix", "scope_id": "a", "title": "mixed", "summary": "no"})
        self.assertEqual(created.status_code, 404, created.text)
        with self.engine.connect() as conn:
            self.assertEqual(conn.scalar(select(alert_notes.c.notes).where(
                alert_notes.c.alert_id == "al-mix")), "secret-mixed-notes")

    def test_mariadb_1020_rechecks_version_and_returns_412(self):
        from src.access.investigation import InvestigationRepository, snapshot_conflict
        self.assertTrue(snapshot_conflict(OperationalError(
            "UPDATE alerts", {}, Exception(1020, "Record has changed since last read in table 'alerts'"))))
        token = self.login()
        headers = self.headers(token)
        original = InvestigationRepository._run
        state = {"raised": False}

        def wrapped(repo, operation, action, **kwargs):
            if operation == "alerts.triage" and not state["raised"]:
                state["raised"] = True
                with self.engine.begin() as conn:
                    conn.execute(update(alerts).where(
                        alerts.c.scope_id == "a", alerts.c.alert_id == "al-dup"
                    ).values(lock_version=2, state="assigned"))
                raise OperationalError(
                    "UPDATE alerts", {},
                    Exception(1020, "Record has changed since last read in table 'alerts'"))
            return original(repo, operation, action, **kwargs)

        with patch.object(InvestigationRepository, "_run", wrapped):
            response = self.client.patch("/api/v2/alerts/al-dup?scope_id=a", headers=headers,
                                         json={"expected_version": 1, "status": "investigating"})
        self.assertEqual(response.status_code, 412, response.text)
        self.assertEqual(response.json()["code"], "PRECONDITION_FAILED")

        results = []

        def worker():
            results.append(self.client.patch(
                "/api/v2/alerts/al-dup?scope_id=a", headers=headers,
                json={"expected_version": 2, "status": "investigating"}).status_code)

        threads = [threading.Thread(target=worker) for _ in range(2)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
        self.assertEqual(sorted(results), [200, 412])

    def test_ui_passes_scope_id_and_docs_are_disabled(self):
        app_js = (ROOT / "src" / "api" / "static" / "app.js").read_text(encoding="utf-8")
        self.assertIn("scope_id", app_js)
        self.assertIn("alertUrl", app_js)
        self.assertIn("AbortController", app_js)
        self.assertIn("sessionGen", app_js)
        self.assertIn("resetOnUnauthorized", app_js)
        for path in ("/docs", "/redoc", "/openapi.json"):
            response = self.client.get(path)
            self.assertEqual(response.status_code, 404, path)
            self.assertNotIn("cdn.", response.text.lower())
            self.assertNotIn("https://", response.text.lower())
            self.assertNotIn("http://", response.text.lower())
        home = self.client.get("/")
        self.assertEqual(home.status_code, 200)
        self.assertNotIn("cdn.", home.text.lower())

    def test_conflicting_version_and_state_fields_are_rejected(self):
        headers = {**self.headers(self.login()), "If-Match": '"1"'}
        conflict_version = self.client.patch("/api/v2/alerts/al-dup", headers=headers, json={
            "expected_version": 1, "version": 2, "status": "assigned"})
        self.assertEqual(conflict_version.status_code, 422, conflict_version.text)
        conflict_state = self.client.patch("/api/v2/alerts/al-dup", headers=headers, json={
            "expected_version": 1, "state": "assigned", "status": "investigating"})
        self.assertEqual(conflict_state.status_code, 422, conflict_state.text)
        weak = self.client.patch("/api/v2/alerts/al-dup", headers={
            **self.headers(self.login()), "If-Match": 'W/"1"'},
            json={"status": "assigned"})
        self.assertEqual(weak.status_code, 422, weak.text)
        unquoted = self.client.patch("/api/v2/alerts/al-dup", headers={
            **self.headers(self.login()), "If-Match": "1"},
            json={"status": "assigned"})
        self.assertEqual(unquoted.status_code, 422, unquoted.text)

    def test_case_list_paginates_in_the_database(self):
        headers = self.headers(self.login())
        for index in range(3):
            created = self.client.post("/api/v2/cases", headers=headers, json={
                "alert_id": "al-dup", "scope_id": "a",
                "title": f"case-{index}", "summary": "page"})
            self.assertEqual(created.status_code, 201, created.text)
        page = self.client.get("/api/v2/cases?limit=1&offset=1", headers=headers)
        self.assertEqual(page.status_code, 200, page.text)
        body = page.json()
        self.assertEqual(body["total"], 3)
        self.assertEqual(body["limit"], 1)
        self.assertEqual(body["offset"], 1)
        self.assertEqual(len(body["items"]), 1)
        source = (ROOT / "src" / "access" / "investigation.py").read_text(encoding="utf-8")
        self.assertIn(".limit(limit).offset(offset)", source)
        self.assertNotIn("visible[offset:offset + limit]", source)

    def test_write_handlers_are_sync(self):
        source = (ROOT / "src" / "api" / "investigation_router.py").read_text(encoding="utf-8")
        self.assertIn("def alert_patch(", source)
        self.assertIn("def case_create(", source)
        self.assertNotIn("async def alert_patch", source)
        self.assertNotIn("async def case_create", source)
        self.assertIn("async def stream_limited_body", source)
        self.assertIn("request.stream()", source)
        self.assertIn("Depends(stream_limited_body)", source)

    def test_case_evidence_snapshots_are_immutable(self):
        headers = self.headers(self.login())
        created = self.client.post("/api/v2/cases", headers=headers, json={
            "alert_id": "al-dup", "scope_id": "a", "title": "immutable", "summary": "keep"})
        self.assertEqual(created.status_code, 201, created.text)
        case = created.json()
        original = case["evidence"][0]["snapshot"]
        with self.engine.begin() as conn:
            conn.execute(update(events).where(events.c.event_id == "evt-dup",
                                              events.c.scope_id == "a").values(
                command_redacted="changed-after-registration"))
            conn.execute(update(alerts).where(alerts.c.alert_id == "al-dup",
                                              alerts.c.scope_id == "a").values(state="investigating"))
            conn.execute(update(detections).where(detections.c.detection_id == "det-dup",
                                                  detections.c.scope_id == "a").values(score=0.11))
        reread = self.client.get("/api/v2/cases/" + case["case_id"] + "?scope_id=a", headers=headers)
        self.assertEqual(reread.status_code, 200, reread.text)
        self.assertEqual(reread.json()["evidence"][0]["snapshot"], original)
        source = (ROOT / "src" / "access" / "investigation.py").read_text(encoding="utf-8")
        router = (ROOT / "src" / "api" / "investigation_router.py").read_text(encoding="utf-8")
        self.assertNotIn("update(case_evidence)", source)
        self.assertNotIn("delete(case_evidence)", source)
        self.assertNotIn("def update_case", source)
        self.assertNotIn("def delete_case", source)
        # Status/summary PATCH exists, but it must never rewrite evidence.
        self.assertIn('@router.patch("/cases/{case_id}")', router)
        self.assertNotIn('@router.delete("/cases', router)
        self.assertNotIn("evidence/{", router)
        evidence_id = case["evidence"][0]["evidence_id"]
        self.assertIn(self.client.patch(
            "/api/v2/cases/" + case["case_id"], headers=headers,
            json={"title": "changed"}).status_code, (404, 405, 422))
        self.assertIn(self.client.delete(
            "/api/v2/cases/" + case["case_id"] + "/evidence/" + evidence_id,
            headers=headers).status_code, (404, 405))
        with self.assertRaises(DatabaseError):
            with self.engine.begin() as conn:
                conn.execute(update(case_evidence).where(
                    case_evidence.c.evidence_id == evidence_id).values(reason="tamper"))
        with self.assertRaises(DatabaseError):
            with self.engine.begin() as conn:
                conn.execute(delete(case_evidence).where(
                    case_evidence.c.evidence_id == evidence_id))
        stored = self.client.get("/api/v2/cases/" + case["case_id"] + "?scope_id=a", headers=headers)
        self.assertEqual(stored.status_code, 200, stored.text)
        self.assertEqual(stored.json()["evidence"][0]["snapshot"], original)
        self.assertEqual(stored.json()["evidence"][0]["reason"], "alert_registration")

    def test_rule_hits_do_not_cross_mix_detections(self):
        occurred = NOW.replace(tzinfo=None)
        with self.engine.begin() as conn:
            conn.execute(insert(detections).values(
                scope_id="a", detection_id="det-dup-2", event_id="evt-dup", generation="g-2",
                rule_version="1", status="complete", score=0.4, decision="alert",
                rule_ids=["POL-099"], missing_signals=[], evidence_ids=["evt-dup"],
                created_at=occurred))
            conn.execute(insert(alert_events).values(
                scope_id="a", alert_id="al-dup", detection_id="det-dup-2", created_at=occurred))
            conn.execute(insert(rule_hits).values(
                scope_id="a", rule_hit_id="hit-det-dup-2", event_id="evt-dup",
                rule_id="POL-099", rule_version="1", severity="High", source="detection",
                created_at=occurred))
        detail = self.client.get("/api/v2/alerts/al-dup?scope_id=a",
                                 headers=self.headers(self.login()))
        self.assertEqual(detail.status_code, 200, detail.text)
        by_detection = {item["detection"]["detection_id"]: item for item in detail.json()["evidence"]}
        self.assertEqual({hit["rule_id"] for hit in by_detection["det-dup"]["rule_hits"]}, {"POL-020"})
        self.assertEqual({hit["rule_id"] for hit in by_detection["det-dup-2"]["rule_hits"]}, {"POL-099"})

    def test_mariadb_1020_exhausted_unchanged_version_returns_503(self):
        from src.access.investigation import InvestigationRepository
        token = self.login()
        headers = self.headers(token)
        original = InvestigationRepository._run
        writes = {"count": 0}

        def wrapped(repo, operation, action, **kwargs):
            if operation == "alerts.triage":
                writes["count"] += 1
                raise OperationalError(
                    "UPDATE alerts", {},
                    Exception(1020, "Record has changed since last read in table 'alerts'"))
            return original(repo, operation, action, **kwargs)

        with patch.object(InvestigationRepository, "_run", wrapped):
            response = self.client.patch("/api/v2/alerts/al-dup?scope_id=a", headers=headers,
                                         json={"expected_version": 1, "status": "investigating"})
        self.assertEqual(response.status_code, 503, response.text)
        self.assertEqual(response.json()["code"], "ACCESS_STORE_UNAVAILABLE")
        self.assertGreaterEqual(writes["count"], 3)
        detail = self.client.get("/api/v2/alerts/al-dup?scope_id=a", headers=headers)
        self.assertEqual(detail.json()["version"], 1)
        self.assertEqual(detail.json()["state"], "open")

    def test_multi_user_multi_connection_concurrent_patch(self):
        frank = self.store.create_user("frank", PASSWORD)
        self.store.grant(frank, scope_id="a", host_id="h1", actor_id="x", role="analyst")
        self.store.grant(frank, scope_id="a", host_id="h1", actor_id="x", role="assigner")
        alice = TestClient(create_app(self.store), raise_server_exceptions=False)
        other = TestClient(create_app(self.store), raise_server_exceptions=False)
        self.addCleanup(alice.close)
        self.addCleanup(other.close)
        alice_token = alice.post("/api/v2/auth/login", json={
            "username": "alice", "password": PASSWORD}).json()["access_token"]
        frank_token = other.post("/api/v2/auth/login", json={
            "username": "frank", "password": PASSWORD}).json()["access_token"]
        results = []

        def worker(client, token):
            results.append(client.patch(
                "/api/v2/alerts/al-dup?scope_id=a",
                headers=self.headers(token),
                json={"expected_version": 1, "status": "assigned"}).status_code)

        threads = [
            threading.Thread(target=worker, args=(alice, alice_token)),
            threading.Thread(target=worker, args=(other, frank_token)),
        ]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
        self.assertEqual(sorted(results), [200, 412])

    def test_ui_401_reset_and_logout_are_generation_safe(self):
        app_js = (ROOT / "src" / "api" / "static" / "app.js").read_text(encoding="utf-8")
        reset = app_js.split("function resetOnUnauthorized()", 1)[1].split("async function api", 1)[0]
        self.assertIn("bumpSession()", reset)
        self.assertIn("resetting", reset)
        logout = app_js.split("async function logout()", 1)[1].split("async function refreshAlerts", 1)[0]
        self.assertIn("response.ok", logout)
        self.assertIn("catch (err)", logout)
        self.assertIn("Sign out failed. Local session cleared.", logout)
        self.assertIn("gen !== sessionGen", logout)
        start, rest = logout.split("var failed = false;", 1)
        self.assertIn("clearSessionUi()", start)
        self.assertIn('$("username").value = ""', start)
        after = rest.split("if (gen !== sessionGen) return;", 1)[1]
        self.assertNotIn("clearSessionUi()", after)
        self.assertNotIn('$("username").value = ""', after)
        self.assertIn("setStatus(message, failed)", after)

    def test_mariadb_evidence_trigger_ddl_qualifies_auth_schema(self):
        from src.access.schema import case_evidence_trigger_statements
        statements = case_evidence_trigger_statements("mariadb", "watcher_auth_test")
        joined = "\n".join(statements)
        self.assertNotIn("DROP TRIGGER", joined)
        for action in ("update", "delete"):
            trigger = f"trg_watcher_case_evidence_no_{action}"
            self.assertIn(
                f"CREATE TRIGGER IF NOT EXISTS `watcher_auth_test`.`{trigger}`", joined)
        self.assertIn("ON `watcher_auth_test`.`watcher_case_evidence`", joined)
        sqlite = "\n".join(case_evidence_trigger_statements("sqlite", None))
        self.assertNotIn("DROP TRIGGER", sqlite)
        self.assertIn("CREATE TRIGGER IF NOT EXISTS trg_watcher_case_evidence_no_update", sqlite)
        self.assertIn("ON watcher_case_evidence", sqlite)
        self.assertNotIn("watcher_auth_test", sqlite)
        self.assertNotIn("`watcher_auth`.", sqlite)

    def test_chunked_body_without_content_length_over_limit_is_413(self):
        headers = {**self.headers(self.login()), "Content-Type": "application/json"}

        def chunks():
            yield b'{"alert_id":"al-dup","title":"'
            yield b"x" * 9000
            yield b'","summary":"too-big"}'

        response = self.client.post("/api/v2/cases", headers=headers, content=chunks())
        self.assertEqual(response.status_code, 413, response.text)
        self.assertEqual(response.json()["code"], "REQUEST_TOO_LARGE")
        self.assertEqual(self.client.get("/api/v2/cases", headers=self.headers(self.login())).json()["total"], 0)

    def test_empty_rule_ids_match_zero_hits(self):
        with self.engine.begin() as conn:
            conn.execute(update(detections).where(
                detections.c.scope_id == "a", detections.c.detection_id == "det-dup"
            ).values(rule_ids=[]))
        detail = self.client.get("/api/v2/alerts/al-dup?scope_id=a",
                                 headers=self.headers(self.login()))
        self.assertEqual(detail.status_code, 200, detail.text)
        self.assertEqual(detail.json()["evidence"][0]["rule_hits"], [])

    def test_multi_host_alert_searchable_by_one_host_when_fully_authorized(self):
        self._seed_mixed_alert()
        erin = self.store.create_user("erin", PASSWORD)
        self.store.grant(erin, scope_id="a", host_id=None, actor_id=None, role="analyst")
        alice = self.headers(self.login("alice"))
        wildcard = self.headers(self.login("erin"))
        alice_list = self.client.get("/api/v2/alerts?host_id=h1", headers=alice).json()
        self.assertNotIn("al-mix", {item["alert_id"] for item in alice_list["items"]})
        by_host = self.client.get("/api/v2/alerts?host_id=h1", headers=wildcard)
        self.assertEqual(by_host.status_code, 200, by_host.text)
        self.assertIn("al-mix", {item["alert_id"] for item in by_host.json()["items"]})
        by_other_host = self.client.get("/api/v2/alerts?host_id=h2", headers=wildcard)
        self.assertIn("al-mix", {item["alert_id"] for item in by_other_host.json()["items"]})
        by_actor = self.client.get("/api/v2/alerts?actor_id=x", headers=wildcard)
        self.assertIn("al-mix", {item["alert_id"] for item in by_actor.json()["items"]})
        detail = self.client.get("/api/v2/alerts/al-mix?scope_id=a", headers=wildcard)
        self.assertEqual(detail.status_code, 200, detail.text)
        hosts = {item["event"]["host_id"] for item in detail.json()["evidence"]}
        self.assertEqual(hosts, {"h1", "h2"})

    def test_alert_list_score_filter_sort_and_summary_fields(self):
        occurred = NOW.replace(tzinfo=None)
        with self.engine.begin() as conn:
            self._event(conn, event_id="evt-low", scope="a", host="h1", actor="x",
                        session="s-low", source="src-low", occurred=occurred)
            self._alert_bundle(conn, scope="a", event_id="evt-low", detection_id="det-low",
                               alert_id="al-low", publication="pub.evt-low.g-1",
                               grouping="grp.evt-low", severity="Low", score=0.2)
            # A second, higher-score detection sets the alert score (max)
            # and the representative evidence for the summary fields.
            conn.execute(insert(detections).values(
                scope_id="a", detection_id="det-low-2", event_id="evt-low",
                generation="g-2", rule_version="1", status="complete", score=0.35,
                decision="alert", rule_ids=["POL-020"], missing_signals=[],
                evidence_ids=["evt-low"], created_at=occurred))
            conn.execute(insert(alert_events).values(
                scope_id="a", alert_id="al-low", detection_id="det-low-2",
                created_at=occurred))
            conn.execute(update(events).where(
                events.c.scope_id == "a", events.c.event_id == "evt-low").values(
                raw_text_redacted="useradd -m bob --masked"))
        headers = self.headers(self.login())
        listed = self.client.get("/api/v2/alerts?sort=score", headers=headers)
        self.assertEqual(listed.status_code, 200, listed.text)
        items = listed.json()["items"]
        self.assertEqual([item["alert_id"] for item in items], ["al-dup", "al-low"])
        self.assertEqual([item["score"] for item in items], [0.91, 0.35])
        self.assertEqual(items[0]["host_id"], "h1")
        # command_redacted already holds the full line; argv must not repeat.
        self.assertEqual(items[0]["command"], "useradd -m bob")
        self.assertEqual(items[0]["occurred_at"], "2026-01-01T00:00:00+00:00")
        self.assertEqual(items[1]["command"], "useradd -m bob --masked")
        high = self.client.get("/api/v2/alerts?score_min=0.5", headers=headers).json()
        self.assertEqual([item["alert_id"] for item in high["items"]], ["al-dup"])
        self.assertEqual(high["total"], 1)
        low = self.client.get("/api/v2/alerts?score_max=0.5", headers=headers).json()
        self.assertEqual([item["alert_id"] for item in low["items"]], ["al-low"])
        band = self.client.get(
            "/api/v2/alerts?score_min=0.3&score_max=0.4", headers=headers).json()
        self.assertEqual([item["alert_id"] for item in band["items"]], ["al-low"])
        # Filtering/sorting happen before pagination.
        page = self.client.get(
            "/api/v2/alerts?score_min=0&sort=score&limit=1&offset=1",
            headers=headers).json()
        self.assertEqual(page["total"], 2)
        self.assertEqual([item["alert_id"] for item in page["items"]], ["al-low"])
        for query in ("sort=bogus", "score_min=0.8&score_max=0.2",
                      "score_min=2", "score_max=-0.1"):
            response = self.client.get("/api/v2/alerts?" + query, headers=headers)
            self.assertEqual(response.status_code, 422, query + " " + response.text)

    def test_case_create_syncs_alert_and_patch_close_resolves(self):
        headers = self.headers(self.login())
        created = self.client.post("/api/v2/cases", headers=headers, json={
            "alert_id": "al-dup", "scope_id": "a", "title": "sync", "summary": "s"})
        self.assertEqual(created.status_code, 201, created.text)
        case = created.json()
        self.assertEqual(case["alert_state"], "investigating")
        self.assertEqual(case["alert_version"], 2)
        alert = self.client.get("/api/v2/alerts/al-dup?scope_id=a", headers=headers).json()
        self.assertEqual((alert["state"], alert["version"]), ("investigating", 2))
        case_url = "/api/v2/cases/" + case["case_id"]
        closed = self.client.patch(case_url, headers=headers, json={
            "status": "closed", "expected_version": 1, "scope_id": "a"})
        self.assertEqual(closed.status_code, 200, closed.text)
        self.assertEqual((closed.json()["status"], closed.json()["version"]), ("closed", 2))
        self.assertEqual(closed.json()["alert_states"],
                         [{"alert_id": "al-dup", "state": "resolved", "version": 3}])
        alert = self.client.get("/api/v2/alerts/al-dup?scope_id=a", headers=headers).json()
        self.assertEqual((alert["state"], alert["version"]), ("resolved", 3))
        # Idempotent repeat with the now-stale expected_version still succeeds.
        repeat = self.client.patch(case_url, headers=headers, json={
            "status": "closed", "expected_version": 1, "scope_id": "a"})
        self.assertEqual(repeat.status_code, 200, repeat.text)
        self.assertEqual(repeat.json()["version"], 2)
        self.assertEqual(repeat.json()["alert_states"],
                         [{"alert_id": "al-dup", "state": "resolved", "version": 3}])
        # Same status may still update the summary (version +1, alert untouched).
        summarized = self.client.patch(case_url, headers=headers, json={
            "status": "closed", "summary": "done", "scope_id": "a"})
        self.assertEqual(summarized.status_code, 200, summarized.text)
        self.assertEqual((summarized.json()["summary"], summarized.json()["version"]),
                         ("done", 3))
        self.assertEqual(summarized.json()["alert_states"][0]["version"], 3)
        invalid = self.client.patch(case_url, headers=headers, json={
            "status": "open", "scope_id": "a"})
        self.assertEqual(invalid.status_code, 422, invalid.text)
        reopened = self.client.patch(case_url, headers=headers, json={
            "status": "investigating", "expected_version": 3, "scope_id": "a"})
        self.assertEqual(reopened.status_code, 200, reopened.text)
        self.assertEqual(reopened.json()["version"], 4)
        self.assertEqual(reopened.json()["alert_states"],
                         [{"alert_id": "al-dup", "state": "investigating", "version": 4}])
        stale = self.client.patch(case_url, headers=headers, json={
            "status": "closed", "expected_version": 3, "scope_id": "a"})
        self.assertEqual(stale.status_code, 412, stale.text)
        reclosed = self.client.patch(case_url, headers=headers, json={
            "status": "closed", "expected_version": 4, "scope_id": "a"})
        self.assertEqual(reclosed.status_code, 200, reclosed.text)
        self.assertEqual(reclosed.json()["alert_states"],
                         [{"alert_id": "al-dup", "state": "resolved", "version": 5}])

    def test_case_close_stale_changed_conclusion_is_412_not_overwrite(self):
        """Dot scenario: same closed status, stale version, new conclusion.

        Only an identical resend is idempotent; a changed summary based
        on a stale expected_version must fail 412 and keep the first
        conclusion instead of overwriting it.
        """
        headers = self.headers(self.login())
        created = self.client.post("/api/v2/cases", headers=headers, json={
            "alert_id": "al-dup", "scope_id": "a", "title": "stale",
            "summary": "initial"})
        self.assertEqual(created.status_code, 201, created.text)
        case_url = "/api/v2/cases/" + created.json()["case_id"]
        first = self.client.patch(case_url, headers=headers, json={
            "status": "closed", "summary": "conclusion A",
            "expected_version": 1, "scope_id": "a"})
        self.assertEqual(first.status_code, 200, first.text)
        self.assertEqual(first.json()["version"], 2)
        # Identical resend with the stale version: idempotent, no bump.
        resend = self.client.patch(case_url, headers=headers, json={
            "status": "closed", "summary": "conclusion A",
            "expected_version": 1, "scope_id": "a"})
        self.assertEqual(resend.status_code, 200, resend.text)
        self.assertEqual(resend.json()["version"], 2)
        # Same closed status but a different conclusion, stale version.
        changed = self.client.patch(case_url, headers=headers, json={
            "status": "closed", "summary": "conclusion B",
            "expected_version": 1, "scope_id": "a"})
        self.assertEqual(changed.status_code, 412, changed.text)
        # Summary-only change on a stale version is also rejected.
        summary_only = self.client.patch(case_url, headers=headers, json={
            "summary": "conclusion C", "expected_version": 1,
            "scope_id": "a"})
        self.assertEqual(summary_only.status_code, 412, summary_only.text)
        stored = self.client.get(case_url, headers=headers).json()
        self.assertEqual((stored["status"], stored["summary"],
                          stored["version"]),
                         ("closed", "conclusion A", 2))
        # The current version may still amend the conclusion.
        amended = self.client.patch(case_url, headers=headers, json={
            "status": "closed", "summary": "conclusion B",
            "expected_version": 2, "scope_id": "a"})
        self.assertEqual(amended.status_code, 200, amended.text)
        self.assertEqual((amended.json()["summary"],
                          amended.json()["version"]), ("conclusion B", 3))

    def test_patch_case_unauthorized_is_denied(self):
        headers = self.headers(self.login())
        created = self.client.post("/api/v2/cases", headers=headers, json={
            "alert_id": "al-dup", "scope_id": "a", "title": "owned", "summary": "s"})
        self.assertEqual(created.status_code, 201, created.text)
        case_url = "/api/v2/cases/" + created.json()["case_id"]
        # Carol's investigator grant covers a different host/actor: not visible.
        carol = self.headers(self.login("carol"))
        self.assertEqual(self.client.patch(
            case_url, headers=carol, json={"status": "closed"}).status_code, 404)
        # Analyst-only (read wildcard, no investigator role): forbidden.
        erin = self.store.create_user("erin", PASSWORD)
        self.store.grant(erin, scope_id="a", host_id=None, actor_id=None, role="analyst")
        self.assertEqual(self.client.patch(
            case_url, headers=self.headers(self.login("erin")),
            json={"status": "closed"}).status_code, 403)
        # Read-visible but investigator grant does not cover the evidence
        # events: denied by the write-coverage check.
        gina = self.store.create_user("gina", PASSWORD)
        self.store.grant(gina, scope_id="a", host_id=None, actor_id=None, role="analyst")
        self.store.grant(gina, scope_id="a", host_id="h2", actor_id="y", role="investigator")
        self.assertEqual(self.client.patch(
            case_url, headers=self.headers(self.login("gina")),
            json={"status": "closed"}).status_code, 403)
        unchanged = self.client.get(case_url, headers=headers).json()
        self.assertEqual((unchanged["status"], unchanged["version"]), ("open", 1))
        self.assertEqual(self.client.patch(
            case_url, headers=headers, json={"status": "bogus"}).status_code, 422)
        self.assertEqual(self.client.patch(
            case_url, headers=headers, json={}).status_code, 422)


if __name__ == "__main__":
    unittest.main()

