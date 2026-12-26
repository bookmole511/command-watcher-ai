"""D04 scoped reports, SQL portability and legacy training guard."""
from datetime import datetime, timedelta, timezone
from unittest import TestCase
from unittest.mock import Mock, patch

from fastapi.testclient import TestClient
from sqlalchemy import create_engine, insert
from sqlalchemy.dialects import mysql, sqlite
from sqlalchemy.dialects.mysql.mariadb import MariaDBDialect
from sqlalchemy.pool import StaticPool

from src.access.schema import (AUTH_SCHEMA, alert_events, alerts, auth_metadata, detections,
                               event_metadata, events)
from src.access.session_summary import summary_query, timeline_query
from src.api.access import AccessStore
from src.api.main import create_app
from src.tools.anomaly_detector import anomaly_detection_tool

START = datetime(2026, 1, 1)
MID = START + timedelta(days=1)
END = MID + timedelta(days=1)
BASE = (START, MID)
EVAL = (MID, END)
TIME = "/api/v2/sessions/timeline"
CHANGE = "/api/v2/users/changes"


def utc(value):
    return value.isoformat() + "Z"


class SessionTests(TestCase):
    def setUp(self):
        self.engine = create_engine("sqlite://", poolclass=StaticPool,
            connect_args={"check_same_thread": False},
            execution_options={"schema_translate_map": {AUTH_SCHEMA: None}})
        self.addCleanup(self.engine.dispose)
        auth_metadata.create_all(self.engine)
        event_metadata.create_all(self.engine)
        self.store = AccessStore(self.engine, clock=lambda: START.replace(tzinfo=timezone.utc))
        password = "synthetic test password"
        uid = self.store.create_user("reader", password)
        self.grants = [self.store.grant(uid, scope_id="a", host_id=h, actor_id=u, role="analyst")
                       for h, u in [("h", "x"), ("h", "y"), ("other", "x")]]
        self.client = TestClient(create_app(self.store))
        self.addCleanup(self.client.close)
        token = self.client.post("/api/v2/auth/login", json={
            "username": "reader", "password": password}).json()["access_token"]
        self.client.headers["Authorization"] = "Bearer " + token
        self.identity = self.store.authenticate(token, "test")
        with self.engine.begin() as conn:
            def add(eid, actor="x", session="s", stamp=MID, code=0, host="h", scope="a", cmd="ls"):
                conn.execute(insert(events).values(
                    scope_id=scope, event_id=eid, actor_id=actor, actor_name=actor,
                    host_id=host, session_id=session, occurred_at=stamp, received_at=stamp,
                    exit_code=code, command_redacted=cmd, raw_text_redacted=None,
                    source_event_id="sensitive-source"))
            add("past", stamp=START, code=1)
            add("past2", stamp=START, code=None)
            add("past3", stamp=START)
            add("b", code=None)
            add("a", code=1, cmd="pwd")
            add("c", actor="y", code=-1)
            add("d", session="s2")
            add("gap", stamp=MID + timedelta(minutes=30))
            add("host", host="other")
            for index, session in enumerate([None, None, "", "  "]):
                add("missing" + str(index), session=session)
            add("hidden", host="other", actor="y", code=1)
            add("foreign", scope="b", code=1)
            add("exclusive", stamp=END)
            for det, eid, decision in [("d0", "a", "normal"), ("d1", "a", "alert"),
                                       ("d2", "hidden", "alert")]:
                conn.execute(insert(detections).values(scope_id="a", detection_id=det,
                    event_id=eid, generation=det, rule_version="v", status="complete",
                    decision=decision, created_at=START if det == "d0" else MID))
            for aid in ("one", "two", "mixed"):
                conn.execute(insert(alerts).values(scope_id="a", alert_id=aid, severity="High",
                    grouping_key=aid, publication_key=aid, created_at=MID, updated_at=MID))
                for det in (["d1", "d2"] if aid == "mixed" else ["d1"]):
                    conn.execute(insert(alert_events).values(scope_id="a", alert_id=aid,
                        detection_id=det, created_at=MID))

    def get(self, path, **extra):
        params = (dict(start=utc(MID), end=utc(END)) if path == TIME else
                  dict(baseline_start=utc(START), baseline_end=utc(MID),
                       evaluation_start=utc(MID), evaluation_end=utc(END)))
        return self.client.get(path, params=params | extra)

    def test_session_boundaries_and_order(self):
        response = self.get(TIME)
        self.assertEqual(response.status_code, 200, response.text)
        groups = response.json()["timelines"]
        linked = [[e["event_id"] for e in g["events"]] for g in groups if not g["unlinked"]]
        self.assertCountEqual(linked, [["a", "b"], ["gap"], ["c"], ["d"], ["host"]])
        unknown = [g for g in groups if g["unlinked"]]
        self.assertEqual(len(unknown), 4)
        self.assertTrue(all(len(g["events"]) == 1 for g in unknown))
        self.assertNotIn("sensitive-source", response.text)

    def test_counts_and_evidence(self):
        response = self.get(CHANGE)
        self.assertEqual(response.status_code, 200, response.text)
        users = {u["actor_id"]: u for u in response.json()["users"]}
        x, y = users["x"], users["y"]
        self.assertFalse(x["insufficient_sample"])
        self.assertTrue(y["insufficient_sample"])
        self.assertEqual(x["baseline"]["failures"], 1)
        self.assertEqual(x["evaluation"]["commands"], 9)
        self.assertEqual(x["evaluation"]["failures"], 1)
        self.assertEqual(x["evaluation"]["unknown_exit"], 1)
        self.assertEqual(x["delta"]["failures"], 0)
        self.assertEqual(y["delta"]["failures"], 1)
        self.assertIsNone(y["evaluation"]["new_commands"])
        self.assertEqual(x["evaluation"]["new_commands"], 1)
        self.assertEqual(x["delta"]["anomalies"], 1)
        evidence = next(e for e in x["evaluation"]["evidence"] if e["event_id"] == "a")
        self.assertEqual(evidence["detection_id"], "d1")
        self.assertEqual(evidence["alert_ids"], ["one", "two"])
        for forbidden in ["%", "confidence", "probability", "hidden", "mixed", "foreign",
                          "sensitive-source", "exclusive", "SELECT "]:
            self.assertNotIn(forbidden, response.text)

    def test_no_training(self):
        # The API installation must not require sklearn. Trap lazy legacy imports.
        ensemble = Mock()
        model = ensemble.IsolationForest.return_value
        with patch.dict("sys.modules", {"sklearn.ensemble": ensemble}), \
             patch.object(type(anomaly_detection_tool), "invoke") as tool:
            response = self.get(CHANGE, actor_id="x")
            self.assertEqual([u["actor_id"] for u in response.json()["users"]], ["x"])
            tool.assert_not_called()
            model.fit.assert_not_called()
            model.fit_predict.assert_not_called()
        self.assertFalse(anomaly_detection_tool.invoke({"user_name": "x"})["success"])

    def test_authorization_and_ranges(self):
        for path, key in [(TIME, "timelines"), (CHANGE, "users")]:
            self.assertEqual(self.get(path, scope_id="b").json()[key], [])
            self.assertEqual(self.get(path, host_id="other", actor_id="y").json()[key], [])
        self.assertEqual(self.get(CHANGE, baseline_end=utc(END)).status_code, 422)
        self.assertEqual(self.get(TIME, start=MID.isoformat()).status_code, 422)
        for grant in self.grants:
            self.store.revoke_grant(grant)
        for path in (TIME, CHANGE):
            self.assertEqual(self.get(path).status_code, 403)
        self.client.headers["Authorization"] = "Bearer " + "z" * 43
        for path in (TIME, CHANGE):
            self.assertEqual(self.get(path).status_code, 401)

    def test_same_session_across_authorized_scopes(self):
        self.store.grant(self.identity.user_id, scope_id="b", host_id="h", actor_id="x",
                         role="analyst")
        # Refresh the session after the grant change.
        token = self.client.post("/api/v2/auth/login", json={
            "username": "reader", "password": "synthetic test password"}).json()["access_token"]
        self.client.headers["Authorization"] = "Bearer " + token
        timelines = self.get(TIME, actor_id="x").json()["timelines"]
        other = [t for t in timelines if t["scope_id"] == "b"]
        self.assertEqual(len(other), 1)
        self.assertEqual([e["event_id"] for e in other[0]["events"]], ["foreign"])
        users = self.get(CHANGE, actor_id="x").json()["users"]
        self.assertEqual({u["scope_id"]: u["evaluation"]["commands"] for u in users},
                         {"a": 9, "b": 1})

    def test_portable_bindings(self):
        ctx = self.store.current(self.identity, "test", require_read=True)
        filters = ("a", "h", "sensitive-actor")
        for stmt in (timeline_query(ctx, filters, *EVAL), summary_query(ctx, filters, BASE, EVAL)):
            for dialect in (MariaDBDialect(), mysql.dialect(), sqlite.dialect()):
                compiled = stmt.compile(dialect=dialect)
                self.assertNotIn("sensitive-actor", str(compiled))
                self.assertIn("sensitive-actor", compiled.params.values())
                self.assertIn("events.scope_id", str(compiled))
