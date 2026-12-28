"""Read-only detector detection_explanations display (migration 008).

Watcher only SELECTs the detector-owned table for already grant-authorized
evidence rows. Synthetic fixtures only, following the D02 patterns.
"""
from datetime import datetime, timedelta, timezone
from pathlib import Path
import os
import tempfile
import unittest

from fastapi.testclient import TestClient
from sqlalchemy import create_engine, event, insert, select, update

from src.access.schema import (
    AUTH_SCHEMA, alert_events, alerts, auth_metadata, detection_explanations,
    detector_metadata, detections, ensure_case_evidence_immutable,
    event_metadata, events, index_deletions, index_metadata,
)
from src.api.access import AccessStore
from src.api.main import create_app

PASSWORD = "synthetic test password"
NOW = datetime(2026, 1, 1, tzinfo=timezone.utc)
NAIVE = NOW.replace(tzinfo=None)
ROOT = Path(__file__).resolve().parents[1]


class DetectionExplanationDisplayTests(unittest.TestCase):
    def setUp(self):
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
        # index_metadata (E01 deletion ledger) is deliberately NOT created by
        # default: display must keep working when it is not provisioned.
        self.store = AccessStore(self.engine, clock=lambda: NOW, session_seconds=60)
        self.alice = self.store.create_user("alice", PASSWORD)
        self.bob = self.store.create_user("bob", PASSWORD)
        for role in ("analyst", "investigator"):
            self.store.grant(self.alice, scope_id="a", host_id="h1", actor_id="x", role=role)
            self.store.grant(self.bob, scope_id="b", host_id=None, actor_id=None, role=role)
        self.client = TestClient(create_app(self.store), raise_server_exceptions=False)
        self.addCleanup(self.engine.dispose)
        self.addCleanup(self.client.close)

        def _cleanup_db():
            for suffix in ("", "-wal", "-shm"):
                path = self._db_path + suffix
                if os.path.exists(path):
                    os.unlink(path)
        self.addCleanup(_cleanup_db)

    # -- fixture helpers -------------------------------------------------
    def _bundle(self, conn, *, scope, event_id, detection_id, alert_id,
                host="h1", actor="x", severity="High", minute=0):
        occurred = NAIVE + timedelta(minutes=minute)
        if conn.scalar(select(events.c.event_id).where(
                events.c.scope_id == scope, events.c.event_id == event_id)) is None:
            conn.execute(insert(events).values(
                event_id=event_id, scope_id=scope, host_id=host, actor_id=actor,
                actor_name=actor, session_id="s-" + event_id, collector_id="c1",
                source_event_id="src-" + event_id, occurred_at=occurred,
                received_at=occurred, command_redacted="useradd -m bob",
                command_representation="argv", argv_redacted=["useradd", "-m", "bob"],
                ingest_status="processed", exit_code=0))
        if conn.scalar(select(detections.c.detection_id).where(
                detections.c.scope_id == scope,
                detections.c.detection_id == detection_id)) is None:
            conn.execute(insert(detections).values(
                scope_id=scope, detection_id=detection_id, event_id=event_id,
                generation="g-1", rule_version="1", status="complete", score=0.91,
                decision="alert", rule_ids=["POL-020"], missing_signals=[],
                evidence_ids=[event_id], created_at=NAIVE))
        if conn.scalar(select(alerts.c.alert_id).where(
                alerts.c.scope_id == scope, alerts.c.alert_id == alert_id)) is None:
            conn.execute(insert(alerts).values(
                scope_id=scope, alert_id=alert_id, severity=severity, state="open",
                lock_version=1, grouping_key="grp." + alert_id,
                publication_key="pub." + alert_id, created_at=NAIVE, updated_at=NAIVE))
        if conn.scalar(select(alert_events.c.detection_id).where(
                alert_events.c.scope_id == scope, alert_events.c.alert_id == alert_id,
                alert_events.c.detection_id == detection_id)) is None:
            conn.execute(insert(alert_events).values(
                scope_id=scope, alert_id=alert_id, detection_id=detection_id,
                created_at=NAIVE))

    def _explanation(self, conn, *, scope="a", detection_id, event_id, status,
                     text=None, fallback=None, severity="High",
                     detection_status="complete", model_id="qwen2.5-3b",
                     error_code=None, completed=True):
        conn.execute(insert(detection_explanations).values(
            scope_id=scope, detection_id=detection_id, event_id=event_id,
            generation="g-1", severity=severity, detection_status=detection_status,
            status=status, explanation_text=text, fallback_text=fallback,
            allowed_sentences=[], evidence_ids=[event_id], model_id=model_id,
            error_code=error_code, job_id="job-" + detection_id, slot_no=0,
            created_at=NAIVE, updated_at=NAIVE + timedelta(seconds=30),
            completed_at=NAIVE + timedelta(seconds=30) if completed else None))

    def _seed_status_alert(self):
        """One authorized alert whose detections cover every display state."""
        states = [
            ("generated", dict(text="생성된 설명", fallback="숨겨질 폴백")),
            ("fallback", dict(text="숨겨질 생성문", fallback="폴백 설명",
                              error_code="output_rejected")),
            ("deferred_capacity", dict(fallback="연기 폴백", error_code="capacity",
                                       completed=False)),
            ("busy", dict(fallback="바쁨 폴백", error_code="slot_busy",
                          completed=False)),
            ("dead", dict(fallback="종료 폴백", error_code="attempts_exhausted")),
            ("queued", dict(completed=False)),
            ("running", dict(completed=False)),
            ("unavailable", dict(error_code="llm_off")),
        ]
        with self.engine.begin() as conn:
            for index, (status, kwargs) in enumerate(states):
                self._bundle(conn, scope="a", event_id="evt-" + status,
                             detection_id="det-" + status, alert_id="al-states",
                             minute=index)
                self._explanation(conn, detection_id="det-" + status,
                                  event_id="evt-" + status, status=status, **kwargs)
            # No explanation row at all.
            self._bundle(conn, scope="a", event_id="evt-norow",
                         detection_id="det-norow", alert_id="al-states", minute=20)
        return [status for status, _ in states]

    def login(self, name="alice"):
        response = self.client.post(
            "/api/v2/auth/login", json={"username": name, "password": PASSWORD})
        self.assertEqual(response.status_code, 200, response.text)
        return {"Authorization": "Bearer " + response.json()["access_token"]}

    def detail(self, alert_id="al-states", headers=None, scope="a"):
        response = self.client.get(
            f"/api/v2/alerts/{alert_id}?scope_id={scope}",
            headers=headers or self.login())
        self.assertEqual(response.status_code, 200, response.text)
        return response

    def by_detection(self, response):
        return {item["detection"]["detection_id"]: item["explanation"]
                for item in response.json()["evidence"]}

    # -- tests -----------------------------------------------------------
    def test_each_status_is_displayed_separately(self):
        states = self._seed_status_alert()
        response = self.detail()
        explanations = self.by_detection(response)
        for status in states:
            self.assertEqual(explanations["det-" + status]["status"], status)
        generated = explanations["det-generated"]
        self.assertEqual(generated["text"], "생성된 설명")
        self.assertIsNone(generated["fallback_text"])
        self.assertEqual(generated["severity"], "High")
        self.assertEqual(generated["detection_status"], "complete")
        self.assertEqual(generated["model_id"], "qwen2.5-3b")
        self.assertIsNone(generated["error_code"])
        self.assertTrue(generated["updated_at"].endswith("+00:00"))
        self.assertTrue(generated["completed_at"].endswith("+00:00"))
        for status, fallback in (("fallback", "폴백 설명"),
                                 ("deferred_capacity", "연기 폴백"),
                                 ("busy", "바쁨 폴백"),
                                 ("dead", "종료 폴백")):
            item = explanations["det-" + status]
            self.assertIsNone(item["text"], status)
            self.assertEqual(item["fallback_text"], fallback, status)
        self.assertEqual(explanations["det-fallback"]["error_code"], "output_rejected")
        self.assertEqual(explanations["det-dead"]["error_code"], "attempts_exhausted")
        for status in ("queued", "running"):
            item = explanations["det-" + status]
            self.assertIsNone(item["text"])
            self.assertIsNone(item["fallback_text"])
            self.assertIsNone(item["completed_at"])
        unavailable = explanations["det-unavailable"]
        self.assertIsNone(unavailable["text"])
        self.assertIsNone(unavailable["fallback_text"])
        self.assertEqual(unavailable["error_code"], "llm_off")
        # Model text stored on a fallback row is never exposed.
        self.assertNotIn("숨겨질 생성문", response.text)
        self.assertNotIn("숨겨질 폴백", response.text)

    def test_absent_row_is_unavailable(self):
        self._seed_status_alert()
        item = self.by_detection(self.detail())["det-norow"]
        self.assertEqual(item, {
            "status": "unavailable", "text": None, "fallback_text": None,
            "severity": None, "detection_status": None, "model_id": None,
            "error_code": None, "updated_at": None, "completed_at": None})

    def test_absent_table_007_compat_does_not_crash(self):
        self._seed_status_alert()
        # Simulate a detector still at migration 007 (or an 008 rollback).
        detection_explanations.drop(self.engine)
        response = self.detail()
        for item in response.json()["evidence"]:
            self.assertEqual(item["explanation"]["status"], "unavailable")
            self.assertIsNone(item["explanation"]["text"])
            self.assertIsNone(item["explanation"]["fallback_text"])
        self.assertNotIn("생성된 설명", response.text)
        # Case registration also keeps working and snapshots "unavailable".
        created = self.client.post("/api/v2/cases", headers=self.login(), json={
            "alert_id": "al-states", "scope_id": "a",
            "title": "no table", "summary": "007 compat"})
        self.assertEqual(created.status_code, 201, created.text)
        snapshot = created.json()["evidence"][0]["snapshot"]
        self.assertEqual(snapshot["explanation"]["status"], "unavailable")

    def test_cross_scope_and_event_mismatch_do_not_leak(self):
        with self.engine.begin() as conn:
            self._bundle(conn, scope="a", event_id="evt-cross",
                         detection_id="det-cross", alert_id="al-cross")
            self._bundle(conn, scope="a", event_id="evt-mismatch",
                         detection_id="det-mismatch", alert_id="al-cross", minute=1)
            # Same detection_id, but the explanation lives in scope b.
            self._explanation(conn, scope="b", detection_id="det-cross",
                              event_id="evt-cross", status="generated",
                              text="타 범위 비밀 설명")
            # Right scope and detection, wrong event.
            self._explanation(conn, scope="a", detection_id="det-mismatch",
                              event_id="evt-other", status="generated",
                              text="이벤트 불일치 비밀 설명")
        response = self.detail("al-cross")
        explanations = self.by_detection(response)
        for detection_id in ("det-cross", "det-mismatch"):
            self.assertEqual(explanations[detection_id]["status"], "unavailable")
            self.assertIsNone(explanations[detection_id]["text"])
            self.assertIsNone(explanations[detection_id]["severity"])
        self.assertNotIn("타 범위 비밀 설명", response.text)
        self.assertNotIn("이벤트 불일치 비밀 설명", response.text)

    def test_unknown_status_fails_closed(self):
        with self.engine.begin() as conn:
            self._bundle(conn, scope="a", event_id="evt-odd",
                         detection_id="det-odd", alert_id="al-odd")
            self._explanation(conn, detection_id="det-odd", event_id="evt-odd",
                              status="surprise", text="알 수 없는 상태 설명",
                              fallback="알 수 없는 폴백")
        response = self.detail("al-odd")
        item = self.by_detection(response)["det-odd"]
        self.assertEqual(item["status"], "unavailable")
        self.assertEqual(item["error_code"], "unknown_status")
        self.assertNotIn("알 수 없는 상태 설명", response.text)
        self.assertNotIn("알 수 없는 폴백", response.text)

    def test_deletion_request_suppresses_explanation(self):
        self._seed_status_alert()
        index_metadata.create_all(self.engine)
        with self.engine.begin() as conn:
            conn.execute(insert(index_deletions).values(
                scope_id="a", event_id="evt-generated", requested_at=NAIVE))
            # A deletion in another scope for the same event id must not
            # suppress this scope's explanation.
            conn.execute(insert(index_deletions).values(
                scope_id="b", event_id="evt-fallback", requested_at=NAIVE))
        response = self.detail()
        explanations = self.by_detection(response)
        deleted = explanations["det-generated"]
        self.assertEqual(deleted["status"], "unavailable")
        self.assertEqual(deleted["error_code"], "deletion_requested")
        self.assertIsNone(deleted["text"])
        self.assertIsNone(deleted["fallback_text"])
        self.assertIsNone(deleted["model_id"])
        self.assertNotIn("생성된 설명", response.text)
        self.assertEqual(explanations["det-fallback"]["status"], "fallback")
        self.assertEqual(explanations["det-fallback"]["fallback_text"], "폴백 설명")

    def test_unauthorized_alert_exposes_no_explanation(self):
        self._seed_status_alert()
        with self.engine.begin() as conn:
            self._bundle(conn, scope="b", event_id="evt-b", detection_id="det-b",
                         alert_id="al-b")
            self._explanation(conn, scope="b", detection_id="det-b",
                              event_id="evt-b", status="generated",
                              text="범위 b 비밀 설명")
        alice = self.login("alice")
        foreign = self.client.get("/api/v2/alerts/al-b?scope_id=b", headers=alice)
        self.assertEqual(foreign.status_code, 404, foreign.text)
        self.assertNotIn("범위 b 비밀 설명", foreign.text)
        bob = self.login("bob")
        denied = self.client.get("/api/v2/alerts/al-states?scope_id=a", headers=bob)
        self.assertEqual(denied.status_code, 404, denied.text)
        self.assertNotIn("생성된 설명", denied.text)
        self.assertNotIn("폴백 설명", denied.text)
        # The authorized owner of scope b still sees it.
        own = self.detail("al-b", headers=bob, scope="b")
        self.assertEqual(self.by_detection(own)["det-b"]["text"], "범위 b 비밀 설명")

    def test_case_snapshot_freezes_explanation_at_registration(self):
        self._seed_status_alert()
        headers = self.login()
        created = self.client.post("/api/v2/cases", headers=headers, json={
            "alert_id": "al-states", "scope_id": "a",
            "title": "snapshot", "summary": "freeze explanation"})
        self.assertEqual(created.status_code, 201, created.text)
        case = created.json()
        snapshots = {item["detection_id"]: item["snapshot"]
                     for item in case["evidence"]}
        self.assertEqual(snapshots["det-generated"]["explanation"]["status"],
                         "generated")
        self.assertEqual(snapshots["det-generated"]["explanation"]["text"],
                         "생성된 설명")
        self.assertEqual(snapshots["det-dead"]["explanation"]["status"], "dead")
        self.assertEqual(snapshots["det-dead"]["explanation"]["fallback_text"],
                         "종료 폴백")
        # Later detector updates and a deletion request do not rewrite the
        # immutable snapshot, while the live alert view reflects both.
        index_metadata.create_all(self.engine)
        with self.engine.begin() as conn:
            conn.execute(update(detection_explanations).where(
                detection_explanations.c.scope_id == "a",
                detection_explanations.c.detection_id == "det-generated",
            ).values(explanation_text="나중에 바뀐 설명"))
            conn.execute(insert(index_deletions).values(
                scope_id="a", event_id="evt-dead", requested_at=NAIVE))
        reread = self.client.get(
            "/api/v2/cases/" + case["case_id"] + "?scope_id=a", headers=headers)
        self.assertEqual(reread.status_code, 200, reread.text)
        frozen = {item["detection_id"]: item["snapshot"]
                  for item in reread.json()["evidence"]}
        self.assertEqual(frozen["det-generated"]["explanation"]["text"], "생성된 설명")
        self.assertEqual(frozen["det-dead"]["explanation"]["fallback_text"], "종료 폴백")
        live = self.by_detection(self.detail(headers=headers))
        self.assertEqual(live["det-generated"]["text"], "나중에 바뀐 설명")
        self.assertEqual(live["det-dead"]["status"], "unavailable")
        self.assertEqual(live["det-dead"]["error_code"], "deletion_requested")

    def test_watcher_never_owns_or_writes_the_table(self):
        self.assertIn("detection_explanations",
                      {table.name for table in detector_metadata.tables.values()})
        self.assertNotIn("detection_explanations",
                         {table.name for table in auth_metadata.tables.values()})
        self.assertIs(detection_explanations.metadata, detector_metadata)
        source = (ROOT / "src" / "access" / "investigation.py").read_text(
            encoding="utf-8")
        for verb in ("insert(detection_explanations)",
                     "update(detection_explanations)",
                     "delete(detection_explanations)",
                     "detection_explanations.create",
                     "detection_explanations.drop"):
            self.assertNotIn(verb, source)
        admin = (ROOT / "src" / "access" / "admin.py").read_text(encoding="utf-8")
        self.assertIn("auth_metadata.create_all", admin)
        self.assertNotIn("detector_metadata.create_all", admin)
        self.assertNotIn("event_metadata.create_all", admin)


if __name__ == "__main__":
    unittest.main()
