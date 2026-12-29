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
from sqlalchemy import (
    UniqueConstraint, create_engine, event, insert, select, update,
)
from sqlalchemy.exc import IntegrityError, OperationalError

from src.access.investigation import InvestigationRepository
from src.access.schema import (
    AUTH_SCHEMA, alert_events, alerts, auth_metadata, case_evidence,
    detection_explanations, detector_metadata, detections,
    ensure_case_evidence_immutable, event_metadata, events, index_deletions,
    index_metadata,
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
        # The E01 deletion ledger is provisioned by default: explanation
        # display fails closed when it is absent (see the ledger-absent
        # tests, which drop it explicitly).
        index_metadata.create_all(self.engine)
        ensure_case_evidence_immutable(self.engine)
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
            # Ledger is present here, so this is the absent-table path, not
            # deletion-ledger fail-closed.
            self.assertIsNone(item["explanation"]["error_code"])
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

    def _stored_snapshots(self, case_id):
        with self.engine.connect() as conn:
            rows = conn.execute(select(
                case_evidence.c.detection_id, case_evidence.c.snapshot).where(
                case_evidence.c.case_id == case_id)).mappings().all()
        return {row["detection_id"]: row["snapshot"] for row in rows}

    @staticmethod
    def _response_snapshots(case):
        return {item["detection_id"]: item["snapshot"]
                for item in case["evidence"]}

    def test_case_snapshot_stored_unchanged_but_response_suppressed_after_deletion(self):
        self._seed_status_alert()
        headers = self.login()
        created = self.client.post("/api/v2/cases", headers=headers, json={
            "alert_id": "al-states", "scope_id": "a",
            "title": "snapshot", "summary": "freeze explanation"})
        self.assertEqual(created.status_code, 201, created.text)
        case = created.json()
        snapshots = self._response_snapshots(case)
        self.assertEqual(snapshots["det-generated"]["explanation"]["status"],
                         "generated")
        self.assertEqual(snapshots["det-generated"]["explanation"]["text"],
                         "생성된 설명")
        self.assertEqual(snapshots["det-dead"]["explanation"]["status"], "dead")
        self.assertEqual(snapshots["det-dead"]["explanation"]["fallback_text"],
                         "종료 폴백")
        # Later detector updates and a deletion request do not rewrite the
        # stored immutable snapshot, but every case response reauthorizes
        # the copied explanation: the deletion-requested one is suppressed
        # in the response, the other keeps its registered text.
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
        shown = self._response_snapshots(reread.json())
        self.assertEqual(shown["det-generated"]["explanation"]["text"], "생성된 설명")
        suppressed = shown["det-dead"]["explanation"]
        self.assertEqual(suppressed["status"], "unavailable")
        self.assertEqual(suppressed["error_code"], "deletion_requested")
        self.assertIsNone(suppressed["text"])
        self.assertIsNone(suppressed["fallback_text"])
        self.assertNotIn("종료 폴백", reread.text)
        # List responses reauthorize the same way.
        listed = self.client.get("/api/v2/cases?scope_id=a", headers=headers)
        self.assertEqual(listed.status_code, 200, listed.text)
        listed_case = [item for item in listed.json()["items"]
                       if item["case_id"] == case["case_id"]][0]
        listed_shown = self._response_snapshots(listed_case)
        self.assertEqual(
            listed_shown["det-dead"]["explanation"]["error_code"],
            "deletion_requested")
        self.assertNotIn("종료 폴백", listed.text)
        # The stored snapshot is unchanged by the suppressed responses.
        stored = self._stored_snapshots(case["case_id"])
        self.assertEqual(stored["det-generated"]["explanation"]["text"], "생성된 설명")
        self.assertEqual(stored["det-dead"]["explanation"]["status"], "dead")
        self.assertEqual(stored["det-dead"]["explanation"]["fallback_text"], "종료 폴백")
        # A case created after the deletion request also suppresses it in
        # the create response.
        recreated = self.client.post("/api/v2/cases", headers=headers, json={
            "alert_id": "al-states", "scope_id": "a",
            "title": "after deletion", "summary": "suppressed at copy"})
        self.assertEqual(recreated.status_code, 201, recreated.text)
        recreated_shown = self._response_snapshots(recreated.json())
        self.assertEqual(
            recreated_shown["det-dead"]["explanation"]["error_code"],
            "deletion_requested")
        self.assertNotIn("종료 폴백", recreated.text)
        # Unauthorized evidence still hides the whole case.
        bob = self.login("bob")
        denied = self.client.get(
            "/api/v2/cases/" + case["case_id"] + "?scope_id=a", headers=bob)
        self.assertEqual(denied.status_code, 404, denied.text)
        self.assertNotIn("생성된 설명", denied.text)
        bob_list = self.client.get("/api/v2/cases?scope_id=a", headers=bob)
        self.assertEqual(bob_list.json()["total"], 0)
        # The live alert view reflects the detector update and deletion.
        live = self.by_detection(self.detail(headers=headers))
        self.assertEqual(live["det-generated"]["text"], "나중에 바뀐 설명")
        self.assertEqual(live["det-dead"]["status"], "unavailable")
        self.assertEqual(live["det-dead"]["error_code"], "deletion_requested")

    def test_absent_deletion_ledger_fails_closed_in_alert_evidence(self):
        self._seed_status_alert()
        index_deletions.drop(self.engine)
        response = self.detail()
        for item in response.json()["evidence"]:
            explanation = item["explanation"]
            self.assertEqual(explanation["status"], "unavailable")
            self.assertEqual(explanation["error_code"],
                             "deletion_ledger_unavailable")
            self.assertIsNone(explanation["text"])
            self.assertIsNone(explanation["fallback_text"])
            self.assertIsNone(explanation["model_id"])
        for secret in ("생성된 설명", "폴백 설명", "연기 폴백", "바쁨 폴백", "종료 폴백"):
            self.assertNotIn(secret, response.text)

    def test_deletion_ledger_missing_column_fails_closed(self):
        self._seed_status_alert()
        index_deletions.drop(self.engine)
        with self.engine.begin() as conn:
            conn.exec_driver_sql(
                "CREATE TABLE index_deletions ("
                "scope_id VARCHAR(128), event_id VARCHAR(128))")
        response = self.detail()
        for item in response.json()["evidence"]:
            self.assertEqual(item["explanation"]["status"], "unavailable")
            self.assertEqual(item["explanation"]["error_code"],
                             "deletion_ledger_unavailable")
        self.assertNotIn("생성된 설명", response.text)

    def test_absent_deletion_ledger_suppresses_case_responses(self):
        self._seed_status_alert()
        headers = self.login()
        created = self.client.post("/api/v2/cases", headers=headers, json={
            "alert_id": "al-states", "scope_id": "a",
            "title": "ledger", "summary": "ledger later absent"})
        self.assertEqual(created.status_code, 201, created.text)
        case = created.json()
        self.assertEqual(
            self._response_snapshots(case)["det-generated"]
            ["explanation"]["text"], "생성된 설명")
        index_deletions.drop(self.engine)
        # Get and list fail closed while the stored snapshot is unchanged.
        for response in (
                self.client.get("/api/v2/cases/" + case["case_id"]
                                + "?scope_id=a", headers=headers),
                self.client.get("/api/v2/cases?scope_id=a", headers=headers)):
            self.assertEqual(response.status_code, 200, response.text)
            payload = response.json()
            shown_case = payload if "evidence" in payload else [
                item for item in payload["items"]
                if item["case_id"] == case["case_id"]][0]
            for snapshot in self._response_snapshots(shown_case).values():
                explanation = snapshot["explanation"]
                self.assertEqual(explanation["status"], "unavailable")
                self.assertEqual(explanation["error_code"],
                                 "deletion_ledger_unavailable")
                self.assertIsNone(explanation["text"])
                self.assertIsNone(explanation["fallback_text"])
            self.assertNotIn("생성된 설명", response.text)
            self.assertNotIn("종료 폴백", response.text)
        stored = self._stored_snapshots(case["case_id"])
        self.assertEqual(stored["det-generated"]["explanation"]["text"], "생성된 설명")
        self.assertEqual(stored["det-dead"]["explanation"]["fallback_text"], "종료 폴백")
        # Creating a case with no ledger also fails closed in the response
        # (and copies only the suppressed object into the new snapshot).
        recreated = self.client.post("/api/v2/cases", headers=headers, json={
            "alert_id": "al-states", "scope_id": "a",
            "title": "no ledger", "summary": "fail closed at copy"})
        self.assertEqual(recreated.status_code, 201, recreated.text)
        for snapshot in self._response_snapshots(recreated.json()).values():
            self.assertEqual(snapshot["explanation"]["error_code"],
                             "deletion_ledger_unavailable")
        self.assertNotIn("생성된 설명", recreated.text)
        recreated_stored = self._stored_snapshots(recreated.json()["case_id"])
        self.assertEqual(
            recreated_stored["det-generated"]["explanation"]["error_code"],
            "deletion_ledger_unavailable")
        self.assertIsNone(
            recreated_stored["det-generated"]["explanation"]["text"])

    def test_other_ledger_db_errors_propagate(self):
        class _Nested:
            def __enter__(self):
                return self

            def __exit__(self, *args):
                return False

        class _Conn:
            def __init__(self, error):
                self._error = error

            def begin_nested(self):
                return _Nested()

            def execute(self, _stmt):
                raise self._error

        missing = OperationalError(
            "SELECT", {}, Exception("no such table: index_deletions"))
        self.assertEqual(
            InvestigationRepository._deletion_state(
                _Conn(missing), "a", ["evt-1"]),
            (False, set()))
        other = OperationalError("SELECT", {}, Exception("disk I/O error"))
        with self.assertRaises(OperationalError):
            InvestigationRepository._deletion_state(
                _Conn(other), "a", ["evt-1"])

    def test_app_js_renders_explanation_states_with_text_content(self):
        app_js = (ROOT / "src" / "api" / "static" / "app.js").read_text(
            encoding="utf-8")
        for state in ("generated", "fallback", "deferred_capacity", "busy",
                      "dead", "queued", "running", "unavailable"):
            self.assertIn('"' + state + '"', app_js)
        self.assertIn("renderExplanation(item.explanation)", app_js)
        self.assertIn("explanation.text", app_js)
        self.assertIn("explanation.fallback_text", app_js)
        self.assertIn("explanation.error_code", app_js)
        self.assertIn("textContent", app_js)
        self.assertNotIn("innerHTML", app_js)

    def test_projection_mirrors_detector_008_scope_job_unique(self):
        uniques = [constraint for constraint in detection_explanations.constraints
                   if isinstance(constraint, UniqueConstraint)]
        self.assertIn(("uq_explanation_scope_job", ("scope_id", "job_id")),
                      {(constraint.name,
                        tuple(column.name for column in constraint.columns))
                       for constraint in uniques})
        self._seed_status_alert()
        with self.assertRaises(IntegrityError):
            with self.engine.begin() as conn:
                conn.execute(update(detection_explanations).where(
                    detection_explanations.c.scope_id == "a",
                    detection_explanations.c.detection_id == "det-fallback",
                ).values(job_id="job-det-generated"))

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
