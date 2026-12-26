"""D05 end-to-end tests using D03's mixed grant fixture."""
from contextlib import ExitStack
from datetime import datetime
from itertools import product
from unittest import TestCase
from unittest.mock import patch

from sqlalchemy import insert, update
from sqlalchemy.dialects.mysql.mariadb import MariaDBDialect

from src.access import query_execution as sql
from src.access.schema import events, collector_rows, rule_hits
from src.api.contracts import QUERY_COMPAT_REQUIRED_FIELDS
from tests import test_d03_query_execution as fixture

API = "/api/v2/analyses"
PERIOD = "2026-03-01 ~ 2026-03-02 "
LEAK = "SELECT password FROM private_table"


class Reports(TestCase):
    def setUp(self):
        fixture.ExecutionTests.setUp(self)
        stamp = datetime(2026, 3, 1)
        with self.engine.begin() as conn:
            conn.execute(update(events).values(collector_id="c", command_redacted="ls"))
            conn.execute(insert(events).values(
                scope_id="a", event_id="fourth", host_id="h1", actor_id="x", actor_name="dev1",
                collector_id="c", occurred_at=stamp, received_at=stamp, command_redacted="ls",
                argv_redacted=["ls", LEAK], exit_code=0))
            for i, eid in enumerate(("first", "last", "today", "fourth"), 1):
                conn.execute(insert(collector_rows).values(
                    scope_id="a", collector_id="c", chunk_id="chunk", line_no=i,
                    event_id=eid, received_at=stamp, sequence_no=i, outcome="accepted",
                    source_kind="fluent", alert_only=False))
            for i, eid in enumerate(("first", "first", "hidden", "other")):
                conn.execute(insert(rule_hits).values(
                    scope_id="b" if eid == "other" else "a", event_id=eid,
                    rule_hit_id=str(i), rule_id="R1", rule_version="1", severity="High",
                    source="rule", created_at=stamp))

    def report(self, intent="감사", path=API):
        response = self.client.post(path, json={"query": PERIOD + intent})
        self.assertNotIn(LEAK, response.text)
        return response

    def test_eight_combinations(self):
        for flags in product((False, True), repeat=3):
            with self.subTest(flags=flags), ExitStack() as stack:
                for ok, name in zip(flags, ("event_stats", "audit_hits", "collection_health")):
                    if not ok:
                        stack.enter_context(patch.object(sql, name, side_effect=RuntimeError(LEAK)))
                response = self.report()
                result = response.json()
                self.assertEqual(response.status_code, 200 if all(flags) else 503, result)
                self.assertEqual(result["score"], 75 if all(flags) else None)
                self.assertEqual(result["status"], "complete" if all(flags) else "unavailable")
                audit = result["compliance"]
                self.assertEqual(audit["total_events"], 4 if flags[0] else None)
                self.assertEqual(audit["rule_hit_count"], 2 if flags[1] else None)
                self.assertEqual(audit["matched_events"], 1 if flags[1] else None)
                self.assertEqual(len(audit["incomplete_sources"]), flags.count(False))

    def test_gap_and_legacy(self):
        response = self.report(path="/query")
        self.assertEqual(response.status_code, 200, response.text)
        self.assertTrue(set(QUERY_COMPAT_REQUIRED_FIELDS) <= response.json().keys())
        self.assertEqual(response.json()["compliance_score"], 75)
        for values in (dict(sequence_no=6), dict(sequence_no=4, gap_start=2, gap_end=3)):
            with self.engine.begin() as conn:
                conn.execute(update(collector_rows).where(collector_rows.c.line_no == 4).values(**values))
            for path in (API, "/query"):
                r = self.report(path=path)
                self.assertEqual(r.status_code, 503, r.text)
                body = r.json()
                self.assertEqual(body["status"], "unavailable")
                if path == "/query":
                    self.assertFalse(body["success"])
                    self.assertIsNone(body["compliance_score"])
                    body = body["structured_response"]
                self.assertIsNone(body["score"])
                self.assertIn("collection_gap", body["compliance"]["incomplete_sources"])

    def test_rates_and_retrieval(self):
        r = self.report("추천")
        self.assertEqual(r.status_code, 200, r.text)
        result = r.json()
        stats = result["recommendation"]["summary_stats"]
        self.assertEqual((stats["success_rate_display"], stats["unknown"]), ("66.7%", 1))
        self.assertEqual((stats["success_count"], stats["failure_count"]), (2, 1))
        url = API + "/" + result["analysis_id"]
        self.assertEqual(self.client.get(url).json(), result)
        self.assertEqual(self.client.get(API + "/missing").status_code, 404)
        with self.engine.begin() as conn:
            conn.execute(update(events).values(exit_code=None))
        stats = self.report("추천").json()["recommendation"]["summary_stats"]
        self.assertIsNone(stats["success_rate_display"])
        self.assertEqual(stats["unknown"], 4)
        self.store.revoke_grant(self.grant)
        self.assertEqual(self.client.get(url).status_code, 404)
        del self.client.headers["Authorization"]
        self.assertEqual(self.client.get(url).status_code, 401)
        for path in (API, "/query"):
            self.assertEqual(self.client.post(path, headers={"Authorization": "Bearer " + "x"*43},
                             json={"query": "감사 추천"}).status_code, 401)
        password = "other synthetic password"
        uid = self.store.create_user("other", password)
        self.store.grant(uid, scope_id="b", host_id=None, actor_id=None, role="analyst")
        token = self.client.post("/api/v2/auth/login", json={
            "username": "other", "password": password}).json()["access_token"]
        self.client.headers["Authorization"] = "Bearer " + token
        self.assertEqual(self.client.get(url).status_code, 404)

    def test_query_failure(self):
        with patch.object(sql, "event_stats", side_effect=RuntimeError(LEAK)):
            for intent in ("감사", "추천"):
                r = self.report(intent, "/query")
                self.assertEqual(r.status_code, 503)
                self.assertFalse(r.json()["success"])
                self.assertIsNone(r.json()["compliance_score"])

    def test_mariadb_compilation(self):
        from sqlalchemy import event
        statements = []

        def record(conn, clause, *args):
            statements.append(str(clause.compile(dialect=MariaDBDialect())))

        event.listen(self.engine, "before_execute", record)
        self.addCleanup(event.remove, self.engine, "before_execute", record)
        for intent in ("감사", "추천"):
            self.assertEqual(self.report(intent).status_code, 200)
        self.assertIn("collector_rows", " ".join(statements))
        self.assertNotIn("json_array_length", " ".join(statements).lower())

    def test_missing_delivery_and_empty_window(self):
        with self.engine.begin() as conn:
            conn.execute(update(collector_rows).where(collector_rows.c.line_no == 1)
                         .values(event_id="unrelated"))
        body = self.report().json()
        self.assertIsNone(body["score"])
        self.assertEqual(body["status"], "unavailable")
        empty = self.client.post(API, json={"query": "2026-02-01 감사"}).json()
        self.assertEqual(empty["status"], "empty")
        self.assertIsNone(empty["score"])
