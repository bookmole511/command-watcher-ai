"""D03 AT-07/08 integration with the real D01 auth store and SQL statements."""
from datetime import datetime, timezone
import unittest
from unittest.mock import Mock, patch

from fastapi.testclient import TestClient
from sqlalchemy import create_engine, event, insert, select
from sqlalchemy.dialects import mysql, sqlite
from sqlalchemy.dialects.mysql.mariadb import MariaDBDialect
from sqlalchemy.pool import StaticPool

from src.access.query_execution import compile_plan
from src.access.repository import ScopedRepository
from src.access.schema import AUTH_SCHEMA, analyses, auth_metadata, event_metadata, events
from src.agents.query_agent import ScopedAnalysisExecutor
from src.agents.query_planner import choose_query_plan, Stopped
from src.api.access import AccessFailure, AccessStore
from src.api.main import create_app

NOW = datetime(2026, 3, 2, 12, tzinfo=timezone.utc)


def plan(text):
    return choose_query_plan(text, now=NOW)


class PlannerTests(unittest.TestCase):
    def test_independent_constraints(self):
        p = plan("어제 user01에게 pip install torch 실패 사용자별 TOP 5")
        self.assertEqual((p.user_name, p.command_contains, p.outcome, p.limit),
                         ("user01", "pip install torch", "failure", 5))
        self.assertEqual(p.operation, "failed_count_by_user")
        self.assertEqual(p.start, datetime(2026, 3, 1, tzinfo=timezone.utc))
        self.assertEqual(p.end, datetime(2026, 3, 2, tzinfo=timezone.utc))
        self.assertEqual(plan("오늘 dev1 로그").start, p.end)
        self.assertEqual(plan("최근 7일 로그").end, NOW)
        self.assertEqual(plan("2026-02-20 ~ 2026-03-01 로그").end, p.end)
        self.assertEqual(plan("종료 코드 미상").outcome, "unknown")
        self.assertEqual(plan("dev1 명령별 TOP 5").operation, "command_frequency")

    def test_rejected_inputs_do_not_touch_repository(self):
        repo = Mock()
        for q in ["안녕", "어제 오늘 로그", "dev1 user01 로그", "이번 주 로그",
                  "docker와 비슷한 패턴", "실패 성공 로그", "상위 999개 명령",
                  "dev1 로그 중 prod 제외", "SELECT * FROM events"]:
            with self.subTest(q=q):
                self.assertIsInstance(plan(q), Stopped)
                self.assertTrue(ScopedAnalysisExecutor()(q, repo)["structured_response"]["needs_confirmation"])
        ScopedAnalysisExecutor(Mock(side_effect=RuntimeError("internal")))("로그", repo)
        self.assertFalse(repo.mock_calls)


class ExecutionTests(unittest.TestCase):
    def setUp(self):
        self.engine = create_engine("sqlite://", poolclass=StaticPool,
            connect_args={"check_same_thread": False},
            execution_options={"schema_translate_map": {AUTH_SCHEMA: None}})
        self.addCleanup(self.engine.dispose)
        auth_metadata.create_all(self.engine)
        event_metadata.create_all(self.engine)
        self.store = AccessStore(self.engine, clock=lambda: NOW)
        password = "synthetic test password"
        self.uid = self.store.create_user("reader", password)
        self.grant = self.store.grant(self.uid, scope_id="a", host_id="h1",
                                      actor_id="x", role="analyst")
        self.second_grant = self.store.grant(self.uid, scope_id="a", host_id="h2", actor_id="y", role="analyst")
        with self.engine.begin() as conn:
            for eid, scope, host, actor, code, day in [
                ("first", "a", "h1", "x", 1, 1), ("last", "a", "h2", "y", None, 1),
                ("today", "a", "h1", "x", 0, 2), ("cross", "a", "h1", "y", 1, 1),
                ("hidden", "a", "h2", "x", None, 1), ("other", "b", "h1", "x", 1, 1),
            ]:
                stamp = datetime(2026, 3, day)
                conn.execute(insert(events).values(
                    event_id=eid, scope_id=scope, host_id=host, actor_id=actor,
                    actor_name="dev1" if actor == "x" else "user01",
                    client_ip="192.0.2.1", occurred_at=stamp, received_at=stamp,
                    exit_code=code, command_redacted="pip" if code is not None else None,
                    argv_redacted=["pip", "install", "torch"] if code is not None else None,
                    raw_text_redacted="pip install torch" if code is None else None))
        self.app = create_app(self.store)
        self.app.state.d03.planner = plan
        self.client = TestClient(self.app)
        self.addCleanup(self.client.close)
        token = self.client.post("/api/v2/auth/login", json={
            "username": "reader", "password": password}).json()["access_token"]
        self.client.headers["Authorization"] = "Bearer " + token
        self.repo = ScopedRepository(self.store, self.store.authenticate(token, "req"), "req")

    def ask(self, text):
        response = self.client.post("/api/v2/analyses", json={"query": text})
        self.assertEqual(response.status_code, 200, response.text)
        return response.json()

    def test_scope_and_filters(self):
        for q, expected in [
            ("어제 dev1 pip install torch 실패", {"first"}),
            ("user01에게 종료 코드 미상 로그", {"last"}),
            ("성공 로그", {"today"}), ("exit_code IS NULL", {"last"}),
            ("host:h2 dev1 로그", set()), ("host:h1 user01 로그", set()),
            ("어제 로그", {"first", "last"}), ("exit_code = 1", {"first"}),
        ]:
            with self.subTest(q=q):
                self.assertEqual({r["event_id"] for r in self.ask(q)["items"]}, expected)
        self.assertEqual(self.ask("사용자별 TOP 1")["items"],
                         [{"user_name": "dev1", "command_count": 2}])
        self.assertEqual(self.ask("IP별 TOP 5")["items"][0]["access_count"], 3)
        self.assertEqual(len(self.ask("호스트별 통계")["items"]), 2)
        self.assertEqual(self.ask("어제 사용자 수")["items"], [{"user_count": 2}])
        with self.assertRaises(AccessFailure):
            self.repo.detail("cross")

    def test_exact_argv_count_and_exclusions(self):
        result = self.ask("어제 dev1의 pip install torch 실패가 몇 번이야?")
        self.assertEqual(result["items"], [
            {"event_count": 1, "unknown_exit": 0, "excluded_raw_text": 0}])
        result = self.ask("어제 pip install torch 실패 건수")
        self.assertEqual(result["items"][0]["excluded_raw_text"], 1)
        self.assertEqual(self.ask("어제 실패 건수")["items"][0]["unknown_exit"], 1)
        with self.engine.begin() as conn:
            conn.execute(events.update().where(events.c.event_id == "first").values(
                argv_redacted=["pip", "install", "torch", "--extra"]))
        self.assertEqual(self.ask("어제 pip install torch 실패 건수")["result_count"], 0)

    def test_ambiguous_actor_name(self):
        with self.engine.begin() as conn:
            conn.execute(events.update().where(events.c.event_id == "last").values(actor_name="dev1"))
        self.assertTrue(self.ask("dev1 로그")["needs_confirmation"])

    def test_bindings_and_history(self):
        stmt = compile_plan(plan("dev1 pip install torch 로그"), self.repo.context())
        compiled = stmt.compile(dialect=MariaDBDialect())
        self.assertNotIn("dev1", str(compiled))
        self.assertIn("dev1", compiled.params.values())
        result = self.ask("어제 dev1 로그")
        with self.engine.connect() as conn:
            record = conn.execute(select(analyses)).mappings().one()
            self.assertEqual(record["owner_id"], self.uid)
            self.assertEqual(record["analysis_id"], result["analysis_id"])
            self.assertEqual(record["result"]["scope_ids"], ["a"])
        self.assertEqual(self.repo.get_analysis(result["analysis_id"]), result)

    def test_command_count_length_dialects(self):
        stmt = compile_plan(plan("어제 pip install torch 실패 건수"), self.repo.context())
        for dialect in (MariaDBDialect(), mysql.dialect()):
            with self.subTest(dialect=dialect.name):
                sql = str(stmt.compile(dialect=dialect))
                self.assertIn("JSON_LENGTH(events.argv_redacted)", sql)
                self.assertNotIn("json_array_length", sql.lower())
        self.assertIn("json_array_length(events.argv_redacted)",
                      str(stmt.compile(dialect=sqlite.dialect())))

    def test_auth_precedes_clarification(self):
        with patch.object(self.app.state.d03, "prepare") as prepare:
            for path in ("/query", "/api/v2/analyses"):
                response = self.client.post(path, json={"query": "어제 오늘 로그"},
                    headers={"Authorization": "Bearer " + "x" * 43})
                self.assertEqual(response.status_code, 401)
            self.store.revoke_grant(self.grant)
            self.store.revoke_grant(self.second_grant)
            for path in ("/query", "/api/v2/analyses"):
                response = self.client.post(path, json={"query": "어제 오늘 로그"})
                self.assertEqual(response.status_code, 403)
            prepare.assert_not_called()

    def test_no_analysis_sql_for_unsupported_inputs(self):
        spy = Mock()
        event.listen(self.engine, "before_cursor_execute", spy)
        for path in ("/query", "/api/v2/analyses"):
            for q in ["일반 질문입니다", "유사한 패턴", "어제 오늘 로그"]:
                response = self.client.post(path, json={"query": q})
                self.assertIn("clarification_needed", response.text)
            with patch.object(self.app.state.d03, "planner", side_effect=RuntimeError("private")):
                response = self.client.post(path, json={"query": "로그"})
                self.assertNotIn("private", response.text)
        self.assertTrue(spy.called)
        for call in spy.call_args_list:
            sql = call.args[2].lower()
            self.assertNotIn("events", sql)
            self.assertNotIn(analyses.name, sql)

    def test_compatibility_and_fail_closed(self):
        data = self.client.post("/query", json={"query": "어제 dev1 로그"}).json()
        self.assertTrue(data["success"])
        self.assertIsNone(data["tool_results"])
        self.assertEqual(data["structured_response"]["items"][0]["event_id"], "first")
        with patch.object(ScopedRepository, "run_analysis",
                          side_effect=RuntimeError("SELECT secret FROM private_table")):
            for path in ("/api/v2/analyses", "/query"):
                response = self.client.post(path, json={"query": "로그"})
                self.assertEqual(response.status_code, 503)
                self.assertNotIn("private_table", response.text)
        self.client.headers.pop("Authorization")
        self.assertEqual(self.client.post("/api/v2/analyses", json={"query": "로그"}).status_code, 401)

    def test_reject_unused_body_fields_and_scrub_persisted_results(self):
        response = self.client.post("/api/v2/analyses", json={
            "query": "로그", "scope_id": "b", "sql": "SELECT 1"})
        self.assertEqual(response.status_code, 422)
        with self.engine.begin() as conn:
            conn.execute(events.update().where(events.c.event_id == "last").values(
                raw_text_redacted="password=synthetic-private-value"))
        result = self.ask("user01 로그")
        self.assertNotIn("synthetic-private-value", str(result))
        self.assertNotIn("synthetic-private-value", str(self.repo.get_analysis(result["analysis_id"])))

    def test_revocation_before_response(self):
        original = ScopedRepository.run_analysis

        def revoke(repo, p):
            result = original(repo, p)
            self.store.revoke_grant(self.grant)
            return result

        with patch.object(ScopedRepository, "run_analysis", revoke):
            response = self.client.post("/api/v2/analyses", json={"query": "로그"})
            self.assertEqual(response.status_code, 403)
            self.assertNotIn("first", response.text)
