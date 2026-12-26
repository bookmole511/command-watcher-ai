"""AT-06/14. Real D01 grants and SQL transactions, synthetic model output."""
import asyncio
from datetime import datetime, timedelta
import json
from unittest import TestCase
from unittest.mock import AsyncMock, Mock, patch

from sqlalchemy import event, insert, select, update
from sqlalchemy.dialects.mysql.mariadb import MariaDBDialect
from sqlalchemy.schema import CreateTable

from src.access import explain_worker as worker
from src.access.schema import explanations, index_deletions, index_metadata
from src.agents.router import RouterAgent
from src.utils import AgentIntent
from tests import test_d03_query_execution as fixture

BASE = "/api/v2/explanations/"
LEAK = "Traceback http://private/secret SELECT password FROM users"


class Explanations(TestCase):
    def setUp(self):
        fixture.ExecutionTests.setUp(self)
        index_metadata.create_all(self.engine)
        result = self.client.post("/api/v2/analyses", json={"query": "어제 로그"}).json()
        self.aid = result["analysis_id"]
        self.url = f"/api/v2/analyses/{self.aid}/explanation"
        self.facts = dict(analysis_id=self.aid, result_count=2, status="complete",
                          event_ids=["first", "last"], text="조회 결과는 2건입니다.")
        self.model = self.app.state.inference = AsyncMock()
        self.answer()
        self.worker = worker.ExplainWorker(self.store, self.model)

    def answer(self, **changes):
        self.model.generate.return_value = {"status": "complete",
            "text": json.dumps(dict(self.facts, **changes), ensure_ascii=False)}

    def queue(self):
        r = self.client.post(self.url + "?defer=true")
        self.assertEqual(r.status_code, 202, r.text)
        return r.json()["explanation_id"]

    def tick(self):
        self.store.clock = lambda: fixture.NOW + timedelta(hours=1)

    def test_verified_and_projection(self):
        response = self.client.post(self.url)
        self.assertEqual(response.status_code, 200, response.text)
        self.assertEqual(response.json()["status"], "verified")
        self.assertEqual(self.client.get(response.headers["location"]).json(), response.json())
        prompt = self.model.generate.call_args.args[0]
        for value in ("pip", "torch", "user01", "other", "hidden", "cross"):
            self.assertNotIn(value, prompt)

    def test_discard_all_bad_claims(self):
        for changes in [dict(analysis_id="fake"), dict(alert_id="fake"), dict(case_id="fake"),
                        dict(event_ids=["other"]), dict(scope_id="b"), dict(result_count=3),
                        dict(result_count=True), dict(status="pending"), dict(success_rate=99),
                        dict(decision="alert"), dict(severity="Critical"), dict(total=99),
                        dict(text="조회 결과는 세 건입니다."), dict(text="grant admin"),
                        dict(text=LEAK), dict(sql="DELETE FROM events"), dict(role="admin")]:
            with self.subTest(changes=changes):
                self.answer(**changes)
                response = self.client.post(self.url)
                body = response.json()
                self.assertEqual(body["status"], "fallback", body)
                self.assertEqual(body["rejection_reason"], "EVIDENCE_MISMATCH")
                self.assertIsNone(body["text"])
                self.assertIn(["result_count", 2], body["report"]["rows"])
                self.assertNotIn("private", response.text)
        with self.engine.connect() as conn:
            self.assertFalse(any(conn.scalars(select(explanations.c.verified_text))))
        self.assertEqual(self.repo.get_analysis(self.aid)["result_count"], 2)

    def test_retry_after_write_error(self):
        key = self.queue()
        self.model.generate.assert_not_called()
        errors = [OSError(LEAK)]

        def fail_once(conn, cursor, sql, params, context, many):
            if errors and sql.startswith("UPDATE") and "verified_text" in sql:
                raise errors.pop()

        event.listen(self.engine, "before_cursor_execute", fail_once)
        self.addCleanup(event.remove, self.engine, "before_cursor_execute", fail_once)
        asyncio.run(self.worker.run_once())
        ledger = self.client.get(BASE + "retries")
        self.assertNotIn("private", ledger.text)
        row, = ledger.json()["items"]
        self.assertEqual((row["status"], row["last_error_code"]), ("retry_pending", "STORAGE_ERROR"))
        self.tick()
        asyncio.run(self.worker.run_once())
        result = self.client.get(BASE + key).json()
        self.assertEqual((result["status"], result["attempt_count"]), ("verified", 2))

    def test_dead_letter(self):
        self.model.generate.return_value = {"status": "unavailable"}
        response = self.client.post(self.url)
        self.assertEqual(response.status_code, 503)
        path = response.headers["location"]
        for minute in (1, 2):
            self.store.clock = lambda: fixture.NOW + timedelta(minutes=minute)
            asyncio.run(self.worker.run_once())
        item = self.client.get(path).json()
        self.assertEqual(item["status"], "dead_letter")
        self.assertEqual(item["attempt_count"], item["max_attempts"])
        self.assertEqual(self.client.get(BASE + "retries").json()["result_count"], 1)

    def test_recover_crashed_lease_and_reject_stale_writer(self):
        key = self.queue()
        job = self.worker.claim(key)
        self.assertIsNone(self.worker.claim(key))
        self.tick()
        self.answer(result_count=9)
        asyncio.run(self.worker.run_once())
        self.assertFalse(self.worker._retry(job, "STORAGE_ERROR"))
        self.assertEqual(self.client.get(BASE + key).json()["status"], "fallback")

    def test_revocation_before_worker(self):
        key = self.queue()
        self.store.revoke_grant(self.grant)
        asyncio.run(self.worker.run_once())
        self.model.generate.assert_not_called()
        self.assertEqual(self.client.get(BASE + key).status_code, 403)
        self.assertEqual(self.client.get(BASE + "retries").json()["items"], [])
        self.assertEqual(self.client.post(self.url).status_code, 403)

    def test_deletion(self):
        done = self.client.post(self.url).headers["location"]
        key = self.queue()
        with self.engine.begin() as conn:
            conn.execute(insert(index_deletions).values(scope_id="a", event_id="first",
                                                        requested_at=datetime(2026, 3, 2)))
        asyncio.run(self.worker.run_once(key))
        self.assertEqual(self.model.generate.await_count, 1)
        self.assertEqual(self.client.get(done).status_code, 403)
        self.assertEqual(self.client.post(self.url).status_code, 403)

    def test_cross_scope_and_unauthenticated(self):
        key = self.queue()
        del self.client.headers["Authorization"]
        self.assertEqual(self.client.get(BASE + key).status_code, 401)
        self.assertEqual(self.client.post(self.url).status_code, 401)
        password = "synthetic test password"
        uid = self.store.create_user("another", password)
        self.store.grant(uid, scope_id="b", host_id=None, actor_id=None, role="analyst")
        token = self.client.post("/api/v2/auth/login", json={
            "username": "another", "password": password}).json()["access_token"]
        self.client.headers["Authorization"] = "Bearer " + token
        self.assertEqual(self.client.get(BASE + key).status_code, 403)
        self.assertEqual(self.client.post(self.url).status_code, 403)

    def test_router_rechecks_original_query(self):
        chain = Mock()
        chain.invoke.return_value = AgentIntent(intent="query", reasoning="test")
        router = RouterAgent(None, chain=chain)
        with patch("src.agents.query_planner.choose_query_plan", wraps=fixture.choose_query_plan) as check:
            result = router({"user_query": "SELECT password FROM users"})
            check.assert_called_once_with("SELECT password FROM users")
            self.assertTrue(result["needs_confirmation"])
            self.assertNotIn("validated_plan", result)

    def test_worker_cli_recovery_after_database_failure(self):
        from sqlalchemy.exc import OperationalError
        key = self.queue()
        original = self.worker._finish

        def fail_write(job, values, facts=None):
            if facts:
                raise OperationalError(LEAK, {}, Exception(LEAK))
            return original(job, values)

        with patch.object(self.worker, "_finish", side_effect=fail_write):
            asyncio.run(self.worker.run_once())
        self.assertEqual(self.client.get(BASE + key).json()["status"], "retry_pending")
        self.tick()
        with (patch.object(worker, "configured_engine", return_value=self.engine),
              patch.object(worker, "AccessStore", return_value=self.store),
              patch.object(worker.InferenceConfig, "from_env", return_value=Mock()),
              patch.object(worker, "InternalLlamaClient", return_value=self.model)):
            self.assertEqual(worker.main(), 0)
        self.assertEqual(self.client.get(BASE + key).json()["status"], "verified")

    def test_revoke_during_inference(self):
        key = self.queue()
        async def revoke(prompt, **kwargs):
            self.store.revoke_grant(self.grant)
            return {"status": "complete", "text": json.dumps(self.facts)}
        self.model.generate.side_effect = revoke
        asyncio.run(self.worker.run_once())
        self.assertEqual(self.client.get(BASE + key).status_code, 403)
        with self.engine.connect() as conn:
            row = conn.execute(select(explanations)).one()
            self.assertEqual(row.status, "dead_letter")
            self.assertIsNone(row.verified_text)

    def test_mariadb(self):
        dialect = MariaDBDialect()
        ddl = str(CreateTable(explanations).compile(dialect=dialect))
        for token in ("InnoDB", "utf8mb4_bin", "DATETIME(6)"):
            self.assertIn(token, ddl)
        sql = str(worker.claim_statement(datetime(2026, 3, 2)).compile(dialect=dialect))
        self.assertIn("FOR UPDATE SKIP LOCKED", sql)
