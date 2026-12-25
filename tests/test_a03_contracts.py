"""A03 contract comparison and error-state separation tests."""

from __future__ import annotations

import json
import unittest
from datetime import datetime, timedelta, timezone
from typing import Any

from fastapi.testclient import TestClient
from pydantic import ValidationError

from src.agents.compliance_agent import ComplianceAgent
from src.api.contracts import (
    QUERY_COMPAT_ERROR_FIELDS,
    QUERY_COMPAT_REQUIRED_FIELDS,
    SEPARATED_OUTCOMES,
    CommandEventV2,
    DetectionResultV2,
    PublicEvidenceV2,
    build_query_compat_response,
    classify_graph_state,
    consume_command_event,
    consume_detection_result,
    consume_public_evidence,
    intent_names,
    sanitize_public_payload,
)
from src.graph.state import create_initial_state
from src.utils import AgentIntent

KST = timezone(timedelta(hours=9))

STRUCTURED_EVENT = {
    "schema_version": "2.0",
    "source_event_id": "agent07-boot31-000184",
    "host_id": "srv-07",
    "actor": {"name": "dev1", "realm": "ops"},
    "occurred_at": "2026-05-26T09:14:03.152+09:00",
    "session_id": "s-42",
    "command": "git",
    "args": ["status", "--short"],
    "cwd": "/srv/project",
    "client_ip": "192.0.2.10",
    "exit_code": 0,
}

LEGACY_EVENT = {
    "schema_version": "2.0",
    "source_event_id": "command_history:1042",
    "host_id": "10.0.0.1",
    "actor": {"name": "user01", "realm": "legacy"},
    "occurred_at": "2026-05-26T09:14:03+09:00",
    "session_id": "sess-legacy-9",
    "command_representation": "raw_text",
    "raw_text": "pip install torch",
    "parse_confidence": 0.0,
    "cwd": "/home/user01",
    "client_ip": "192.168.10.20",
    "exit_code": None,
}

PARTIAL_VERDICT = {
    "event_id": "evt-184",
    "ingest_status": "accepted",
    "detection": {
        "status": "partial",
        "decision": "alert",
        "hybrid_score": None,
        "rule_hits": ["POL-014"],
        "generation": "g-017",
        "missing_signals": ["baseline_distance", "iforest"],
    },
    "explanation_status": "queued",
    "evidence_ids": ["evt-184"],
}

PUBLIC_EVIDENCE = {
    "schema_version": "2.0",
    "event_id": "evt-184",
    "source_event_id": "agent07-boot31-000184",
    "host_id": "srv-07",
    "actor": {"name": "dev1", "realm": "ops"},
    "occurred_at": "2026-05-26T09:14:03.152+09:00",
    "command": "git",
    "args": ["status", "--short"],
    "command_representation": "argv",
    "raw_text": None,
    "parse_confidence": None,
    "exit_code": 0,
    "detection_status": "partial",
    "decision": "alert",
    "rule_hits": ["POL-014"],
    "generation": "g-017",
    "reasons": ["independent rule hit POL-014", "baseline_distance unavailable"],
}

INTERNAL_DUMP = {
    "success": True,
    "intent": "query",
    "final_response": "ok",
    "tool_results": {
        "query_plan": {
            "tool": "mysql",
            "sql": "SELECT user_name FROM command_history WHERE timestamp >= NOW()",
            "operation": "user_count",
        },
        "mysql": {
            "success": False,
            "error": "OperationalError: SELECT failed password=super-secret",
            "message": "SQL execution failed. Check the query and database connection.",
            "data": [{"user_name": "dev1", "command": "git status"}],
        },
    },
    "structured_response": {
        "compliance": {
            "compliance_score": 100,
            "summary": "Traceback (most recent call last):\n  File \"agent.py\", line 1",
        }
    },
}


class SequenceMysql:
    def __init__(self, results: list[Any]):
        self.results = list(results)
        self.payloads = []

    def invoke(self, payload):
        self.payloads.append(payload)
        if not self.results:
            raise AssertionError("unexpected extra mysql invoke")
        return self.results.pop(0)


def _ok(rows: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    data = rows or []
    return {"success": True, "row_count": len(data), "data": data, "columns": [], "summary": f"{len(data)} rows"}


def _fail() -> dict[str, Any]:
    return {
        "success": False,
        "error": "Can't connect to MySQL server on 'db.internal' (111)",
        "message": "SQL execution failed. Check the query and database connection.",
    }


def _complete_state(**overrides: Any) -> dict[str, Any]:
    state = {
        "intent": "query",
        "final_response": "사용자 2명",
        "tool_results": {
            "mysql": _ok([{"user_name": "user01"}, {"user_name": "user02"}]),
        },
        "structured_response": None,
        "analysis_status": "complete",
        "result_count": 2,
    }
    state.update(overrides)
    return state


class DetectorContractConsumeTests(unittest.TestCase):
    def test_structured_event_keeps_argv_and_server_fields_out_of_body(self):
        event = consume_command_event(STRUCTURED_EVENT)
        self.assertEqual(event.command, "git")
        self.assertEqual(event.args, ["status", "--short"])
        self.assertEqual(event.actor.realm, "ops")
        self.assertIsNotNone(event.occurred_at.tzinfo)
        dumped = event.model_dump()
        self.assertNotIn("event_id", dumped)
        self.assertNotIn("received_at", dumped)

    def test_legacy_raw_text_does_not_fabricate_args_and_keeps_null_exit(self):
        event = consume_command_event(LEGACY_EVENT)
        self.assertEqual(event.command_representation, "raw_text")
        self.assertEqual(event.raw_text, "pip install torch")
        self.assertEqual(event.args, [])
        self.assertIsNone(event.exit_code)
        dumped = json.loads(event.model_dump_json())
        self.assertIsNone(dumped["exit_code"])

    def test_raw_text_with_split_args_is_rejected(self):
        payload = dict(LEGACY_EVENT)
        payload["args"] = ["install", "torch"]
        with self.assertRaises(ValidationError):
            CommandEventV2.model_validate(payload)

    def test_naive_occurred_at_is_rejected(self):
        payload = dict(STRUCTURED_EVENT)
        payload["occurred_at"] = datetime(2026, 5, 26, 9, 14, 3)
        with self.assertRaises(ValidationError):
            CommandEventV2.model_validate(payload)

    def test_partial_alert_verdict_matches_detector_v2(self):
        verdict = consume_detection_result(PARTIAL_VERDICT)
        self.assertEqual(verdict.detection.status, "partial")
        self.assertEqual(verdict.detection.decision, "alert")
        self.assertIsNone(verdict.detection.hybrid_score)
        self.assertEqual(verdict.detection.rule_hits, ["POL-014"])
        self.assertEqual(verdict.explanation_status, "queued")
        self.assertEqual(verdict.ingest_status, "accepted")

    def test_complete_normal_and_pending_unavailable_payloads(self):
        complete = consume_detection_result(
            {
                "event_id": "evt-1",
                "detection": {
                    "status": "complete",
                    "decision": "normal",
                    "hybrid_score": 0.12,
                    "rule_hits": [],
                    "generation": "g-017",
                    "missing_signals": [],
                },
            }
        )
        self.assertEqual(complete.detection.decision, "normal")
        pending = consume_detection_result(
            {
                "event_id": "evt-2",
                "ingest_status": "pending",
                "detection": {
                    "status": "pending",
                    "decision": None,
                    "hybrid_score": None,
                    "generation": "g-017",
                },
                "explanation_status": "not_requested",
            }
        )
        self.assertEqual(pending.detection.status, "pending")
        unavailable = consume_detection_result(
            {
                "event_id": "evt-3",
                "detection": {
                    "status": "unavailable",
                    "hybrid_score": None,
                    "generation": "g-017",
                    "missing_signals": ["iforest"],
                },
            }
        )
        self.assertEqual(unavailable.detection.status, "unavailable")
        self.assertEqual(unavailable.detection.missing_signals, ["iforest"])

    def test_only_complete_can_confirm_normal(self):
        with self.assertRaises(ValidationError):
            DetectionResultV2.model_validate(
                {
                    "event_id": "evt-1",
                    "detection": {
                        "status": "partial",
                        "decision": "normal",
                        "hybrid_score": None,
                        "generation": "g-017",
                    },
                }
            )

    def test_nonfinite_hybrid_score_is_rejected(self):
        for bad in (float("nan"), float("inf"), float("-inf")):
            with self.subTest(score=bad):
                with self.assertRaises(ValidationError):
                    DetectionResultV2.model_validate(
                        {
                            "event_id": "evt-1",
                            "detection": {
                                "status": "complete",
                                "decision": "alert",
                                "hybrid_score": bad,
                                "generation": "g-017",
                            },
                        }
                    )

    def test_public_evidence_accepts_null_exit_and_rejects_sql(self):
        evidence = consume_public_evidence(PUBLIC_EVIDENCE)
        self.assertEqual(evidence.detection_status, "partial")
        null_exit = dict(PUBLIC_EVIDENCE)
        null_exit["exit_code"] = None
        self.assertIsNone(consume_public_evidence(null_exit).exit_code)
        leaked = dict(PUBLIC_EVIDENCE)
        leaked["sql"] = "SELECT * FROM command_history"
        with self.assertRaises(ValidationError):
            PublicEvidenceV2.model_validate(leaked)

    def test_intent_list_is_reused_from_utils(self):
        self.assertEqual(
            intent_names(),
            ("anomaly", "query", "recommendation", "compliance", "incident", "general"),
        )
        self.assertEqual(
            AgentIntent(intent="compliance", reasoning="audit").intent,
            "compliance",
        )
        initial = create_initial_state("최근 로그")
        self.assertIn("analysis_status", initial)
        self.assertIn("detection_status", initial)
        self.assertIn("explanation_status", initial)


class OutcomeSeparationTests(unittest.TestCase):
    def test_four_outcomes_are_distinct(self):
        empty = classify_graph_state(
            {
                "intent": "query",
                "analysis_status": "empty",
                "tool_results": {"mysql": _ok([])},
                "result_count": 0,
            }
        )
        partial = classify_graph_state(
            {
                "intent": "compliance",
                "analysis_status": "partial",
                "tool_results": {
                    "compliance": {
                        "high_risk": {"success": True, "row_count": 1},
                        "failed_commands": {"success": False, "row_count": 0},
                        "user_stats": {"success": True, "row_count": 1},
                    }
                },
            }
        )
        unavailable = classify_graph_state(
            {
                "intent": "compliance",
                "analysis_status": "unavailable",
                "error_code": "AUDIT_SOURCE_UNAVAILABLE",
                "structured_response": {"compliance": {"compliance_score": 100}},
                "tool_results": {"mysql": _fail()},
            }
        )
        pending = classify_graph_state(
            {
                "intent": "anomaly",
                "detection_result": {
                    "event_id": "evt-9",
                    "ingest_status": "accepted",
                    "detection": {
                        "status": "pending",
                        "hybrid_score": None,
                        "generation": "g-017",
                    },
                    "explanation_status": "queued",
                },
            }
        )
        statuses = {
            empty["status"],
            partial["status"],
            unavailable["status"],
            pending["status"],
        }
        self.assertEqual(statuses, SEPARATED_OUTCOMES)
        self.assertEqual(empty["http_status"], 200)
        self.assertTrue(empty["success"])
        self.assertEqual(partial["status"], "partial")
        self.assertEqual(unavailable["status"], "unavailable")
        self.assertFalse(unavailable["success"])
        self.assertEqual(unavailable["http_status"], 503)
        self.assertIsNone(unavailable["compliance_score"])
        self.assertEqual(pending["status"], "pending")
        self.assertNotEqual(empty["status"], unavailable["status"])
        self.assertNotEqual(partial["status"], pending["status"])

    def test_valid_zero_is_not_unavailable(self):
        classified = classify_graph_state(
            {
                "intent": "query",
                "tool_results": {"mysql": _ok([])},
            }
        )
        self.assertEqual(classified["status"], "empty")
        self.assertEqual(classified["result_count"], 0)
        self.assertTrue(classified["success"])

    def test_bare_detection_bodies_drive_analysis_status(self):
        cases = (
            (
                {"status": "unavailable", "generation": "g-1"},
                "unavailable",
                503,
                False,
            ),
            (
                {
                    "status": "partial",
                    "generation": "g-1",
                    "missing_signals": ["iforest"],
                },
                "partial",
                200,
                True,
            ),
            (
                {"status": "pending", "generation": "g-1"},
                "pending",
                200,
                True,
            ),
        )
        for body, status, http_status, success in cases:
            with self.subTest(status=status, key="detection_result"):
                classified = classify_graph_state(
                    {"intent": "anomaly", "detection_result": body}
                )
                self.assertEqual(classified["status"], status)
                self.assertEqual(classified["http_status"], http_status)
                self.assertEqual(classified["success"], success)
                self.assertEqual(classified["stages"].detection_status, status)
                self.assertNotEqual(classified["status"], "complete")
            with self.subTest(status=status, key="detection"):
                classified = classify_graph_state({"intent": "anomaly", "detection": body})
                self.assertEqual(classified["status"], status)
                self.assertEqual(classified["http_status"], http_status)
                self.assertEqual(classified["success"], success)

        unavailable_payload, unavailable_http = build_query_compat_response(
            {
                "intent": "anomaly",
                "detection_result": {"status": "unavailable", "generation": "g-1"},
            },
            execution_time=0.1,
        )
        self.assertEqual(unavailable_http, 503)
        self.assertFalse(unavailable_payload["success"])
        self.assertEqual(unavailable_payload["status"], "unavailable")

    def test_explicit_complete_does_not_win_when_all_tools_failed(self):
        classified = classify_graph_state(
            {
                "intent": "query",
                "analysis_status": "complete",
                "final_response": "조회 결과입니다.",
                "tool_results": {"mysql": _fail()},
                "structured_response": {"compliance_score": 100},
            }
        )
        self.assertEqual(classified["status"], "unavailable")
        self.assertFalse(classified["success"])
        self.assertEqual(classified["http_status"], 503)
        self.assertIsNone(classified["compliance_score"])

    def test_empty_workflow_result_is_not_complete(self):
        for state in (None, {}, {"user_query": "로그 조회"}):
            with self.subTest(state=state):
                classified = classify_graph_state(state)
                self.assertEqual(classified["status"], "unavailable")
                self.assertFalse(classified["success"])
                self.assertEqual(classified["http_status"], 503)
                self.assertNotEqual(classified["status"], "complete")

        payload, http_status = build_query_compat_response({}, execution_time=0.1)
        self.assertEqual(http_status, 503)
        self.assertFalse(payload["success"])
        self.assertEqual(payload["status"], "unavailable")
        self.assertIsNone(payload.get("compliance_score"))


class SanitizationTests(unittest.TestCase):
    def test_sql_dumps_and_tracebacks_are_stripped(self):
        cleaned = sanitize_public_payload(INTERNAL_DUMP["tool_results"])
        blob = json.dumps(cleaned, ensure_ascii=False)
        self.assertNotIn("SELECT", blob)
        self.assertNotIn("password=super-secret", blob)
        self.assertNotIn("command_history", blob)
        self.assertNotIn("data", cleaned.get("mysql", {}))
        structured = sanitize_public_payload(INTERNAL_DUMP["structured_response"])
        structured_blob = json.dumps(structured, ensure_ascii=False)
        self.assertNotIn("Traceback", structured_blob)
        self.assertNotIn("File \"agent.py\"", structured_blob)


class QueryApiContractTests(unittest.TestCase):
    def setUp(self):
        self.workflow_result = _complete_state()
        self.workflow_error = None

        from sqlalchemy import create_engine
        from sqlalchemy.pool import StaticPool
        from src.access.schema import AUTH_SCHEMA, auth_metadata
        from src.api.access import AccessStore
        from src.api.main import create_app

        self.engine = create_engine("sqlite://", connect_args={"check_same_thread": False},
                                    poolclass=StaticPool,
                                    execution_options={"schema_translate_map": {AUTH_SCHEMA: None}})
        auth_metadata.create_all(self.engine)
        store = AccessStore(self.engine)
        uid = store.create_user("analyst", "synthetic test password")
        store.grant(uid, scope_id="ops", host_id=None, actor_id=None, role="analyst")

        def executor(user_query, repository):
            if self.workflow_error is not None:
                raise self.workflow_error
            return {**self.workflow_result, "user_query": user_query}

        self.client_cm = TestClient(create_app(store, executor))
        self.client = self.client_cm.__enter__()
        token = self.client.post("/api/v2/auth/login", json={
            "username": "analyst", "password": "synthetic test password"
        }).json()["access_token"]
        self.client.headers.update({"Authorization": f"Bearer {token}"})

    def tearDown(self):
        self.client_cm.__exit__(None, None, None)
        self.engine.dispose()

    def test_success_keeps_required_query_fields(self):
        response = self.client.post("/query", json={"query": "전체 사용자 수 알려줘"})
        self.assertEqual(response.status_code, 200)
        body = response.json()
        for field in QUERY_COMPAT_REQUIRED_FIELDS:
            self.assertIn(field, body)
        self.assertTrue(body["success"])
        self.assertEqual(body["status"], "complete")
        self.assertIn("intent", body)
        self.assertIn("response", body)

    def test_empty_query_is_not_http_200_success(self):
        response = self.client.post("/query", json={"query": "   "})
        self.assertNotEqual(response.status_code, 200)
        body = response.json()
        self.assertFalse(body["success"])
        for field in QUERY_COMPAT_ERROR_FIELDS:
            self.assertIn(field, body)
        self.assertIsNone(body.get("compliance_score"))

    def test_tool_failure_is_not_200_success_or_score_100(self):
        self.workflow_result = {
            "intent": "compliance",
            "final_response": "분석 기간 내 주요 컴플라이언스 위반이 탐지되지 않았습니다.",
            "analysis_status": "unavailable",
            "error_code": "AUDIT_SOURCE_UNAVAILABLE",
            "tool_results": {
                "compliance": {
                    "high_risk": {"success": False, "row_count": 0},
                    "failed_commands": {"success": False, "row_count": 0},
                    "user_stats": {"success": False, "row_count": 0},
                }
            },
            "structured_response": {
                "compliance": {
                    "compliance_score": 100,
                    "total_violations": 0,
                    "summary": "분석 기간 내 주요 컴플라이언스 위반이 탐지되지 않았습니다.",
                }
            },
        }
        response = self.client.post("/query", json={"query": "최근 sudo 사용 로그가 규정 위반인지 확인해줘"})
        self.assertEqual(response.status_code, 503)
        body = response.json()
        self.assertFalse(body["success"])
        self.assertEqual(body["status"], "unavailable")
        self.assertIsNone(body["compliance_score"])
        structured = body.get("structured_response") or {}
        nested = structured.get("compliance") or structured
        self.assertNotEqual(nested.get("compliance_score"), 100)
        self.assertNotIn("위반이 탐지되지 않았습니다", body.get("response") or "")

    def test_valid_zero_partial_unavailable_pending_http_mapping(self):
        cases = [
            (
                {
                    "intent": "query",
                    "final_response": "조건에 맞는 기록이 없습니다.",
                    "analysis_status": "empty",
                    "result_count": 0,
                    "tool_results": {"mysql": _ok([])},
                },
                200,
                "empty",
                True,
            ),
            (
                {
                    "intent": "anomaly",
                    "final_response": "독립 규칙 경보 POL-014",
                    "detection_result": PARTIAL_VERDICT,
                    "public_evidence": [PUBLIC_EVIDENCE],
                },
                200,
                "partial",
                True,
            ),
            (
                {
                    "intent": "query",
                    "final_response": "db down",
                    "analysis_status": "unavailable",
                    "error_code": "QUERY_SOURCE_UNAVAILABLE",
                    "tool_results": {"mysql": _fail()},
                },
                503,
                "unavailable",
                False,
            ),
            (
                {
                    "intent": "anomaly",
                    "final_response": "판정 대기",
                    "detection_result": {
                        "event_id": "evt-9",
                        "ingest_status": "pending",
                        "detection": {
                            "status": "pending",
                            "hybrid_score": None,
                            "generation": "g-017",
                        },
                        "explanation_status": "queued",
                    },
                },
                200,
                "pending",
                True,
            ),
        ]
        seen = set()
        for state, http_status, status, success in cases:
            with self.subTest(status=status):
                self.workflow_result = state
                response = self.client.post("/query", json={"query": "상태 확인"})
                body = response.json()
                self.assertEqual(response.status_code, http_status)
                self.assertEqual(body["status"], status)
                self.assertEqual(body["success"], success)
                seen.add(body["status"])
                if status == "unavailable":
                    self.assertNotEqual(response.status_code, 200)
        self.assertEqual(seen, {"empty", "partial", "unavailable", "pending"})

    def test_public_response_strips_sql_dumps_and_tracebacks(self):
        self.workflow_result = {
            "intent": "query",
            "final_response": "조회 결과입니다.",
            "analysis_status": "unavailable",
            "error_code": "QUERY_SOURCE_UNAVAILABLE",
            **{k: INTERNAL_DUMP[k] for k in ("tool_results", "structured_response")},
        }
        response = self.client.post("/query", json={"query": "로그 조회"})
        blob = json.dumps(response.json(), ensure_ascii=False)
        self.assertNotIn("SELECT user_name FROM command_history", blob)
        self.assertNotIn("password=super-secret", blob)
        self.assertNotIn("Traceback (most recent call last)", blob)
        self.assertNotIn("Can't connect", blob)
        body = response.json()
        mysql = (body.get("tool_results") or {}).get("mysql") or {}
        self.assertNotIn("data", mysql)
        self.assertNotIn("error", mysql)

    def test_empty_workflow_result_is_not_http_200_complete(self):
        self.workflow_result = {}
        response = self.client.post("/query", json={"query": "로그 조회"})
        self.assertEqual(response.status_code, 503)
        body = response.json()
        self.assertFalse(body["success"])
        self.assertEqual(body["status"], "unavailable")
        self.assertNotEqual(body["status"], "complete")

    def test_workflow_exception_is_not_http_200(self):
        self.workflow_error = RuntimeError(
            "Traceback (most recent call last):\nSELECT * FROM command_history"
        )
        response = self.client.post("/query", json={"query": "실패해야 함"})
        self.assertEqual(response.status_code, 503)
        body = response.json()
        self.assertFalse(body["success"])
        blob = json.dumps(body, ensure_ascii=False)
        self.assertNotIn("Traceback", blob)
        self.assertNotIn("SELECT * FROM command_history", blob)

    def test_additive_optional_fields_do_not_remove_compat_keys(self):
        payload, status = build_query_compat_response(
            _complete_state(),
            execution_time=0.12,
        )
        self.assertEqual(status, 200)
        for field in QUERY_COMPAT_REQUIRED_FIELDS:
            self.assertIn(field, payload)
        for optional in (
            "status",
            "error_code",
            "ingest_status",
            "detection_status",
            "explanation_status",
            "compliance_score",
        ):
            self.assertIn(optional, payload)


class ComplianceSourceCombinationTests(unittest.TestCase):
    def test_eight_source_combinations_never_fake_100_on_failure(self):
        violation = {
            "user_name": "dev1",
            "command": "sudo cat /etc/shadow",
            "timestamp": "2026-05-26 09:14:03",
            "exit_code": 0,
            "session_id": "s-1",
        }
        flags = (False, True)
        for high_ok, failed_ok, stats_ok in (
            (a, b, c) for a in flags for b in flags for c in flags
        ):
            with self.subTest(high_ok=high_ok, failed_ok=failed_ok, stats_ok=stats_ok):
                results = [
                    _ok([violation]) if high_ok else _fail(),
                    _ok([]) if failed_ok else _fail(),
                    _ok([{"user_name": "dev1", "total_commands": 3, "failure_count": 0, "unique_commands": 2}])
                    if stats_ok
                    else _fail(),
                ]
                agent = ComplianceAgent(llm=None, mysql_tool=SequenceMysql(results))
                state = {"user_query": "최근 30일 컴플라이언스 감사", "messages": []}
                out = agent(state)
                score = (out.get("structured_response") or {}).get("compliance", {}).get(
                    "compliance_score"
                )
                status = out.get("analysis_status")
                if not (high_ok and failed_ok and stats_ok):
                    self.assertIn(status, {"unavailable", "partial"})
                    self.assertIsNone(score)
                    self.assertNotEqual(score, 100)
                else:
                    self.assertEqual(status, "complete")
                    self.assertIsNotNone(score)
                    self.assertLess(score, 100)

    def test_successful_zero_rows_are_empty_not_score_100(self):
        agent = ComplianceAgent(
            llm=None,
            mysql_tool=SequenceMysql([_ok([]), _ok([]), _ok([])]),
        )
        out = agent({"user_query": "컴플라이언스 점검", "messages": []})
        self.assertEqual(out["analysis_status"], "empty")
        score = out["structured_response"]["compliance"]["compliance_score"]
        self.assertIsNone(score)


if __name__ == "__main__":
    unittest.main()
