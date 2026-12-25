"""Phase A hardening: status precedence and A02 validator alignment."""

from __future__ import annotations

import unittest
from pydantic import ValidationError

from src.api.contracts import (
    CommandEventV2,
    DetectionBodyV2,
    DetectionResultV2,
    IngestReceiptV2,
    PublicEvidenceV2,
    build_query_compat_response,
    classify_graph_state,
    consume_command_event,
    consume_detection_result,
    consume_ingest_receipt,
    consume_public_evidence,
)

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
    "reasons": ["independent rule hit POL-014"],
}

RECEIPT = {
    "schema_version": "2.0",
    "outcome": "accepted",
    "event_id": "evt-1",
    "source_event_id": "src-1",
    "scope_id": "ops",
    "collector_id": "collector-agent07",
    "occurred_at": "2026-05-26T09:14:03.152+09:00",
    "received_at": "2026-05-26T00:14:03.480000Z",
    "payload_digest": "a" * 64,
    "http_status": 202,
    "message": "accepted",
}


def _ok(rows=None):
    data = rows or []
    return {
        "success": True,
        "row_count": len(data),
        "data": data,
        "columns": [],
        "summary": f"{len(data)} rows",
    }


def _complete_query_state(**overrides):
    state = {
        "intent": "query",
        "final_response": "사용자 2명",
        "tool_results": {
            "mysql": _ok([{"user_name": "user01"}, {"user_name": "user02"}]),
        },
        "analysis_status": "complete",
        "result_count": 2,
    }
    state.update(overrides)
    return state


class StatusPrecedenceHardeningTests(unittest.TestCase):
    def test_pending_analysis_status_alone_is_pending(self):
        classified = classify_graph_state(
            {
                "intent": "anomaly",
                "analysis_status": "pending",
                "final_response": "판정 대기",
            }
        )
        self.assertEqual(classified["status"], "pending")
        self.assertNotEqual(classified["status"], "complete")
        self.assertEqual(classified["http_status"], 200)
        self.assertTrue(classified["success"])
        self.assertIsNone(classified["compliance_score"])

        payload, http_status = build_query_compat_response(
            {"intent": "anomaly", "analysis_status": "pending", "final_response": "판정 대기"},
            execution_time=0.1,
        )
        self.assertEqual(http_status, 200)
        self.assertEqual(payload["status"], "pending")
        self.assertNotEqual(payload["status"], "complete")

    def test_complete_plus_unavailable_detection_status_is_unavailable(self):
        classified = classify_graph_state(
            _complete_query_state(
                intent="anomaly",
                detection_status="unavailable",
                structured_response={"compliance_score": 100},
            )
        )
        self.assertEqual(classified["status"], "unavailable")
        self.assertEqual(classified["http_status"], 503)
        self.assertFalse(classified["success"])
        self.assertIsNone(classified["compliance_score"])
        self.assertNotEqual(classified["status"], "complete")

        payload, http_status = build_query_compat_response(
            _complete_query_state(intent="anomaly", detection_status="unavailable"),
            execution_time=0.1,
        )
        self.assertEqual(http_status, 503)
        self.assertFalse(payload["success"])
        self.assertEqual(payload["status"], "unavailable")

    def test_explicit_complete_with_partial_tool_failures_is_partial(self):
        classified = classify_graph_state(
            {
                "intent": "compliance",
                "analysis_status": "complete",
                "final_response": "준수 점수 100",
                "structured_response": {"compliance": {"compliance_score": 100}},
                "tool_results": {
                    "compliance": {
                        "high_risk": {"success": True, "row_count": 1},
                        "failed_commands": {"success": False, "row_count": 0},
                        "user_stats": {"success": True, "row_count": 1},
                    }
                },
            }
        )
        self.assertEqual(classified["status"], "partial")
        self.assertNotEqual(classified["status"], "complete")
        self.assertEqual(classified["http_status"], 200)
        self.assertIsNone(classified["compliance_score"])
        self.assertNotEqual(classified["compliance_score"], 100)

        payload, http_status = build_query_compat_response(
            {
                "intent": "compliance",
                "analysis_status": "complete",
                "final_response": "준수 점수 100",
                "structured_response": {"compliance": {"compliance_score": 100}},
                "tool_results": {
                    "compliance": {
                        "high_risk": {"success": True, "row_count": 1},
                        "failed_commands": {"success": False, "row_count": 0},
                        "user_stats": {"success": True, "row_count": 1},
                        "structured_result": {"compliance_score": 100, "summary": "ok"},
                    }
                },
            },
            execution_time=0.1,
        )
        self.assertEqual(http_status, 200)
        self.assertEqual(payload["status"], "partial")
        self.assertIsNone(payload["compliance_score"])
        nested = (payload.get("structured_response") or {}).get("compliance") or {}
        self.assertIsNone(nested.get("compliance_score"))
        self.assertNotIn("준수 점수 100", payload.get("response") or "")
        self.assertNotIn("100", payload.get("response") or "")
        tool_score = (
            ((payload.get("tool_results") or {}).get("compliance") or {})
            .get("structured_result")
            or {}
        ).get("compliance_score")
        self.assertIsNone(tool_score)
        self.assertNotEqual(tool_score, 100)

    def test_complete_plus_partial_or_pending_detection_status_is_not_complete(self):
        for detection_status, expected_status in (
            ("partial", "partial"),
            ("pending", "pending"),
        ):
            with self.subTest(detection_status=detection_status):
                classified = classify_graph_state(
                    _complete_query_state(
                        intent="anomaly",
                        detection_status=detection_status,
                        structured_response={"compliance_score": 100},
                    )
                )
                self.assertEqual(classified["status"], expected_status)
                self.assertNotEqual(classified["status"], "complete")
                self.assertEqual(classified["http_status"], 200)
                self.assertTrue(classified["success"])
                self.assertIsNone(classified["compliance_score"])
                self.assertEqual(classified["stages"].detection_status, detection_status)

                payload, http_status = build_query_compat_response(
                    _complete_query_state(
                        intent="anomaly",
                        detection_status=detection_status,
                    ),
                    execution_time=0.1,
                )
                self.assertEqual(http_status, 200)
                self.assertEqual(payload["status"], expected_status)
                self.assertNotEqual(payload["status"], "complete")
                self.assertEqual(payload["detection_status"], detection_status)

    def test_malformed_detection_result_does_not_become_complete(self):
        malformed_payloads = (
            {"foo": "bar"},
            "unavailable",
            ["pending"],
            12,
            {"status": "complete", "generation": "g-1"},
        )
        for payload in malformed_payloads:
            with self.subTest(payload=payload):
                classified = classify_graph_state(
                    _complete_query_state(intent="anomaly", detection_result=payload)
                )
                self.assertEqual(classified["status"], "unavailable")
                self.assertNotEqual(classified["status"], "complete")
                self.assertEqual(classified["http_status"], 503)
                self.assertFalse(classified["success"])
                self.assertIsNone(classified["compliance_score"])

                body, http_status = build_query_compat_response(
                    _complete_query_state(intent="anomaly", detection_result=payload),
                    execution_time=0.1,
                )
                self.assertNotEqual(http_status, 200)
                self.assertNotEqual(body["status"], "complete")
                self.assertEqual(body["status"], "unavailable")

    def test_valid_complete_and_pending_paths_still_work(self):
        complete = classify_graph_state(_complete_query_state())
        self.assertEqual(complete["status"], "complete")
        self.assertEqual(complete["http_status"], 200)
        self.assertTrue(complete["success"])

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
        self.assertEqual(pending["status"], "pending")
        self.assertEqual(pending["http_status"], 200)


class A02ValidatorAlignmentTests(unittest.TestCase):
    def test_valid_command_team_digest_and_evidence_are_accepted(self):
        event = consume_command_event({**STRUCTURED_EVENT, "team": "ops"})
        self.assertEqual(event.command, "git")
        self.assertEqual(event.team, "ops")

        raw = consume_command_event(
            {
                **STRUCTURED_EVENT,
                "command": None,
                "args": [],
                "command_representation": "raw_text",
                "raw_text": "pip install torch",
                "parse_confidence": 0.0,
            }
        )
        self.assertEqual(raw.raw_text, "pip install torch")

        receipt = consume_ingest_receipt(RECEIPT)
        self.assertEqual(receipt.payload_digest, "a" * 64)

        evidence = consume_public_evidence(PUBLIC_EVIDENCE)
        self.assertEqual(evidence.rule_hits, ["POL-014"])
        self.assertEqual(evidence.command, "git")

        body = DetectionBodyV2.model_validate(
            {
                "status": "unavailable",
                "hybrid_score": None,
                "generation": "g-017",
                "missing_signals": ["iforest"],
            }
        )
        self.assertEqual(body.status, "unavailable")
        self.assertNotIn("error_code", DetectionBodyV2.model_fields)

    def test_command_leading_or_trailing_whitespace_is_rejected(self):
        for command in (" git", "git ", "\tgit"):
            with self.subTest(command=command):
                with self.assertRaises(ValidationError):
                    CommandEventV2.model_validate({**STRUCTURED_EVENT, "command": command})
                with self.assertRaises(ValidationError):
                    PublicEvidenceV2.model_validate({**PUBLIC_EVIDENCE, "command": command})

    def test_combined_command_args_and_raw_text_enforce_8kib(self):
        with self.assertRaises(ValidationError):
            CommandEventV2.model_validate(
                {**STRUCTURED_EVENT, "command": "x" * 4000, "args": ["y" * 5000]}
            )
        with self.assertRaises(ValidationError):
            CommandEventV2.model_validate(
                {
                    **STRUCTURED_EVENT,
                    "command": None,
                    "args": [],
                    "command_representation": "raw_text",
                    "raw_text": "z" * 8193,
                    "parse_confidence": 0.0,
                }
            )
        accepted = CommandEventV2.model_validate(
            {
                **STRUCTURED_EVENT,
                "command": None,
                "args": [],
                "command_representation": "raw_text",
                "raw_text": "z" * 8192,
                "parse_confidence": 0.0,
            }
        )
        self.assertEqual(len(accepted.raw_text.encode("utf-8")), 8192)

    def test_blank_or_whitespace_team_is_rejected(self):
        for team in ("", "   ", "\t"):
            with self.subTest(team=team):
                with self.assertRaises(ValidationError):
                    CommandEventV2.model_validate({**STRUCTURED_EVENT, "team": team})

    def test_payload_digest_must_be_lowercase_hex(self):
        consume_ingest_receipt(RECEIPT)
        for digest in ("A" * 64, "g" * 64, "a" * 63, "a" * 65):
            with self.subTest(digest=digest):
                with self.assertRaises(ValidationError):
                    IngestReceiptV2.model_validate({**RECEIPT, "payload_digest": digest})

    def test_evidence_rule_hits_reject_leading_or_trailing_whitespace(self):
        for rule_id in (" POL-014", "POL-014 ", "\tPOL-014"):
            with self.subTest(rule_id=rule_id):
                with self.assertRaises(ValidationError):
                    PublicEvidenceV2.model_validate(
                        {**PUBLIC_EVIDENCE, "rule_hits": [rule_id]}
                    )
                with self.assertRaises(ValidationError):
                    DetectionBodyV2.model_validate(
                        {
                            "status": "partial",
                            "decision": "alert",
                            "hybrid_score": None,
                            "rule_hits": [rule_id],
                            "generation": "g-017",
                        }
                    )

    def test_detection_body_rejects_extra_error_code(self):
        with self.assertRaises(ValidationError):
            DetectionBodyV2.model_validate(
                {
                    "status": "unavailable",
                    "generation": "g-017",
                    "error_code": "MODEL_TIMEOUT",
                }
            )
        with self.assertRaises(ValidationError):
            DetectionResultV2.model_validate(
                {
                    "event_id": "evt-3",
                    "detection": {
                        "status": "unavailable",
                        "hybrid_score": None,
                        "generation": "g-017",
                        "error_code": "MODEL_TIMEOUT",
                    },
                }
            )
        with self.assertRaises(ValidationError):
            consume_detection_result(
                {
                    "event_id": "evt-3",
                    "detection": {
                        "status": "unavailable",
                        "generation": "g-017",
                        "error_code": "MODEL_TIMEOUT",
                    },
                }
            )


if __name__ == "__main__":
    unittest.main()
