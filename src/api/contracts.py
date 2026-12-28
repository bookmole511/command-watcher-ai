"""A03: consume detector v2 contracts and separate analyzer error states.

Detector and analyzer stay in separate repositories. These models copy the
public v2 JSON shape only; they do not import detector code.

Four analyzer outcomes stay distinct:
- empty: query/check succeeded with zero matching records
- partial: some signals or a degraded component, remainder still usable
- unavailable: required source, tool, or model failed
- pending: detection or confirmation is not finished
"""

from __future__ import annotations

import math
import re
from typing import Any, Literal, Mapping

from pydantic import (
    AwareDatetime,
    BaseModel,
    ConfigDict,
    Field,
    ValidationError,
    field_validator,
    model_validator,
)

from src.utils import AgentIntent, json_safe

SCHEMA_VERSION = "2.0"

MAX_ID_LEN = 128
MAX_SESSION_ID_LEN = 128
MAX_CWD_LEN = 512
MAX_IP_LEN = 64
MAX_COMMAND_BYTES = 8 * 1024
MAX_ARGS_ITEMS = 128
MAX_ARG_ITEM_BYTES = 8 * 1024
MAX_RULE_HITS = 64
MAX_EVIDENCE_REASONS = 32
EXIT_CODE_MIN = -2147483648
EXIT_CODE_MAX = 2147483647

# Existing /query success payload. Contract tests fail if any of these disappear.
QUERY_COMPAT_REQUIRED_FIELDS = (
    "success",
    "intent",
    "response",
    "execution_time",
    "tool_results",
    "structured_response",
)
QUERY_COMPAT_ERROR_FIELDS = (
    "success",
    "error",
    "execution_time",
    "tool_results",
    "structured_response",
)

CommandRepresentation = Literal["argv", "raw_text"]
IngestOutcome = Literal["accepted", "duplicate", "conflict"]
IngestStatus = Literal["accepted", "pending", "processed", "quarantined"]
DetectionStatus = Literal["pending", "complete", "partial", "unavailable"]
DetectionDecision = Literal["alert", "normal"]
ExplanationStatus = Literal["not_requested", "queued", "running", "ready", "failed"]
AnalysisStatus = Literal["complete", "empty", "partial", "unavailable", "pending"]

# Analyzer-facing statuses that must never collapse into each other.
SEPARATED_OUTCOMES = frozenset({"empty", "partial", "unavailable", "pending"})

FORBIDDEN_PUBLIC_KEYS = frozenset(
    {
        "sql",
        "raw_sql",
        "query_sql",
        "sql_query",
        "tool_output",
        "raw_dump",
        "traceback",
        "stack",
        "stack_trace",
        "exception",
        "secret",
        "secrets",
        "password",
        "token",
        "api_key",
        "private_key",
        "raw_high_risk",
        "raw_failed",
        "isolation_forest",
    }
)

# Keys whose values are raw tool dumps even when the key itself looks harmless.
RAW_DUMP_KEYS = frozenset(
    {
        "data",
        "rows",
        "raw",
        "dump",
        "mysql_result",
        "chroma_results",
    }
)

PUBLIC_ERROR_MESSAGES = {
    "AUTH_REQUIRED": "로그인이 필요합니다.",
    "ACCESS_DENIED": "조회 권한이 없습니다.",
    "OBJECT_NOT_FOUND": "요청한 자료를 찾을 수 없습니다.",
    "INVALID_QUERY": "쿼리를 입력해주세요.",
    "INVALID_REQUEST": "요청 형식이 올바르지 않습니다.",
    "WORKFLOW_UNAVAILABLE": "분석 서비스를 사용할 수 없습니다.",
    "AUDIT_SOURCE_UNAVAILABLE": "감사 데이터를 조회하지 못해 준수 여부를 판단할 수 없습니다.",
    "QUERY_SOURCE_UNAVAILABLE": "로그 조회에 실패해 결과를 확인할 수 없습니다.",
    "DETECTION_UNAVAILABLE": "탐지 판정을 완료하지 못했습니다.",
    "DETECTION_PENDING": "탐지 판정이 아직 완료되지 않았습니다.",
    "PARTIAL_SIGNALS": "일부 신호만 확인해 전체 결과를 확정하지 않았습니다.",
    "INTERNAL_ERROR": "분석 중 오류가 발생했습니다.",
    "EMPTY_RESULT": "조건에 맞는 기록이 없습니다.",
}

_SQL_RE = re.compile(
    r"\b(SELECT|INSERT|UPDATE|DELETE|DROP|ALTER|CREATE|TRUNCATE)\b.+\b(FROM|INTO|TABLE|SET)\b",
    re.IGNORECASE | re.DOTALL,
)
_TRACE_RE = re.compile(
    r"(Traceback \(most recent call last\)|File \".+\", line \d+|^\s*raise )",
    re.IGNORECASE | re.MULTILINE,
)
_SECRET_RE = re.compile(
    r"(password\s*=|api[_-]?key\s*=|secret\s*=|token\s*=|BEGIN (RSA |OPENSSH )?PRIVATE KEY)",
    re.IGNORECASE,
)
_SCORE_CLAIM_RE = re.compile(
    r"(준수\s*점수|compliance[_\s-]*score)\s*[:=]?\s*\d+(?:\.\d+)?",
    re.IGNORECASE,
)


def _utf8_len(value: str) -> int:
    return len(value.encode("utf-8"))


def _require_id(value: str, field_name: str, max_len: int = MAX_ID_LEN) -> str:
    if not isinstance(value, str):
        raise ValueError(f"{field_name} must be a string")
    if value.strip() == "":
        raise ValueError(f"{field_name} must be a non-blank string")
    if value != value.strip():
        raise ValueError(f"{field_name} must not have leading or trailing whitespace")
    if len(value) > max_len:
        raise ValueError(f"{field_name} exceeds max length {max_len}")
    return value


def _optional_bounded_str(
    value: str | None, field_name: str, max_len: int, *, allow_blank: bool = False
) -> str | None:
    if value is None:
        return None
    if not isinstance(value, str):
        raise ValueError(f"{field_name} must be a string")
    if not allow_blank and value.strip() == "":
        raise ValueError(f"{field_name} must be a non-blank string")
    if len(value) > max_len:
        raise ValueError(f"{field_name} exceeds max length {max_len}")
    return value


def _finite_unit_interval(value: float | None, field_name: str) -> float | None:
    if value is None:
        return None
    if not isinstance(value, (int, float)) or isinstance(value, bool):
        raise ValueError(f"{field_name} must be a finite number or null")
    number = float(value)
    if not math.isfinite(number):
        raise ValueError(f"{field_name} must be a finite number or null")
    if number < 0.0 or number > 1.0:
        raise ValueError(f"{field_name} must be within [0, 1] or null")
    return number


def _validate_exit_code(value: Any) -> Any:
    if value is None:
        return None
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError("exit_code must be an integer or null")
    if value < EXIT_CODE_MIN or value > EXIT_CODE_MAX:
        raise ValueError(f"exit_code must be between {EXIT_CODE_MIN} and {EXIT_CODE_MAX}")
    return value


def _reject_forbidden_keys(payload: Mapping[str, Any], type_name: str) -> None:
    lowered = {str(key).lower() for key in payload}
    leaked = sorted(lowered & FORBIDDEN_PUBLIC_KEYS)
    if leaked:
        raise ValueError(f"{type_name} must not include internal fields: {', '.join(leaked)}")


def public_error_message(code: str | None) -> str:
    if not code:
        return PUBLIC_ERROR_MESSAGES["INTERNAL_ERROR"]
    return PUBLIC_ERROR_MESSAGES.get(code, PUBLIC_ERROR_MESSAGES["INTERNAL_ERROR"])


def looks_like_internal_leak(value: str) -> bool:
    if not isinstance(value, str) or not value:
        return False
    return bool(_SQL_RE.search(value) or _TRACE_RE.search(value) or _SECRET_RE.search(value))


def sanitize_public_text(value: str | None, *, fallback: str | None = None) -> str:
    text = "" if value is None else str(value)
    if looks_like_internal_leak(text):
        return fallback or PUBLIC_ERROR_MESSAGES["INTERNAL_ERROR"]
    return text


def sanitize_public_payload(value: Any, *, depth: int = 0) -> Any:
    """Drop SQL, raw tool dumps, secrets, and stack traces from public JSON."""
    if depth > 12:
        return None
    value = json_safe(value)
    if value is None or isinstance(value, (bool, int, float)):
        if isinstance(value, float) and not math.isfinite(value):
            return None
        return value
    if isinstance(value, str):
        if looks_like_internal_leak(value):
            return None
        return value
    if isinstance(value, Mapping):
        cleaned: dict[str, Any] = {}
        for raw_key, item in value.items():
            key = str(raw_key)
            lowered = key.lower()
            if lowered in FORBIDDEN_PUBLIC_KEYS or lowered in RAW_DUMP_KEYS:
                continue
            if lowered == "error" and isinstance(item, str):
                cleaned["error_code"] = "TOOL_FAILED"
                continue
            sanitized = sanitize_public_payload(item, depth=depth + 1)
            if sanitized is None and item not in (None, "", [], {}):
                continue
            cleaned[key] = sanitized
        return cleaned
    if isinstance(value, (list, tuple)):
        items = []
        for item in value:
            if isinstance(item, Mapping) and (
                item.get("error") or item.get("success") is False
            ):
                items.append({"success": False, "error_code": "TOOL_FAILED"})
                continue
            sanitized = sanitize_public_payload(item, depth=depth + 1)
            if sanitized is None and item not in (None, "", [], {}):
                continue
            items.append(sanitized)
        return items
    return None


def _is_tool_result(payload: Any) -> bool:
    if not isinstance(payload, Mapping):
        return isinstance(payload, list)
    return any(
        key in payload
        for key in (
            "success",
            "error",
            "data",
            "row_count",
            "user_count",
            "anomaly_count",
            "document_count",
        )
    )


def tool_payload_failed(payload: Any) -> bool:
    if payload is None:
        return False
    if isinstance(payload, Mapping):
        if payload.get("success") is False:
            return True
        if payload.get("error"):
            return True
        return False
    if isinstance(payload, list):
        return any(
            isinstance(item, Mapping) and (item.get("error") or item.get("success") is False)
            for item in payload
        )
    return False


def tool_payload_row_count(payload: Any) -> int | None:
    if payload is None:
        return None
    if isinstance(payload, Mapping):
        if payload.get("row_count") is not None:
            try:
                return int(payload["row_count"])
            except (TypeError, ValueError):
                return None
        data = payload.get("data")
        if isinstance(data, list):
            return len(data)
        if payload.get("user_count") is not None:
            try:
                return int(payload["user_count"])
            except (TypeError, ValueError):
                return None
        if payload.get("anomaly_count") is not None:
            try:
                return int(payload["anomaly_count"])
            except (TypeError, ValueError):
                return None
        return None
    if isinstance(payload, list):
        if tool_payload_failed(payload):
            return None
        return len(payload)
    return None


class ActorV2(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str = Field(..., min_length=1, max_length=MAX_ID_LEN)
    realm: str | None = Field(default=None, max_length=MAX_ID_LEN)

    @field_validator("name")
    @classmethod
    def _name(cls, value: str) -> str:
        return _require_id(value, "actor.name")

    @field_validator("realm")
    @classmethod
    def _realm(cls, value: str | None) -> str | None:
        return _optional_bounded_str(value, "actor.realm", MAX_ID_LEN)


class CommandEventV2(BaseModel):
    """Public detector ingest body. Analyzer consumes; it does not assign ids."""

    model_config = ConfigDict(extra="forbid")

    schema_version: Literal["2.0"] = SCHEMA_VERSION
    source_event_id: str = Field(..., min_length=1, max_length=MAX_ID_LEN)
    host_id: str = Field(..., min_length=1, max_length=MAX_ID_LEN)
    actor: ActorV2
    occurred_at: AwareDatetime
    session_id: str | None = Field(default=None, max_length=MAX_SESSION_ID_LEN)
    command: str | None = None
    args: list[str] = Field(default_factory=list, max_length=MAX_ARGS_ITEMS)
    cwd: str | None = Field(default=None, max_length=MAX_CWD_LEN)
    client_ip: str | None = Field(default=None, max_length=MAX_IP_LEN)
    exit_code: int | None = Field(default=None, ge=EXIT_CODE_MIN, le=EXIT_CODE_MAX)
    command_representation: CommandRepresentation | None = None
    raw_text: str | None = None
    parse_confidence: float | None = None
    team: str | None = Field(default=None, max_length=MAX_ID_LEN)

    @field_validator("source_event_id", "host_id")
    @classmethod
    def _ids(cls, value: str, info: Any) -> str:
        return _require_id(value, info.field_name)

    @field_validator("session_id")
    @classmethod
    def _session_id(cls, value: str | None) -> str | None:
        return _optional_bounded_str(value, "session_id", MAX_SESSION_ID_LEN)

    @field_validator("cwd")
    @classmethod
    def _cwd(cls, value: str | None) -> str | None:
        return _optional_bounded_str(value, "cwd", MAX_CWD_LEN, allow_blank=True)

    @field_validator("client_ip")
    @classmethod
    def _client_ip(cls, value: str | None) -> str | None:
        return _optional_bounded_str(value, "client_ip", MAX_IP_LEN)

    @field_validator("exit_code", mode="before")
    @classmethod
    def _exit_code(cls, value: Any) -> Any:
        return _validate_exit_code(value)

    @field_validator("parse_confidence")
    @classmethod
    def _parse_confidence(cls, value: float | None) -> float | None:
        return _finite_unit_interval(value, "parse_confidence")

    @field_validator("team")
    @classmethod
    def _team(cls, value: str | None) -> str | None:
        return _optional_bounded_str(value, "team", MAX_ID_LEN)

    @model_validator(mode="after")
    def _representation(self) -> CommandEventV2:
        representation = self.command_representation
        if representation is None:
            representation = "raw_text" if self.raw_text is not None else "argv"
            self.command_representation = representation

        if representation == "argv":
            if self.raw_text is not None:
                raise ValueError("structured events must not set raw_text")
            if self.parse_confidence is not None:
                raise ValueError("structured events must not set parse_confidence")
            if self.command is None or self.command.strip() == "":
                raise ValueError("command must be a non-blank string")
            if self.command != self.command.strip():
                raise ValueError("command must not have leading or trailing whitespace")
            if _utf8_len(self.command) > MAX_COMMAND_BYTES:
                raise ValueError(f"command exceeds {MAX_COMMAND_BYTES} UTF-8 bytes")
            if len(self.args) > MAX_ARGS_ITEMS:
                raise ValueError(f"args exceeds {MAX_ARGS_ITEMS} items")
            for index, token in enumerate(self.args):
                if not isinstance(token, str):
                    raise ValueError("args items must be strings")
                if _utf8_len(token) > MAX_ARG_ITEM_BYTES:
                    raise ValueError(f"args[{index}] exceeds {MAX_ARG_ITEM_BYTES} UTF-8 bytes")
            canonical = " ".join([self.command, *self.args]).strip()
            if canonical == "":
                raise ValueError("command and args must not be empty or whitespace-only")
            if _utf8_len(canonical) > MAX_COMMAND_BYTES:
                raise ValueError(
                    f"canonical command exceeds {MAX_COMMAND_BYTES} UTF-8 bytes"
                )
        else:
            if self.args:
                raise ValueError("raw_text events must not fabricate args; leave args empty")
            if self.raw_text is None or self.raw_text.strip() == "":
                raise ValueError("raw_text must be a non-blank string")
            if _utf8_len(self.raw_text) > MAX_COMMAND_BYTES:
                raise ValueError(f"raw_text exceeds {MAX_COMMAND_BYTES} UTF-8 bytes")
            if self.command not in (None, "") and self.command != self.raw_text:
                raise ValueError("raw_text events must not carry a separate split command")
            self.command = None
        return self


class IngestReceiptV2(BaseModel):
    model_config = ConfigDict(extra="forbid")

    schema_version: Literal["2.0"] = SCHEMA_VERSION
    outcome: IngestOutcome
    event_id: str | None = Field(default=None, min_length=1, max_length=MAX_ID_LEN)
    source_event_id: str = Field(..., min_length=1, max_length=MAX_ID_LEN)
    scope_id: str = Field(..., min_length=1, max_length=MAX_ID_LEN)
    collector_id: str = Field(..., min_length=1, max_length=MAX_ID_LEN)
    occurred_at: AwareDatetime
    received_at: AwareDatetime
    payload_digest: str = Field(..., min_length=64, max_length=64)
    http_status: Literal[200, 202, 409]
    message: str = Field(..., min_length=1, max_length=256)

    @field_validator("source_event_id", "scope_id", "collector_id")
    @classmethod
    def _ids(cls, value: str, info: Any) -> str:
        return _require_id(value, info.field_name)

    @field_validator("event_id")
    @classmethod
    def _event_id(cls, value: str | None) -> str | None:
        if value is None:
            return None
        return _require_id(value, "event_id")

    @field_validator("payload_digest")
    @classmethod
    def _digest(cls, value: str) -> str:
        if any(ch not in "0123456789abcdef" for ch in value):
            raise ValueError("payload_digest must be lowercase hex SHA-256")
        return value

    @model_validator(mode="after")
    def _outcome_consistency(self) -> IngestReceiptV2:
        expected_status = {"accepted": 202, "duplicate": 200, "conflict": 409}[self.outcome]
        if self.http_status != expected_status:
            raise ValueError(
                f"outcome {self.outcome} requires http_status {expected_status}"
            )
        if self.outcome == "conflict":
            if self.event_id is not None:
                raise ValueError("conflict receipts must not assign a new event_id")
        elif self.event_id is None:
            raise ValueError(f"{self.outcome} receipts require the original event_id")
        return self


class DetectionBodyV2(BaseModel):
    model_config = ConfigDict(extra="forbid")

    status: DetectionStatus
    decision: DetectionDecision | None = None
    hybrid_score: float | None = None
    rule_hits: list[str] = Field(default_factory=list, max_length=MAX_RULE_HITS)
    generation: str = Field(..., min_length=1, max_length=MAX_ID_LEN)
    missing_signals: list[str] = Field(default_factory=list)

    @field_validator("generation")
    @classmethod
    def _generation(cls, value: str) -> str:
        return _require_id(value, "generation")

    @field_validator("hybrid_score")
    @classmethod
    def _hybrid(cls, value: float | None) -> float | None:
        return _finite_unit_interval(value, "hybrid_score")

    @field_validator("rule_hits")
    @classmethod
    def _rule_hits(cls, value: list[str]) -> list[str]:
        if len(value) > MAX_RULE_HITS:
            raise ValueError(f"rule_hits exceeds {MAX_RULE_HITS} items")
        for item in value:
            _require_id(item, "rule_id", max_len=64)
        return value

    @field_validator("missing_signals")
    @classmethod
    def _missing(cls, value: list[str]) -> list[str]:
        if len(value) > 16:
            raise ValueError("missing_signals exceeds 16 items")
        for item in value:
            _require_id(item, "missing_signals item", max_len=64)
        return value

    @model_validator(mode="after")
    def _status_rules(self) -> DetectionBodyV2:
        if self.status in {"partial", "unavailable", "pending"} and self.hybrid_score is not None:
            raise ValueError(f"{self.status} detection must leave hybrid_score null")
        if self.status != "complete" and self.decision == "normal":
            raise ValueError("only complete detection can confirm normal")
        if self.status == "complete" and self.decision is None:
            raise ValueError("complete detection requires decision alert or normal")
        if self.status == "partial" and self.decision == "alert" and not self.rule_hits:
            raise ValueError("partial alert requires independent rule_hits")
        return self


class DetectionResultV2(BaseModel):
    model_config = ConfigDict(extra="forbid")

    schema_version: Literal["2.0"] = SCHEMA_VERSION
    event_id: str = Field(..., min_length=1, max_length=MAX_ID_LEN)
    source_event_id: str | None = Field(default=None, max_length=MAX_ID_LEN)
    ingest_status: IngestStatus = "accepted"
    detection: DetectionBodyV2
    explanation_status: ExplanationStatus = "not_requested"
    evidence_ids: list[str] = Field(default_factory=list)

    @field_validator("event_id")
    @classmethod
    def _event_id(cls, value: str) -> str:
        return _require_id(value, "event_id")

    @field_validator("source_event_id")
    @classmethod
    def _source_event_id(cls, value: str | None) -> str | None:
        if value is None:
            return None
        return _require_id(value, "source_event_id")

    @field_validator("evidence_ids")
    @classmethod
    def _evidence_ids(cls, value: list[str]) -> list[str]:
        for item in value:
            _require_id(item, "evidence_id")
        return value

    @model_validator(mode="before")
    @classmethod
    def _no_leaks(cls, data: Any) -> Any:
        if isinstance(data, Mapping):
            _reject_forbidden_keys(data, "DetectionResultV2")
            detection = data.get("detection")
            if isinstance(detection, Mapping):
                _reject_forbidden_keys(detection, "DetectionResultV2.detection")
        return data


class PublicEvidenceV2(BaseModel):
    """Watcher-safe evidence. No SQL, tool dumps, stack traces, or secrets."""

    model_config = ConfigDict(extra="forbid")

    schema_version: Literal["2.0"] = SCHEMA_VERSION
    event_id: str = Field(..., min_length=1, max_length=MAX_ID_LEN)
    source_event_id: str = Field(..., min_length=1, max_length=MAX_ID_LEN)
    host_id: str = Field(..., min_length=1, max_length=MAX_ID_LEN)
    actor: ActorV2
    occurred_at: AwareDatetime
    command: str | None = None
    args: list[str] | None = None
    command_representation: CommandRepresentation
    raw_text: str | None = None
    parse_confidence: float | None = None
    exit_code: int | None = Field(default=None, ge=EXIT_CODE_MIN, le=EXIT_CODE_MAX)
    detection_status: DetectionStatus
    decision: DetectionDecision | None = None
    rule_hits: list[str] = Field(default_factory=list, max_length=MAX_RULE_HITS)
    generation: str = Field(..., min_length=1, max_length=MAX_ID_LEN)
    reasons: list[str] = Field(default_factory=list, max_length=MAX_EVIDENCE_REASONS)

    @field_validator("event_id", "source_event_id", "host_id", "generation")
    @classmethod
    def _ids(cls, value: str, info: Any) -> str:
        return _require_id(value, info.field_name)

    @field_validator("exit_code", mode="before")
    @classmethod
    def _exit_code(cls, value: Any) -> Any:
        return _validate_exit_code(value)

    @field_validator("parse_confidence")
    @classmethod
    def _parse_confidence(cls, value: float | None) -> float | None:
        return _finite_unit_interval(value, "parse_confidence")

    @field_validator("rule_hits")
    @classmethod
    def _rule_hits(cls, value: list[str]) -> list[str]:
        if len(value) > MAX_RULE_HITS:
            raise ValueError(f"rule_hits exceeds {MAX_RULE_HITS} items")
        for item in value:
            _require_id(item, "rule_id", max_len=64)
        return value

    @field_validator("reasons")
    @classmethod
    def _reasons(cls, value: list[str]) -> list[str]:
        if len(value) > MAX_EVIDENCE_REASONS:
            raise ValueError(f"reasons exceeds {MAX_EVIDENCE_REASONS} items")
        for item in value:
            if not isinstance(item, str) or item.strip() == "":
                raise ValueError("reasons must be non-blank strings")
            if _utf8_len(item) > 512:
                raise ValueError("reason exceeds 512 UTF-8 bytes")
            lowered = item.lower()
            if any(token in lowered for token in ("traceback", "select ", "password=")):
                raise ValueError("reasons must not include SQL, secrets, or stack traces")
        return value

    @model_validator(mode="before")
    @classmethod
    def _no_leaks(cls, data: Any) -> Any:
        if isinstance(data, Mapping):
            _reject_forbidden_keys(data, "PublicEvidenceV2")
        return data

    @model_validator(mode="after")
    def _representation(self) -> PublicEvidenceV2:
        if self.command_representation == "argv":
            if self.raw_text is not None:
                raise ValueError("argv evidence must not set raw_text")
            if self.parse_confidence is not None:
                raise ValueError("argv evidence must not set parse_confidence")
            if self.command is None or self.command.strip() == "":
                raise ValueError("argv evidence requires command")
            if self.command != self.command.strip():
                raise ValueError("command must not have leading or trailing whitespace")
            if self.args is None:
                raise ValueError("argv evidence requires args")
        else:
            if self.args:
                raise ValueError("raw_text evidence must not fabricate args")
            if self.raw_text is None or self.raw_text.strip() == "":
                raise ValueError("raw_text evidence requires raw_text")
            if self.command not in (None, "") and self.command != self.raw_text:
                raise ValueError("raw_text evidence must not carry a separate split command")
            self.command = None
        if self.detection_status != "complete" and self.decision == "normal":
            raise ValueError("only complete detection can confirm normal")
        if self.detection_status == "complete" and self.decision is None:
            raise ValueError("complete detection requires decision alert or normal")
        if (
            self.detection_status == "partial"
            and self.decision == "alert"
            and not self.rule_hits
        ):
            raise ValueError("partial alert requires independent rule_hits")
        return self


class StageStateV2(BaseModel):
    """Stage-by-stage ingest, detection, and explanation mapping."""

    model_config = ConfigDict(extra="forbid")

    ingest_status: IngestStatus | Literal["unavailable"] = "pending"
    detection_status: DetectionStatus = "pending"
    explanation_status: ExplanationStatus = "not_requested"
    decision: DetectionDecision | None = None
    hybrid_score: float | None = None
    missing_signals: list[str] = Field(default_factory=list)
    rule_hits: list[str] = Field(default_factory=list)
    error_code: str | None = None


class QueryCompatResponse(BaseModel):
    """Public /query body. Existing fields stay required; new fields are optional."""

    model_config = ConfigDict(extra="forbid")

    success: bool
    intent: str = "unknown"
    response: str = ""
    execution_time: float
    tool_results: Any = None
    structured_response: Any = None
    error: str | None = None
    status: AnalysisStatus | Literal["clarification_needed"] | None = None
    error_code: str | None = None
    ingest_status: str | None = None
    detection_status: DetectionStatus | None = None
    explanation_status: ExplanationStatus | None = None
    decision: DetectionDecision | None = None
    hybrid_score: float | None = None
    compliance_score: float | None = None
    result_count: int | None = None
    warnings: list[str] = Field(default_factory=list)
    evidence: list[dict[str, Any]] = Field(default_factory=list)
    stages: StageStateV2 | None = None


def consume_command_event(payload: Mapping[str, Any]) -> CommandEventV2:
    return CommandEventV2.model_validate(payload)


def consume_ingest_receipt(payload: Mapping[str, Any]) -> IngestReceiptV2:
    return IngestReceiptV2.model_validate(payload)


def consume_detection_result(payload: Mapping[str, Any]) -> DetectionResultV2:
    return DetectionResultV2.model_validate(payload)


def consume_detection_payload(
    payload: Any,
) -> tuple[DetectionResultV2 | None, DetectionBodyV2 | None]:
    """Accept a nested DetectionResultV2 envelope or a bare DetectionBodyV2."""
    if not isinstance(payload, Mapping):
        return None, None
    if "detection" in payload:
        model = consume_detection_result(payload)
        return model, model.detection
    if "status" in payload:
        return None, DetectionBodyV2.model_validate(payload)
    return None, None


def _detection_payload_from_state(state: Mapping[str, Any]) -> Any:
    if state.get("detection_result") is not None:
        return state.get("detection_result")
    if state.get("detection") is not None:
        return state.get("detection")
    return None


def _consume_detection_from_state(
    state: Mapping[str, Any],
) -> tuple[DetectionResultV2 | None, DetectionBodyV2 | None, bool]:
    """Return consumed detection plus whether a present payload was malformed."""
    payload = _detection_payload_from_state(state)
    if payload is None:
        return None, None, False
    try:
        model, body = consume_detection_payload(payload)
    except (ValidationError, ValueError, TypeError):
        return None, None, True
    if model is None and body is None:
        return None, None, True
    return model, body, False


def consume_public_evidence(payload: Mapping[str, Any]) -> PublicEvidenceV2:
    return PublicEvidenceV2.model_validate(payload)


def map_detection_to_analysis_status(detection: DetectionBodyV2) -> AnalysisStatus:
    if detection.status == "pending":
        return "pending"
    if detection.status == "unavailable":
        return "unavailable"
    if detection.status == "partial":
        return "partial"
    return "complete"


def map_detector_stages(result: DetectionResultV2) -> StageStateV2:
    detection = result.detection
    return StageStateV2(
        ingest_status=result.ingest_status,
        detection_status=detection.status,
        explanation_status=result.explanation_status,
        decision=detection.decision,
        hybrid_score=detection.hybrid_score,
        missing_signals=list(detection.missing_signals),
        rule_hits=list(detection.rule_hits),
        error_code=None,
    )


def intent_names() -> tuple[str, ...]:
    """Reuse the existing router intent list from src.utils.AgentIntent."""
    annotation = AgentIntent.model_fields["intent"].annotation
    return tuple(getattr(annotation, "__args__", ()))


def _compliance_score_from_state(state: Mapping[str, Any]) -> float | None:
    structured = state.get("structured_response")
    candidates: list[Any] = []
    if isinstance(structured, Mapping):
        if "compliance_score" in structured:
            candidates.append(structured.get("compliance_score"))
        nested = structured.get("compliance")
        if isinstance(nested, Mapping) and "compliance_score" in nested:
            candidates.append(nested.get("compliance_score"))
    compliance_result = state.get("compliance_result")
    if isinstance(compliance_result, Mapping) and "compliance_score" in compliance_result:
        candidates.append(compliance_result.get("compliance_score"))
    for value in candidates:
        if value is None:
            return None
        try:
            score = float(value)
        except (TypeError, ValueError):
            return None
        if not math.isfinite(score):
            return None
        return score
    return None


def _iter_tool_payloads(tool_results: Any) -> list[tuple[str, Any]]:
    if not isinstance(tool_results, Mapping):
        return []
    items: list[tuple[str, Any]] = []
    for name, payload in tool_results.items():
        if name == "query_plan":
            continue
        if isinstance(payload, Mapping) and not _is_tool_result(payload):
            for nested_name, nested in payload.items():
                if nested_name in {"params", "structured_result", "timeline_count", "chroma_hits", "chroma_failed"}:
                    continue
                if isinstance(nested, (Mapping, list)):
                    items.append((f"{name}.{nested_name}", nested))
            continue
        items.append((str(name), payload))
    return items


def _map_consumed_detection_status(
    body: DetectionBodyV2,
    *,
    ingest_status: str | None,
    explanation_status: str | None,
    warnings: list[str],
) -> AnalysisStatus:
    status = map_detection_to_analysis_status(body)
    if ingest_status == "pending" and status == "complete":
        return "pending"
    if explanation_status == "failed" and status == "complete":
        warnings.append("EXPLANATION_FAILED")
        return "partial"
    return status


def _is_empty_workflow_result(state: Mapping[str, Any]) -> bool:
    """True when invoke produced no usable analysis outcome."""
    if not state:
        return True
    if state.get("analysis_status"):
        return False
    if state.get("detection_result") or state.get("detection"):
        return False
    tool_results = state.get("tool_results")
    if isinstance(tool_results, Mapping) and tool_results:
        return False
    if isinstance(tool_results, list) and tool_results:
        return False
    if state.get("error") or state.get("error_code"):
        return False
    if str(state.get("final_response") or "").strip():
        return False
    if state.get("structured_response"):
        return False
    if state.get("result_count") is not None:
        return False
    return True


def classify_graph_state(state: Mapping[str, Any] | None) -> dict[str, Any]:
    """Infer a separated analyzer outcome from graph state and tool payloads."""
    state = state or {}
    explicit = state.get("analysis_status")
    stages = StageStateV2(
        ingest_status=state.get("ingest_status") or "pending",
        detection_status=state.get("detection_status") or "pending",
        explanation_status=state.get("explanation_status") or "not_requested",
        error_code=state.get("error_code"),
    )

    detection_model, detection_body, detection_invalid = _consume_detection_from_state(state)
    if detection_model is not None:
        stages = map_detector_stages(detection_model)
        if state.get("error_code"):
            stages.error_code = state.get("error_code")
    elif detection_body is not None:
        stages = StageStateV2(
            ingest_status=state.get("ingest_status") or "accepted",
            detection_status=detection_body.status,
            explanation_status=state.get("explanation_status") or "not_requested",
            decision=detection_body.decision,
            hybrid_score=detection_body.hybrid_score,
            missing_signals=list(detection_body.missing_signals),
            rule_hits=list(detection_body.rule_hits),
            error_code=state.get("error_code"),
        )
    elif detection_invalid:
        stages = StageStateV2(
            ingest_status=state.get("ingest_status") or "pending",
            detection_status="unavailable",
            explanation_status=state.get("explanation_status") or "not_requested",
            error_code=state.get("error_code") or "DETECTION_UNAVAILABLE",
        )

    failed_tools: list[str] = []
    succeeded_tools: list[str] = []
    row_counts: list[int] = []
    for name, payload in _iter_tool_payloads(state.get("tool_results")):
        if name.endswith("params"):
            continue
        if tool_payload_failed(payload):
            failed_tools.append(name)
            continue
        succeeded_tools.append(name)
        count = tool_payload_row_count(payload)
        if count is not None:
            row_counts.append(count)

    result_count = state.get("result_count")
    if result_count is None and row_counts:
        result_count = sum(row_counts)

    status: AnalysisStatus | Literal["clarification_needed"]
    error_code = state.get("error_code") or stages.error_code
    warnings = list(state.get("warnings") or [])
    detection_mapped: AnalysisStatus | None = None
    if detection_body is not None:
        ingest_status = (
            detection_model.ingest_status
            if detection_model is not None
            else (state.get("ingest_status") or stages.ingest_status)
        )
        explanation_status = (
            detection_model.explanation_status
            if detection_model is not None
            else (state.get("explanation_status") or stages.explanation_status)
        )
        detection_mapped = _map_consumed_detection_status(
            detection_body,
            ingest_status=ingest_status,
            explanation_status=explanation_status,
            warnings=warnings,
        )

    structured = state.get("structured_response")
    clarification = (
        explicit == "clarification_needed"
        or (isinstance(structured, Mapping)
            and structured.get("status") == "clarification_needed")
    )

    all_tools_failed = bool(failed_tools) and not succeeded_tools
    graph_detection_status = state.get("detection_status")
    detection_unavailable = (
        detection_invalid
        or detection_mapped == "unavailable"
        or graph_detection_status == "unavailable"
        or (detection_body is not None and detection_body.status == "unavailable")
    )

    if clarification:
        # Top-level success/status must match the body's clarification_needed:
        # not a success, not empty, and not an HTTP error either.
        status = "clarification_needed"
        error_code = error_code or "CLARIFICATION_NEEDED"
        if "CLARIFICATION_NEEDED" not in warnings:
            warnings.append("CLARIFICATION_NEEDED")
    elif all_tools_failed:
        # Explicit complete/empty must not hide a total required-source failure.
        status = "unavailable"
        error_code = error_code or (
            "AUDIT_SOURCE_UNAVAILABLE"
            if state.get("intent") == "compliance"
            else "QUERY_SOURCE_UNAVAILABLE"
        )
    elif detection_unavailable:
        # Malformed detection, graph detection_status, or a consumed unavailable
        # verdict must not collapse into HTTP 200 complete.
        status = "unavailable"
        error_code = error_code or "DETECTION_UNAVAILABLE"
    elif explicit == "unavailable":
        status = "unavailable"
    elif (
        explicit == "pending"
        or detection_mapped == "pending"
        or graph_detection_status == "pending"
    ):
        # Top-level detection_status=pending must not collapse into complete.
        status = "pending"
    elif failed_tools and succeeded_tools:
        # Explicit complete must not hide partial tool failures or keep a fake score.
        status = "partial"
        error_code = error_code or "PARTIAL_SIGNALS"
        warnings.append("PARTIAL_SIGNALS")
    elif (
        detection_mapped == "partial"
        or explicit == "partial"
        or graph_detection_status == "partial"
    ):
        # Top-level detection_status=partial must not collapse into complete.
        status = "partial"
        error_code = error_code or "PARTIAL_SIGNALS"
    elif explicit in {"complete", "empty"}:
        status = explicit
    elif detection_mapped is not None:
        status = detection_mapped
    elif state.get("error") and not succeeded_tools:
        status = "unavailable"
        error_code = error_code or "INTERNAL_ERROR"
    elif result_count == 0 and succeeded_tools:
        status = "empty"
    elif _is_empty_workflow_result(state):
        status = "unavailable"
        error_code = error_code or "WORKFLOW_UNAVAILABLE"
    else:
        status = "complete"

    if (
        detection_mapped in {"unavailable", "partial", "pending"}
        and status in {"complete", "empty"}
    ):
        status = detection_mapped

    if status == "unavailable" and (
        detection_mapped == "unavailable" or detection_invalid
    ):
        error_code = error_code or "DETECTION_UNAVAILABLE"

    if status in {"unavailable", "partial", "empty", "pending", "clarification_needed"}:
        # Incomplete or failed work must never keep a confirmed compliance score.
        compliance_score = None
    else:
        compliance_score = _compliance_score_from_state(state)

    if status == "clarification_needed":
        http_status = 200
        success = False
    elif status == "unavailable":
        http_status = 503
        success = False
    elif status == "pending":
        http_status = 200
        success = True
        error_code = error_code or "DETECTION_PENDING"
    elif status == "partial":
        http_status = 200
        success = True
        error_code = error_code or "PARTIAL_SIGNALS"
    else:
        http_status = 200
        success = True

    return {
        "status": status,
        "success": success,
        "http_status": http_status,
        "error_code": error_code,
        "result_count": result_count,
        "compliance_score": compliance_score,
        "warnings": warnings,
        "stages": stages,
        "failed_tools": failed_tools,
    }


def _public_response_text(state: Mapping[str, Any], classified: Mapping[str, Any]) -> str:
    status = classified["status"]
    raw = state.get("final_response") or ""
    if status == "clarification_needed":
        return sanitize_public_text(
            raw, fallback="조회 대상과 조건을 확인해 주세요."
        ) or "조회 대상과 조건을 확인해 주세요."
    if status == "unavailable":
        return public_error_message(classified.get("error_code"))
    if status == "empty" and (not raw or looks_like_internal_leak(str(raw))):
        return PUBLIC_ERROR_MESSAGES["EMPTY_RESULT"]
    if status == "pending":
        if _SCORE_CLAIM_RE.search(str(raw)):
            return PUBLIC_ERROR_MESSAGES["DETECTION_PENDING"]
        return sanitize_public_text(
            raw, fallback=PUBLIC_ERROR_MESSAGES["DETECTION_PENDING"]
        ) or PUBLIC_ERROR_MESSAGES["DETECTION_PENDING"]
    if status == "partial":
        if _SCORE_CLAIM_RE.search(str(raw)):
            return PUBLIC_ERROR_MESSAGES["PARTIAL_SIGNALS"]
        safe = sanitize_public_text(raw, fallback=PUBLIC_ERROR_MESSAGES["PARTIAL_SIGNALS"])
        return safe or PUBLIC_ERROR_MESSAGES["PARTIAL_SIGNALS"]
    fallback = "응답을 생성할 수 없습니다."
    return sanitize_public_text(raw, fallback=fallback) or fallback


def _null_confirmed_scores(value: Any, status: AnalysisStatus, *, depth: int = 0) -> Any:
    """Clear confirmed compliance scores from public payloads when work is incomplete."""
    if status == "complete" or depth > 12:
        return value
    if isinstance(value, Mapping):
        cleaned: dict[str, Any] = {}
        for raw_key, item in value.items():
            key = str(raw_key)
            if key == "compliance_score":
                cleaned[key] = None
            elif key == "anomaly_score" and status in {"unavailable", "pending"}:
                cleaned[key] = None
            else:
                cleaned[key] = _null_confirmed_scores(item, status, depth=depth + 1)
        return cleaned
    if isinstance(value, list):
        return [_null_confirmed_scores(item, status, depth=depth + 1) for item in value]
    return value


def _null_scores_in_structured(structured: Any, status: AnalysisStatus) -> Any:
    if status == "complete":
        return structured
    return _null_confirmed_scores(structured, status)


def build_query_compat_response(
    state: Mapping[str, Any] | None,
    *,
    execution_time: float,
    error_code: str | None = None,
    http_error: bool = False,
) -> tuple[dict[str, Any], int]:
    """Convert graph state into the additive /query contract."""
    state = dict(state or {})
    if error_code and not state.get("error_code"):
        state["error_code"] = error_code
    if http_error and not state.get("analysis_status"):
        state["analysis_status"] = "unavailable"

    classified = classify_graph_state(state)
    status: AnalysisStatus = classified["status"]
    stages: StageStateV2 = classified["stages"]

    evidence_payloads = state.get("public_evidence") or []
    evidence: list[dict[str, Any]] = []
    if isinstance(evidence_payloads, list):
        for item in evidence_payloads:
            if isinstance(item, Mapping):
                evidence.append(
                    consume_public_evidence(item).model_dump(mode="json")
                )

    body = QueryCompatResponse(
        success=classified["success"] and not http_error,
        intent=str(state.get("intent") or "unknown"),
        response=_public_response_text(state, classified),
        execution_time=execution_time,
        tool_results=_null_confirmed_scores(
            sanitize_public_payload(state.get("tool_results")),
            status,
        ),
        structured_response=sanitize_public_payload(
            _null_scores_in_structured(state.get("structured_response"), status)
        ),
        error=(
            public_error_message(classified.get("error_code") or error_code)
            if (not classified["success"] or http_error)
            and status != "clarification_needed"
            else None
        ),
        status=status,
        error_code=classified.get("error_code") or error_code,
        ingest_status=stages.ingest_status,
        detection_status=stages.detection_status,
        explanation_status=stages.explanation_status,
        decision=stages.decision,
        hybrid_score=stages.hybrid_score,
        compliance_score=classified.get("compliance_score"),
        result_count=classified.get("result_count"),
        warnings=classified.get("warnings") or [],
        evidence=evidence,
        stages=stages,
    )
    payload = body.model_dump(mode="json")
    http_status = 503 if http_error else classified["http_status"]
    if http_error:
        payload["success"] = False
        payload["status"] = "unavailable"
        payload["compliance_score"] = None
        payload["error"] = public_error_message(error_code or classified.get("error_code"))
        payload["error_code"] = error_code or classified.get("error_code") or "INTERNAL_ERROR"
        payload["response"] = payload["error"]
    return payload, http_status


def build_public_error_response(
    *,
    error_code: str,
    execution_time: float,
    http_status: int,
    intent: str = "unknown",
) -> tuple[dict[str, Any], int]:
    message = public_error_message(error_code)
    analysis_status: AnalysisStatus = "pending" if error_code == "DETECTION_PENDING" else "unavailable"
    if http_status in {400, 422}:
        analysis_status = "unavailable"
    body = QueryCompatResponse(
        success=False,
        intent=intent,
        response=message,
        execution_time=execution_time,
        tool_results=None,
        structured_response=None,
        error=message,
        status=analysis_status,
        error_code=error_code,
        ingest_status="pending",
        detection_status="unavailable" if analysis_status == "unavailable" else "pending",
        explanation_status="not_requested",
        compliance_score=None,
        result_count=None,
        warnings=[error_code],
        stages=StageStateV2(
            ingest_status="pending",
            detection_status="unavailable" if analysis_status == "unavailable" else "pending",
            explanation_status="not_requested",
            error_code=error_code,
        ),
    )
    return body.model_dump(mode="json"), http_status
