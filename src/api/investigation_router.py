"""D02/D04 scoped alert list/detail/triage and case registration."""
from __future__ import annotations

from datetime import datetime, timezone

from fastapi import APIRouter, Depends, Query, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field, ValidationError
from starlette.requests import ClientDisconnect

from src.access.session_summary import SessionRepository
from src.api.access import AccessFailure
from src.api.access_router import principal_for
from src.access.investigation import InvestigationRepository

MAX_BODY_BYTES = 8192


class ReviewRequest(BaseModel):
    scope_id: str = Field(min_length=1, max_length=128)
    alert_id: str = Field(min_length=1, max_length=128)
    version: int = Field(ge=1, strict=True)
    evidence_key: str = Field(pattern="^[0-9a-f]{64}$")
    decision: str = Field(pattern="^(approved|rejected)$")


def feedback_for(request):
    from src.access.feedback import FeedbackRepository
    return FeedbackRepository(*principal_for(request), request.state.request_id)


class AlertPatchRequest(BaseModel):
    workflow: bool = False
    conclusion: str | None = Field(default=None, max_length=4096)
    feedback: str | None = Field(default=None, pattern="^(normal|abnormal|unknown)$")
    case_versions: dict[str, int] | None = None
    expected_version: int | None = Field(default=None, ge=1)
    version: int | None = Field(default=None, ge=1)
    state: str | None = Field(default=None, max_length=16)
    status: str | None = Field(default=None, max_length=16)
    notes: str | None = Field(default=None, max_length=4096)
    assignee: str | None = Field(default=None, max_length=128)


class CaseCreateRequest(BaseModel):
    alert_id: str = Field(min_length=1, max_length=128)
    title: str = Field(min_length=1, max_length=256)
    summary: str = Field(default="", max_length=4096)
    scope_id: str | None = Field(default=None, max_length=128)
    severity: str | None = Field(default=None, max_length=16)
    assignee: str | None = Field(default=None, max_length=128)


class CasePatchRequest(BaseModel):
    status: str | None = Field(default=None, max_length=16)
    summary: str | None = Field(default=None, max_length=4096)
    expected_version: int | None = Field(default=None, ge=1)
    scope_id: str | None = Field(default=None, max_length=128)


def investigation_for(request: Request) -> InvestigationRepository:
    store, identity = principal_for(request)
    return InvestigationRepository(store, identity, request.state.request_id)


def _parse_if_match(value: str | None) -> int | None:
    if value is None or value == "":
        return None
    text = value.strip()
    if text.startswith("W/"):
        raise AccessFailure("INVALID_REQUEST", 422)
    if len(text) < 2 or text[0] != '"' or text[-1] != '"':
        raise AccessFailure("INVALID_REQUEST", 422)
    inner = text[1:-1]
    if not inner.isdigit():
        raise AccessFailure("INVALID_REQUEST", 422)
    version = int(inner)
    if version < 1:
        raise AccessFailure("INVALID_REQUEST", 422)
    return version


async def stream_limited_body(request: Request) -> bytes:
    """Read the request body off the wire with an 8KB cap before any SQL runs."""
    data = bytearray()
    declared = request.headers.get("content-length")
    if declared is not None:
        try:
            n = int(declared)
            if n < 0:
                raise ValueError
        except ValueError:
            raise AccessFailure("INVALID_REQUEST", 422) from None
        if n > MAX_BODY_BYTES:
            raise AccessFailure("REQUEST_TOO_LARGE", 413)
    try:
        async for chunk in request.stream():
            if not chunk:
                continue
            if len(data) + len(chunk) > MAX_BODY_BYTES:
                raise AccessFailure("REQUEST_TOO_LARGE", 413)
            data.extend(chunk)
    except AccessFailure:
        raise
    except (ClientDisconnect, Exception):
        raise AccessFailure("INVALID_REQUEST", 422) from None
    raw = bytes(data)
    request._body = raw
    return raw


def _json_model(raw: bytes, model):
    if len(raw) > MAX_BODY_BYTES:
        raise AccessFailure("REQUEST_TOO_LARGE", 413)
    try:
        return model.model_validate_json(raw or b"{}")
    except (ValidationError, UnicodeError, ValueError):
        raise AccessFailure("INVALID_REQUEST", 422) from None


def _expected_version(header_version, body: AlertPatchRequest) -> int:
    if body.expected_version is not None and body.version is not None:
        if body.expected_version != body.version:
            raise AccessFailure("INVALID_REQUEST", 422)
    body_version = body.expected_version if body.expected_version is not None else body.version
    if header_version is None and body_version is None:
        raise AccessFailure("INVALID_REQUEST", 422)
    if header_version is not None and body_version is not None and header_version != body_version:
        raise AccessFailure("INVALID_REQUEST", 422)
    return header_version if header_version is not None else body_version


def _triage_state(body: AlertPatchRequest) -> str | None:
    if body.state is not None and body.status is not None and body.state != body.status:
        raise AccessFailure("INVALID_REQUEST", 422)
    return body.state if body.state is not None else body.status


def _session_reader(request: Request):
    store, identity = principal_for(request)
    repo = SessionRepository(store, identity, request.state.request_id)
    repo.context()
    return repo


def _utc(stamp):
    if stamp.utcoffset() is None:
        raise AccessFailure("INVALID_REQUEST", 422)
    try:
        value = stamp.astimezone(timezone.utc).replace(tzinfo=None)
    except (OverflowError, ValueError):
        raise AccessFailure("INVALID_REQUEST", 422) from None
    if value.year < 1000:
        raise AccessFailure("INVALID_REQUEST", 422)
    return value


def _range(start, end):
    start, end = _utc(start), _utc(end)
    if start >= end:
        raise AccessFailure("INVALID_REQUEST", 422)
    return start, end


def create_investigation_router():
    router = APIRouter(prefix="/api/v2", tags=["investigation"])

    @router.get("/feedback")
    def feedback_report(request: Request):
        return feedback_for(request).report()

    @router.post("/feedback")
    def review(request: Request, raw: bytes = Depends(stream_limited_body)):
        repo = feedback_for(request)
        return repo.decide(**_json_model(raw, ReviewRequest).model_dump())

    @router.get("/sessions/timeline")
    def session_timeline(start: datetime, end: datetime,
                         scope_id: str | None = Query(None, min_length=1, max_length=128),
                         host_id: str | None = Query(None, min_length=1, max_length=128),
                         actor_id: str | None = Query(None, min_length=1, max_length=64),
                         cursor: str | None = Query(None, max_length=2048),
                         repo: SessionRepository = Depends(_session_reader)):
        return repo.report((scope_id, host_id, actor_id),
                           evaluation=_range(start, end), cursor=cursor)

    @router.get("/users/changes")
    def user_changes(baseline_start: datetime, baseline_end: datetime,
                     evaluation_start: datetime, evaluation_end: datetime,
                     scope_id: str | None = Query(None, min_length=1, max_length=128),
                     host_id: str | None = Query(None, min_length=1, max_length=128),
                     actor_id: str | None = Query(None, min_length=1, max_length=64),
                     cursor: str | None = Query(None, max_length=2048),
                     repo: SessionRepository = Depends(_session_reader)):
        baseline = _range(baseline_start, baseline_end)
        evaluation = _range(evaluation_start, evaluation_end)
        if baseline[1] > evaluation[0]:
            raise AccessFailure("INVALID_REQUEST", 422)
        return repo.report((scope_id, host_id, actor_id), baseline=baseline,
                           evaluation=evaluation, cursor=cursor)

    @router.get("/alerts")
    def alert_list(request: Request,
                   status: str | None = Query(default=None, max_length=16),
                   severity: str | None = Query(default=None, max_length=16),
                   scope_id: str | None = Query(default=None, max_length=128),
                   host_id: str | None = Query(default=None, max_length=128),
                   actor_id: str | None = Query(default=None, max_length=128),
                   limit: int = Query(default=50, ge=1, le=200),
                   offset: int = Query(default=0, ge=0, le=10000),
                   score_min: float | None = Query(default=None, ge=0, le=1),
                   score_max: float | None = Query(default=None, ge=0, le=1),
                   assignment: str | None = Query(None, pattern="^(mine|unassigned)$"),
                   sort: str = Query(default="recent", max_length=16)):
        try:
            return investigation_for(request).list_alerts(
                status=status, severity=severity, scope_id=scope_id,
                host_id=host_id, actor_id=actor_id, limit=limit, offset=offset,
                score_min=score_min, score_max=score_max, sort=sort, assignment=assignment)
        except ValueError:
            raise AccessFailure("INVALID_REQUEST", 422) from None

    @router.get("/alerts/{alert_id}")
    def alert_detail(request: Request, alert_id: str,
                     scope_id: str | None = Query(default=None, max_length=128)):
        payload = investigation_for(request).get_alert(alert_id, scope_id=scope_id)
        return JSONResponse(content=payload, headers={"ETag": f'"{payload["version"]}"'})

    @router.patch("/alerts/{alert_id}")
    def alert_patch(request: Request, alert_id: str,
                    raw: bytes = Depends(stream_limited_body),
                    scope_id: str | None = Query(default=None, max_length=128)):
        body = _json_model(raw, AlertPatchRequest)
        expected = _expected_version(_parse_if_match(request.headers.get("if-match")), body)
        payload = investigation_for(request).patch_alert(
            alert_id, expected_version=expected, state=_triage_state(body), notes=body.notes,
            assignee=body.assignee, scope_id=scope_id,
            workflow=body.workflow, conclusion=body.conclusion, feedback=body.feedback,
            case_versions=body.case_versions)
        return JSONResponse(content=payload, headers={"ETag": f'"{payload["version"]}"'})

    @router.post("/cases")
    def case_create(request: Request, raw: bytes = Depends(stream_limited_body)):
        body = _json_model(raw, CaseCreateRequest)
        payload = investigation_for(request).create_case(
            alert_id=body.alert_id, title=body.title, summary=body.summary,
            scope_id=body.scope_id, severity=body.severity, assignee=body.assignee)
        return JSONResponse(status_code=201, content=payload)

    @router.get("/cases")
    def case_list(request: Request,
                  scope_id: str | None = Query(default=None, max_length=128),
                  limit: int = Query(default=50, ge=1, le=200),
                  offset: int = Query(default=0, ge=0, le=10000)):
        try:
            return investigation_for(request).list_cases(
                scope_id=scope_id, limit=limit, offset=offset)
        except ValueError:
            raise AccessFailure("INVALID_REQUEST", 422) from None

    @router.get("/cases/{case_id}")
    def case_detail(request: Request, case_id: str,
                    scope_id: str | None = Query(default=None, max_length=128)):
        return investigation_for(request).get_case(case_id, scope_id=scope_id)

    @router.patch("/cases/{case_id}")
    def case_patch(request: Request, case_id: str,
                   raw: bytes = Depends(stream_limited_body)):
        body = _json_model(raw, CasePatchRequest)
        payload = investigation_for(request).patch_case(
            case_id, status=body.status, summary=body.summary,
            expected_version=body.expected_version, scope_id=body.scope_id)
        return JSONResponse(content=payload, headers={"ETag": f'"{payload["version"]}"'})

    @router.get("/console/index")
    def console_index(request: Request):
        from src.access.console import Console
        return Console(*principal_for(request), request.state.request_id).index_status()

    @router.get("/console/context")
    def context(request: Request, scope_id: str = Query(max_length=128),
                event_id: str = Query(max_length=128)):
        from src.access.console import Console
        return Console(*principal_for(request), request.state.request_id).context_for(
            scope_id, event_id)

    return router
