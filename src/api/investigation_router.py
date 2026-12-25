"""D02 scoped alert list/detail/triage and case registration."""
from __future__ import annotations

from fastapi import APIRouter, Query, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field, ValidationError
from starlette.requests import ClientDisconnect

from src.api.access import AccessFailure
from src.api.access_router import principal_for
from src.access.investigation import InvestigationRepository

MAX_BODY_BYTES = 8192


class AlertPatchRequest(BaseModel):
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


def investigation_for(request: Request) -> InvestigationRepository:
    store, identity = principal_for(request)
    return InvestigationRepository(store, identity, request.state.request_id)


def _parse_if_match(value: str | None) -> int | None:
    if value is None or value == "":
        return None
    text = value.strip()
    if text.startswith("W/"):
        text = text[2:].strip()
    if len(text) >= 2 and text[0] == '"' and text[-1] == '"':
        text = text[1:-1]
    if not text.isdigit():
        raise AccessFailure("INVALID_REQUEST", 422)
    version = int(text)
    if version < 1:
        raise AccessFailure("INVALID_REQUEST", 422)
    return version


async def _json_body(request: Request, model):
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
            if len(data) + len(chunk) > MAX_BODY_BYTES:
                raise AccessFailure("REQUEST_TOO_LARGE", 413)
            data.extend(chunk)
        return model.model_validate_json(bytes(data) or b"{}")
    except (ValidationError, UnicodeError, ClientDisconnect, ValueError):
        raise AccessFailure("INVALID_REQUEST", 422) from None


def create_investigation_router():
    router = APIRouter(prefix="/api/v2", tags=["investigation"])

    @router.get("/alerts")
    def alert_list(request: Request,
                   status: str | None = Query(default=None, max_length=16),
                   severity: str | None = Query(default=None, max_length=16),
                   scope_id: str | None = Query(default=None, max_length=128),
                   host_id: str | None = Query(default=None, max_length=128),
                   actor_id: str | None = Query(default=None, max_length=128),
                   limit: int = Query(default=50, ge=1, le=200),
                   offset: int = Query(default=0, ge=0, le=10000)):
        try:
            return investigation_for(request).list_alerts(
                status=status, severity=severity, scope_id=scope_id,
                host_id=host_id, actor_id=actor_id, limit=limit, offset=offset)
        except ValueError:
            raise AccessFailure("INVALID_REQUEST", 422) from None

    @router.get("/alerts/{alert_id}")
    def alert_detail(request: Request, alert_id: str,
                     scope_id: str | None = Query(default=None, max_length=128)):
        payload = investigation_for(request).get_alert(alert_id, scope_id=scope_id)
        return JSONResponse(content=payload, headers={"ETag": f'"{payload["version"]}"'})

    @router.patch("/alerts/{alert_id}")
    async def alert_patch(request: Request, alert_id: str,
                          scope_id: str | None = Query(default=None, max_length=128)):
        body = await _json_body(request, AlertPatchRequest)
        header_version = _parse_if_match(request.headers.get("if-match"))
        body_version = body.expected_version if body.expected_version is not None else body.version
        if header_version is None and body_version is None:
            raise AccessFailure("INVALID_REQUEST", 422)
        if header_version is not None and body_version is not None and header_version != body_version:
            raise AccessFailure("INVALID_REQUEST", 422)
        expected = header_version if header_version is not None else body_version
        state = body.state if body.state is not None else body.status
        payload = investigation_for(request).patch_alert(
            alert_id, expected_version=expected, state=state, notes=body.notes,
            assignee=body.assignee, scope_id=scope_id)
        return JSONResponse(content=payload, headers={"ETag": f'"{payload["version"]}"'})

    @router.post("/cases")
    async def case_create(request: Request):
        body = await _json_body(request, CaseCreateRequest)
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

    return router
