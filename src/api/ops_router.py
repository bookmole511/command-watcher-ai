"""F01 admin-only observability endpoints.

Existing self-authentication only: unauthenticated is 401, an authenticated
non-admin is 403. Output is aggregate-only; no other team's data, command
text, user information, credentials, DB details, or internal paths appear.
The dashboard uses no external assets and inherits the app CSP middleware.
"""
from __future__ import annotations

import html

from fastapi import APIRouter, Request
from fastapi.responses import HTMLResponse, PlainTextResponse

from src.api.access import AccessFailure
from src.api.access_router import principal_for
from src.ops.observability import (STARTUP_ORDER, collect_metrics,
                                   refresh_components, render_prometheus)


def _require_admin(request: Request):
    store, identity = principal_for(request)
    # admin is not a read role; check the role without requiring read scope.
    if "admin" not in store.current(identity, request.state.request_id).roles:
        raise AccessFailure("ACCESS_DENIED", 403)
    return store


def _snapshot(request: Request):
    store = _require_admin(request)
    engine = getattr(store, "engine", None)
    # W22: dashboard/metrics recompute component status per request
    # instead of serving the startup snapshot forever.
    statuses = refresh_components(request.app, engine)
    return collect_metrics(engine), statuses


def create_ops_router() -> APIRouter:
    router = APIRouter(tags=["ops"])

    @router.get("/api/v2/ops/metrics")
    def metrics(request: Request):
        snap, statuses = _snapshot(request)
        return {
            "components": [statuses[name].as_dict() for name in STARTUP_ORDER
                           if statuses and name in statuses],
            "metrics": snap.as_dict(),
        }

    @router.get("/api/v2/ops/metrics/prometheus")
    def metrics_prometheus(request: Request):
        snap, statuses = _snapshot(request)
        return PlainTextResponse(render_prometheus(snap, statuses),
                                 media_type="text/plain; version=0.0.4")

    @router.get("/ops/dashboard", response_class=HTMLResponse)
    def dashboard(request: Request):
        snap, statuses = _snapshot(request)
        rows = []
        for name in STARTUP_ORDER:
            status = statuses.get(name) if statuses else None
            label = status.status if status else "unavailable"
            reason = status.reason if status else ""
            rows.append(f"<tr><td>{html.escape(name)}</td>"
                        f"<td>{html.escape(label)}</td>"
                        f"<td>{html.escape(reason)}</td></tr>")
        metric_rows = "".join(
            f"<tr><td>{html.escape(key)}</td><td>{html.escape(str(value))}</td></tr>"
            for key, value in snap.as_dict().items())
        return HTMLResponse(
            "<!doctype html><html lang=\"ko\"><head><meta charset=\"utf-8\">"
            "<title>Watcher 상태</title>"
            "<link rel=\"stylesheet\" href=\"/static/app.css\"></head><body>"
            "<h1>Watcher 상태</h1>"
            "<h2>구성 요소</h2><table><tr><th>이름</th><th>상태</th><th>사유</th></tr>"
            + "".join(rows) +
            "</table><h2>지표</h2><table><tr><th>지표</th><th>값</th></tr>"
            + metric_rows +
            "</table></body></html>")

    return router
