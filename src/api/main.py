"""D01–D03 scoped API."""
from __future__ import annotations

from collections.abc import Mapping
from contextlib import asynccontextmanager
from pathlib import Path
from threading import Lock
from typing import Any, Protocol
import time
from uuid import uuid4

from fastapi import FastAPI, HTTPException, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import HTMLResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, ConfigDict, Field

from src.api.access import AccessFailure, AccessStore
from src.api.access_router import LoginLimiter, create_access_router, repository_for
from src.api.contracts import build_public_error_response, build_query_compat_response
from src.api.investigation_router import create_investigation_router
from src.access.repository import ScopedRepository
from src.agents.query_agent import ScopedAnalysisExecutor as D03Executor, clarification

TEMPLATES = Path(__file__).resolve().parents[2] / "templates"
STATIC = Path(__file__).resolve().parent / "static"


class ScopedAnalysisExecutor(Protocol):
    def __call__(self, user_query: str, repository: ScopedRepository) -> Mapping[str, Any]:
        """D03 must use only scoped operations, not legacy unrestricted DB tools."""


class QueryRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    query: str=Field(max_length=8192)
    # Accepted for display-client compatibility but not used as a checkpoint ID.
    thread_id: str|None=Field(default=None,max_length=128)


ERRORS={
    "AUTH_REQUIRED":"Authentication required.",
    "ACCESS_DENIED":"Access denied.",
    "OBJECT_NOT_FOUND":"Object not found.",
    "INVALID_REQUEST":"Invalid request.",
    "REQUEST_TOO_LARGE":"Request too large.",
    "RATE_LIMITED":"Too many requests. Try again later.",
    "ACCESS_STORE_UNAVAILABLE":"Access service unavailable.",
    "WORKFLOW_UNAVAILABLE":"Scoped analysis unavailable.",
    "PRECONDITION_FAILED":"The resource version is stale.",
}


def create_app(access_store: AccessStore|None=None, scoped_executor: ScopedAnalysisExecutor|None=None, *, investigation_index=None,
               inference_client=None):
    @asynccontextmanager
    async def lifespan(app):
        # F01: DB -> vector -> detection -> API -> optional, at real startup.
        from src.ops.observability import run_startup_sequence
        await run_startup_sequence(app)
        yield
    app=FastAPI(title="Command Watcher AI", docs_url=None, redoc_url=None, openapi_url=None,
                lifespan=lifespan)
    app.state.access_store=access_store
    app.state.access_lock=Lock()
    app.state.login_limiter=LoginLimiter()
    app.state.d03=D03Executor()
    app.state.scoped_executor=scoped_executor if scoped_executor is not None else app.state.d03

    @app.middleware("http")
    async def request_context(request: Request,call_next):
        request.state.request_id=str(uuid4())
        response=await call_next(request)
        response.headers["Cache-Control"]="no-store"
        response.headers["X-Content-Type-Options"]="nosniff"
        response.headers["X-Request-ID"]=request.state.request_id
        response.headers["Content-Security-Policy"]=(
            "default-src 'self'; script-src 'self'; style-src 'self'; "
            "img-src 'self'; connect-src 'self'; font-src 'self'; "
            "object-src 'none'; base-uri 'none'; form-action 'self'"
        )
        response.headers["Referrer-Policy"]="no-referrer"
        return response

    def error_response(request,code,status,execution_time=0.0):
        headers={"Cache-Control":"no-store","X-Request-ID":request.state.request_id,
                 "X-Content-Type-Options":"nosniff",
                 "Content-Security-Policy":(
                     "default-src 'self'; script-src 'self'; style-src 'self'; "
                     "img-src 'self'; connect-src 'self'; font-src 'self'; "
                     "object-src 'none'; base-uri 'none'; form-action 'self'"),
                 "Referrer-Policy":"no-referrer"}
        if status==401: headers["WWW-Authenticate"]="Bearer"
        if status==429: headers["Retry-After"]="60"
        if request.url.path=="/query":
            body,_=build_public_error_response(error_code=code,execution_time=execution_time,http_status=status)
            body["request_id"]=request.state.request_id
            return JSONResponse(status_code=status,content=body,headers=headers)
        return JSONResponse(status_code=status,headers=headers,content={
            **({"status": "unavailable", "score": None} if status == 503 else {}),
            "request_id":request.state.request_id,"code":code,
            "retryable":status in (429,503),"message":ERRORS.get(code,"Request failed.")
        })

    @app.exception_handler(AccessFailure)
    async def access_exception_handler(request: Request,exc: AccessFailure):
        return error_response(request,exc.code,exc.status)

    @app.exception_handler(RequestValidationError)
    async def validation_exception_handler(request: Request,exc: RequestValidationError):
        return error_response(request,"INVALID_REQUEST",422)

    @app.exception_handler(HTTPException)
    async def http_exception_handler(request: Request,exc: HTTPException):
        code={401:"AUTH_REQUIRED",403:"ACCESS_DENIED",404:"OBJECT_NOT_FOUND",412:"PRECONDITION_FAILED",
              422:"INVALID_REQUEST",503:"WORKFLOW_UNAVAILABLE"}.get(
                  exc.status_code,"INVALID_QUERY" if exc.status_code==400 else "INTERNAL_ERROR")
        return error_response(request,code,exc.status_code)

    @app.exception_handler(Exception)
    async def internal_error_handler(request: Request,exc: Exception):
        # Never return raw SQL, credentials, query text or traceback.
        return error_response(request,"ACCESS_STORE_UNAVAILABLE" if request.url.path.startswith("/api/v2/") else
                              "INTERNAL_ERROR",503)

    @app.get("/",response_class=HTMLResponse)
    def home():
        # D02 authenticated UI. The legacy localStorage/CDN page is not served.
        return HTMLResponse((TEMPLATES / "index.html").read_text(encoding="utf-8"))

    @app.post("/api/v2/analyses")
    @app.post("/query")
    def query(body: QueryRequest, request: Request):
        start = time.monotonic()
        compat = request.url.path == "/query"
        executor = app.state.scoped_executor if compat else app.state.d03
        try:
            if not body.query.strip():
                return error_response(request, "INVALID_QUERY", 400)
            repo = repository_for(request)
            if isinstance(executor, D03Executor):
                repo.context()  # Require a live session and read grant even for clarification.
                plan = executor.prepare(body.query.strip())
                if plan is None:
                    if compat and body.query.isascii():
                        return error_response(request, "WORKFLOW_UNAVAILABLE", 503)
                    result = clarification()
                    if not compat:
                        return result["structured_response"]
                else:
                    result = executor.execute(plan, repo)
            else:
                before = repo.context()
                result = executor(body.query.strip(), repo)
                after = repo.context()
                if before.access_version != after.access_version or before.digest != after.digest:
                    raise AccessFailure("ACCESS_DENIED", 403)
            if not compat:
                if result.get("analysis_status") == "unavailable":
                    return JSONResponse(status_code=503, content=result["structured_response"])
                return result["structured_response"]
            payload, status = build_query_compat_response(
                result, execution_time=round(time.monotonic() - start, 2))
            return JSONResponse(status_code=status, content=payload)
        except AccessFailure as exc:
            return error_response(request, exc.code, exc.status)
        except Exception:
            return error_response(request, "WORKFLOW_UNAVAILABLE", 503)

    from src.api.inference import install_inference
    install_inference(app, inference_client)
    from src.api.index_search import install_search
    install_search(app, investigation_index)
    app.include_router(create_access_router())
    app.include_router(create_investigation_router())
    from src.api.ops_router import create_ops_router
    app.include_router(create_ops_router())
    app.mount("/static", StaticFiles(directory=str(STATIC)), name="static")
    return app


app=create_app()


if __name__=="__main__":
    import uvicorn
    uvicorn.run("src.api.main:app",host="127.0.0.1",port=8000)
