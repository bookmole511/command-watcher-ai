from fastapi import FastAPI, HTTPException, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import HTMLResponse, FileResponse, JSONResponse
from pydantic import BaseModel
from typing import Optional
import time
from pathlib import Path

from src.api.contracts import (
    build_public_error_response,
    build_query_compat_response,
)
from src.config import (
    LLM_MODEL,
    LLM_NUM_CTX,
    LLM_NUM_PREDICT,
    LLM_NUM_THREAD,
    LLM_TEMPERATURE,
)
from src.graph.workflow import CommandWatcherWorkflow
from src.llm import create_chat_ollama

app = FastAPI(title="Command Watcher AI")

# 전역 workflow
workflow = None

@app.on_event("startup")
async def startup_event():
    global workflow
    llm = create_chat_ollama(
        model=LLM_MODEL,
        temperature=LLM_TEMPERATURE,
        num_ctx=LLM_NUM_CTX,
        num_thread=LLM_NUM_THREAD,
        num_predict=LLM_NUM_PREDICT,
        base_url="http://127.0.0.1:11434"   # ← 여기 추가 (가장 중요!)
    )
    workflow = CommandWatcherWorkflow(llm)
    print(f"🚀 Command Watcher AI 서버 시작됨 (Model: {LLM_MODEL})")


class QueryRequest(BaseModel):
    query: str
    thread_id: Optional[str] = "default"


@app.exception_handler(RequestValidationError)
async def validation_exception_handler(request: Request, exc: RequestValidationError):
    payload, status_code = build_public_error_response(
        error_code="INVALID_REQUEST",
        execution_time=0.0,
        http_status=422,
    )
    return JSONResponse(status_code=status_code, content=payload)


@app.exception_handler(HTTPException)
async def http_exception_handler(request: Request, exc: HTTPException):
    code = "INVALID_QUERY" if exc.status_code == 400 else "INTERNAL_ERROR"
    if exc.status_code == 503:
        code = "WORKFLOW_UNAVAILABLE"
    payload, status_code = build_public_error_response(
        error_code=code,
        execution_time=0.0,
        http_status=exc.status_code,
    )
    return JSONResponse(status_code=status_code, content=payload)


@app.get("/", response_class=FileResponse)
async def home():
    """현대적인 Command Watcher AI UI"""
    template_path = Path(__file__).parent.parent.parent / "templates" / "index.html"
    if template_path.exists():
        return FileResponse(str(template_path), media_type="text/html")
    return HTMLResponse("<h1>UI 템플릿을 찾을 수 없습니다. templates/index.html 파일을 확인하세요.</h1>")


@app.post("/query")
async def query(request: QueryRequest):
    start_time = time.time()
    try:
        if not request.query or not request.query.strip():
            payload, status_code = build_public_error_response(
                error_code="INVALID_QUERY",
                execution_time=round(time.time() - start_time, 2),
                http_status=400,
            )
            return JSONResponse(status_code=status_code, content=payload)

        if workflow is None:
            payload, status_code = build_public_error_response(
                error_code="WORKFLOW_UNAVAILABLE",
                execution_time=round(time.time() - start_time, 2),
                http_status=503,
            )
            return JSONResponse(status_code=status_code, content=payload)
        
        result = workflow.invoke(
            user_query=request.query.strip(),
            thread_id=request.thread_id
        )

        payload, status_code = build_query_compat_response(
            result,
            execution_time=round(time.time() - start_time, 2),
        )
        return JSONResponse(status_code=status_code, content=payload)
    except HTTPException:
        raise
    except Exception:
        payload, status_code = build_public_error_response(
            error_code="INTERNAL_ERROR",
            execution_time=round(time.time() - start_time, 2),
            http_status=503,
        )
        return JSONResponse(status_code=status_code, content=payload)


if __name__ == "__main__":
    import uvicorn
    uvicorn.run("src.api.main:app", host="0.0.0.0", port=8000, reload=True)
