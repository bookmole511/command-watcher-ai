"""Optional generation over scoped, numeric facts. Never probe on the core path."""
import re

from fastapi import Request
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import JSONResponse

from src.api.access_router import repository_for
from src.api.contracts import looks_like_internal_leak
from src.llm import InferenceConfig, InternalLlamaClient


def install_inference(app, inference_client):
    if inference_client is None:
        try:
            inference_client = InternalLlamaClient(InferenceConfig.from_env())
        except (ValueError, OSError):
            # Missing or invalid configuration disables only generation.
            inference_client = None
    app.state.inference = inference_client

    @app.get("/health/live")
    async def live():
        return {"status": "ok"}

    @app.get("/health/llm")
    async def health():
        client = app.state.inference
        if client is not None and await client.health():
            return {"status": "available"}
        return JSONResponse({"status": "unavailable"}, status_code=503)

    @app.post("/api/v2/analyses/{analysis_id}/explanation")
    async def explanation(analysis_id: str, request: Request):
        repo = await run_in_threadpool(repository_for, request)
        record = await run_in_threadpool(repo.get_analysis, analysis_id)
        client = app.state.inference
        count = record.get("result_count")
        if client and record.get("status") == "complete" and type(count) is int:
            # Do not forward the caller's query, command strings, identities or scope IDs.
            result = await client.generate(f"조회 결과가 {count}건입니다. 의미를 한 문장으로 설명하세요.")
            text = result.get("text", "")
            if (result["status"] == "complete" and not looks_like_internal_leak(text)
                    and re.fullmatch(r"[가-힣0-9 .,!?%()\n]+", text) and re.search("[가-힣]", text)):
                await run_in_threadpool(repo.get_analysis, analysis_id)
                return result
        return JSONResponse({"status": "unavailable"}, status_code=503)
