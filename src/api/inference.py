"""Optional generation over scoped, numeric facts. Never probe on the core path."""
import asyncio

from fastapi import Request
from fastapi.responses import JSONResponse

from src.access.explain_worker import ExplainWorker, enqueue, read
from src.api.access_router import repository_for
from src.api.access import AccessFailure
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
    def explanation(analysis_id: str, request: Request, defer: bool = False):
        repo = repository_for(request)
        key = enqueue(repo, analysis_id)
        headers = {"Location": f"/api/v2/explanations/{key}"}
        if defer:
            return JSONResponse({"status": "queued", "explanation_id": key}, 202, headers)
        try:
            asyncio.run(ExplainWorker(repo._store, app.state.inference).run_once(key))
            item = read(repo, key)
            if item["status"] in ("verified", "fallback"):
                return JSONResponse(item, headers=headers)
            if item["status"] in ("running", "queued"):
                return JSONResponse(item, 202, headers)
        except AccessFailure:
            raise
        except Exception:
            pass
        return JSONResponse({"status": "unavailable"}, 503, headers)

    @app.get("/api/v2/explanations/retries")
    def retries(request: Request):
        return read(repository_for(request))

    @app.get("/api/v2/explanations/{explanation_id}")
    def detail(explanation_id: str, request: Request):
        return read(repository_for(request), explanation_id)
