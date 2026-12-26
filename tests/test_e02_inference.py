"""Offline E02 tests. No inference binaries, weights or public network."""
import asyncio
import json
import socket
from threading import Event
from unittest import IsolatedAsyncioTestCase, TestCase
from unittest.mock import Mock, patch

import httpx

from src import llm
from src.access.index_worker import run
from src.access.schema import index_metadata
from src.llm import InferenceConfig, InternalLlamaClient, Priority
from src.tools.chroma_retriever import InvestigationIndex, LocalEmbedder
from tests import test_d05_reports as reports
from tests import test_e01_index as search


def answer(model="approved"):
    return httpx.Response(200, json={"model": model, "choices": [
        {"message": {"content": "조회 결과는 네 건입니다."}}]})


def stub(handler):
    return InternalLlamaClient(InferenceConfig("approved"), transport=httpx.MockTransport(handler))


class InferenceTests(IsolatedAsyncioTestCase):
    async def test_korean_and_health(self):
        paths = []

        async def handler(request):
            paths.append(request.url.path)
            if request.method == "GET":
                return httpx.Response(200, json={"status": "ok"})
            data = json.loads(request.content)
            self.assertEqual(data["model"], "approved")
            self.assertIn("한국어", data["messages"][0]["content"])
            return answer()

        client = stub(handler)
        self.assertTrue(await client.health())
        self.assertEqual((await client.generate("설명"))["text"], "조회 결과는 네 건입니다.")
        with self.assertRaises(ValueError):
            await client.generate("설명", model_id="other")
        self.assertEqual(paths, ["/health", "/v1/chat/completions"])
        self.assertFalse(hasattr(llm, "create_chat_ollama"))
        self.assertEqual((await stub(lambda _: answer("other")).generate("설명"))["status"],
                         "unavailable")

    async def test_no_external_connection(self):
        with patch("socket.getaddrinfo") as dns, patch("socket.socket.connect") as connect:
            for url in ("https://api.openai.com", "http://api.openai.com", "http://8.8.8.8",
                        "http://127.0.0.1@evil.com", "http://10.1.1.1", "file:///tmp/model",
                        "http://[::ffff:8.8.8.8]", "http://localhost:8080/v1"):
                with self.subTest(url=url), self.assertRaises(ValueError):
                    InferenceConfig("approved", url)
            with self.assertRaises(ValueError):
                InferenceConfig("approved", "http://8.8.8.8", ("8.8.8.8",))
            for host in ("localhost", "[::1]", "127.0.0.1", "10.1.2.3", "cpu.internal"):
                InferenceConfig("approved", f"http://{host}:8080", ("10.1.0.0/16", "cpu.internal=10.2.0.1"))
            dns.assert_not_called()
            connect.assert_not_called()
        calls = []

        async def redirect(request):
            calls.append(request.url.host)
            return httpx.Response(302, headers={"Location": "http://8.8.8.8/"})

        self.assertEqual((await stub(redirect).generate("test"))["status"], "unavailable")
        self.assertEqual(calls, ["127.0.0.1"])

    async def test_priority_one_slot_and_queue_budget(self):
        entered, release = asyncio.Event(), asyncio.Event()
        order = []
        active = peak = 0

        async def handler(request):
            nonlocal active, peak
            order.append(json.loads(request.content)["messages"][-1]["content"])
            active += 1
            peak = max(active, peak)
            entered.set()
            await release.wait()
            await asyncio.sleep(0.01)
            active -= 1
            return answer()

        client = stub(handler)
        first = asyncio.create_task(client.generate("first"))
        await asyncio.wait_for(entered.wait(), 1)
        low = [asyncio.create_task(client.generate(str(i), priority=Priority.BACKGROUND))
               for i in range(4)]
        token = Event()
        waiting = asyncio.create_task(client.generate("cancel", cancel=token))
        self.assertEqual((await client.generate("expired", timeout=0.04))["status"], "unavailable")
        token.set()
        self.assertEqual((await waiting)["status"], "cancelled")
        high = asyncio.create_task(client.generate("alarm", priority=Priority.ALERT))
        await asyncio.sleep(0.02)
        release.set()
        await asyncio.gather(first, high, *low)
        self.assertEqual(peak, 1)
        self.assertEqual(order, ["first", "alarm", "0", "1", "2", "3"])

    async def test_transport_failure_and_limits(self):
        observed = []

        async def fail(request):
            observed.append(request.extensions["timeout"])
            raise httpx.ReadTimeout("private http://internal/secret")

        client = stub(fail)
        self.assertEqual(await client.generate("test"), {"status": "unavailable"})
        self.assertEqual(observed[0]["connect"], 1.0)
        self.assertEqual(observed[0]["read"], 20.0)
        with self.assertRaises(ValueError):
            InferenceConfig("approved", max_concurrency=2)

    async def test_active_cancellation_timeout_and_recovery(self):
        started = asyncio.Event()
        stopped = []

        async def handler(request):
            if len(stopped) == 2:
                return answer()
            started.set()
            try:
                await asyncio.sleep(10)
            finally:
                stopped.append(True)

        client = stub(handler)
        cancel = Event()
        task = asyncio.create_task(client.generate("first", cancel=cancel))
        await asyncio.wait_for(started.wait(), 1)
        cancel.set()
        self.assertEqual(await asyncio.wait_for(task, 1), {"status": "cancelled"})
        self.assertEqual(await client.generate("next", timeout=0.05), {"status": "unavailable"})
        self.assertEqual(len(stopped), 2)
        self.assertEqual((await client.generate("last"))["status"], "complete")


class IsolationTests(TestCase):
    def setUp(self):
        reports.Reports.setUp(self)
        index_metadata.create_all(self.engine)
        vectors = Mock()
        vectors.get_or_create_collection.return_value = search.MemoryCollection()
        index = InvestigationIndex(vectors, LocalEmbedder(), create=True)
        run(self.engine, index)
        self.app.state.investigation_index = index

    def test_refused_connection_does_not_block_core(self):
        with socket.socket() as bound:
            bound.bind(("127.0.0.1", 0))  # reserved, deliberately not listening
            port = bound.getsockname()[1]
            self.app.state.inference = InternalLlamaClient(
                InferenceConfig("approved", f"http://127.0.0.1:{port}", total_timeout=1))
            self.assertEqual(self.client.get("/health/live").status_code, 200)
            health = self.client.get("/health/llm")
            self.assertEqual(health.status_code, 503)
            self.assertEqual(health.json(), {"status": "unavailable"})
            for query in ("로그", "감사", "추천"):
                result = self.client.post(reports.API, json={"query": reports.PERIOD + query})
                self.assertEqual(result.status_code, 200, result.text)
                self.assertEqual(result.json()["status"], "complete")
            for path in ("/api/v2/alerts", "/api/v2/cases"):
                self.assertEqual(self.client.get(path).status_code, 200)
            response = self.client.post(search.URL, json={"query": "파일"})
            self.assertEqual(response.status_code, 200)
            self.assertGreater(response.json()["result_count"], 0)
            url = reports.API + "/" + result.json()["analysis_id"] + "/explanation"
            failure = self.client.post(url)
            self.assertEqual(failure.status_code, 503)
            self.assertEqual(failure.json(), {"status": "unavailable"})
            self.app.state.inference = stub(lambda _: answer())
            self.assertEqual(self.client.post(url).json()["status"], "complete")
            self.store.revoke_grant(self.grant)
            self.assertEqual(self.client.post(url).status_code, 404)
