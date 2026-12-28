"""Deferred-cleanup regression tests W1-W26 (synthetic data only).

W4/W14/W17/W21 are deferred by design; W4 behaviour is pinned here and
the others are documented in docs/ and ops/llama-server/README.md.
"""
import asyncio
from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import tempfile
from types import SimpleNamespace
from unittest import IsolatedAsyncioTestCase, TestCase
import types
from unittest.mock import AsyncMock, Mock, patch

import httpx
from sqlalchemy import insert, select, update

from src.access import session_summary
from src.access.grounding import Facts
from src.access.schema import audit, collector_rows, events, explanations, index_deletions
from src.agents.query_planner import choose_query_plan
from src.llm import InferenceConfig, InternalLlamaClient, Priority, validate_generation_text
from src.ops.offline_bundle import BundleError, build_bundle, verify_bundle
from src.ops.observability import collect_metrics, probe_vector
from src.tools.chroma_retriever import (
    COLLECTION, InvestigationIndex, LocalEmbedder, configured_min_similarity,
    open_index)
from tests import test_d03_query_execution as d03
from tests import test_d04_session_summary as d04
from tests import test_d05_reports as d05
from tests import test_e01_index as e01
from tests import test_e03_explanations as e03
from tests import test_f01_offline_observability as f01

NOW = datetime(2026, 3, 2, 12, tzinfo=timezone.utc)


class PlannerAndCompatTests(TestCase):
    def setUp(self):
        d03.ExecutionTests.setUp(self)
        self.ask = types.MethodType(d03.ExecutionTests.ask, self)

    def test_w1_bare_yesterday_like_yesterday_logs(self):
        bare = choose_query_plan("어제", now=NOW)
        logs = choose_query_plan("어제 로그", now=NOW)
        self.assertEqual((bare.operation, bare.start, bare.end),
                         (logs.operation, logs.start, logs.end))

    def test_w3_w7_ascii_unsupported_is_clarification_not_503(self):
        for query in ("hello there", "어제 오늘 로그"):
            with self.subTest(query=query):
                response = self.client.post("/query", json={"query": query})
                self.assertEqual(response.status_code, 200, response.text)
                body = response.json()
                self.assertFalse(body["success"])
                self.assertEqual(body["status"], "clarification_needed")
                self.assertEqual(body["structured_response"]["status"],
                                 "clarification_needed")
                self.assertTrue(body["structured_response"]["needs_confirmation"])

    def test_w2_out_of_scope_actor_audited_response_unchanged(self):
        def denied_count():
            with self.engine.connect() as conn:
                return len([r for r in conn.scalars(select(audit.c.reason))
                            if r == "actor_out_of_scope"])

        before = denied_count()
        hidden = self.ask("host:h2 dev1 로그")  # dev1 exists, only on h1
        self.assertEqual(hidden["items"], [])
        self.assertEqual(denied_count(), before + 1)
        missing = self.ask("host:h2 user99 로그")  # does not exist anywhere
        self.assertEqual(missing["items"], [])
        self.assertEqual(missing["status"], hidden["status"])
        self.assertEqual(denied_count(), before + 1)

    def test_w4_actor_case_sensitive_by_design(self):
        self.assertEqual(self.ask("user:DEV1 로그")["items"], [])
        self.assertTrue(self.ask("user:dev1 로그")["items"])


class SessionPaginationTests(TestCase):
    def setUp(self):
        d04.SessionTests.setUp(self)
        self.get = types.MethodType(d04.SessionTests.get, self)

    def test_w5_timeline_cursor_pages_without_overlap(self):
        with patch.object(session_summary, "TIMELINE_LIMIT", 3):
            seen, cursor = [], None
            for _ in range(10):
                extra = {"cursor": cursor} if cursor else {}
                body = self.get(d04.TIME, **extra).json()
                seen.extend(e["event_id"] for g in body["timelines"]
                            for e in g["events"])
                cursor = body["next_cursor"]
                if not body["truncated"]:
                    break
            self.assertIsNone(cursor)
        self.assertEqual(len(seen), len(set(seen)))
        self.assertNotIn("foreign", seen)
        self.assertNotIn("hidden", seen)

    def test_w5_evidence_cursor_and_w6_host_grouping(self):
        with patch.object(session_summary, "EVIDENCE_LIMIT", 2):
            first = self.get(d04.CHANGE).json()
            self.assertIsNotNone(first["evidence_next_cursor"])
            second = self.get(
                d04.CHANGE, cursor=first["evidence_next_cursor"]).json()
            def evidence(body):
                return {e["event_id"] for u in body["users"]
                        for period in ("baseline", "evaluation")
                        for e in u[period]["evidence"]}
            self.assertFalse(evidence(first) & evidence(second))
            # Metrics stay full-window on every page.
            counts = lambda body: {u["actor_id"]: u["evaluation"]["commands"]
                                   for u in body["users"]}
            self.assertEqual(counts(first), counts(second))
        # W6 default: (scope, actor) grouping, no host_id reported.
        default = self.get(d04.CHANGE).json()["users"]
        self.assertTrue(all("host_id" not in u for u in default))
        # W6 host_id specified: only that host, reported per user.
        hosted = self.get(d04.CHANGE, host_id="other").json()["users"]
        self.assertTrue(hosted)
        self.assertTrue(all(u["host_id"] == "other" for u in hosted))
        self.assertEqual({u["actor_id"] for u in hosted}, {"x"})

    def test_w5_invalid_cursor_is_422(self):
        self.assertEqual(self.get(d04.TIME, cursor="not-a-cursor").status_code, 422)
        self.assertEqual(self.get(d04.CHANGE, cursor="not-a-cursor").status_code, 422)


class ReportGapTests(TestCase):
    def setUp(self):
        d05.Reports.setUp(self)
        self.report = types.MethodType(d05.Reports.report, self)

    def test_w9_late_delivery_is_not_a_gap(self):
        with self.engine.begin() as conn:
            conn.execute(update(collector_rows).values(
                received_at=datetime(2026, 3, 10)))
        body = self.report().json()
        self.assertEqual((body["status"], body["score"]), ("complete", 75))
        self.assertEqual(self.report("추천").json()["status"], "complete")

    def test_w9_hole_after_window_is_not_window_gap(self):
        with self.engine.begin() as conn:
            conn.execute(insert(collector_rows).values(
                scope_id="a", collector_id="c", chunk_id="later", line_no=1,
                event_id="unrelated", received_at=datetime(2026, 3, 10),
                sequence_no=6, outcome="quarantine", source_kind="fluent",
                alert_only=False))
        self.assertEqual(self.report().json()["status"], "complete")

    def test_w8_recommendation_gap_is_unavailable(self):
        with self.engine.begin() as conn:
            conn.execute(update(collector_rows)
                         .where(collector_rows.c.line_no == 4)
                         .values(sequence_no=6))
        response = self.report("추천")
        self.assertEqual(response.status_code, 503, response.text)
        body = response.json()
        self.assertEqual(body["status"], "unavailable")
        self.assertEqual(body["recommendation"]["incomplete_sources"],
                         ["collection_gap"])
        self.assertEqual(body["recommendation"]["data_quality"], "collection_gap")

    def test_w10_quarantined_excluded_from_audit_totals(self):
        with self.engine.begin() as conn:
            conn.execute(update(events).where(events.c.event_id == "fourth")
                         .values(ingest_status="quarantined"))
        body = self.report().json()
        self.assertEqual(body["compliance"]["total_events"], 3)
        self.assertEqual(body["compliance"]["quarantined_events"], 1)
        self.assertEqual(body["compliance"]["matched_events"], 1)
        stats = self.report("추천").json()["recommendation"]["summary_stats"]
        self.assertEqual((stats["total_events"], stats["quarantined_events"]), (3, 1))


class IndexTests(TestCase):
    def test_w11_similarity_threshold_configurable(self):
        collection = Mock()
        collection.query.return_value = {
            "ids": [["log_1_a_e1", "log_1_a_e2"]],
            "metadatas": [[{"scope_id": "a", "event_id": "e1"},
                           {"scope_id": "a", "event_id": "e2"}]],
            "distances": [[0.99, 0.1]],
        }
        collection.get.return_value = {"ids": [], "metadatas": [], "embeddings": []}
        client = Mock()
        client.get_collection.return_value = collection
        index = InvestigationIndex(client, LocalEmbedder())
        hits = index.candidates("패키지 설치", {"a"}, None, None, 6)
        self.assertEqual(set(hits), {("a", "e2")})
        strict = InvestigationIndex(client, LocalEmbedder(), min_similarity=0.95)
        self.assertEqual(strict.candidates("패키지 설치", {"a"}, None, None, 6), {})
        with patch.dict("os.environ", {"WATCHER_INDEX_MIN_SIMILARITY": "0.5"}):
            self.assertEqual(configured_min_similarity(), 0.5)
        with patch.dict("os.environ", {"WATCHER_INDEX_MIN_SIMILARITY": "9"}):
            with self.assertRaises(ValueError):
                configured_min_similarity()

    def test_ann_filter_miss_exact_fallback(self):
        # Dot #59: filtered ANN can return empty for an indexed exact
        # match in a narrow window; exact metadata re-check recovers it
        # without lowering the similarity threshold.
        embedder = LocalEmbedder()
        collection = Mock()
        collection.query.return_value = {"ids": [[]], "metadatas": [[]],
                                         "distances": [[]]}
        collection.get.return_value = {
            "ids": ["log_1_a_e1"],
            "metadatas": [{"scope_id": "a", "event_id": "e1"}],
            "embeddings": [embedder.embed_query("git")],
        }
        client = Mock()
        client.get_collection.return_value = collection
        index = InvestigationIndex(client, embedder)
        hits = index.candidates("git", {"a"}, None, None, 6)
        self.assertEqual(set(hits), {("a", "e1")})
        self.assertGreaterEqual(hits[("a", "e1")], 0.99)

    def test_exact_fallback_pages_and_cap(self):
        # Dot #61/#63: exact fallback snapshots filtered ids, fetches
        # embeddings a page at a time, and fails closed past the cap.
        import src.tools.chroma_retriever as cr
        embedder = LocalEmbedder()
        vec = embedder.embed_query("git")
        def page(ids):
            return {"ids": ids,
                    "metadatas": [{"scope_id": "a", "event_id": i[8:]} for i in ids],
                    "embeddings": [vec] * len(ids)}
        collection = Mock()
        collection.query.return_value = {"ids": [[]], "metadatas": [[]],
                                         "distances": [[]]}
        def get(ids=None, include=None, where=None, limit=None):
            if ids is None:  # id snapshot of the filtered set
                return {"ids": ["log_1_a_e1", "log_1_a_e2", "log_1_a_e3"]}
            return page(ids)
        collection.get.side_effect = get
        client = Mock(); client.get_collection.return_value = collection
        index = InvestigationIndex(client, embedder)
        old = cr.EXACT_PAGE_SIZE; cr.EXACT_PAGE_SIZE = 2
        try:
            hits = index.candidates("git", {"a"}, None, None, 6)
        finally:
            cr.EXACT_PAGE_SIZE = old
        self.assertEqual(set(hits), {("a", "e1"), ("a", "e2"), ("a", "e3")})
        # One snapshot call plus two embedding pages of at most 2 ids.
        self.assertEqual(collection.get.call_count, 3)
        fetched = [c.kwargs["ids"] for c in collection.get.call_args_list
                   if c.kwargs.get("ids") is not None]
        self.assertEqual(fetched, [["log_1_a_e1", "log_1_a_e2"], ["log_1_a_e3"]])
        collection.get.side_effect = lambda **kw: {
            "ids": [f"log_1_a_e{i}" for i in range(4)]}
        old_cap = cr.EXACT_SCAN_CAP; cr.EXACT_SCAN_CAP = 3
        try:
            with self.assertRaisesRegex(RuntimeError, "scan cap"):
                index.candidates("git", {"a"}, None, None, 6)
        finally:
            cr.EXACT_SCAN_CAP = old_cap

    def _scored_index(self, ann, exact):
        # ann/exact: event_id -> similarity, query embedding is [1, 0].
        from math import sqrt
        embedder = Mock()
        embedder.embed_query.return_value = [1.0, 0.0]
        collection = Mock()
        collection.query.return_value = {
            "ids": [[f"log_1_a_{e}" for e in ann]],
            "metadatas": [[{"scope_id": "a", "event_id": e} for e in ann]],
            "distances": [[1.0 - s for s in ann.values()]],
        }
        def get(ids=None, include=None, where=None, limit=None):
            if ids is None:
                return {"ids": [f"log_1_a_{e}" for e in exact]}
            return {"ids": ids,
                    "metadatas": [{"scope_id": "a", "event_id": i[8:]}
                                  for i in ids],
                    "embeddings": [[exact[i[8:]],
                                    sqrt(max(0.0, 1 - exact[i[8:]] ** 2))]
                                   for i in ids]}
        collection.get.side_effect = get
        client = Mock(); client.get_collection.return_value = collection
        return InvestigationIndex(client, embedder), collection

    def test_exact_backfill_past_unauthorized(self):
        # Dot #63: top 6 all fail SQL reauthorization, the 7th is
        # allowed; top_k=6 must still return it, and further allowed
        # rows backfill up to the limit without exceeding it. A
        # below-threshold allowed row stays excluded.
        ann = {f"u{i}": 0.99 - i * 0.01 for i in range(6)}
        exact = dict(ann)
        exact.update({f"a{i}": 0.90 - i * 0.01 for i in range(8)})
        exact["low"] = 0.01
        index, _ = self._scored_index(ann, exact)
        asked = []
        def authorize(cands):
            asked.extend(cands)
            return {pair for pair in cands if pair[1].startswith("a")}
        hits = index.candidates("git", {"a"}, None, None, 6,
                                authorize=authorize)
        self.assertEqual(list(hits), [("a", f"a{i}") for i in range(6)])
        # Each pair is reauthorized at most once across ANN + exact.
        self.assertEqual(len(asked), len(set(asked)))
        # Seventh-only case from the review: exactly one result.
        exact7 = dict(ann); exact7["a0"] = 0.90
        index, _ = self._scored_index(ann, exact7)
        hits = index.candidates("git", {"a"}, None, None, 6,
                                authorize=authorize)
        self.assertEqual(list(hits), [("a", "a0")])

    def test_exact_snapshot_survives_index_mutation(self):
        # Dot #63: rows deleted/inserted/duplicated while the exact
        # scan pages must not skip or double-count snapshot rows
        # (offset paging skipped e3 when e2 vanished mid-scan).
        import src.tools.chroma_retriever as cr
        index, collection = self._scored_index(
            {}, {"e1": 0.9, "e2": 0.8, "e3": 0.7})
        live = {"log_1_a_e1": 0.9, "log_1_a_e2": 0.8, "log_1_a_e3": 0.7}
        def get(ids=None, include=None, where=None, limit=None):
            if ids is None:
                # Duplicate in the snapshot must be deduped.
                return {"ids": ["log_1_a_e1", "log_1_a_e2",
                                "log_1_a_e3", "log_1_a_e3"]}
            # e2 deleted and e4 inserted after the snapshot.
            live.pop("log_1_a_e2", None)
            live["log_1_a_e4"] = 0.95
            from math import sqrt
            present = [i for i in ids if i in live]
            return {"ids": present,
                    "metadatas": [{"scope_id": "a", "event_id": i[8:]}
                                  for i in present],
                    "embeddings": [[live[i], sqrt(1 - live[i] ** 2)]
                                   for i in present]}
        collection.get.side_effect = get
        asked = []
        def authorize(cands):
            asked.extend(cands)
            return set(cands)
        old = cr.EXACT_PAGE_SIZE; cr.EXACT_PAGE_SIZE = 2
        try:
            hits = index.candidates("git", {"a"}, None, None, 6,
                                    authorize=authorize)
        finally:
            cr.EXACT_PAGE_SIZE = old
        # e2 absent (deleted), e4 not half-seen (inserted after the
        # snapshot), e3 neither skipped nor duplicated.
        self.assertEqual(list(hits), [("a", "e1"), ("a", "e3")])
        self.assertEqual(len(asked), len(set(asked)))

    def test_exact_cap_boundary_at_real_values(self):
        # Dot #65: the shipped 20,000 cap itself, not a patched-down
        # stand-in. 20,000 filtered ids scan to completion a page at
        # a time; 20,001 fails closed before any embedding page or
        # authorization call (the route maps that to 503, below).
        import src.tools.chroma_retriever as cr
        self.assertEqual((cr.EXACT_SCAN_CAP, cr.EXACT_PAGE_SIZE), (20000, 512))
        for count in (20000, 20001):
            with self.subTest(count=count):
                exact = {f"e{i:05d}": 0.9 for i in range(count)}
                index, collection = self._scored_index({}, exact)
                asked = []
                def authorize(cands):
                    asked.extend(cands)
                    return set(cands)
                if count > cr.EXACT_SCAN_CAP:
                    with self.assertRaisesRegex(RuntimeError, "scan cap"):
                        index.candidates("git", {"a"}, None, None, 6,
                                         authorize=authorize)
                    self.assertEqual(asked, [])
                    page_fetches = [c for c in collection.get.call_args_list
                                    if c.kwargs.get("ids") is not None]
                    self.assertEqual(page_fetches, [])
                else:
                    hits = index.candidates("git", {"a"}, None, None, 6,
                                            authorize=authorize)
                    self.assertEqual(list(hits),
                                     [("a", f"e{i:05d}") for i in range(6)])
                    self.assertEqual(len(asked), count)
                    self.assertEqual(len(set(asked)), count)

    def test_equal_scores_rank_by_pair_not_snapshot_order(self):
        # Dot #65: ties at the limit boundary must resolve by
        # (scope_id, event_id) identically whatever order ANN or the
        # exact snapshot happens to return rows in.
        for order in (["e3", "e2", "e1"], ["e2", "e1", "e3"]):
            with self.subTest(order=order):
                index, _ = self._scored_index(
                    {}, {event: 0.9 for event in order})
                hits = index.candidates("git", {"a"}, None, None, 2,
                                        authorize=lambda cands: set(cands))
                self.assertEqual(list(hits), [("a", "e1"), ("a", "e2")])
        index, _ = self._scored_index({"e3": 0.9, "e1": 0.9, "e2": 0.9}, {})
        hits = index.candidates("git", {"a"}, None, None, 2,
                                authorize=lambda cands: set(cands))
        self.assertEqual(list(hits), [("a", "e1"), ("a", "e2")])

    def test_w12_w13_external_rewrite_and_delete_reopen(self):
        import chromadb
        from chromadb.config import Settings
        from src.tools.chroma_retriever import document, document_id
        stamp = datetime(2026, 3, 1)
        def row(event_id, command):
            return SimpleNamespace(scope_id="a", event_id=event_id, host_id="h",
                                   actor_id="x", occurred_at=stamp,
                                   command_redacted=command)
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp) / "index"
            index = open_index(create=True, directory=directory)
            index.upsert([row("e1", "pip")])
            self.assertIn(("a", "e1"),
                          index.candidates("패키지 설치", {"a"}, None, None, 6))
            # External index-worker style rewrite: delete + recreate.
            external = chromadb.PersistentClient(
                path=str(directory),
                settings=Settings(anonymized_telemetry=False))
            external.delete_collection(name=COLLECTION)
            collection = external.get_or_create_collection(
                name=COLLECTION, embedding_function=None,
                metadata={"hnsw:space": "cosine"})
            doc, meta = document(row("e2", "rm"))
            collection.upsert(ids=[document_id("a", "e2")], documents=[doc],
                              metadatas=[meta],
                              embeddings=[LocalEmbedder().embed_query(doc)])
            hits = index.candidates("삭제", {"a"}, None, None, 6)
            self.assertEqual(set(hits), {("a", "e2")})
            # External deletion only: reopen recovers instead of 503.
            external.delete_collection(name=COLLECTION)
            self.assertEqual(index.candidates("삭제", {"a"}, None, None, 6), {})


class SearchRouteExactScanTests(TestCase):
    """Dot #65 route-level: cap 503 mapping, mid-scan revoke/delete."""

    def setUp(self):
        e01.IndexTests.setUp(self)
        from src.access.index_worker import run
        run(self.engine, self.index)
        self.search = types.MethodType(e01.IndexTests.search, self)
        # Force the exact fallback: ANN returns nothing.
        self.collection = self.index.collection
        self.collection.query = lambda **kw: {
            "ids": [[]], "metadatas": [[]], "distances": [[]]}

    def test_scan_cap_exceeded_is_503_unavailable(self):
        real_get = self.collection.get
        def get(ids=None, include=None, where=None, limit=None, offset=0):
            if ids is None:  # snapshot past the shipped cap
                return {"ids": [f"log_1_a_e{i}" for i in range(20001)],
                        "metadatas": [], "embeddings": []}
            return real_get(ids=ids, include=include, where=where,
                            limit=limit, offset=offset)
        self.collection.get = get
        response = self.search()
        self.assertEqual(response.status_code, 503, response.text)
        self.assertEqual(response.json()["status"], "unavailable")
        self.assertNotIn("result_count", response.json())

    def _mutate_on_first_page(self, mutate):
        real_get = self.collection.get
        done = []
        def get(ids=None, include=None, where=None, limit=None, offset=0):
            if ids is not None and not done:
                done.append(True)
                mutate()
            return real_get(ids=ids, include=include, where=where,
                            limit=limit, offset=offset)
        self.collection.get = get

    def test_deletion_recorded_mid_scan_is_excluded(self):
        def delete_first():
            with self.engine.begin() as conn:
                conn.execute(insert(index_deletions).values(
                    scope_id="a", event_id="first",
                    requested_at=datetime(2026, 3, 4)))
        self._mutate_on_first_page(delete_first)
        response = self.client.post(e01.URL, json={"query": "pip"})
        self.assertEqual(response.status_code, 200, response.text)
        ids = {i["metadata"]["event_id"] for i in response.json()["items"]}
        self.assertNotIn("first", ids)
        self.assertIn("today", ids)

    def test_grant_revoked_mid_scan_is_denied_not_served(self):
        self._mutate_on_first_page(lambda: self.store.revoke_grant(self.grant))
        response = self.search(end="2026-03-02T00:00:00Z")
        # Access changed under the scan: fail closed, never serve the
        # pre-revocation candidate set as a normal result.
        self.assertEqual(response.status_code, 403, response.text)
        self.assertNotIn("items", response.json())


def _answer(content):
    return httpx.Response(200, json={"model": "approved", "choices": [
        {"message": {"content": content}}]})


class InferenceTests(IsolatedAsyncioTestCase):
    def stub(self, handler):
        return InternalLlamaClient(InferenceConfig("approved"),
                                   transport=httpx.MockTransport(handler))

    async def test_w16_korean_and_url_validation_in_generate(self):
        self.assertEqual(validate_generation_text("조회 결과는 네 건입니다."), "complete")
        self.assertEqual(validate_generation_text(
            '{"success_rate": 66.7, "text": "성공률은 66.7%입니다."}'), "complete")
        for content, expected in [
                ("The result is four.", "rejected"),
                ("자세한 내용은 https://example.com/x 를 보세요", "rejected"),
                ("example.com 을 보세요", "rejected"),
                ("", "empty"), ("   ", "empty")]:
            result = await self.stub(lambda _r, c=content: _answer(c)).generate("설명")
            self.assertEqual(result, {"status": expected}, content)

    async def test_w18_health_waits_for_single_slot(self):
        entered, release = asyncio.Event(), asyncio.Event()
        order = []
        async def handler(request):
            order.append(request.url.path)
            if request.method == "GET":
                return httpx.Response(200, json={"status": "ok"})
            entered.set()
            await release.wait()
            return _answer("조회 결과는 네 건입니다.")
        client = self.stub(handler)
        generation = asyncio.create_task(client.generate("설명"))
        await asyncio.wait_for(entered.wait(), 1)
        health = asyncio.create_task(client.health())
        await asyncio.sleep(0.05)
        self.assertFalse(health.done())  # queued behind the generation
        release.set()
        self.assertEqual((await generation)["status"], "complete")
        self.assertTrue(await asyncio.wait_for(health, 2))
        self.assertEqual(order, ["/v1/chat/completions", "/health"])


class ExplanationTests(TestCase):
    def setUp(self):
        self.answer = types.MethodType(e03.Explanations.answer, self)
        self.queue = types.MethodType(e03.Explanations.queue, self)
        e03.Explanations.setUp(self)

    def test_w20_empty_output_fallback_not_retry(self):
        self.model.generate.return_value = {"status": "empty"}
        response = self.client.post(self.url)
        self.assertEqual(response.status_code, 200, response.text)
        body = response.json()
        self.assertEqual(body["status"], "fallback")
        self.assertEqual(body["rejection_reason"], "EMPTY_OUTPUT")
        self.assertIsNone(body["text"])
        self.assertIn(["result_count", 2], body["report"]["rows"])

    def test_w15_alert_facts_use_alert_priority(self):
        key = self.queue()
        facts = Facts(analysis_id=self.aid, result_count=2, status="complete",
                      event_ids=["first", "last"], rule_hit_count=1,
                      severity="High")
        self.model.generate = AsyncMock(return_value={
            "status": "complete", "text": "조회 결과는 2건입니다."})
        with patch.object(self.worker, "_facts", return_value=facts):
            asyncio.run(self.worker.run_once(key))
        self.assertEqual(self.model.generate.call_args.kwargs["priority"],
                         Priority.ALERT)


class ObservabilityTests(TestCase):
    def setUp(self):
        f01.StartupAndMetricsTests.setUp(self)

    def test_w22_dashboard_recomputes_on_request(self):
        from fastapi.testclient import TestClient
        from src.api.main import create_app
        admin = self.store.create_user("admin2", f01.PASSWORD)
        self.store.grant(admin, scope_id="a", host_id=None, actor_id=None,
                         role="admin")
        app = create_app(self.store, investigation_index=f01.FakeIndex(),
                         inference_client=f01.FakeLlama(True))
        with TestClient(app, raise_server_exceptions=False) as client:
            login = client.post("/api/v2/auth/login", json={
                "username": "admin2", "password": f01.PASSWORD})
            headers = {"Authorization": "Bearer " + login.json()["access_token"]}
            self.assertIn("ready", client.get("/ops/dashboard",
                                              headers=headers).text)
            app.state.investigation_index = object()  # index becomes unusable
            body = client.get("/ops/dashboard", headers=headers).text
            self.assertIn("vector_index_unusable", body)
            self.assertIn("skipped", body)  # W26 later stages skipped

    def test_w23_vector_readiness_requires_usable_index(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "junk.txt").write_text("x")
            status = probe_vector(None, vector_dir=root)
            self.assertEqual((status.status, status.reason),
                             ("not_ready", "vector_index_unusable"))
            index = open_index(create=True, directory=root / "index")
            self.assertEqual(probe_vector(None, vector_dir=root / "index").status,
                             "ready")
            self.assertEqual(probe_vector(index).status, "ready")
        self.assertEqual(probe_vector(object()).status, "not_ready")

    def test_w24_heartbeat_only_from_worker_processed_jobs(self):
        naive = f01.NOW.replace(tzinfo=None)
        with self.engine.begin() as conn:
            conn.execute(insert(explanations).values(
                explanation_id="queued", analysis_id="a", owner_id="o",
                status="queued", attempt_count=0, max_attempts=3,
                created_at=naive - timedelta(seconds=5),
                updated_at=naive - timedelta(seconds=5)))
        snap = collect_metrics(self.engine, now=naive,
                               vector_dir=Path("/nonexistent-xyz"))
        self.assertIsNone(snap.explain_worker_heartbeat_age_seconds)
        with self.engine.begin() as conn:
            conn.execute(insert(explanations).values(
                explanation_id="done", analysis_id="a", owner_id="o",
                status="verified", attempt_count=1, max_attempts=3,
                created_at=naive - timedelta(seconds=100),
                updated_at=naive - timedelta(seconds=100)))
        snap = collect_metrics(self.engine, now=naive,
                               vector_dir=Path("/nonexistent-xyz"))
        self.assertEqual(snap.explain_worker_heartbeat_age_seconds, 100)


class BundleTests(TestCase):
    def setUp(self):
        f01.BundleTests.setUp(self)

    def test_w25_generic_terms_rejected_actual_licenses_recorded(self):
        from build_offline_bundle import _model_terms, _pinned_licenses
        licenses = _pinned_licenses("requirements-d01.txt", [])
        by_name = {entry["name"].lower(): entry["license"] for entry in licenses}
        self.assertEqual(by_name["fastapi"], "MIT")
        self.assertEqual(by_name["uvicorn"], "BSD-3-Clause")
        self.assertTrue(all("see " not in entry["license"] for entry in licenses))
        self.assertEqual(_model_terms(["m|Apache-2.0|air-gapped use only"])[0]
                         ["license"], "Apache-2.0")
        with self.assertRaises(BundleError):
            build_bundle(self.root / "generic", release_version="1",
                         commit="b" * 40, wheel_dir=self.wheels,
                         licenses=[{"name": "python-dependencies",
                                    "license": "see bundled license notices"}])
        with self.assertRaises(BundleError):
            build_bundle(self.root / "noterms", release_version="1",
                         commit="b" * 40, wheel_dir=self.wheels,
                         gguf_model=self.gguf,
                         licenses=[{"name": "x", "license": "MIT"}])
        manifest = json.loads((self.bundle / "manifest.json").read_text())
        manifest["model_terms"] = [{"name": "approved-gguf",
                                    "terms": "see model terms in bundle"}]
        (self.bundle / "manifest.json").write_text(json.dumps(manifest))
        with self.assertRaises(BundleError):
            verify_bundle(self.bundle)


if __name__ == "__main__":
    import unittest
    unittest.main()
