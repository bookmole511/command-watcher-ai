"""E01 tests with real D01 sessions and deliberately overbroad candidates."""
from datetime import datetime
from unittest import TestCase
from unittest.mock import Mock, patch

from sqlalchemy import insert, select, update
from sqlalchemy.dialects import mysql
from sqlalchemy.dialects.mysql.mariadb import MariaDBDialect
from sqlalchemy.schema import CreateTable

from src.access.index_worker import run
from src.access.schema import events, index_deletions, index_metadata, index_runs
from src.tools.chroma_retriever import (
    COLLECTION, InvestigationIndex, LocalEmbedder, document_id)
from tests import test_d03_query_execution as fixture

URL = "/api/v2/investigations/search"
SECRET = "SELECT leaked_secret FROM private"


class MemoryCollection:
    def __init__(self):
        self.docs = {}

    def count(self):
        return len(self.docs)

    def upsert(self, ids, documents, metadatas, embeddings):
        self.docs.update(zip(ids, zip(documents, metadatas)))

    def get(self, ids=None, include=None, where=None, limit=None, offset=0):
        keys = [key for key in (ids or self.docs) if key in self.docs]
        keys = keys[offset:offset + limit] if limit is not None else keys[offset:]
        return {"ids": keys,
                "metadatas": [self.docs[key][1] for key in keys],
                "embeddings": [LocalEmbedder().embed_query(self.docs[key][0])
                               for key in keys]}

    def delete(self, ids):
        for key in ids:
            self.docs.pop(key, None)

    def query(self, **kw):
        self.where = kw["where"]
        # Ignore filters on purpose. SQL must still enforce every restriction.
        return dict(ids=[list(self.docs)], distances=[[0.1]*len(self.docs)],
                    metadatas=[[m for _, m in self.docs.values()]])


class IndexTests(TestCase):
    def setUp(self):
        fixture.ExecutionTests.setUp(self)
        index_metadata.create_all(self.engine)
        with self.engine.begin() as conn:
            conn.execute(update(events).values(argv_redacted=["pip", SECRET], raw_text_redacted=SECRET))
        self.vectors = Mock()
        self.vectors.get_or_create_collection.side_effect = lambda **kw: MemoryCollection()
        self.embedder = Mock(wraps=LocalEmbedder())
        self.index = InvestigationIndex(self.vectors, self.embedder, create=True)
        self.app.state.investigation_index = self.index

    def search(self, **kw):
        return self.client.post(URL, json=dict(query="패키지 설치", **kw))

    def test_incremental_and_deletion(self):
        self.assertEqual(run(self.engine, self.index)["indexed_count"], 6)
        self.assertNotIn(SECRET, repr(self.index.collection.docs))
        self.assertEqual(run(self.engine, self.index)["indexed_count"], 0)
        with self.engine.begin() as conn:
            for key, day in (("late", 1), ("new", 3)):
                stamp = datetime(2026, 3, day)
                conn.execute(insert(events).values(event_id=key, actor_id="x", actor_name="dev1",
                    host_id="h1", scope_id="a", occurred_at=stamp, received_at=stamp, command_redacted="pip"))
        result = run(self.engine, self.index)
        self.assertEqual((result["indexed_count"], result["event_id"]), (2, "new"))
        with self.engine.begin() as conn:
            conn.execute(insert(index_deletions).values(scope_id="a", event_id="new",
                                                       requested_at=datetime(2026, 3, 4)))
        for applied in (False, True):
            if applied:
                self.assertEqual(run(self.engine, self.index)["deleted_count"], 1)
            response = self.search(start="2026-03-03T00:00:00Z")
            self.assertEqual(response.status_code, 200, response.text)
            self.assertEqual(response.json(), dict(status="empty", result_count=0, items=[]))
        self.assertEqual(self.index.collection.count(), 7)
        self.assertEqual(run(self.engine, self.index)["deleted_count"], 0)
        self.assertEqual(run(self.engine, self.index, rebuild=True)["indexed_count"], 7)
        self.vectors.delete_collection.assert_called_once_with(name=COLLECTION)

    def test_scope_time_revocation_and_reuse(self):
        run(self.engine, self.index)
        self.embedder.reset_mock()
        def ids():
            r = self.search(end="2026-03-02T00:00:00Z")
            self.assertEqual(r.status_code, 200, r.text)
            self.assertNotIn(SECRET, r.text)
            return {v["metadata"]["event_id"] for v in r.json()["items"]}
        self.assertEqual(ids(), {"first", "last"})
        self.assertIn("$lt", str(self.index.collection.where))
        self.assertIn("scope_id", str(self.index.collection.where))
        self.store.revoke_grant(self.grant)
        self.assertEqual(ids(), {"last"})
        self.assertEqual(self.search(start="2026-03-02T00:00:00Z").json()["result_count"], 0)
        self.assertEqual(self.embedder.embed_query.call_count, 3)
        self.vectors.get_or_create_collection.assert_called_once()
        self.assertEqual(self.search(scope_id="b").status_code, 403)
        self.store.revoke_grant(self.second_grant)
        self.assertEqual(self.search().status_code, 403)
        self.client.headers["Authorization"] = "Bearer " + "x"*43
        self.assertEqual(self.search().status_code, 401)
        self.assertEqual(self.embedder.embed_query.call_count, 3)

    def test_search_backfills_past_unauthorized_hits(self):
        # Dot #63: unauthorized candidates rank first; SQL
        # reauthorization must backfill top_k from allowed rows
        # instead of trimming to top_k before the check.
        run(self.engine, self.index)
        order = [("a", "cross"), ("a", "hidden"), ("b", "other"),
                 ("a", "first"), ("a", "today"), ("a", "last")]
        docs = self.index.collection.docs
        keys = [document_id(scope, event) for scope, event in order]
        with patch.object(self.index.collection, "query", return_value={
                "ids": [keys],
                "distances": [[0.01, 0.02, 0.03, 0.1, 0.2, 0.3]],
                "metadatas": [[docs[key][1] for key in keys]]}):
            response = self.search(top_k=2)
        self.assertEqual(response.status_code, 200, response.text)
        body = response.json()
        self.assertEqual(body["result_count"], 2)
        self.assertEqual([i["metadata"]["event_id"] for i in body["items"]],
                         ["first", "today"])

    def test_failures(self):
        def unavailable():
            r = self.search()
            self.assertEqual(r.status_code, 503, r.text)
            self.assertEqual(r.json()["status"], "unavailable")
            self.assertNotIn("result_count", r.json())
            self.assertNotIn(SECRET, r.text)
        with patch.object(self.index.collection, "query", return_value=[{"error": SECRET}]):
            unavailable()
        with patch.object(self.embedder, "embed_query", side_effect=RuntimeError(SECRET)):
            unavailable()
        with patch("src.api.index_search.SearchRepository.authorized", side_effect=RuntimeError(SECRET)):
            unavailable()
        with patch.object(self.index, "upsert", side_effect=RuntimeError(SECRET)):
            with self.assertRaises(RuntimeError):
                run(self.engine, self.index)
        with self.engine.connect() as conn:
            self.assertEqual(conn.scalar(select(index_runs.c.status)), "failed")
        self.assertEqual(run(self.engine, self.index)["indexed_count"], 6)

    def test_worker_entrypoint_and_failed_deletion_retry(self):
        from src.access.index_worker import main
        with (patch("src.access.index_worker.configured_engine", return_value=self.engine),
              patch("src.access.index_worker.open_index", return_value=self.index),
              patch("sys.argv", ["index_worker"]), patch("builtins.print") as output):
            self.assertEqual(main(), 0)
            self.assertIn('"indexed_count": 6', output.call_args.args[0])
        with self.engine.begin() as conn:
            conn.execute(insert(index_deletions).values(scope_id="a", event_id="today",
                                                       requested_at=datetime(2026, 3, 4)))
        with patch.object(self.index.collection, "delete"):
            with self.assertRaises(RuntimeError):
                run(self.engine, self.index)
        with self.engine.connect() as conn:
            self.assertIsNone(conn.scalar(select(index_deletions.c.applied_at)))
        self.assertEqual(run(self.engine, self.index)["deleted_count"], 1)

    def test_dialects(self):
        for dialect in (MariaDBDialect(), mysql.dialect()):
            for table in index_metadata.tables.values():
                ddl = str(CreateTable(table).compile(dialect=dialect))
                for term in ("DATETIME(6)", "utf8mb4_bin", "InnoDB"):
                    self.assertIn(term, ddl)

    def test_real_chroma_baseline_isolation(self):
        import chromadb
        from chromadb.config import Settings
        client = chromadb.EphemeralClient(settings=Settings(anonymized_telemetry=False))
        baseline = client.create_collection("approved_baseline", embedding_function=None)
        self.addCleanup(client.delete_collection, name="approved_baseline")
        baseline.add(ids=["n1", "n2"], embeddings=[[1., 0.], [0., 1.]])
        def neighbors():
            r = baseline.query(query_embeddings=[[0.8, 0.2]], n_results=2, include=["distances"])
            return r["ids"], r["distances"]
        original = neighbors()
        index = InvestigationIndex(client, LocalEmbedder(), create=True)
        self.addCleanup(client.delete_collection, name=COLLECTION)
        self.app.state.investigation_index = index
        for rebuild in (False, True):
            run(self.engine, index, rebuild=rebuild)
            self.assertEqual(neighbors(), original)
            r = self.search(start="2026-03-02T00:00:00Z")
            self.assertEqual(r.status_code, 200, r.text)
            self.assertEqual(r.json()["result_count"], 1)
