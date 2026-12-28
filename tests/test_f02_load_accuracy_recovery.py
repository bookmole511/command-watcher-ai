"""F02 uses synthetic data and an isolated, file-backed SQLite database."""
from argparse import Namespace
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import patch

from sqlalchemy import create_engine, select

from harness import f02


class FakeResponse:
    def __init__(self, status_code, body):
        self.status_code = status_code
        self._body = body
        import json
        self.text = json.dumps(body)

    def json(self):
        return self._body


class FakeAnalystClient:
    """Minimal analyst API double for load-loop error handling."""

    def __init__(self, scope, mode):
        self.scope = scope
        self.mode = mode
        self.other = next(s for s in f02.SCOPES if s != scope)

    def post(self, path, json=None):
        if path.endswith("investigations/search"):
            if self.mode == "search_503":
                return FakeResponse(503, {"status": "unavailable"})
            scope = self.other if self.mode == "search_leak" else self.scope
            return FakeResponse(200, {
                "status": "complete", "result_count": 1, "items": [{
                    "content": "git", "similarity_score": 0.9,
                    "metadata": {"scope_id": scope, "event_id": "e1"}}]})
        if "/explanation" in path:
            return FakeResponse(202, {})
        if json and json.get("query") == "호스트별 통계":
            return FakeResponse(200, {"items": [{"host_id": self.scope}]})
        return FakeResponse(200, {
            "analysis_id": "aid-" + self.scope,
            "items": [{"scope_id": self.scope, "event_id": "e1"}]})

    def get(self, path, params=None):
        if "sessions/timeline" in path:
            return FakeResponse(200, {"timelines": [{"scope_id": self.scope}]})
        if path.endswith("aid-" + self.scope):
            return FakeResponse(200, {
                "items": [{"scope_id": self.scope, "event_id": "e1"}]})
        if self.mode == "foreign_200":
            return FakeResponse(200, {
                "items": [{"scope_id": self.other, "event_id": "e1"}]})
        return FakeResponse(403, {})


class F02Tests(TestCase):
    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path = Path(tmp.name)

    def test_smoke(self):
        card = {}
        f02.drill(Namespace(mode="local", profile="smoke", live=False), self.path, card)
        self.assertEqual(card["observed_new_events"], 10)
        self.assertEqual(card["recovery"]["replays"], 2)
        self.assertEqual(card["recovery"]["lease"], "fallback")
        self.assertEqual(card["load"]["analysts"], 3)
        self.assertEqual(card["load"]["requests"]["foreign"]["requests"], 3)
        for item in card["load"]["requests"].values():
            self.assertGreaterEqual(item["requests"], 3)
            self.assertEqual(item["errors"], 0)
            self.assertGreaterEqual(item["p95_ms"], item["p50_ms"])
        for queue in card["load"]["queues"].values():
            self.assertEqual(queue["remaining"], 0)
            self.assertLess(queue["drain_seconds"], 600)
        self.assertEqual(card["load"]["error_types"], {})
        self.assertEqual(card["load"]["job_failures"], {})
        self.assertEqual(card["search"]["negative"],
                         {"empty": 3, "forbidden": 3, "unavailable": 3})
        for scope in f02.SCOPES:
            probe = card["search"]["probes"][scope]
            self.assertEqual(probe["command"], "pip")
            self.assertTrue(probe["indexed"])
            self.assertGreaterEqual(probe["initial_events"], 1)

    def test_shared_git_starting_sample(self):
        # The Detector's first synthetic command is git, not the local
        # fixture's pip.  The probe must follow the actual starting rows
        # instead of searching pip and failing on a legitimate empty.
        original = f02.fixture

        def git_fixture(n):
            row = original(n)
            row["command_redacted"] = "git"
            row["argv_redacted"] = ["git", "status"]
            return row

        card = {}
        with patch.object(f02, "fixture", git_fixture):
            f02.drill(Namespace(mode="local", profile="smoke", live=False),
                      self.path, card)
        for scope in f02.SCOPES:
            self.assertEqual(card["search"]["probes"][scope]["command"], "git")
        self.assertEqual(card["search"]["negative"],
                         {"empty": 3, "forbidden": 3, "unavailable": 3})
        self.assertEqual(card["load"]["requests"]["search"]["errors"], 0)
        self.assertEqual(card["load"]["error_types"], {})

    def test_empty_search_continues_but_still_fails(self):
        # A persistent 200/empty search is a validation error: counted by
        # kind, other steps keep measuring for the whole profile, and the
        # drill still fails instead of aborting at the first empty.
        card = {}
        with patch.object(f02.InvestigationIndex, "candidates",
                          return_value={}):
            with self.assertRaises(f02.CheckFailure) as caught:
                f02.drill(Namespace(mode="local", profile="smoke", live=False),
                          self.path, card)
        self.assertEqual(caught.exception.kind, "load:errors_present")
        load = card["load"]
        self.assertGreaterEqual(load["error_types"]["search:empty_result"], 3)
        self.assertEqual(load["requests"]["search"]["errors"],
                         load["requests"]["search"]["requests"])
        self.assertGreater(load["requests"]["query"]["requests"], 3)
        self.assertGreaterEqual(load["requests"]["timeline"]["requests"], 3)
        self.assertGreaterEqual(load["requests"]["explanation"]["requests"], 3)
        self.assertGreater(load["seconds"], 1.5)

    def run_fake_load(self, mode):
        engine = create_engine("sqlite:///" + str(self.path / (mode + ".db")),
                               execution_options={
                                   "schema_translate_map": {f02.AUTH_SCHEMA: None}})
        self.addCleanup(engine.dispose)
        for metadata in (f02.auth_metadata, f02.event_metadata,
                         f02.index_metadata):
            metadata.create_all(engine)
        probes = {scope: dict(event_id="e1", command="git",
                              start="2026-01-01T00:00:00+00:00",
                              end="2026-01-01T00:00:00.001000+00:00",
                              initial_events=1, labelled_events=1, indexed=True)
                  for scope in f02.SCOPES}
        metrics = {}
        clients = [FakeAnalystClient(scope, mode) for scope in f02.SCOPES]
        index = type("Index", (), {"min_similarity": 0.05})()
        with self.assertRaises(f02.CheckFailure) as caught:
            f02.load(f02.AccessStore(engine), index, clients, f02.Synthetic(),
                     "smoke", None, metrics, probes=probes)
        return caught.exception, metrics

    def test_leak_aborts_immediately(self):
        for mode, kind in (("search_leak", "search:cross_scope_leak"),
                           ("foreign_200", "foreign:cross_scope_leak")):
            with self.subTest(mode=mode):
                exc, metrics = self.run_fake_load(mode)
                self.assertIsInstance(exc, f02.LeakError)
                self.assertEqual(exc.kind, "load:cross_scope_leak")
                self.assertGreaterEqual(metrics["error_types"][kind], 1)
                self.assertLess(metrics["seconds"], 1.5)

    def test_general_error_continues_but_still_fails(self):
        exc, metrics = self.run_fake_load("search_503")
        self.assertEqual(exc.kind, "load:errors_present")
        self.assertGreaterEqual(metrics["error_types"]["search:status_503"], 3)
        self.assertGreater(metrics["requests"]["query"]["requests"], 3)
        self.assertGreaterEqual(metrics["requests"]["timeline"]["requests"], 3)
        self.assertGreater(metrics["seconds"], 1.5)

    def test_ledger_before_connection(self):
        path = self.path/"empty.json"
        path.write_text("[]")
        self.assertEqual(f02.ledger(path, ("grant_id",)), set())
        with patch.object(f02, "configured_engine") as db:
            for missing in ("deletions", "revocations"):
                args = Namespace(mode="restore", deletions=path, revocations=path)
                setattr(args, missing, self.path/"missing")
                with self.assertRaises(FileNotFoundError):
                    f02.drill(args, self.path, {})
            db.assert_not_called()
        for bad in ("{}", "null", "[", "[{}]", '[{"grant_id":" "}]',
                    '[{"grant_id":"a","grant_id":"b"}]'):
            path.write_text(bad)
            with self.assertRaises(ValueError):
                f02.ledger(path, ("grant_id",))

    def test_absent_event_cannot_be_replayed(self):
        engine = create_engine("sqlite://", execution_options={
            "schema_translate_map": {f02.AUTH_SCHEMA: None}})
        self.addCleanup(engine.dispose)
        for md in (f02.event_metadata, f02.index_metadata, f02.auth_metadata):
            md.create_all(engine)
        row = f02.fixture(0)
        for _ in range(2):
            f02.apply_ledgers(engine, {(row["scope_id"], row["event_id"])}, set())
            f02.replay(engine, [row, f02.fixture(1)])
            with engine.connect() as conn:
                self.assertEqual(conn.scalars(select(f02.events.c.event_id)).all(), ["f02-blue-1"])

    def test_guard(self):
        for name in ("production", "f02_events_test"):
            engine = create_engine("mariadb+pymysql://localhost/"+name,
                execution_options={"schema_translate_map":{f02.AUTH_SCHEMA:"f02_auth_test"}})
            self.addCleanup(engine.dispose)
            with self.assertRaises(ValueError):
                f02.target(engine, None)
            exact = f"localhost:3306/{name}/f02_auth_test"
            if name == "production":
                with self.assertRaises(ValueError):
                    f02.target(engine, exact)
            else:
                f02.target(engine, exact)

    def test_same_holdout(self):
        old = dict(dataset="a", cases={"one":dict(state="decided",correct=True)})
        new = dict(dataset="a", cases={"one":dict(state="error",correct=False)})
        result = f02.compare(new, old)
        self.assertEqual(result["changed"], ["one"])
        self.assertEqual(result["errors"], ["one"])
        self.assertEqual(result["accuracy"], 0)
        with self.assertRaises(ValueError):
            f02.compare(new, dict(old, dataset="b"))

    def test_coverage_middle_gap(self):
        # Dot #63: activity only near the start and end passes span
        # and first/last-fifth checks but must fail the middle-gap
        # check; steady activity passes; short profiles are exempt.
        steps = ("query", "history", "aggregate", "search",
                 "timeline", "explanation")
        steady = {step: [float(t) for t in range(0, 301, 30)]
                  for step in steps}
        self.assertEqual(f02.coverage_short_steps(steady, 300), [])
        gapped = dict(steady)
        gapped["search"] = [0.0, 30.0, 270.0, 300.0]
        self.assertEqual(f02.coverage_short_steps(gapped, 300), ["search"])
        # Gap exactly one fifth is allowed; just over is not.
        edge = dict(steady)
        edge["query"] = [0.0, 60.0, 120.0, 180.0, 240.0, 300.0]
        self.assertEqual(f02.coverage_short_steps(edge, 300), [])
        edge["query"] = [0.0, 61.0, 122.0, 183.0, 244.0, 300.0]
        self.assertEqual(f02.coverage_short_steps(edge, 300), ["query"])
        self.assertEqual(f02.coverage_short_steps(gapped, 5), [])
        # The one-shot foreign check never counts as coverage.
        foreign_only = {"foreign": [0.0]}
        self.assertEqual(f02.coverage_short_steps(foreign_only, 300), [])

    def test_clock(self):
        self.assertEqual(f02.timing(None)["rto_seconds"], "not_measured")
        stamps = ["2026-02-01T"+t+":00Z" for t in ("10:00","10:15","14:15")]
        self.assertEqual(f02.timing(stamps), {"rpo_seconds":900,"rto_seconds":14400})
        with self.assertRaises(ValueError):
            f02.timing(stamps[::-1])
