"""F02 uses synthetic data and an isolated, file-backed SQLite database."""
from argparse import Namespace
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import patch

from sqlalchemy import create_engine, select

from harness import f02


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

    def test_clock(self):
        self.assertEqual(f02.timing(None)["rto_seconds"], "not_measured")
        stamps = ["2026-02-01T"+t+":00Z" for t in ("10:00","10:15","14:15")]
        self.assertEqual(f02.timing(stamps), {"rpo_seconds":900,"rto_seconds":14400})
        with self.assertRaises(ValueError):
            f02.timing(stamps[::-1])
