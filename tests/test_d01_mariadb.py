"""Optional MariaDB integration; only two explicitly named empty test schemas."""
from pathlib import Path
import unittest

from sqlalchemy import insert, inspect, select
from fastapi.testclient import TestClient

from src.access.db import configured_engine
from src.access.schema import AUTH_SCHEMA, auth_metadata, event_metadata, events, audit
from src.access.repository import ScopedRepository
from src.api.access import AccessStore
from src.api.main import create_app
from datetime import datetime

TEST_ENV = Path(__file__).resolve().parents[1] / ".env.d01-test"


@unittest.skipUnless(TEST_ENV.is_file(), "Provide project-local .env.d01-test with empty MariaDB test schemas")
class D01LiveMariaDBTests(unittest.TestCase):
    def test_scoped_login_history_revocation(self):
        engine = configured_engine(TEST_ENV)
        self.addCleanup(engine.dispose)
        detector_db = engine.url.database
        auth_db = engine.get_execution_options()["schema_translate_map"][AUTH_SCHEMA]
        if not all(name.startswith("watcher_d01_test_") for name in (detector_db,auth_db)):
            self.fail("D01 live test requires watcher_d01_test_* database names")
        with engine.connect() as conn:
            inspector = inspect(conn)
            for schema in (detector_db, auth_db):
                if inspector.get_table_names(schema=schema) or inspector.get_view_names(schema=schema):
                    self.fail("D01 live test requires two empty dedicated schemas")
        # Never create/drop a database. Only create/drop tables inside the
        # explicitly named empty fixture schemas.
        self.addCleanup(auth_metadata.drop_all, engine)
        self.addCleanup(event_metadata.drop_all, engine)
        auth_metadata.create_all(engine)
        event_metadata.create_all(engine)
        store = AccessStore(engine)
        uid = store.create_user("fixture", "synthetic test password")
        grant = store.grant(uid, scope_id="a",host_id=None,actor_id=None,role="analyst")
        with engine.begin() as conn:
            now = datetime(2026,1,1)
            for scope, event_id in (("a","a-event"),("b","b-event")):
                conn.execute(insert(events).values(scope_id=scope,event_id=event_id,
                    actor_id="x",host_id="h",actor_name="fixture",occurred_at=now,received_at=now,
                    command_redacted="synthetic",exit_code=0))
        with TestClient(create_app(store)) as client:
            login = client.post("/api/v2/auth/login",json={"username":"fixture","password":"synthetic test password"})
            self.assertEqual(login.status_code,200,login.text)
            token=login.json()["access_token"]
            headers={"Authorization":"Bearer "+token}
            self.assertEqual(client.get("/api/v2/events/summary",headers=headers).json()["total"],1)
            self.assertEqual(client.get("/api/v2/events/b-event",headers=headers).status_code,404)
            repo=ScopedRepository(store,store.authenticate(token,"fixture"),"fixture")
            saved=repo.save_summary()["analysis_id"]
            self.assertEqual(client.get("/api/v2/analyses/"+saved,headers=headers).status_code,200)
            self.assertTrue(store.revoke_grant(grant))
            self.assertEqual(client.get("/api/v2/analyses/"+saved,headers=headers).status_code,403)
            self.assertEqual(client.get("/api/v2/events",headers=headers).status_code,403)
        with engine.connect() as conn:
            self.assertIn("not_found_or_out_of_scope",set(conn.scalars(select(audit.c.reason))))
