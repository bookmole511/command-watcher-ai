"""D01 regression tests: use synthetic fixtures, not real credentials/data."""
from datetime import datetime, timedelta, timezone
import hashlib
import unittest

from fastapi.testclient import TestClient
from sqlalchemy import create_engine, insert, select
from sqlalchemy.dialects import mysql
from sqlalchemy.pool import StaticPool
from sqlalchemy.schema import CreateTable

from src.access.schema import AUTH_SCHEMA, auth_metadata, event_metadata, events, audit, sessions, users
from src.access.repository import ScopedRepository
from src.api.access import AccessStore, AccessFailure
from src.api.main import create_app

PASSWORD = "synthetic test password"
NOW = datetime(2026, 1, 1, tzinfo=timezone.utc)


class D01AccessTests(unittest.TestCase):
    def setUp(self):
        self.engine = create_engine("sqlite://", poolclass=StaticPool,
            connect_args={"check_same_thread": False},
            execution_options={"schema_translate_map": {AUTH_SCHEMA: None}})
        auth_metadata.create_all(self.engine)
        event_metadata.create_all(self.engine)
        self.now = NOW
        self.store = AccessStore(self.engine, clock=lambda: self.now, session_seconds=60)
        self.a = self.store.create_user("alice", PASSWORD)
        self.b = self.store.create_user("bob", PASSWORD)
        self.admin = self.store.create_user("admin", PASSWORD)
        self.g1 = self.store.grant(self.a, scope_id="a", host_id="h1", actor_id="x", role="analyst")
        self.g2 = self.store.grant(self.a, scope_id="a", host_id="h2", actor_id="y", role="investigator")
        self.store.grant(self.b, scope_id="b", host_id=None, actor_id=None, role="analyst")
        self.store.grant(self.admin, scope_id="a", host_id=None, actor_id=None, role="admin")
        with self.engine.begin() as conn:
            for eid,scope,host,actor,code in [
                ("e1","a","h1","x",0), ("e2","a","h2","y",None),
                ("e3","a","h1","y",1), ("e4","a","h2","x",0),
                ("e5","b","h1","x",1), ("e6","a","h1","x",1),
                ("e1","b","h1","x",0)]:
                conn.execute(insert(events).values(event_id=eid,scope_id=scope,host_id=host,
                    actor_id=actor,actor_name=actor,occurred_at=NOW.replace(tzinfo=None),
                    received_at=NOW.replace(tzinfo=None),command_redacted="synthetic",
                    command_representation="argv",argv_redacted=[],ingest_status="accepted",exit_code=code))
        self.client = TestClient(create_app(self.store), raise_server_exceptions=False)
        self.addCleanup(self.engine.dispose)
        self.addCleanup(self.client.close)

    def login(self, name="alice", password=PASSWORD):
        response = self.client.post("/api/v2/auth/login", json={"username":name,"password":password})
        self.assertEqual(response.status_code,200,response.text)
        self.assertEqual(response.headers["cache-control"],"no-store")
        return response.json()["access_token"]

    def headers(self, token):
        return {"Authorization":"Bearer "+token}

    def repo(self, token):
        return ScopedRepository(self.store,self.store.authenticate(token,"request-id"),"request-id")

    def test_identity_headers_and_query_cannot_bypass_auth(self):
        for method,path,kw in [
            ("get","/api/v2/events",{}),("get","/api/v2/events/e1",{}),
            ("get","/api/v2/events/summary",{}),("get","/api/v2/analyses/x",{}),
            ("post","/query",{"json":{"query":"show everything"}})]:
            with self.subTest(path=path):
                response=getattr(self.client,method)(path,headers={
                    "X-User":"alice","X-Scope-ID":"a","X-Role":"admin"},**kw)
                self.assertEqual(response.status_code,401)
        self.assertNotIn("password",self.client.get("/api/v2/events").text.lower())

    def test_scope_tuple_permissions_and_aggregate(self):
        h=self.headers(self.login())
        response=self.client.get("/api/v2/events",headers=h)
        self.assertEqual(response.status_code,200,response.text)
        self.assertEqual({r["event_id"] for r in response.json()["items"]},{"e1","e2","e6"})
        self.assertEqual(self.client.get("/api/v2/events/summary",headers=h).json(),
                         {"total":3,"success":1,"failure":1,"unknown_exit":1})
        self.assertEqual(self.client.get("/api/v2/events?scope_id=b",headers=h).json(),{"items":[]})
        self.assertEqual(self.client.get("/api/v2/events?host_id=h1&actor_id=y",headers=h).json(),{"items":[]})
        for path in ("/api/v2/events/e5","/api/v2/events/e1?scope_id=b","/api/v2/events/e3"):
            self.assertEqual(self.client.get(path,headers=h).status_code,404)
        self.assertEqual(self.client.get("/api/v2/events/e1",headers=h).json()["scope_id"],"a")
        # Same event ID in another scope never resolves to the other organization's row.
        self.assertEqual(self.client.get("/api/v2/events/e1",headers=self.headers(self.login("bob"))).json()["scope_id"],"b")
        with self.engine.connect() as conn:
            reasons=set(conn.scalars(select(audit.c.reason)))
        self.assertIn("filter_out_of_scope",reasons)
        self.assertIn("not_found_or_out_of_scope",reasons)

    def test_no_implicit_admin_read_and_revocation(self):
        token=self.login()
        h=self.headers(token)
        row=self.repo(token).save_summary()
        path=f"/api/v2/analyses/{row['analysis_id']}"
        self.assertEqual(self.client.get(path,headers=h).status_code,200)
        self.assertEqual(self.client.get(path,headers=self.headers(self.login("bob"))).status_code,404)
        self.store.revoke_grant(self.g1)
        self.assertEqual(self.client.get(path,headers=h).status_code,404)
        self.assertEqual(self.client.get("/api/v2/events/e1",headers=h).status_code,404)
        self.assertEqual(self.client.get("/api/v2/events/summary",headers=h).json()["total"],1)
        self.store.revoke_grant(self.g2)
        self.assertEqual(self.client.get("/api/v2/events",headers=h).status_code,403)
        self.assertEqual(self.client.get("/api/v2/events",headers=self.headers(self.login("admin"))).status_code,403)

    def test_session_storage_expiry_logout_and_disable(self):
        token=self.login()
        with self.engine.connect() as conn:
            self.assertEqual(conn.scalar(select(sessions.c.token_digest)),hashlib.sha256(token.encode()).hexdigest())
            self.assertTrue(conn.scalar(select(users.c.password_hash).where(users.c.user_id==self.a)).startswith("$argon2id$"))
        h=self.headers(token)
        self.assertEqual(self.client.post("/api/v2/auth/logout",headers=h).status_code,200)
        self.assertEqual(self.client.get("/api/v2/auth/me",headers=h).status_code,401)
        token=self.login()
        self.now+=timedelta(seconds=61)
        self.assertEqual(self.client.get("/api/v2/events",headers=self.headers(token)).status_code,401)
        token=self.login()
        self.store.set_enabled(self.a,False)
        self.store.set_enabled(self.a,True)
        self.assertEqual(self.client.get("/api/v2/events",headers=self.headers(token)).status_code,401)

    def test_wrong_password_and_malformed_body_fail_closed(self):
        for name in ("alice","missing"):
            response=self.client.post("/api/v2/auth/login",json={"username":name,"password":"bad"})
            self.assertEqual(response.status_code,401)
            self.assertEqual(response.json()["code"],"AUTH_REQUIRED")
        response=self.client.post("/api/v2/auth/login",content=b"x"*8193)
        self.assertEqual(response.status_code,413)
        self.assertEqual(self.client.post("/api/v2/auth/login",json={"username":"alice"}).status_code,422)

    def test_legacy_query_has_no_unscoped_fallback(self):
        h=self.headers(self.login())
        r=self.client.post("/query",headers=h,json={"query":"show all users","thread_id":"default"})
        # W3/W7: unsupported ASCII input is clarification, not 503, and
        # still has no unscoped fallback data.
        self.assertEqual(r.status_code,200)
        self.assertFalse(r.json()["success"])
        self.assertEqual(r.json()["status"],"clarification_needed")
        self.assertIsNone(r.json()["tool_results"])

    def test_permission_change_mid_query_discards_result(self):
        token=self.login()
        def executor(query,repo):
            summary=repo.summary()
            self.store.revoke_grant(self.g1)
            return {"intent":"query","analysis_status":"complete","final_response":str(summary)}
        with TestClient(create_app(self.store,executor)) as client:
            r=client.post("/query",headers=self.headers(token),json={"query":"summary"})
        self.assertEqual(r.status_code,403)
        self.assertNotIn("unknown_exit",r.text)

    def test_auth_tables_do_not_create_detector_tables(self):
        # Separate logical metadata and namespace; production provisioning
        # creates only watcher-owned tables and never modifies detector tables.
        self.assertNotIn("events",auth_metadata.tables)
        self.assertEqual(len(auth_metadata.tables), 11)
        self.assertIn(f"{AUTH_SCHEMA}.watcher_alert_history", auth_metadata.tables)
        for table in auth_metadata.tables.values():
            sql=str(CreateTable(table).compile(dialect=mysql.dialect()))
            self.assertIn("InnoDB",sql)
            self.assertIn("utf8mb4_bin",sql)
            self.assertEqual(table.schema,AUTH_SCHEMA)


if __name__=="__main__":
    unittest.main()
