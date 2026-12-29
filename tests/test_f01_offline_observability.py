"""F01 offline install/observability tests (synthetic data only)."""
from __future__ import annotations

import asyncio
from datetime import datetime, timedelta, timezone
import hashlib
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import unittest
import zipfile

from fastapi.testclient import TestClient
from sqlalchemy import create_engine, insert
from sqlalchemy.pool import StaticPool

from src.access.schema import (AUTH_SCHEMA, auth_metadata, detections,
                               event_metadata, explanations, index_metadata,
                               index_runs)
from src.api.access import AccessStore
from src.api.main import create_app
from src.ops.offline_bundle import (BundleError, build_bundle, install_bundle,
                                    verify_bundle)
from src.ops.observability import (STARTUP_ORDER, collect_metrics,
                                   probe_api, probe_vector, render_prometheus,
                                   run_startup_sequence)

NOW = datetime(2026, 1, 1, tzinfo=timezone.utc)
PASSWORD = "synthetic-password-1"


def make_wheel(path: Path, name="synthetic_pkg", version="1.0"):
    dist = f"{name}-{version}.dist-info"
    with zipfile.ZipFile(path, "w") as z:
        z.writestr(f"{name}/__init__.py", "VALUE = 1\n")
        z.writestr(f"{dist}/METADATA",
                   f"Metadata-Version: 2.1\nName: {name}\nVersion: {version}\n")
        z.writestr(f"{dist}/WHEEL", "Wheel-Version: 1.0\nRoot-Is-Purelib: true\n"
                                    "Tag: py3-none-any\n")
        z.writestr(f"{dist}/RECORD", "")
    return path


class BundleTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.wheels = self.root / "wheels-src"; self.wheels.mkdir()
        make_wheel(self.wheels / "synthetic_pkg-1.0-py3-none-any.whl")
        self.gguf = self.root / "approved.gguf"; self.gguf.write_bytes(b"GGUF-synthetic")
        self.static = self.root / "static-src"; self.static.mkdir()
        (self.static / "app.css").write_text("body{}\n")
        self.bundle = self.root / "bundle"
        self.manifest = build_bundle(
            self.bundle, release_version="2026.12.26", commit="a" * 40,
            wheel_dir=self.wheels, gguf_model=self.gguf, static_dir=self.static,
            licenses=[{"name": "x", "license": "MIT"}],
            model_terms=[{"name": "approved-gguf", "terms": "synthetic"}])

    def test_manifest_schema_and_gguf_kind(self):
        self.assertEqual(self.manifest["schema_version"], 1)
        kinds = {f["path"]: f["kind"] for f in self.manifest["files"]}
        self.assertEqual(kinds["models/gguf/approved.gguf"], "gguf_model")
        self.assertTrue(self.manifest["optional_components"]
                        ["shared_llama_server"]["single_server"])
        verify_bundle(self.bundle)

    def test_hash_mismatch_missing_unlisted_and_target(self):
        target = self.bundle / "static" / "app.css"
        original = target.read_bytes()
        target.write_bytes(b"tampered!")
        with self.assertRaises(BundleError):
            verify_bundle(self.bundle)
        target.write_bytes(original)
        (self.bundle / "extra.txt").write_text("x")
        with self.assertRaises(BundleError):
            verify_bundle(self.bundle)
        (self.bundle / "extra.txt").unlink()
        target.unlink()
        with self.assertRaises(BundleError):
            verify_bundle(self.bundle)
        target.write_bytes(original)
        with self.assertRaises(BundleError):
            verify_bundle(self.bundle, target={"os": "plan9", "arch": "x", "python": "3.12"})

    def test_path_escape_and_symlink_escape_rejected(self):
        manifest_path = self.bundle / "manifest.json"
        manifest = json.loads(manifest_path.read_text())
        manifest["files"].append({"path": "../escape.txt", "size": 1,
                                  "sha256": "0" * 64, "kind": "static_asset"})
        manifest_path.write_text(json.dumps(manifest))
        with self.assertRaises(BundleError):
            verify_bundle(self.bundle)
        manifest["files"].pop()
        manifest_path.write_text(json.dumps(manifest))
        outside = self.root / "outside.css"; outside.write_text("body{}\n")
        link = self.bundle / "static" / "app.css"
        link.unlink(); link.symlink_to(outside)
        with self.assertRaises(BundleError):
            verify_bundle(self.bundle)

    def test_install_reinstall_preserves_and_no_network(self):
        project = self.root / "project"; project.mkdir()
        (project / "requirements-d01.txt").write_text("synthetic-pkg==1.0\n")
        (project / ".env").write_text("DB_PASSWORD=keep-me\n")
        (project / "data").mkdir()
        (project / "data" / "keep.txt").write_text("analysis")
        attempts = []
        real_connect = socket.socket.connect
        def counting(self_sock, address):
            attempts.append(address)
            return real_connect(self_sock, address)
        socket.socket.connect = counting
        try:
            report = install_bundle(self.bundle, project)
            again = install_bundle(self.bundle, project)
        finally:
            socket.socket.connect = real_connect
        self.assertEqual(attempts, [])
        self.assertEqual(report.external_connections, 0)
        self.assertIn("models/gguf/approved.gguf", report.copied)
        self.assertEqual(again.copied, ())
        self.assertEqual((project / ".env").read_text(), "DB_PASSWORD=keep-me\n")
        self.assertEqual((project / "data" / "keep.txt").read_text(), "analysis")
        venv_python = project / ".venv" / "bin" / "python"
        out = subprocess.run([str(venv_python), "-c",
                              "import synthetic_pkg; print(synthetic_pkg.VALUE)"],
                             capture_output=True, text=True)
        self.assertEqual(out.stdout.strip(), "1")

    def test_pip_failure_never_falls_back_online(self):
        project = self.root / "project2"; project.mkdir()
        (project / "requirements-d01.txt").write_text("missing-pkg==9.9\n")
        calls = []
        def runner(cmd, **kw):
            calls.append(cmd)
            if "venv" in cmd:
                venv = Path(cmd[-1]); (venv / "bin").mkdir(parents=True)
                (venv / "bin" / "python").write_text("")
                return subprocess.CompletedProcess(cmd, 0)
            return subprocess.CompletedProcess(cmd, 1)
        with self.assertRaises(BundleError):
            install_bundle(self.bundle, project, runner=runner)
        pip_calls = [c for c in calls if "pip" in c]
        self.assertTrue(pip_calls and all("--no-index" in c for c in pip_calls))


class FakeLlama:
    def __init__(self, healthy): self.healthy = healthy
    async def health(self): return self.healthy


class FakeIndex:
    """Usable vector index stand-in (W23: existence alone is not ready)."""
    def count(self): return 0


class StartupAndMetricsTests(unittest.TestCase):
    def setUp(self):
        self.engine = create_engine("sqlite://", poolclass=StaticPool,
            connect_args={"check_same_thread": False},
            execution_options={"schema_translate_map": {AUTH_SCHEMA: None}})
        auth_metadata.create_all(self.engine)
        event_metadata.create_all(self.engine)
        index_metadata.create_all(self.engine)
        self.store = AccessStore(self.engine, clock=lambda: NOW)
        self.addCleanup(self.engine.dispose)

    def test_startup_order_and_llama_degraded_only_optional(self):
        app = create_app(self.store, investigation_index=FakeIndex(),
                         inference_client=FakeLlama(False))
        with TestClient(app, raise_server_exceptions=False) as client:
            self.assertEqual(app.state.startup_order, STARTUP_ORDER)
            statuses = app.state.startup_components
            self.assertEqual(statuses["database"].status, "ready")
            self.assertEqual(statuses["detection"].status, "ready")
            self.assertEqual(statuses["api"].status, "ready")
            self.assertEqual(statuses["optional"].status, "degraded")
            self.assertEqual(client.get("/health/live").json(), {"status": "ok"})
            self.assertEqual(client.get("/health/llm").status_code, 503)

    def test_startup_bootstraps_missing_deletion_ledger(self):
        # Regression (2026-12-29 VM web-use): without the index worker,
        # index_deletions never existed and every explanation was hidden
        # as deletion_ledger_unavailable. Startup must create it.
        from sqlalchemy import inspect
        from src.access.schema import index_deletions
        index_deletions.drop(self.engine)
        self.assertNotIn("index_deletions", inspect(self.engine).get_table_names())
        app = create_app(self.store, investigation_index=FakeIndex(),
                         inference_client=FakeLlama(True))
        asyncio.run(run_startup_sequence(app))
        self.assertTrue(app.state.index_tables_ready)
        self.assertIn("index_deletions", inspect(self.engine).get_table_names())

    def test_disabled_optional_and_db_failure_gates_later_stages(self):
        app = create_app(self.store, investigation_index=FakeIndex(),
                         inference_client=FakeLlama(True))
        app.state.inference = None
        statuses = asyncio.run(run_startup_sequence(app))
        self.assertEqual(statuses["optional"].status, "disabled")

        broken = create_engine("sqlite:////nonexistent-dir-xyz/db.sqlite")
        store = AccessStore(broken, clock=lambda: NOW)
        app2 = create_app(store, investigation_index=FakeIndex(),
                          inference_client=FakeLlama(True))
        statuses2 = asyncio.run(run_startup_sequence(app2))
        self.assertEqual(statuses2["database"].status, "not_ready")
        # W26: later checks are skipped, not run and not ready.
        for name in ("vector", "detection", "api"):
            self.assertEqual(statuses2[name].status, "skipped", name)
            self.assertEqual(statuses2[name].reason, "database_not_ready")
        broken.dispose()

    def test_missing_model_and_static_assets(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self.assertEqual(probe_vector(None, vector_dir=root / "v",
                             embedding_dir=root / "m",
                             require_embedding_model=True).reason,
                             "embedding_model_missing")
            self.assertEqual(probe_api(templates=root, static=root / "s").reason,
                             "template_missing")
            (root / "index.html").write_text("x")
            self.assertEqual(probe_api(templates=root, static=root / "s").reason,
                             "static_assets_missing")

    def test_metrics_retries_undetermined_unavailable(self):
        naive = NOW.replace(tzinfo=None)
        with self.engine.begin() as conn:
            conn.execute(insert(index_runs).values(
                started_at=naive - timedelta(seconds=30),
                finished_at=naive - timedelta(seconds=10), status="complete"))
            for i, (status, attempts) in enumerate(
                    [("queued", 0), ("verified", 1), ("verified", 1),
                     ("retry_pending", 3)]):
                conn.execute(insert(explanations).values(
                    explanation_id=f"e{i}", analysis_id="a", owner_id="o",
                    status=status, attempt_count=attempts, max_attempts=3,
                    created_at=naive - timedelta(seconds=60),
                    updated_at=naive - timedelta(seconds=5)))
            for i, status in enumerate(["complete", "partial", "unavailable", "complete"]):
                conn.execute(insert(detections).values(
                    scope_id="s", detection_id=f"d{i}", event_id=f"ev{i}",
                    generation="g", rule_version="1", status=status,
                    created_at=naive))
        snap = collect_metrics(self.engine, now=naive, vector_dir=Path("/nonexistent-xyz"))
        self.assertEqual(snap.retries_total, 2)  # first attempts not retries
        self.assertEqual(snap.pending_jobs, 2)
        self.assertEqual(snap.oldest_pending_job_age_seconds, 60)
        self.assertEqual(snap.undetermined_rate, 0.5)
        self.assertEqual(snap.index_worker_heartbeat_age_seconds, 10)
        self.assertIsNone(snap.vector_bytes)
        self.assertEqual(snap.as_dict()["vector_bytes"], "unavailable")
        rendered = render_prometheus(snap)
        self.assertIn("watcher_retries_total 2.0", rendered)
        self.assertNotIn("watcher_vector_bytes", rendered)
        self.assertNotIn("synthetic", rendered)

    def test_admin_only_metrics_and_dashboard(self):
        admin = self.store.create_user("admin", PASSWORD)
        analyst = self.store.create_user("analyst", PASSWORD)
        self.store.grant(admin, scope_id="a", host_id=None, actor_id=None, role="admin")
        self.store.grant(analyst, scope_id="a", host_id=None, actor_id=None, role="analyst")
        app = create_app(self.store, investigation_index=FakeIndex(),
                         inference_client=FakeLlama(True))
        with TestClient(app, raise_server_exceptions=False) as client:
            for path in ("/api/v2/ops/metrics", "/api/v2/ops/metrics/prometheus",
                         "/ops/dashboard"):
                self.assertEqual(client.get(path).status_code, 401, path)
            def login(name):
                r = client.post("/api/v2/auth/login",
                                json={"username": name, "password": PASSWORD})
                return {"Authorization": "Bearer " + r.json()["access_token"]}
            self.assertEqual(client.get("/api/v2/ops/metrics",
                                        headers=login("analyst")).status_code, 403)
            headers = login("admin")
            body = client.get("/api/v2/ops/metrics", headers=headers)
            self.assertEqual(body.status_code, 200)
            self.assertNotIn("admin", body.text)
            prom = client.get("/api/v2/ops/metrics/prometheus", headers=headers)
            self.assertEqual(prom.status_code, 200)
            dash = client.get("/ops/dashboard", headers=headers)
            self.assertEqual(dash.status_code, 200)
            self.assertIn("Content-Security-Policy", dash.headers)
            self.assertNotIn("http://", dash.text)
            self.assertNotIn("https://", dash.text)

    def test_no_external_assets_in_templates_or_static(self):
        root = Path(__file__).resolve().parents[1]
        for base in (root / "templates", root / "src" / "api" / "static"):
            for path in base.rglob("*"):
                if path.is_file():
                    text = path.read_text(encoding="utf-8", errors="ignore")
                    self.assertNotIn("http://", text, str(path))
                    self.assertNotIn("https://", text, str(path))
                    self.assertNotIn("@import", text, str(path))


if __name__ == "__main__":
    unittest.main()
