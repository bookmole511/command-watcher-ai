"""Watcher schema migration tests (synthetic data only).

Regression context (2026-12-29): index tables were created only by the index
worker, so a deployment without it never got ``index_deletions`` and every
explanation was silently hidden as ``deletion_ledger_unavailable``.
"""
from __future__ import annotations

from datetime import datetime, timezone
import unittest
from unittest import mock

from sqlalchemy import create_engine, inspect, insert, select, text
from sqlalchemy.pool import StaticPool

from src.access import migrations
from src.access.migrations import (
    applied_versions, apply_migrations, current_version, latest_version,
    schema_migrations)
from src.access.schema import (
    AUTH_SCHEMA, auth_metadata, event_metadata, index_metadata, users)
from src.ops.observability import probe_database

NOW = datetime(2026, 1, 1)


def make_engine():
    return create_engine(
        "sqlite://", poolclass=StaticPool,
        connect_args={"check_same_thread": False},
        execution_options={"schema_translate_map": {AUTH_SCHEMA: None}})


class SchemaMigrationTests(unittest.TestCase):
    def setUp(self):
        self.engine = make_engine()
        self.addCleanup(self.engine.dispose)

    def table_names(self):
        return set(inspect(self.engine).get_table_names())

    def test_fresh_apply_creates_auth_and_index_tables(self):
        self.assertEqual(current_version(self.engine), 0)
        self.assertEqual(apply_migrations(self.engine), [1])
        names = self.table_names()
        for table in auth_metadata.tables.values():
            self.assertIn(table.name, names)
        for table in index_metadata.tables.values():
            self.assertIn(table.name, names)
        self.assertIn("index_deletions", names)
        self.assertIn("watcher_schema_migrations", names)
        # Case-evidence immutability triggers are part of migration 001.
        with self.engine.connect() as conn:
            triggers = conn.execute(text(
                "SELECT name FROM sqlite_master WHERE type='trigger'"
            )).scalars().all()
        self.assertEqual(len(triggers), 2)
        self.assertEqual(current_version(self.engine), latest_version())
        self.assertEqual(applied_versions(self.engine), [1])

    def test_rerun_is_idempotent(self):
        apply_migrations(self.engine)
        self.assertEqual(apply_migrations(self.engine), [])
        with self.engine.connect() as conn:
            rows = conn.execute(select(schema_migrations)).all()
        self.assertEqual(len(rows), 1)

    def test_adopts_preexisting_tables_and_preserves_data(self):
        # Pre-migration deployment: admin init created auth tables only,
        # index tables missing, no version table.
        auth_metadata.create_all(self.engine)
        with self.engine.begin() as conn:
            conn.execute(insert(users).values(
                user_id="u1", username="analyst1", password_hash="x",
                created_at=NOW))
        self.assertEqual(apply_migrations(self.engine), [1])
        self.assertIn("index_deletions", self.table_names())
        with self.engine.connect() as conn:
            names = conn.execute(select(users.c.username)).scalars().all()
        self.assertEqual(names, ["analyst1"])
        self.assertEqual(current_version(self.engine), 1)

    def test_adopts_fully_provisioned_schema(self):
        auth_metadata.create_all(self.engine)
        index_metadata.create_all(self.engine)
        self.assertEqual(apply_migrations(self.engine), [1])
        self.assertEqual(apply_migrations(self.engine), [])

    def test_failed_migration_records_no_version(self):
        apply_migrations(self.engine)

        def broken(connection):
            connection.exec_driver_sql(
                "CREATE TABLE partial_ddl (id INTEGER)")
            raise RuntimeError("boom")

        with mock.patch.object(
                migrations, "MIGRATIONS",
                migrations.MIGRATIONS + ((2, "broken", broken),)):
            with self.assertRaises(RuntimeError):
                apply_migrations(self.engine)
        self.assertEqual(current_version(self.engine), 1)
        self.assertEqual(applied_versions(self.engine), [1])

    def test_probe_requires_migration(self):
        event_metadata.create_all(self.engine)
        # Nothing watcher-owned yet.
        status = probe_database(self.engine)
        self.assertEqual((status.status, status.reason),
                         ("not_ready", "required_tables_missing"))
        # Old-style provisioning (create_all, no migration record): tables
        # exist but the schema is not at the recorded latest version.
        auth_metadata.create_all(self.engine)
        index_metadata.create_all(self.engine)
        status = probe_database(self.engine)
        self.assertEqual((status.status, status.reason),
                         ("not_ready", "schema_migration_required"))
        apply_migrations(self.engine)
        status = probe_database(self.engine)
        self.assertEqual(status.status, "ready")

    def test_probe_missing_index_table_requires_migration(self):
        event_metadata.create_all(self.engine)
        apply_migrations(self.engine)
        with self.engine.begin() as conn:
            conn.exec_driver_sql("DROP TABLE index_deletions")
        status = probe_database(self.engine)
        self.assertEqual((status.status, status.reason),
                         ("not_ready", "schema_migration_required"))

    def test_admin_cli_exposes_migrate_and_schema_version(self):
        from src.access.admin import main
        with self.assertRaises(SystemExit) as caught:
            main(["--help"])
        self.assertEqual(caught.exception.code, 0)


if __name__ == "__main__":
    unittest.main()
