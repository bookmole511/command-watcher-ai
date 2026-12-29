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
        self.assertEqual(apply_migrations(self.engine), [1, 2, 3])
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
        self.assertEqual(applied_versions(self.engine), [1, 2, 3])

    def test_v1_upgrades_history_only(self):
        from src.access.schema import alert_history
        with mock.patch.object(migrations, "MIGRATIONS", migrations.MIGRATIONS[:1]):
            apply_migrations(self.engine)
        alert_history.drop(self.engine)
        self.assertEqual(apply_migrations(self.engine), [2, 3])
        self.assertIn(alert_history.name, self.table_names())
        self.assertEqual(apply_migrations(self.engine), [])

    def test_upgrade_reviews(self):
        from src.access.schema import feedback_reviews
        with mock.patch.object(migrations, "MIGRATIONS", migrations.MIGRATIONS[:2]):
            apply_migrations(self.engine)
        feedback_reviews.drop(self.engine)
        self.assertEqual(apply_migrations(self.engine), [3])
        self.assertIn(feedback_reviews.name, self.table_names())

    def test_rerun_is_idempotent(self):
        apply_migrations(self.engine)
        self.assertEqual(apply_migrations(self.engine), [])
        with self.engine.connect() as conn:
            rows = conn.execute(select(schema_migrations)).all()
        self.assertEqual(len(rows), 3)

    def test_adopts_preexisting_tables_and_preserves_data(self):
        # Pre-migration deployment: admin init created auth tables only,
        # index tables missing, no version table.
        auth_metadata.create_all(self.engine)
        with self.engine.begin() as conn:
            conn.execute(insert(users).values(
                user_id="u1", username="analyst1", password_hash="x",
                created_at=NOW))
        self.assertEqual(apply_migrations(self.engine), [1, 2, 3])
        self.assertIn("index_deletions", self.table_names())
        with self.engine.connect() as conn:
            names = conn.execute(select(users.c.username)).scalars().all()
        self.assertEqual(names, ["analyst1"])
        self.assertEqual(current_version(self.engine), 3)

    def test_adopts_fully_provisioned_schema(self):
        auth_metadata.create_all(self.engine)
        index_metadata.create_all(self.engine)
        self.assertEqual(apply_migrations(self.engine), [1, 2, 3])
        self.assertEqual(apply_migrations(self.engine), [])

    def test_failed_migration_records_no_version(self):
        apply_migrations(self.engine)

        def broken(connection):
            connection.exec_driver_sql(
                "CREATE TABLE partial_ddl (id INTEGER)")
            raise RuntimeError("boom")

        with mock.patch.object(
                migrations, "MIGRATIONS",
                migrations.MIGRATIONS + ((4, "broken", broken),)):
            with self.assertRaises(RuntimeError):
                apply_migrations(self.engine)
        self.assertEqual(current_version(self.engine), 3)
        self.assertEqual(applied_versions(self.engine), [1, 2, 3])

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

    def test_repair_recreates_dropped_tables_when_version_current(self):
        # Regression (2026-12-29): after migration, dropping index_deletions
        # made the probe report schema_migration_required, but re-running
        # migrate did nothing because the version was already latest.
        event_metadata.create_all(self.engine)
        apply_migrations(self.engine)
        with self.engine.begin() as conn:
            conn.execute(insert(users).values(
                user_id="u1", username="analyst1", password_hash="x",
                created_at=NOW))
            conn.exec_driver_sql("DROP TABLE index_deletions")
        status = probe_database(self.engine)
        self.assertEqual((status.status, status.reason),
                         ("not_ready", "schema_migration_required"))
        with self.engine.begin() as conn:
            conn.exec_driver_sql("DROP TABLE watcher_sessions")
        result = apply_migrations(self.engine)
        self.assertEqual(list(result), [])
        self.assertEqual(set(result.repaired),
                         {"index_deletions", "watcher_sessions"})
        names = self.table_names()
        self.assertIn("index_deletions", names)
        self.assertIn("watcher_sessions", names)
        # Existing data and version rows are untouched.
        with self.engine.connect() as conn:
            usernames = conn.execute(
                select(users.c.username)).scalars().all()
            version_rows = conn.execute(select(schema_migrations)).all()
        self.assertEqual(usernames, ["analyst1"])
        self.assertEqual(len(version_rows), 3)
        self.assertEqual(probe_database(self.engine).status, "ready")
        # Still idempotent afterwards.
        result = apply_migrations(self.engine)
        self.assertEqual(list(result), [])
        self.assertEqual(result.repaired, ())

    def test_repair_recreates_dropped_triggers(self):
        apply_migrations(self.engine)
        with self.engine.begin() as conn:
            conn.exec_driver_sql(
                "DROP TRIGGER trg_watcher_case_evidence_no_update")
        result = apply_migrations(self.engine)
        self.assertEqual(list(result), [])
        self.assertEqual(result.repaired,
                         ("trg_watcher_case_evidence_no_update",))
        with self.engine.connect() as conn:
            triggers = conn.execute(text(
                "SELECT name FROM sqlite_master WHERE type='trigger'"
            )).scalars().all()
        self.assertEqual(len(triggers), 2)

    def test_admin_cli_exposes_migrate_and_schema_version(self):
        from src.access.admin import main
        with self.assertRaises(SystemExit) as caught:
            main(["--help"])
        self.assertEqual(caught.exception.code, 0)


if __name__ == "__main__":
    unittest.main()
