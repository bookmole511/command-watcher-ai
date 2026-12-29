"""Versioned schema migrations for watcher-owned tables.

Watcher owns only the tables in ``WATCHER_AUTH_DB``: the auth/case tables
(``auth_metadata``) and the investigation-index tables (``index_metadata``,
including the ``index_deletions`` deletion ledger). Detector Alembic owns
the shared events/detections/alerts tables; nothing here creates or alters
them.

History: these tables used to be created ad hoc -- auth/case tables by
``admin init`` (bare ``create_all``) and index tables only when the index
worker happened to run. A deployment without the index worker therefore
never got ``index_deletions`` and explanation display silently failed
closed with ``deletion_ledger_unavailable`` (found 2026-12-29). Migrations
make provisioning explicit, ordered, and checkable:

- ``admin init`` / ``admin migrate`` apply pending migrations.
- Startup probes stay read-only: they never migrate, they report
  ``schema_migration_required`` when the recorded version is behind.
- Migration 001 adopts pre-existing deployments: tables that already exist
  are kept as-is, missing ones are created, then version 1 is recorded.
- Repair: every ``apply_migrations`` run also recreates watcher-owned
  tables/triggers that are missing even when the recorded version is
  already latest (e.g. ``index_deletions`` dropped by hand), so the
  ``schema_migration_required`` probe guidance -- run ``admin migrate`` --
  actually heals the schema. Repair only creates missing objects; it never
  alters existing tables, data, or version rows, and does not mask other
  schema drift (changed columns stay changed and probes keep failing).

Future schema changes append a new ``(version, name, function)`` entry to
``MIGRATIONS``; never edit a released migration. Each migration runs in one
transaction together with its version row, so a failure records nothing and
the next run retries it. (MariaDB DDL commits implicitly, so a crash
mid-migration can leave partial DDL behind; every migration must therefore
be safe to re-run, e.g. ``checkfirst`` creation.)
"""
from __future__ import annotations

from datetime import datetime, timezone

from sqlalchemy import Column, Integer, MetaData, Table, inspect, select, text

from src.access.schema import (
    AUTH_SCHEMA, OPTIONS, UTC_DT, auth_metadata, alert_history, feedback_reviews,
    ensure_case_evidence_immutable, index_metadata,
)

_migration_metadata = MetaData(schema=AUTH_SCHEMA)

schema_migrations = Table(
    "watcher_schema_migrations", _migration_metadata,
    Column("version", Integer, primary_key=True),
    Column("applied_at", UTC_DT, nullable=False),
    **OPTIONS)


def _migration_001(connection):
    """Baseline: all watcher-owned auth/case and index tables + triggers."""
    auth_metadata.create_all(connection, checkfirst=True)
    index_metadata.create_all(connection, checkfirst=True)
    ensure_case_evidence_immutable(connection)


def _migration_002(connection):
    alert_history.create(connection, checkfirst=True)


def _migration_003(connection):
    feedback_reviews.create(connection, checkfirst=True)


# Append-only. Versions must be strictly increasing.
MIGRATIONS = (
    (1, "baseline_auth_and_index_tables", _migration_001),
    (2, "alert_history", _migration_002),
    (3, "feedback_reviews", _migration_003),
)


def latest_version() -> int:
    return MIGRATIONS[-1][0]


def _version_table_present(connection) -> bool:
    inspector = inspect(connection)
    if connection.dialect.name == "sqlite":
        return schema_migrations.name in inspector.get_table_names()
    translate = connection.get_execution_options().get(
        "schema_translate_map") or {}
    auth_schema = translate.get(AUTH_SCHEMA, AUTH_SCHEMA)
    return schema_migrations.name in inspector.get_table_names(
        schema=auth_schema)


def applied_versions(engine) -> list[int]:
    """Recorded migration versions, ascending. Read-only; [] if unprovisioned."""
    with engine.connect() as connection:
        if not _version_table_present(connection):
            return []
        rows = connection.execute(
            select(schema_migrations.c.version)
            .order_by(schema_migrations.c.version)).scalars().all()
    return list(rows)


def current_version(engine) -> int:
    """Highest applied migration version, 0 when none. Read-only."""
    versions = applied_versions(engine)
    return versions[-1] if versions else 0


class MigrationResult(list):
    """Versions applied by one run, plus objects repaired by that run.

    Behaves as the plain ``list[int]`` of applied versions for existing
    callers; ``repaired`` names watcher-owned tables/triggers that were
    missing and got recreated.
    """

    def __init__(self, applied=(), repaired=()):
        super().__init__(applied)
        self.repaired = tuple(repaired)


def _auth_table_names(connection) -> set[str]:
    inspector = inspect(connection)
    if connection.dialect.name == "sqlite":
        return set(inspector.get_table_names())
    translate = connection.get_execution_options().get(
        "schema_translate_map") or {}
    auth_schema = translate.get(AUTH_SCHEMA, AUTH_SCHEMA)
    return set(inspector.get_table_names(schema=auth_schema))


def _trigger_names(connection) -> set[str]:
    if connection.dialect.name == "sqlite":
        rows = connection.execute(text(
            "SELECT name FROM sqlite_master WHERE type='trigger'"
        )).scalars().all()
    else:
        translate = connection.get_execution_options().get(
            "schema_translate_map") or {}
        auth_schema = translate.get(AUTH_SCHEMA, AUTH_SCHEMA)
        rows = connection.execute(text(
            "SELECT TRIGGER_NAME FROM information_schema.TRIGGERS "
            "WHERE TRIGGER_SCHEMA = :schema"), {"schema": auth_schema}
        ).scalars().all()
    return {name for name in rows
            if name.startswith("trg_watcher_case_evidence_")}


def repair_missing_objects(engine) -> list[str]:
    """Recreate missing watcher-owned tables/triggers; return their names.

    Only missing objects are created (``checkfirst``); existing tables,
    data, and version rows are untouched.
    """
    repaired = []
    with engine.begin() as connection:
        present = _auth_table_names(connection)
        for metadata in (auth_metadata, index_metadata):
            missing = [table for table in metadata.tables.values()
                       if table.name not in present]
            if missing:
                metadata.create_all(connection, tables=missing,
                                    checkfirst=True)
                repaired.extend(table.name for table in missing)
        triggers_before = _trigger_names(connection)
        ensure_case_evidence_immutable(connection)
        repaired.extend(sorted(_trigger_names(connection) - triggers_before))
    return repaired


def apply_migrations(engine) -> MigrationResult:
    """Apply pending migrations in order, then repair missing objects.

    Returns a ``MigrationResult``: the versions applied by this run (a
    plain list for existing callers) with ``.repaired`` naming any
    watcher-owned tables/triggers recreated because they were missing
    despite the recorded version being current. Idempotent: re-running
    with nothing pending and nothing missing returns ``[]`` with
    ``repaired == ()`` and changes nothing. A migration that raises
    records no version row.
    """
    _migration_metadata.create_all(engine, checkfirst=True)
    done = set(applied_versions(engine))
    applied = []
    for version, _name, migrate in MIGRATIONS:
        if version in done:
            continue
        with engine.begin() as connection:
            migrate(connection)
            connection.execute(schema_migrations.insert().values(
                version=version,
                applied_at=datetime.now(timezone.utc).replace(tzinfo=None)))
        applied.append(version)
    repaired = repair_missing_objects(engine)
    return MigrationResult(applied, repaired)
