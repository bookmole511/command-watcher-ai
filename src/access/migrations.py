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

Future schema changes append a new ``(version, name, function)`` entry to
``MIGRATIONS``; never edit a released migration. Each migration runs in one
transaction together with its version row, so a failure records nothing and
the next run retries it. (MariaDB DDL commits implicitly, so a crash
mid-migration can leave partial DDL behind; every migration must therefore
be safe to re-run, e.g. ``checkfirst`` creation.)
"""
from __future__ import annotations

from datetime import datetime, timezone

from sqlalchemy import Column, Integer, MetaData, Table, inspect, select

from src.access.schema import (
    AUTH_SCHEMA, OPTIONS, UTC_DT, auth_metadata,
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


# Append-only. Versions must be strictly increasing.
MIGRATIONS = (
    (1, "baseline_auth_and_index_tables", _migration_001),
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


def apply_migrations(engine) -> list[int]:
    """Apply pending migrations in order; return versions applied by this run.

    Idempotent: re-running with nothing pending returns ``[]`` and changes
    nothing. A migration that raises records no version row.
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
    return applied
