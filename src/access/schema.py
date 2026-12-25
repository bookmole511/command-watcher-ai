"""Watcher-owned auth tables and read-only metadata for detector-owned events.

Provision only auth_metadata explicitly. Never create or migrate shared events
through this repository: detector Alembic owns that table.
"""
from sqlalchemy import (
    Boolean, Column, DateTime, ForeignKey, Integer, JSON, Index, MetaData,
    String, Table, Text, text, CheckConstraint,
)
from sqlalchemy.dialects import mysql

AUTH_SCHEMA = "watcher_auth"  # symbolic name translated to configured DB
auth_metadata = MetaData(schema=AUTH_SCHEMA)
event_metadata = MetaData()
UTC_DT = DateTime().with_variant(mysql.DATETIME(fsp=6), "mysql", "mariadb")
OPTIONS = dict(mariadb_engine="InnoDB", mariadb_charset="utf8mb4",
               mariadb_collate="utf8mb4_bin", mysql_engine="InnoDB",
               mysql_charset="utf8mb4", mysql_collate="utf8mb4_bin")

users = Table("watcher_users", auth_metadata,
    Column("user_id", String(36), primary_key=True),
    Column("username", String(64), nullable=False, unique=True),
    Column("password_hash", String(255), nullable=False),
    Column("enabled", Boolean, nullable=False, server_default=text("1")),
    Column("access_version", Integer, nullable=False, server_default=text("1")),
    Column("failed_attempts", Integer, nullable=False, server_default=text("0")),
    Column("locked_until", UTC_DT),
    Column("created_at", UTC_DT, nullable=False),
    **OPTIONS)
sessions = Table("watcher_sessions", auth_metadata,
    Column("token_digest", String(64), primary_key=True),
    Column("user_id", String(36), ForeignKey(f"{AUTH_SCHEMA}.watcher_users.user_id"), nullable=False),
    Column("created_at", UTC_DT, nullable=False),
    Column("expires_at", UTC_DT, nullable=False),
    Column("revoked_at", UTC_DT),
    Index("ix_watcher_session_user", "user_id", "expires_at"), **OPTIONS)
grants = Table("watcher_grants", auth_metadata,
    Column("grant_id", String(36), primary_key=True),
    Column("user_id", String(36), ForeignKey(f"{AUTH_SCHEMA}.watcher_users.user_id"), nullable=False),
    Column("scope_id", String(128), nullable=False),
    # NULL means an EXPLICIT operator-approved wildcard within the scope.
    Column("host_id", String(128)),
    Column("actor_id", String(128)),
    Column("role", String(32), nullable=False),
    Column("enabled", Boolean, nullable=False, server_default=text("1")),
    Column("created_at", UTC_DT, nullable=False),
    CheckConstraint("role IN ('analyst','investigator','assigner','baseline_approver','admin')",
                    name="ck_watcher_grant_role"),
    Index("ix_watcher_grant_user", "user_id", "enabled", "scope_id"), **OPTIONS)
audit = Table("watcher_access_audit", auth_metadata,
    Column("audit_id", String(36), primary_key=True),
    Column("principal_id", String(36)),
    Column("operation", String(64), nullable=False),
    Column("outcome", String(32), nullable=False),
    Column("reason", String(64)),
    Column("request_id", String(36), nullable=False),
    Column("occurred_at", UTC_DT, nullable=False),
    Index("ix_watcher_audit_time", "occurred_at", "audit_id"), **OPTIONS)
analyses = Table("watcher_analysis_history", auth_metadata,
    Column("analysis_id", String(36), primary_key=True),
    Column("owner_id", String(36), ForeignKey(f"{AUTH_SCHEMA}.watcher_users.user_id"), nullable=False),
    Column("access_version", Integer, nullable=False),
    Column("grant_digest", String(64), nullable=False),
    Column("result", JSON(none_as_null=True), nullable=False),
    Column("created_at", UTC_DT, nullable=False),
    Index("ix_watcher_analysis_owner", "owner_id", "created_at"), **OPTIONS)

# Exact detector B01 column names, projection only; write ownership stays there.
events = Table("events", event_metadata,
    Column("scope_id", String(128), primary_key=True),
    Column("event_id", String(128), primary_key=True),
    Column("collector_id", String(128)),
    Column("source_event_id", String(128)),
    Column("host_id", String(128), nullable=False),
    Column("actor_id", String(64), nullable=False),
    Column("actor_name", String(128), nullable=False),
    Column("actor_realm", String(128)),
    Column("session_id", String(128)),
    Column("command_representation", String(16)),
    Column("command_redacted", Text),
    Column("argv_redacted", JSON(none_as_null=True)),
    Column("raw_text_redacted", Text),
    Column("exit_code", Integer),
    Column("occurred_at", UTC_DT, nullable=False),
    Column("received_at", UTC_DT, nullable=False),
    Column("ingest_status", String(16)), **OPTIONS)
