"""Watcher-owned auth/case tables and read-only metadata for detector tables.

Provision only auth_metadata explicitly. Never create or migrate shared
events, detections, alerts or rule_hits through this repository: detector
Alembic owns those tables.
"""
from sqlalchemy import (
    BigInteger, Boolean, Column, DateTime, Float, ForeignKey, ForeignKeyConstraint,
    Integer, JSON, Index, MetaData, String, Table, Text, UniqueConstraint,
    event as sqlalchemy_event, inspect, text, CheckConstraint,
)
from sqlalchemy.dialects import mysql

AUTH_SCHEMA = "watcher_auth"  # symbolic name translated to configured DB
auth_metadata = MetaData(schema=AUTH_SCHEMA)
event_metadata = MetaData()
# Detector C05 projections live on the detector database, never in WATCHER_AUTH_DB.
detector_metadata = event_metadata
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

cases = Table("watcher_cases", auth_metadata,
    Column("case_id", String(36), primary_key=True),
    Column("scope_id", String(128), nullable=False),
    Column("title", String(256), nullable=False),
    Column("summary", Text, nullable=False),
    Column("status", String(32), nullable=False, server_default=text("'open'")),
    Column("severity", String(16), nullable=False),
    Column("assignee", String(128)),
    Column("owner_id", String(36), ForeignKey(f"{AUTH_SCHEMA}.watcher_users.user_id"), nullable=False),
    Column("created_by", String(36), ForeignKey(f"{AUTH_SCHEMA}.watcher_users.user_id"), nullable=False),
    Column("version", Integer, nullable=False, server_default=text("1")),
    Column("created_at", UTC_DT, nullable=False),
    Column("updated_at", UTC_DT, nullable=False),
    CheckConstraint("status IN ('open','investigating','closed')", name="ck_watcher_case_status"),
    CheckConstraint("severity IN ('Low','Medium','High','Critical')", name="ck_watcher_case_severity"),
    CheckConstraint("version >= 1", name="ck_watcher_case_version"),
    Index("ix_watcher_case_scope", "scope_id", "created_at", "case_id"),
    UniqueConstraint("scope_id", "case_id", name="uq_watcher_case_scope"),
    **OPTIONS)
case_evidence = Table("watcher_case_evidence", auth_metadata,
    Column("evidence_id", String(36), primary_key=True),
    Column("case_id", String(36), nullable=False),
    Column("scope_id", String(128), nullable=False),
    Column("alert_id", String(128), nullable=False),
    Column("detection_id", String(128)),
    Column("event_id", String(128)),
    Column("timeline_order", Integer, nullable=False),
    Column("reason", String(256)),
    Column("snapshot", JSON(none_as_null=True), nullable=False),
    Column("created_at", UTC_DT, nullable=False),
    ForeignKeyConstraint(["scope_id", "case_id"],
                         [f"{AUTH_SCHEMA}.watcher_cases.scope_id", f"{AUTH_SCHEMA}.watcher_cases.case_id"],
                         name="fk_watcher_case_evidence_case"),
    UniqueConstraint("scope_id", "case_id", "detection_id", name="uq_watcher_case_detection"),
    Index("ix_watcher_case_evidence_case", "scope_id", "case_id", "timeline_order"),
    **OPTIONS)
feedback_reviews = Table("watcher_feedback_reviews", auth_metadata,
    Column("scope_id", String(128), primary_key=True),
    Column("alert_id", String(128), primary_key=True),
    Column("version", Integer, primary_key=True),
    Column("reviewer", String(36), nullable=False),
    Column("decision", String(12), nullable=False),
    Column("evidence_key", String(64), nullable=False),
    Column("reviewed_at", UTC_DT, nullable=False),
    **OPTIONS)

alert_history = Table("watcher_alert_history", auth_metadata,
    Column("scope_id", String(128), primary_key=True),
    Column("alert_id", String(128), primary_key=True),
    Column("version", Integer, primary_key=True),
    Column("user_id", String(36), nullable=False),
    Column("previous", String(16), nullable=False),
    Column("state", String(16), nullable=False),
    Column("feedback", String(16)),
    Column("changed_at", UTC_DT, nullable=False),
    **OPTIONS)

alert_notes = Table("watcher_alert_notes", auth_metadata,
    Column("scope_id", String(128), primary_key=True),
    Column("alert_id", String(128), primary_key=True),
    Column("notes", Text, nullable=False),
    Column("updated_by", String(36), ForeignKey(f"{AUTH_SCHEMA}.watcher_users.user_id"), nullable=False),
    Column("updated_at", UTC_DT, nullable=False),
    **OPTIONS)

# Exact detector B01 column names, projection only; write ownership stays there.
events = Table("events", event_metadata,
    Column("scope_id", String(128), primary_key=True),
    Column("event_id", String(128), primary_key=True),
    Column("collector_id", String(128)),
    Column("source_event_id", String(128)),
    Column("host_id", String(128), nullable=False),
    Column("actor_id", String(64), nullable=False),
    Column("actor_name", String(128), nullable=False),
    Column("client_ip", String(64)),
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

# Detector C05 alert/detection projections. Watcher may SELECT, and PATCH may
# UPDATE triage columns on alerts; detector Alembic remains the schema owner.
detections = Table("detections", detector_metadata,
    Column("scope_id", String(128), primary_key=True),
    Column("detection_id", String(128), primary_key=True),
    Column("event_id", String(128), nullable=False),
    Column("generation", String(128), nullable=False),
    Column("rule_version", String(64), nullable=False),
    Column("status", String(16), nullable=False),
    Column("score", Float(precision=53)),
    Column("decision", String(16)),
    Column("rule_ids", JSON(none_as_null=True)),
    Column("missing_signals", JSON(none_as_null=True)),
    Column("evidence_ids", JSON(none_as_null=True)),
    Column("created_at", UTC_DT, nullable=False), **OPTIONS)
alerts = Table("alerts", detector_metadata,
    Column("scope_id", String(128), primary_key=True),
    Column("alert_id", String(128), primary_key=True),
    Column("severity", String(16), nullable=False),
    Column("state", String(16), nullable=False, server_default=text("'open'")),
    Column("assignee", String(128)),
    Column("lock_version", Integer, nullable=False, server_default=text("1")),
    Column("grouping_key", String(128), nullable=False),
    Column("publication_key", String(128), nullable=False),
    Column("created_at", UTC_DT, nullable=False),
    Column("updated_at", UTC_DT, nullable=False),
    UniqueConstraint("scope_id", "publication_key", name="uq_alert_publication"),
    Index("ix_alert_scope_state_severity", "scope_id", "state", "severity", "created_at"),
    **OPTIONS)
alert_events = Table("alert_events", detector_metadata,
    Column("scope_id", String(128), primary_key=True),
    Column("alert_id", String(128), primary_key=True),
    Column("detection_id", String(128), primary_key=True),
    Column("created_at", UTC_DT, nullable=False), **OPTIONS)
rule_hits = Table("rule_hits", detector_metadata,
    Column("scope_id", String(128), primary_key=True),
    Column("rule_hit_id", String(128), primary_key=True),
    Column("event_id", String(128), nullable=False),
    Column("rule_id", String(64), nullable=False),
    Column("rule_version", String(64), nullable=False),
    Column("severity", String(16), nullable=False),
    Column("position_kind", String(32)),
    Column("evidence_ref", String(128)),
    Column("source", String(16), nullable=False),
    Column("created_at", UTC_DT, nullable=False), **OPTIONS)

# Detector migration 008 read-only projection. Detector Alembic owns this
# table and its explain worker writes it; Watcher only SELECTs it for display
# and must never create, migrate, or write it. It may be absent entirely on a
# detector still at migration 007 (or after an 008 rollback).
detection_explanations = Table("detection_explanations", detector_metadata,
    Column("scope_id", String(128), primary_key=True),
    Column("detection_id", String(128), primary_key=True),
    Column("event_id", String(128), nullable=False),
    Column("generation", String(128), nullable=False),
    Column("severity", String(16), nullable=False),
    Column("detection_status", String(32), nullable=False),
    Column("status", String(32), nullable=False),
    Column("explanation_text", Text),
    Column("fallback_text", Text),
    Column("allowed_sentences", JSON(none_as_null=True)),
    Column("evidence_ids", JSON(none_as_null=True)),
    Column("model_id", String(128)),
    Column("error_code", String(64)),
    Column("job_id", String(128)),
    Column("slot_no", Integer),
    Column("created_at", UTC_DT, nullable=False),
    Column("updated_at", UTC_DT, nullable=False),
    Column("completed_at", UTC_DT),
    # Mirror detector migration 008: one job owns at most one explanation
    # per scope (NULL job_id rows may repeat). Read-only projection only;
    # detector Alembic remains the schema owner.
    UniqueConstraint("scope_id", "job_id", name="uq_explanation_scope_job"),
    **OPTIONS)


def _auth_schema_name(connection):
    translate = connection.get_execution_options().get("schema_translate_map") or {}
    if AUTH_SCHEMA in translate:
        return translate[AUTH_SCHEMA]
    return AUTH_SCHEMA


def _qualified_auth_table(dialect, schema, name):
    if dialect == "sqlite":
        return name if not schema else f'"{schema}"."{name}"'
    if schema:
        return f"`{schema}`.`{name}`"
    return f"`{name}`"


def _qualified_trigger_name(dialect, schema, name):
    # MariaDB Error 1435: trigger name must live in the same schema as the table.
    if dialect == "sqlite" or not schema:
        return name
    return f"`{schema}`.`{name}`"


def case_evidence_trigger_statements(dialect, schema):
    """Return CREATE TRIGGER IF NOT EXISTS DDL for case-evidence immutability."""
    table = _qualified_auth_table(dialect, schema, "watcher_case_evidence")
    statements = []
    for action in ("UPDATE", "DELETE"):
        trigger = _qualified_trigger_name(
            dialect, schema, f"trg_watcher_case_evidence_no_{action.lower()}")
        if dialect == "sqlite":
            statements.append(
                f"CREATE TRIGGER IF NOT EXISTS {trigger} "
                f"BEFORE {action} ON {table} "
                "BEGIN SELECT RAISE(ABORT, 'case_evidence is immutable'); END")
        else:
            statements.append(
                f"CREATE TRIGGER IF NOT EXISTS {trigger} "
                f"BEFORE {action} ON {table} "
                "FOR EACH ROW "
                "SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'case_evidence is immutable'")
    return statements


def _install_evidence_triggers(connection):
    inspector = inspect(connection)
    dialect = connection.dialect.name
    schema = None if dialect == "sqlite" else _auth_schema_name(connection)
    if "watcher_case_evidence" not in inspector.get_table_names(schema=schema):
        return
    for statement in case_evidence_trigger_statements(dialect, schema):
        connection.exec_driver_sql(statement)


def ensure_case_evidence_immutable(bind):
    """Install read-only UPDATE/DELETE guards on watcher case evidence snapshots."""
    from sqlalchemy.engine import Connection
    if isinstance(bind, Connection):
        _install_evidence_triggers(bind)
        return
    with bind.begin() as connection:
        _install_evidence_triggers(connection)


@sqlalchemy_event.listens_for(case_evidence, "after_create")
def _install_case_evidence_triggers(target, connection, **_kwargs):
    _install_evidence_triggers(connection)


# B05 read projection only. Detector owns migration 006.
collector_rows = Table("collector_rows", detector_metadata,
    Column("scope_id", String(128), primary_key=True),
    Column("collector_id", String(128), primary_key=True),
    Column("chunk_id", String(36), primary_key=True),
    Column("line_no", Integer, primary_key=True),
    Column("received_at", UTC_DT, nullable=False),
    Column("outcome", String(16), nullable=False),
    Column("reason", String(48)),
    Column("source_kind", String(16), nullable=False),
    Column("alert_only", Boolean, nullable=False),
    Column("event_id", String(128)),
    Column("sequence_no", BigInteger),
    Column("gap_start", BigInteger),
    Column("gap_end", BigInteger),
    **OPTIONS)


# E01 index tables live in WATCHER_AUTH_DB (not the detector events DB) and
# are provisioned by watcher schema migration 001 (src/access/migrations.py),
# never on API startup.
index_metadata = MetaData(schema=AUTH_SCHEMA)
index_runs = Table("index_runs", index_metadata,
    Column("run_id", Integer, primary_key=True, autoincrement=True),
    Column("started_at", UTC_DT, nullable=False),
    Column("finished_at", UTC_DT),
    Column("status", String(16), nullable=False),
    Column("watermark", UTC_DT),
    Column("scope_id", String(128)),
    Column("event_id", String(128)),
    Column("indexed_count", Integer, nullable=False, default=0),
    Column("deleted_count", Integer, nullable=False, default=0), **OPTIONS)
index_deletions = Table("index_deletions", index_metadata,
    Column("scope_id", String(128), primary_key=True),
    Column("event_id", String(128), primary_key=True),
    Column("requested_at", UTC_DT, nullable=False),
    Column("applied_at", UTC_DT), **OPTIONS)
index_members = Table("index_members", index_metadata,
    Column("scope_id", String(128), primary_key=True),
    Column("event_id", String(128), primary_key=True),
    Column("indexed_at", UTC_DT, nullable=False), **OPTIONS)


explanations = Table("explanations", auth_metadata,
    Column("explanation_id", String(36), primary_key=True),
    Column("analysis_id", String(36), ForeignKey(analyses.c.analysis_id), nullable=False),
    Column("owner_id", String(36), nullable=False),
    Column("status", String(20), nullable=False),
    Column("attempt_count", Integer, nullable=False, default=0),
    Column("max_attempts", Integer, nullable=False, default=3),
    Column("created_at", UTC_DT, nullable=False),
    Column("updated_at", UTC_DT, nullable=False),
    Column("next_retry_at", UTC_DT),
    Column("lease_until", UTC_DT),
    Column("lease_token", String(36)),
    Column("last_error_code", String(40)),
    Column("rejection_reason", String(40)),
    Column("report", JSON(none_as_null=True)),
    Column("verified_text", Text),
    Index("ix_explanation_due", "status", "next_retry_at"),
    Index("ix_explanation_owner", "owner_id", "created_at"), **OPTIONS)
