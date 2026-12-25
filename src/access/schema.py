"""Watcher-owned auth/case tables and read-only metadata for detector tables.

Provision only auth_metadata explicitly. Never create or migrate shared
events, detections, alerts or rule_hits through this repository: detector
Alembic owns those tables.
"""
from sqlalchemy import (
    Boolean, Column, DateTime, Float, ForeignKey, ForeignKeyConstraint,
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


def _auth_schema_name(connection):
    translate = connection.get_execution_options().get("schema_translate_map") or {}
    if AUTH_SCHEMA in translate:
        return translate[AUTH_SCHEMA]
    return AUTH_SCHEMA


def _qualified_auth_table(connection, name):
    schema = _auth_schema_name(connection)
    if connection.dialect.name == "sqlite":
        return name if not schema else f'"{schema}"."{name}"'
    if schema:
        return f"`{schema}`.`{name}`"
    return f"`{name}`"


def _trigger_exists(connection, name):
    dialect = connection.dialect.name
    if dialect == "sqlite":
        row = connection.exec_driver_sql(
            "SELECT name FROM sqlite_master WHERE type='trigger' AND name=?",
            (name,)).first()
        return row is not None
    schema = _auth_schema_name(connection)
    row = connection.exec_driver_sql(
        "SELECT TRIGGER_NAME FROM information_schema.TRIGGERS "
        "WHERE TRIGGER_SCHEMA=%s AND TRIGGER_NAME=%s",
        (schema, name)).first()
    return row is not None


def _install_evidence_triggers(connection):
    inspector = inspect(connection)
    schema = None if connection.dialect.name == "sqlite" else _auth_schema_name(connection)
    if "watcher_case_evidence" not in inspector.get_table_names(schema=schema):
        return
    table = _qualified_auth_table(connection, "watcher_case_evidence")
    for action in ("UPDATE", "DELETE"):
        trigger = f"trg_watcher_case_evidence_no_{action.lower()}"
        if _trigger_exists(connection, trigger):
            continue
        if connection.dialect.name == "sqlite":
            connection.exec_driver_sql(
                f"CREATE TRIGGER IF NOT EXISTS {trigger} "
                f"BEFORE {action} ON {table} "
                "BEGIN SELECT RAISE(ABORT, 'case_evidence is immutable'); END")
        else:
            connection.exec_driver_sql(
                f"CREATE TRIGGER {trigger} "
                f"BEFORE {action} ON {table} "
                "FOR EACH ROW "
                "SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'case_evidence is immutable'")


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
