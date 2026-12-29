"""D02 scoped alert triage and case registration.

Alert rows stay in the detector database. Watcher-owned cases and immutable
evidence snapshots live in WATCHER_AUTH_DB. Scope is applied when the SQL is
built; unscoped results are never filtered after the fact.
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
import json
import math
import re
from uuid import uuid4

from sqlalchemy import and_, exists, false, func, insert, or_, select, update
from sqlalchemy.exc import DBAPIError, IntegrityError, OperationalError

from src.api.access import AccessFailure, AccessStore, Identity, READ_ROLES
from src.access.schema import (
    alert_history, grants, users, alert_events, alert_notes, alerts, case_evidence, cases, detection_explanations,
    detections, events, index_deletions, rule_hits,
)

_MISSING = object()
_PRECONDITION = object()
_DENIED = object()
_ID_RE = re.compile(r"[A-Za-z0-9_.:-]{1,128}")
ALERT_STATES = frozenset({"open", "assigned", "investigating", "resolved", "reopened"})
ALERT_TRANSITIONS = {
    "open": frozenset({"assigned", "investigating", "resolved"}),
    "assigned": frozenset({"investigating", "resolved", "open"}),
    "investigating": frozenset({"resolved", "assigned", "open"}),
    "resolved": frozenset({"reopened"}),
    "reopened": frozenset({"assigned", "investigating", "resolved"}),
}
SEVERITIES = frozenset({"Low", "Medium", "High", "Critical"})
CASE_STATUSES = frozenset({"open", "investigating", "closed"})
CASE_TRANSITIONS = {
    "open": frozenset({"investigating", "closed"}),
    "investigating": frozenset({"closed", "open"}),
    "closed": frozenset({"investigating"}),
}
ALERT_SORTS = frozenset({"recent", "score"})
TRIAGE_ROLES = frozenset({"assigner"})
CASE_WRITE_ROLES = frozenset({"investigator"})
MAX_NOTES = 4096
MAX_TITLE = 256
MAX_SUMMARY = 4096
_SNAPSHOT_RETRIES = 2

_EVENT_PUBLIC = (
    "event_id", "scope_id", "host_id", "actor_id", "actor_name", "actor_realm",
    "session_id", "command_representation", "command_redacted", "argv_redacted",
    "raw_text_redacted", "exit_code", "occurred_at", "received_at", "ingest_status",
)
_DETECTION_PUBLIC = (
    "detection_id", "event_id", "generation", "rule_version", "status", "score",
    "decision", "rule_ids", "missing_signals", "evidence_ids", "created_at",
)
# Detector migration 008 explanation display states. Only "generated" may
# carry model text; the fallback states carry the detector's fallback text
# instead. queued/running are pending and carry neither. Anything else
# (including a stored "unavailable" or an unrecognised value) fails closed.
_EXPLANATION_FALLBACK_STATES = frozenset(
    {"fallback", "deferred_capacity", "busy", "dead"})
_EXPLANATION_KNOWN_STATES = _EXPLANATION_FALLBACK_STATES | {
    "generated", "queued", "running", "unavailable"}


def _identifier(value, *, max_length=128):
    return isinstance(value, str) and len(value) <= max_length and _ID_RE.fullmatch(value)


def _iso(value):
    if value is None:
        return None
    return (value.replace(tzinfo=timezone.utc) if value.tzinfo is None
            else value.astimezone(timezone.utc)).isoformat()


def _public_event(row):
    value = {key: row[key] for key in _EVENT_PUBLIC}
    for key in ("occurred_at", "received_at"):
        value[key] = _iso(value[key])
    return value


def _public_detection(row):
    value = {key: row[key] for key in _DETECTION_PUBLIC}
    value["created_at"] = _iso(value["created_at"])
    return value


def _masked_command(row):
    """Full masked command for one event row, without duplicating argv.

    ``command_redacted`` may already be the full command line (seed data:
    "useradd -m bob" with argv ["useradd", "-m", "bob"]) or just the
    command name; only join argv when it adds information.
    """
    raw = row.get("raw_text_redacted") if hasattr(row, "get") else None
    if isinstance(raw, str) and raw:
        return raw
    argv = row.get("argv_redacted") if hasattr(row, "get") else None
    if isinstance(argv, str):
        try:
            argv = json.loads(argv)
        except ValueError:
            argv = None
    if not isinstance(argv, (list, tuple)):
        argv = []
    argv = [str(item) for item in argv if item is not None and str(item) != ""]
    command = row.get("command_redacted") if hasattr(row, "get") else None
    if not isinstance(command, str) or not command:
        command = None
    if argv and command == argv[0]:
        return " ".join(argv)
    if argv and command is not None and command.startswith(argv[0]):
        return command
    if command is not None:
        return command
    return " ".join(argv) if argv else None


def _unavailable_explanation(error_code=None):
    return {
        "status": "unavailable",
        "text": None,
        "fallback_text": None,
        "severity": None,
        "detection_status": None,
        "model_id": None,
        "error_code": error_code,
        "updated_at": None,
        "completed_at": None,
    }


def _public_explanation(row):
    """Display object for one revalidated detection_explanations row."""
    status = row["status"]
    if status not in _EXPLANATION_KNOWN_STATES:
        return _unavailable_explanation("unknown_status")
    if status == "unavailable":
        return _unavailable_explanation(row["error_code"])
    return {
        "status": status,
        "text": row["explanation_text"] if status == "generated" else None,
        "fallback_text": (row["fallback_text"]
                          if status in _EXPLANATION_FALLBACK_STATES else None),
        "severity": row["severity"],
        "detection_status": row["detection_status"],
        "model_id": row["model_id"],
        "error_code": row["error_code"],
        "updated_at": _iso(row["updated_at"]),
        "completed_at": _iso(row["completed_at"]),
    }


def _missing_table_or_column(exc):
    """True only for absent table/column (detector 007, E01 not provisioned).

    Other database failures must surface, not be disguised as "unavailable".
    """
    seen = set()
    current = exc
    while current is not None and id(current) not in seen:
        seen.add(id(current))
        args = getattr(current, "args", ())
        if args and args[0] in (1054, 1146):  # MariaDB unknown column/table
            return True
        message = str(current).lower()
        if "no such table" in message or "no such column" in message:
            return True
        current = getattr(current, "orig", None) or getattr(current, "__cause__", None)
    return False


def snapshot_conflict(exc):
    """True for MariaDB 11.8 innodb_snapshot_isolation error 1020."""
    seen = set()
    current = exc
    while current is not None and id(current) not in seen:
        seen.add(id(current))
        args = getattr(current, "args", ())
        if args and args[0] == 1020:
            return True
        text = str(current)
        if "1020" in text and "Record has changed since last read" in text:
            return True
        current = getattr(current, "orig", None) or getattr(current, "__cause__", None)
    return False


def _grant_terms(context, roles):
    terms = []
    for grant in context.grants:
        if grant.role not in roles:
            continue
        conditions = [events.c.scope_id == grant.scope_id]
        if grant.host_id is not None:
            conditions.append(events.c.host_id == grant.host_id)
        if grant.actor_id is not None:
            conditions.append(events.c.actor_id == grant.actor_id)
        terms.append(and_(*conditions))
    return or_(*terms) if terms else false()


def _filter_allowed(context, roles, scope_id, host_id, actor_id):
    return any(g.role in roles
               and (scope_id is None or g.scope_id == scope_id)
               and (host_id is None or g.host_id is None or g.host_id == host_id)
               and (actor_id is None or g.actor_id is None or g.actor_id == actor_id)
               for g in context.grants)


def _grant_covers_event(grant, scope_id, host_id, actor_id, roles):
    return (grant.role in roles
            and grant.scope_id == scope_id
            and (grant.host_id is None or grant.host_id == host_id)
            and (grant.actor_id is None or grant.actor_id == actor_id))


class InvestigationRepository:
    """Principal-bound alert and case operations."""

    def __init__(self, store: AccessStore, identity: Identity, request_id: str):
        self._store, self._identity, self._request_id = store, identity, request_id

    def _run(self, operation, action, *, roles, filters=None, require_roles=None):
        failure = None
        reason = None
        needed = require_roles or roles
        with self._store.engine.begin() as conn:
            ctx = self._store.context(conn, self._identity)
            if ctx is None:
                failure = AccessFailure("AUTH_REQUIRED", 401)
                reason = "invalid_session"
            elif not (ctx.roles & needed):
                failure = AccessFailure("ACCESS_DENIED", 403)
                reason = "role_not_allowed"
            else:
                if filters is not None and not _filter_allowed(ctx, roles, *filters):
                    self._store.audit(conn, operation=operation, outcome="denied",
                                      reason="filter_out_of_scope", request_id=self._request_id,
                                      user_id=self._identity.user_id)
                value = action(conn, ctx)
                if value is _MISSING:
                    failure = AccessFailure("OBJECT_NOT_FOUND", 404)
                    reason = "not_found_or_out_of_scope"
                elif value is _DENIED:
                    failure = AccessFailure("ACCESS_DENIED", 403)
                    reason = "write_grant_mismatch"
                elif value is _PRECONDITION:
                    failure = AccessFailure("PRECONDITION_FAILED", 412)
                    reason = "stale_version"
            if failure:
                self._store.audit(conn, operation=operation, outcome="denied", reason=reason,
                                  request_id=self._request_id, user_id=self._identity.user_id)
        if failure:
            raise failure
        return value

    def _linked_events(self, conn, scope_id, alert_id):
        return conn.execute(
            select(events.c.scope_id, events.c.event_id, events.c.host_id, events.c.actor_id)
            .select_from(alert_events.join(
                detections, and_(detections.c.scope_id == alert_events.c.scope_id,
                                 detections.c.detection_id == alert_events.c.detection_id)
            ).join(
                events, and_(events.c.scope_id == detections.c.scope_id,
                             events.c.event_id == detections.c.event_id)
            )).where(alert_events.c.scope_id == scope_id, alert_events.c.alert_id == alert_id)
        ).mappings().all()

    def _covers_all_events(self, ctx, linked, roles):
        if not linked:
            return False
        for event in linked:
            if not any(_grant_covers_event(grant, event["scope_id"], event["host_id"],
                                           event["actor_id"], roles)
                       for grant in ctx.grants):
                return False
        return True

    @staticmethod
    def _visible_alert_ids(ctx, *, roles, scope_id=None, host_id=None, actor_id=None):
        linked = (
            select(alert_events.c.scope_id, alert_events.c.alert_id,
                   func.count().label("linked_count"))
            .select_from(alert_events.join(
                detections, and_(detections.c.scope_id == alert_events.c.scope_id,
                                 detections.c.detection_id == alert_events.c.detection_id)
            ).join(
                events, and_(events.c.scope_id == detections.c.scope_id,
                             events.c.event_id == detections.c.event_id)
            )).group_by(alert_events.c.scope_id, alert_events.c.alert_id)
        ).subquery()
        allowed = (
            select(alert_events.c.scope_id, alert_events.c.alert_id,
                   func.count().label("allowed_count"))
            .select_from(alert_events.join(
                detections, and_(detections.c.scope_id == alert_events.c.scope_id,
                                 detections.c.detection_id == alert_events.c.detection_id)
            ).join(
                events, and_(events.c.scope_id == detections.c.scope_id,
                             events.c.event_id == detections.c.event_id)
            )).where(_grant_terms(ctx, roles))
            .group_by(alert_events.c.scope_id, alert_events.c.alert_id)
        ).subquery()
        authorized = (
            select(linked.c.scope_id, linked.c.alert_id)
            .select_from(linked.join(
                allowed, and_(linked.c.scope_id == allowed.c.scope_id,
                              linked.c.alert_id == allowed.c.alert_id)
            )).where(linked.c.linked_count == allowed.c.allowed_count,
                     allowed.c.allowed_count > 0)
        ).subquery()
        search = [authorized.c.scope_id == alert_events.c.scope_id,
                  authorized.c.alert_id == alert_events.c.alert_id,
                  _grant_terms(ctx, roles)]
        if scope_id is not None:
            search.append(events.c.scope_id == scope_id)
        if host_id is not None:
            search.append(events.c.host_id == host_id)
        if actor_id is not None:
            search.append(events.c.actor_id == actor_id)
        matched = (
            select(alert_events.c.scope_id, alert_events.c.alert_id)
            .select_from(alert_events.join(
                detections, and_(detections.c.scope_id == alert_events.c.scope_id,
                                 detections.c.detection_id == alert_events.c.detection_id)
            ).join(
                events, and_(events.c.scope_id == detections.c.scope_id,
                             events.c.event_id == detections.c.event_id)
            ).join(
                authorized, and_(authorized.c.scope_id == alert_events.c.scope_id,
                                 authorized.c.alert_id == alert_events.c.alert_id)
            )).where(*search).distinct()
        )
        return matched

    def _alert_row(self, conn, ctx, alert_id, *, roles, scope_id=None, lock=False):
        visible = self._visible_alert_ids(ctx, roles=roles, scope_id=scope_id).subquery()
        stmt = select(alerts).select_from(alerts.join(
            visible, and_(alerts.c.scope_id == visible.c.scope_id,
                          alerts.c.alert_id == visible.c.alert_id)
        )).where(alerts.c.alert_id == alert_id)
        if scope_id is not None:
            stmt = stmt.where(alerts.c.scope_id == scope_id)
        if lock:
            stmt = stmt.with_for_update()
        rows = conn.execute(stmt).mappings().all()
        return rows[0] if len(rows) == 1 else None

    def _authorize_alert(self, conn, ctx, alert_id, *, scope_id, write_roles=None, lock=False):
        row = self._alert_row(conn, ctx, alert_id, roles=READ_ROLES, scope_id=scope_id, lock=lock)
        if row is None:
            return _MISSING
        linked = self._linked_events(conn, row["scope_id"], row["alert_id"])
        if not self._covers_all_events(ctx, linked, READ_ROLES):
            return _MISSING
        if write_roles is not None and not self._covers_all_events(ctx, linked, write_roles):
            return _DENIED
        return row

    def _notes(self, conn, scope_id, alert_id):
        row = conn.execute(select(alert_notes.c.notes).where(
            alert_notes.c.scope_id == scope_id, alert_notes.c.alert_id == alert_id
        )).mappings().one_or_none()
        return None if row is None else row["notes"]

    def _rule_hits_for_detection(self, conn, scope_id, event_id, detection):
        rows = conn.execute(select(
            rule_hits.c.rule_id, rule_hits.c.rule_version, rule_hits.c.severity,
            rule_hits.c.position_kind, rule_hits.c.source,
        ).where(rule_hits.c.scope_id == scope_id,
                rule_hits.c.event_id == event_id).order_by(
            rule_hits.c.rule_id, rule_hits.c.rule_version)).mappings().all()
        allowed_ids = detection.get("rule_ids") or []
        if isinstance(allowed_ids, str):
            try:
                allowed_ids = json.loads(allowed_ids)
            except ValueError:
                allowed_ids = []
        allowed = {str(item) for item in allowed_ids}
        if not allowed:
            return []
        version = detection.get("rule_version")
        hits = []
        for hit in rows:
            if hit["rule_id"] not in allowed:
                continue
            if version and hit["rule_version"] != version:
                continue
            hits.append(dict(hit))
        return hits

    @staticmethod
    def _deletion_state(conn, scope_id, event_ids):
        """(ledger_available, deletion-requested event ids) for one scope.

        A missing ledger table/column (E01 not provisioned, or schema drift)
        is reported as unavailable so callers fail closed: without the
        ledger there is no proof an event was not deletion-requested. Any
        other database error propagates instead of being disguised.
        """
        event_ids = sorted({event_id for event_id in event_ids if event_id})
        if not event_ids:
            return True, set()
        try:
            with conn.begin_nested():
                # Select every ledger column so a missing column anywhere in
                # the projection is detected, not just scope/event.
                rows = conn.execute(select(
                    index_deletions.c.scope_id,
                    index_deletions.c.event_id,
                    index_deletions.c.requested_at,
                    index_deletions.c.applied_at,
                ).where(
                    index_deletions.c.scope_id == scope_id,
                    index_deletions.c.event_id.in_(event_ids))).mappings().all()
        except DBAPIError as exc:
            if not _missing_table_or_column(exc):
                raise
            return False, set()
        return True, {row["event_id"] for row in rows}

    def _explanations_for_evidence(self, conn, scope_id, rows):
        """Read-only detector explanations for already-authorized evidence rows.

        ``rows`` are the grant-filtered evidence rows for one alert in one
        scope; the query is scoped to that scope and those detection ids, so
        no other scope's explanation is ever fetched. Each row is revalidated
        against scope + detection + event before any text is exposed. An
        absent explanation table (detector migration 007 / 008 rollback) or
        absent row yields "unavailable" instead of failing the alert read.
        A deletion request in the E01 ledger suppresses the text entirely,
        and so does an absent/malformed ledger: fail closed with
        ``deletion_ledger_unavailable`` rather than assuming no deletions.
        """
        if not rows:
            return {}
        detection_ids = sorted({row["detection_id"] for row in rows})
        event_ids = sorted({row["event_id"] for row in rows})
        ledger_available, deleted = self._deletion_state(conn, scope_id, event_ids)
        if not ledger_available:
            return {row["detection_id"]: _unavailable_explanation(
                        "deletion_ledger_unavailable")
                    for row in rows}
        found = {}
        try:
            with conn.begin_nested():
                explanation_rows = conn.execute(select(
                    detection_explanations.c.scope_id,
                    detection_explanations.c.detection_id,
                    detection_explanations.c.event_id,
                    detection_explanations.c.severity,
                    detection_explanations.c.detection_status,
                    detection_explanations.c.status,
                    detection_explanations.c.explanation_text,
                    detection_explanations.c.fallback_text,
                    detection_explanations.c.model_id,
                    detection_explanations.c.error_code,
                    detection_explanations.c.updated_at,
                    detection_explanations.c.completed_at,
                ).where(
                    detection_explanations.c.scope_id == scope_id,
                    detection_explanations.c.detection_id.in_(detection_ids),
                )).mappings().all()
        except DBAPIError as exc:
            if not _missing_table_or_column(exc):
                raise
            explanation_rows = []
        for item in explanation_rows:
            found[item["detection_id"]] = item
        explanations = {}
        for row in rows:
            detection_id = row["detection_id"]
            if row["event_id"] in deleted:
                explanations[detection_id] = _unavailable_explanation(
                    "deletion_requested")
                continue
            item = found.get(detection_id)
            if (item is None or item["scope_id"] != scope_id
                    or item["detection_id"] != detection_id
                    or item["event_id"] != row["event_id"]):
                explanations[detection_id] = _unavailable_explanation()
                continue
            explanations[detection_id] = _public_explanation(item)
        return explanations

    def _evidence(self, conn, ctx, scope_id, alert_id, *, roles):
        rows = conn.execute(
            select(detections, events)
            .select_from(alert_events.join(
                detections, and_(detections.c.scope_id == alert_events.c.scope_id,
                                 detections.c.detection_id == alert_events.c.detection_id)
            ).join(
                events, and_(events.c.scope_id == detections.c.scope_id,
                             events.c.event_id == detections.c.event_id)
            )).where(
                alert_events.c.scope_id == scope_id,
                alert_events.c.alert_id == alert_id,
                _grant_terms(ctx, roles),
            ).order_by(events.c.occurred_at, events.c.event_id, detections.c.detection_id)
        ).mappings().all()
        explanations = self._explanations_for_evidence(conn, scope_id, rows)
        evidence = []
        for row in rows:
            detection = _public_detection(row)
            evidence.append({
                "detection": detection,
                "event": _public_event(row),
                "rule_hits": self._rule_hits_for_detection(
                    conn, scope_id, row["event_id"], detection),
                "explanation": explanations[row["detection_id"]],
            })
        return evidence

    @staticmethod
    def _record(conn, ctx, row, state, now, feedback=None):
        if row["state"] != state or feedback:
            conn.execute(insert(alert_history).values(
                scope_id=row["scope_id"], alert_id=row["alert_id"],
                version=int(row["lock_version"]) + 1, user_id=ctx.user_id,
                previous=row["state"], state=state, changed_at=now, feedback=feedback))

    @staticmethod
    def _open_cases(conn, row, *, lock=False):
        linked = select(case_evidence.c.case_id).where(
            case_evidence.c.scope_id == row["scope_id"],
            case_evidence.c.alert_id == row["alert_id"])
        query = select(cases).where(
            cases.c.scope_id == row["scope_id"], cases.c.case_id.in_(linked),
            cases.c.status != "closed").order_by(cases.c.case_id)
        return conn.execute(query.with_for_update() if lock else query).mappings().all()

    def _eligible(self, conn, ctx, row):
        """Only an assigner may enumerate investigators covering this alert."""
        linked = self._linked_events(conn, row["scope_id"], row["alert_id"])
        if not self._covers_all_events(ctx, linked, TRIAGE_ROLES):
            return []
        g, u = grants.c, users.c
        pairs = set((item["host_id"], item["actor_id"]) for item in linked)
        # Each distinct host/account must be covered, including mixed alerts.
        conditions = [exists().where(
            g.user_id == u.user_id, g.enabled.is_(True), g.scope_id == row["scope_id"],
            g.role == "investigator", or_(g.host_id.is_(None), g.host_id == host),
            or_(g.actor_id.is_(None), g.actor_id == actor)) for host, actor in pairs]
        return list(conn.scalars(select(u.username).where(
            u.enabled.is_(True), *conditions).order_by(u.username)))

    def _alert_public(self, conn, ctx, row, *, roles, include_evidence=False):
        payload = {
            "alert_id": row["alert_id"],
            "scope_id": row["scope_id"],
            "severity": row["severity"],
            "state": row["state"],
            "status": row["state"],
            "assignee": row["assignee"],
            "version": int(row["lock_version"]),
            "lock_version": int(row["lock_version"]),
            "grouping_key": row["grouping_key"],
            "created_at": _iso(row["created_at"]),
            "updated_at": _iso(row["updated_at"]),
            "notes": self._notes(conn, row["scope_id"], row["alert_id"]),
        }
        h0 = alert_history.c
        payload["outcome"] = conn.scalar(select(h0.feedback).where(
            h0.scope_id == row["scope_id"], h0.alert_id == row["alert_id"],
            h0.state == "resolved", h0.feedback.is_not(None))
            .order_by(h0.version.desc()).limit(1)) if row["state"] == "resolved" else None
        if include_evidence:
            payload["evidence"] = self._evidence(conn, ctx, row["scope_id"], row["alert_id"], roles=roles)
            payload["eligible_investigators"] = self._eligible(conn, ctx, row)
            payload["score"] = max((item["detection"]["score"] for item in payload["evidence"]
                                    if item["detection"]["score"] is not None), default=None)
            h = alert_history.c
            changes = conn.execute(select(alert_history, users.c.username)
                .outerjoin(users, users.c.user_id == h.user_id)
                .where(h.scope_id == row["scope_id"], h.alert_id == row["alert_id"])
                .order_by(h.version)).mappings()
            payload["history"] = [
                dict(previous=c["previous"], state=c["state"], by=c["username"],
                     at=_iso(c["changed_at"]), feedback=c["feedback"]) for c in changes]
            linked_cases = select(case_evidence.c.case_id).where(
                case_evidence.c.scope_id == row["scope_id"],
                case_evidence.c.alert_id == row["alert_id"])
            closed = conn.execute(select(cases).where(
                cases.c.scope_id == row["scope_id"], cases.c.status == "closed",
                cases.c.case_id.in_(linked_cases)).order_by(cases.c.updated_at.desc())).mappings()
            payload["conclusions"] = [
                {"at": _iso(c["updated_at"]), "summary": c["summary"]}
                for c in closed.all() if self._case_visible(conn, ctx, c)]
            actors = {e["actor_id"] for e in self._linked_events(conn, row["scope_id"], row["alert_id"])}
            since = datetime.now(timezone.utc).replace(tzinfo=None) - timedelta(days=30)
            confirmed = set(conn.scalars(select(alert_history.c.alert_id).where(
                alert_history.c.scope_id == row["scope_id"],
                alert_history.c.state == "resolved",
                alert_history.c.feedback == "abnormal",
                alert_history.c.changed_at >= since))) if actors else set()
            payload["account_confirmed_count"] = int(conn.scalar(
                select(func.count(func.distinct(alert_events.c.alert_id)))
                .select_from(alert_events.join(events, and_(
                    events.c.scope_id == alert_events.c.scope_id,
                    events.c.event_id == alert_events.c.event_id)))
                .where(alert_events.c.scope_id == row["scope_id"],
                       alert_events.c.alert_id.in_(confirmed),
                       events.c.actor_id.in_(actors))) or 0) if confirmed else 0
            payload["case_versions"] = {
                c["case_id"]: c["version"] for c in self._open_cases(conn, row)
                if self._case_visible(conn, ctx, c)}
        return payload

    def list_alerts(self, *, status=None, severity=None, scope_id=None, host_id=None,
                    actor_id=None, limit=50, offset=0, score_min=None, score_max=None,
                    sort="recent", assignment=None):
        if not isinstance(limit, int) or isinstance(limit, bool) or not 1 <= limit <= 200:
            raise ValueError("Invalid limit")
        if not isinstance(offset, int) or isinstance(offset, bool) or offset < 0 or offset > 10000:
            raise ValueError("Invalid offset")
        if status is not None and status not in ALERT_STATES:
            raise ValueError("Invalid status")
        if severity is not None and severity not in SEVERITIES:
            raise ValueError("Invalid severity")
        for bound in (score_min, score_max):
            if bound is not None and (isinstance(bound, bool)
                                      or not isinstance(bound, (int, float))
                                      or not math.isfinite(bound)
                                      or not 0 <= bound <= 1):
                raise ValueError("Invalid score bound")
        if score_min is not None and score_max is not None and score_min > score_max:
            raise ValueError("Invalid score range")
        if sort not in ALERT_SORTS:
            raise ValueError("Invalid sort")

        def read(conn, ctx):
            visible = self._visible_alert_ids(
                ctx, roles=READ_ROLES, scope_id=scope_id, host_id=host_id, actor_id=actor_id
            ).subquery()
            # Select one authorized evidence row before filtering/paging.
            # Both SQLite and MariaDB support ROW_NUMBER. Never take host,
            # command or timestamp from a different event than the score.
            link, det, ev = alert_events.c, detections.c, events.c
            rank = func.row_number().over(
                partition_by=(link.scope_id, link.alert_id),
                order_by=(det.score.desc(), ev.occurred_at.desc(), det.detection_id.desc()))
            ranked = (select(link.scope_id, link.alert_id, det.score, det.rule_ids, ev.host_id,
                             ev.command_redacted, ev.argv_redacted, ev.raw_text_redacted,
                             ev.occurred_at, rank.label("position_no"))
                      .select_from(alert_events.join(detections, and_(
                          link.scope_id == det.scope_id, link.detection_id == det.detection_id))
                          .join(events, and_(ev.scope_id == det.scope_id,
                                            ev.event_id == det.event_id))
                          .join(visible, and_(visible.c.scope_id == link.scope_id,
                                             visible.c.alert_id == link.alert_id)))
                      .where(_grant_terms(ctx, READ_ROLES))).subquery()
            summary = ranked.c
            source = alerts.join(ranked, and_(
                alerts.c.scope_id == summary.scope_id, alerts.c.alert_id == summary.alert_id,
                summary.position_no == 1))
            cond = []
            if assignment == "mine":
                cond.append(alerts.c.assignee.in_([ctx.username, ctx.user_id]))
            elif assignment == "unassigned":
                cond.append(or_(alerts.c.assignee.is_(None), alerts.c.assignee == ""))
            elif assignment is not None:
                raise ValueError("Invalid assignment")
            if status is not None:
                cond.append(alerts.c.state == status)
            if severity is not None:
                cond.append(alerts.c.severity == severity)
            if score_min is not None:
                cond.append(summary.score >= score_min)
            if score_max is not None:
                cond.append(summary.score <= score_max)
            if sort == "score":
                order = (summary.score.is_(None).asc(), summary.score.desc(),
                         alerts.c.created_at.desc(), alerts.c.alert_id.desc(),
                         alerts.c.scope_id)
            else:
                order = (alerts.c.created_at.desc(), alerts.c.alert_id.desc(),
                         alerts.c.scope_id)
            total = conn.scalar(select(func.count()).select_from(source).where(*cond))
            h = alert_history.c
            reopen_count = select(func.count()).where(
                h.scope_id == alerts.c.scope_id, h.alert_id == alerts.c.alert_id,
                or_(h.state == "reopened", and_(h.previous == "resolved",
                                                 h.state == "investigating"))).scalar_subquery()
            rows = conn.execute(
                select(alerts, summary.rule_ids, reopen_count.label("reopens"), summary.score.label("alert_score"), summary.host_id,
                       summary.command_redacted, summary.argv_redacted,
                       summary.raw_text_redacted, summary.occurred_at)
                .select_from(source).where(*cond).order_by(*order)
                .limit(limit).offset(offset)).mappings().all()
            items = []
            for row in rows:
                item = self._alert_public(conn, ctx, row, roles=READ_ROLES)
                item["score"] = (None if row["alert_score"] is None
                                 else float(row["alert_score"]))
                item["host_id"] = row["host_id"]
                item["command"] = _masked_command(row)
                item["reopen_count"] = row["reopens"]
                item["rule_ids"] = row["rule_ids"] if isinstance(row["rule_ids"], list) else []
                item["occurred_at"] = _iso(row["occurred_at"])
                items.append(item)
            return {"items": items,
                    "total": int(total or 0), "limit": limit, "offset": offset}
        return self._run("alerts.list", read, roles=READ_ROLES, filters=(scope_id, host_id, actor_id))

    def get_alert(self, alert_id, *, scope_id=None):
        if not _identifier(alert_id):
            def deny(conn, ctx):
                return _MISSING
            return self._run("alerts.detail", deny, roles=READ_ROLES)

        def read(conn, ctx):
            row = self._authorize_alert(conn, ctx, alert_id, scope_id=scope_id)
            if row is _MISSING:
                return _MISSING
            return self._alert_public(conn, ctx, row, roles=READ_ROLES, include_evidence=True)
        return self._run("alerts.detail", read, roles=READ_ROLES)

    def _recheck_patch(self, alert_id, *, expected_version, scope_id=None):
        def read(conn, ctx):
            row = self._authorize_alert(conn, ctx, alert_id, scope_id=scope_id,
                                        write_roles=TRIAGE_ROLES)
            if row is _MISSING or row is _DENIED:
                return row
            if int(row["lock_version"]) != expected_version:
                return _PRECONDITION
            return {"retry": True, "version": int(row["lock_version"])}
        return self._run("alerts.triage.recheck", read, roles=READ_ROLES, require_roles=TRIAGE_ROLES)

    def patch_alert(self, alert_id, *, expected_version, state=None, notes=None,
                    assignee=None, scope_id=None, workflow=False,
                    case_versions=None, conclusion=None, feedback=None):
        conclusion = (conclusion or "").strip()
        if (feedback or conclusion) and (not workflow or state != "resolved"):
            raise AccessFailure("INVALID_REQUEST", 422)
        if not _identifier(alert_id):
            def deny(conn, ctx):
                return _MISSING
            return self._run("alerts.triage", deny, roles=READ_ROLES, require_roles=TRIAGE_ROLES)
        if not isinstance(expected_version, int) or expected_version < 1:
            raise AccessFailure("INVALID_REQUEST", 422)
        if state is not None and state not in ALERT_STATES:
            raise AccessFailure("INVALID_REQUEST", 422)
        if notes is not None and (not isinstance(notes, str) or len(notes) > MAX_NOTES):
            raise AccessFailure("INVALID_REQUEST", 422)
        if assignee is not None and assignee != "" and not _identifier(assignee):
            raise AccessFailure("INVALID_REQUEST", 422)
        if state is None and notes is None and assignee is None:
            raise AccessFailure("INVALID_REQUEST", 422)

        def write(conn, ctx):
            row = self._authorize_alert(conn, ctx, alert_id, scope_id=scope_id,
                                        write_roles=TRIAGE_ROLES, lock=True)
            if row is _MISSING or row is _DENIED:
                return row
            if int(row["lock_version"]) != expected_version:
                return _PRECONDITION
            next_state = row["state"] if state is None else state
            if state is not None and state != row["state"] and state not in ALERT_TRANSITIONS[row["state"]]:
                raise AccessFailure("INVALID_REQUEST", 422)
            if workflow and assignee and assignee not in self._eligible(conn, ctx, row):
                return _DENIED
            next_assignee = row["assignee"] if assignee is None else (assignee or None)
            if next_state in ("assigned", "investigating") and not next_assignee:
                next_assignee = ctx.username
            now = self._store.now(conn)
            changed = conn.execute(update(alerts).where(
                alerts.c.scope_id == row["scope_id"], alerts.c.alert_id == row["alert_id"],
                alerts.c.lock_version == expected_version,
            ).values(state=next_state, assignee=next_assignee, lock_version=expected_version + 1,
                     updated_at=now))
            if changed.rowcount != 1:
                return _PRECONDITION
            # Raise on any failure after the alert CAS so the entire write rolls back.
            if workflow and next_state in ("investigating", "resolved"):
                active = self._open_cases(conn, row, lock=True)
                if {c["case_id"]: c["version"] for c in active} != (case_versions or {}):
                    raise AccessFailure("PRECONDITION_FAILED", 412)
                creating = next_state == "investigating" and not active
                closing = next_state == "resolved" and active
                if creating or closing:
                    linked = self._linked_events(conn, row["scope_id"], alert_id)
                    if not self._covers_all_events(ctx, linked, CASE_WRITE_ROLES):
                        raise AccessFailure("ACCESS_DENIED", 403)
                if creating:
                    self._snapshot_case(conn, ctx, row, "경보 조사", notes or "",
                                        None, next_assignee)
                    self._store.audit(conn, operation="cases.create", outcome="success",
                                      reason=None, request_id=self._request_id, user_id=ctx.user_id)
                if closing:
                    if not conclusion or len(active) != 1:
                        raise AccessFailure("INVALID_REQUEST", 422)
                    case = active[0]
                    evidence = self._case_visible(conn, ctx, case)
                    if not evidence or any(e["alert_id"] != alert_id or
                            e["event_id"] not in {x["event_id"] for x in linked}
                            for e in evidence):
                        raise AccessFailure("ACCESS_DENIED", 403)
                    result = conn.execute(update(cases).where(
                        cases.c.scope_id == row["scope_id"], cases.c.case_id == case["case_id"],
                        cases.c.version == case["version"]).values(
                            status="closed", summary=conclusion, updated_at=now,
                            version=case["version"] + 1))
                    if result.rowcount != 1:
                        raise AccessFailure("PRECONDITION_FAILED", 412)
                    self._store.audit(conn, operation="cases.update", outcome="success",
                                      reason=None, request_id=self._request_id, user_id=ctx.user_id)
                elif conclusion:
                    raise AccessFailure("INVALID_REQUEST", 422)
            if workflow and state == "resolved" and row["state"] != "resolved" and not feedback:
                raise AccessFailure("INVALID_REQUEST", 422)
            self._record(conn, ctx, row, next_state, now, feedback)
            if notes is not None:
                existing = conn.scalar(select(alert_notes.c.alert_id).where(
                    alert_notes.c.scope_id == row["scope_id"],
                    alert_notes.c.alert_id == row["alert_id"]))
                if existing is None:
                    conn.execute(insert(alert_notes).values(
                        scope_id=row["scope_id"], alert_id=row["alert_id"], notes=notes,
                        updated_by=ctx.user_id, updated_at=now))
                else:
                    conn.execute(update(alert_notes).where(
                        alert_notes.c.scope_id == row["scope_id"],
                        alert_notes.c.alert_id == row["alert_id"],
                    ).values(notes=notes, updated_by=ctx.user_id, updated_at=now))
            self._store.audit(conn, operation="alerts.triage", outcome="success", reason=None,
                              request_id=self._request_id, user_id=ctx.user_id)
            updated = self._alert_row(conn, ctx, alert_id, roles=READ_ROLES, scope_id=row["scope_id"])
            return self._alert_public(conn, ctx, updated, roles=READ_ROLES, include_evidence=True)

        last_conflict = None
        for _attempt in range(_SNAPSHOT_RETRIES + 1):
            try:
                return self._run("alerts.triage", write, roles=READ_ROLES, require_roles=TRIAGE_ROLES)
            except (OperationalError, DBAPIError) as exc:
                if not snapshot_conflict(exc):
                    raise
                last_conflict = exc
                recheck = self._recheck_patch(
                    alert_id, expected_version=expected_version, scope_id=scope_id)
                if isinstance(recheck, dict) and recheck.get("retry"):
                    continue
                return recheck
        raise AccessFailure("ACCESS_STORE_UNAVAILABLE", 503) from last_conflict

    def _case_visible(self, conn, ctx, case_row):
        evidence_rows = conn.execute(select(case_evidence).where(
            case_evidence.c.scope_id == case_row["scope_id"],
            case_evidence.c.case_id == case_row["case_id"],
        ).order_by(case_evidence.c.timeline_order)).mappings().all()
        if not evidence_rows:
            return None
        for item in evidence_rows:
            event_id = item["event_id"]
            if not event_id:
                return None
            allowed = conn.scalar(select(events.c.event_id).where(
                events.c.scope_id == case_row["scope_id"], events.c.event_id == event_id,
                _grant_terms(ctx, READ_ROLES)))
            if allowed is None:
                return None
        return evidence_rows

    def _case_public(self, conn, case_row, evidence_rows):
        """Case response with the copied explanation reauthorized per read.

        The stored snapshot is immutable and is never rewritten here. But a
        snapshot explanation copied at registration must not bypass a later
        deletion request (or a missing deletion ledger), so every case
        response -- create, list, and get -- re-checks the E01 ledger for
        the case scope and replaces the snapshot's explanation in the
        response copy with an unavailable/suppressed object when the ledger
        is absent or the event is deletion-requested. Callers have already
        hidden cases whose evidence is not grant-authorized.
        """
        ledger_available, deleted = self._deletion_state(
            conn, case_row["scope_id"],
            [item["event_id"] for item in evidence_rows])
        evidence = []
        for item in evidence_rows:
            snapshot = (item["snapshot"] if isinstance(item["snapshot"], dict)
                        else json.loads(item["snapshot"]))
            if isinstance(snapshot, dict):
                if not ledger_available:
                    snapshot = {**snapshot, "explanation": _unavailable_explanation(
                        "deletion_ledger_unavailable")}
                elif item["event_id"] in deleted:
                    snapshot = {**snapshot, "explanation": _unavailable_explanation(
                        "deletion_requested")}
            evidence.append({
                "evidence_id": item["evidence_id"],
                "alert_id": item["alert_id"],
                "detection_id": item["detection_id"],
                "event_id": item["event_id"],
                "timeline_order": item["timeline_order"],
                "reason": item["reason"],
                "snapshot": snapshot,
            })
        return {
            "case_id": case_row["case_id"],
            "scope_id": case_row["scope_id"],
            "title": case_row["title"],
            "summary": case_row["summary"],
            "status": case_row["status"],
            "severity": case_row["severity"],
            "assignee": case_row["assignee"],
            "owner_id": case_row["owner_id"],
            "created_by": case_row["created_by"],
            "version": int(case_row["version"]),
            "created_at": _iso(case_row["created_at"]),
            "updated_at": _iso(case_row["updated_at"]),
            "evidence": evidence,
        }

    def _snapshot_case(self, conn, ctx, row, title, summary, severity, assignee):
        evidence = self._evidence(conn, ctx, row["scope_id"], row["alert_id"], roles=READ_ROLES)
        if not evidence:
            raise AccessFailure("OBJECT_NOT_FOUND", 404)
        now = self._store.now(conn)
        case_id = str(uuid4())
        conn.execute(insert(cases).values(
            case_id=case_id, scope_id=row["scope_id"], title=title, summary=summary,
            status="open", severity=severity or row["severity"],
            assignee=assignee or row["assignee"], owner_id=ctx.user_id,
            created_by=ctx.user_id, version=1, created_at=now, updated_at=now))
        for index, item in enumerate(evidence, start=1):
            snapshot = {
                "alert_id": row["alert_id"],
                "scope_id": row["scope_id"],
                "severity": row["severity"],
                "state": row["state"],
                "version": int(row["lock_version"]),
                "detection": item["detection"],
                "event": item["event"],
                "rule_hits": item["rule_hits"],
                # Point-in-time copy: the stored snapshot is immutable,
                # so later explanation updates or deletion requests do
                # not rewrite it. Case responses still reauthorize this
                # copy against the deletion ledger (see _case_public).
                # See docs/E03_EXPLANATIONS.md.
                "explanation": item["explanation"],
            }
            evidence_id = str(uuid4())
            try:
                conn.execute(insert(case_evidence).values(
                    evidence_id=evidence_id, case_id=case_id, scope_id=row["scope_id"],
                    alert_id=row["alert_id"], detection_id=item["detection"]["detection_id"],
                    event_id=item["event"]["event_id"], timeline_order=index,
                    reason="alert_registration", snapshot=snapshot, created_at=now))
            except IntegrityError:
                raise AccessFailure("INVALID_REQUEST", 422) from None
        return case_id, now

    def create_case(self, *, alert_id, title, summary, scope_id=None, severity=None,
                    assignee=None):
        if not _identifier(alert_id) or not isinstance(title, str) or not title.strip() or title != title.strip():
            raise AccessFailure("INVALID_REQUEST", 422)
        if len(title) > MAX_TITLE or not isinstance(summary, str) or len(summary) > MAX_SUMMARY:
            raise AccessFailure("INVALID_REQUEST", 422)
        if severity is not None and severity not in SEVERITIES:
            raise AccessFailure("INVALID_REQUEST", 422)
        if assignee is not None and assignee != "" and not _identifier(assignee):
            raise AccessFailure("INVALID_REQUEST", 422)

        def write(conn, ctx):
            row = self._authorize_alert(conn, ctx, alert_id, scope_id=scope_id,
                                        write_roles=CASE_WRITE_ROLES, lock=True)
            if row is _MISSING or row is _DENIED:
                return row
            case_id, now = self._snapshot_case(conn, ctx, row, title, summary, severity, assignee)
            # Registering a case starts investigation of its alert. The
            # snapshot above keeps the pre-sync state (point-in-time copy);
            # an already-investigating/resolved alert is left untouched.
            alert_state = row["state"]
            alert_version = int(row["lock_version"])
            if alert_state in ("open", "assigned", "reopened"):
                changed = conn.execute(update(alerts).where(
                    alerts.c.scope_id == row["scope_id"],
                    alerts.c.alert_id == row["alert_id"],
                    alerts.c.lock_version == alert_version,
                ).values(state="investigating", lock_version=alert_version + 1,
                         updated_at=now))
                if changed.rowcount != 1:
                    return _PRECONDITION
                self._record(conn, ctx, row, "investigating", now)
                alert_state = "investigating"
                alert_version += 1
            self._store.audit(conn, operation="cases.create", outcome="success", reason=None,
                              request_id=self._request_id, user_id=ctx.user_id)
            case_row = conn.execute(select(cases).where(cases.c.case_id == case_id)).mappings().one()
            evidence_rows = conn.execute(select(case_evidence).where(
                case_evidence.c.case_id == case_id).order_by(case_evidence.c.timeline_order)
            ).mappings().all()
            payload = self._case_public(conn, case_row, evidence_rows)
            payload["alert_state"] = alert_state
            payload["alert_version"] = alert_version
            return payload
        return self._run("cases.create", write, roles=READ_ROLES, require_roles=CASE_WRITE_ROLES)

    def patch_case(self, case_id, *, status=None, summary=None,
                   expected_version=None, scope_id=None):
        if not isinstance(case_id, str) or not 1 <= len(case_id) <= 36:
            def deny(conn, ctx):
                return _MISSING
            return self._run("cases.update", deny, roles=READ_ROLES,
                             require_roles=CASE_WRITE_ROLES)
        if status is not None and status not in CASE_STATUSES:
            raise AccessFailure("INVALID_REQUEST", 422)
        if summary is not None and (not isinstance(summary, str)
                                    or len(summary) > MAX_SUMMARY):
            raise AccessFailure("INVALID_REQUEST", 422)
        if expected_version is not None and (
                isinstance(expected_version, bool)
                or not isinstance(expected_version, int) or expected_version < 1):
            raise AccessFailure("INVALID_REQUEST", 422)
        if status is None and summary is None:
            raise AccessFailure("INVALID_REQUEST", 422)

        def write(conn, ctx):
            stmt = select(cases).where(cases.c.case_id == case_id)
            if scope_id is not None:
                stmt = stmt.where(cases.c.scope_id == scope_id)
            rows = conn.execute(stmt.with_for_update()).mappings().all()
            if len(rows) != 1:
                return _MISSING
            case_row = rows[0]
            evidence_rows = self._case_visible(conn, ctx, case_row)
            if evidence_rows is None:
                return _MISSING
            # Writing requires investigator coverage of every evidence
            # event, mirroring create_case's write-role check on the alert.
            event_ids = [item["event_id"] for item in evidence_rows]
            linked_events = conn.execute(select(
                events.c.scope_id, events.c.host_id, events.c.actor_id).where(
                events.c.scope_id == case_row["scope_id"],
                events.c.event_id.in_(event_ids))).mappings().all()
            if len(linked_events) != len(set(event_ids)):
                return _MISSING
            if not self._covers_all_events(ctx, linked_events, CASE_WRITE_ROLES):
                return _DENIED
            current_status = case_row["status"]
            current_version = int(case_row["version"])
            next_status = current_status if status is None else status
            next_summary = case_row["summary"] if summary is None else summary
            changed = (next_status != current_status
                       or next_summary != case_row["summary"])
            # Only an identical resend is idempotent: a stale
            # expected_version may repeat the exact current status and
            # summary, but any change based on a stale version is a
            # precondition failure instead of silently overwriting the
            # newer conclusion.
            if (expected_version is not None
                    and expected_version != current_version and changed):
                return _PRECONDITION
            if (next_status != current_status
                    and next_status not in CASE_TRANSITIONS.get(current_status, frozenset())):
                raise AccessFailure("INVALID_REQUEST", 422)
            now = self._store.now(conn)
            if changed:
                updated = conn.execute(update(cases).where(
                    cases.c.scope_id == case_row["scope_id"],
                    cases.c.case_id == case_row["case_id"],
                    cases.c.version == current_version,
                ).values(status=next_status, summary=next_summary,
                         version=current_version + 1, updated_at=now))
                if updated.rowcount != 1:
                    return _PRECONDITION
            # Alert sync only on an actual status transition: closing a
            # case resolves its alerts, reopening (closed -> investigating)
            # moves resolved alerts back to investigating. Missing alerts
            # are skipped; alerts outside the case scope are never touched.
            alert_target = None
            if next_status != current_status and next_status == "closed":
                alert_target = ("resolved", None)
            elif current_status == "closed" and next_status == "investigating":
                alert_target = ("investigating", "resolved")
            alert_states = []
            alert_ids = sorted({item["alert_id"] for item in evidence_rows
                                if item["alert_id"]})
            for alert_id in alert_ids:
                alert_row = conn.execute(select(alerts).where(
                    alerts.c.scope_id == case_row["scope_id"],
                    alerts.c.alert_id == alert_id,
                ).with_for_update()).mappings().one_or_none()
                if alert_row is None:
                    continue
                state = alert_row["state"]
                version = int(alert_row["lock_version"])
                if alert_target is not None:
                    target, only_from = alert_target
                    if state != target and (only_from is None or state == only_from):
                        moved = conn.execute(update(alerts).where(
                            alerts.c.scope_id == case_row["scope_id"],
                            alerts.c.alert_id == alert_id,
                            alerts.c.lock_version == version,
                        ).values(state=target, lock_version=version + 1,
                                 updated_at=now))
                        if moved.rowcount != 1:
                            return _PRECONDITION
                        self._record(conn, ctx, alert_row, target, now)
                        state, version = target, version + 1
                alert_states.append({"alert_id": alert_id, "state": state,
                                     "version": version})
            self._store.audit(conn, operation="cases.update", outcome="success",
                              reason=None, request_id=self._request_id,
                              user_id=ctx.user_id)
            if changed:
                case_row = conn.execute(select(cases).where(
                    cases.c.case_id == case_id)).mappings().one()
            payload = self._case_public(conn, case_row, evidence_rows)
            payload["alert_states"] = alert_states
            return payload
        return self._run("cases.update", write, roles=READ_ROLES,
                         require_roles=CASE_WRITE_ROLES)

    def _visible_case_filter(self, ctx, scope_id=None):
        scopes = sorted({g.scope_id for g in ctx.grants if g.role in READ_ROLES})
        if not scopes:
            return None
        if scope_id is not None:
            if scope_id not in scopes:
                return None
            scope_cond = cases.c.scope_id == scope_id
        else:
            scope_cond = cases.c.scope_id.in_(scopes)
        granted_event = exists(select(events.c.event_id).where(
            events.c.scope_id == case_evidence.c.scope_id,
            events.c.event_id == case_evidence.c.event_id,
            _grant_terms(ctx, READ_ROLES),
        ))
        has_evidence = exists(select(case_evidence.c.evidence_id).where(
            case_evidence.c.scope_id == cases.c.scope_id,
            case_evidence.c.case_id == cases.c.case_id,
        ))
        unauthorized = exists(select(case_evidence.c.evidence_id).where(
            case_evidence.c.scope_id == cases.c.scope_id,
            case_evidence.c.case_id == cases.c.case_id,
            or_(case_evidence.c.event_id.is_(None), ~granted_event),
        ))
        return and_(scope_cond, has_evidence, ~unauthorized)

    def list_cases(self, *, scope_id=None, limit=50, offset=0):
        if not isinstance(limit, int) or not 1 <= limit <= 200:
            raise ValueError("Invalid limit")
        if not isinstance(offset, int) or offset < 0 or offset > 10000:
            raise ValueError("Invalid offset")

        def read(conn, ctx):
            visible = self._visible_case_filter(ctx, scope_id)
            if visible is None:
                return {"items": [], "total": 0, "limit": limit, "offset": offset}
            total = conn.scalar(select(func.count()).select_from(cases).where(visible))
            rows = conn.execute(select(cases).where(visible).order_by(
                cases.c.created_at.desc(), cases.c.case_id.desc()
            ).limit(limit).offset(offset)).mappings().all()
            items = []
            for row in rows:
                evidence_rows = self._case_visible(conn, ctx, row)
                if evidence_rows is not None:
                    items.append(self._case_public(conn, row, evidence_rows))
            return {"items": items, "total": int(total or 0), "limit": limit, "offset": offset}
        return self._run("cases.list", read, roles=READ_ROLES, filters=(scope_id, None, None))

    def get_case(self, case_id, *, scope_id=None):
        if not isinstance(case_id, str) or not 1 <= len(case_id) <= 36:
            def deny(conn, ctx):
                return _MISSING
            return self._run("cases.detail", deny, roles=READ_ROLES)

        def read(conn, ctx):
            stmt = select(cases).where(cases.c.case_id == case_id)
            if scope_id is not None:
                stmt = stmt.where(cases.c.scope_id == scope_id)
            rows = conn.execute(stmt).mappings().all()
            if len(rows) != 1:
                return _MISSING
            evidence_rows = self._case_visible(conn, ctx, rows[0])
            if evidence_rows is None:
                return _MISSING
            return self._case_public(conn, rows[0], evidence_rows)
        return self._run("cases.detail", read, roles=READ_ROLES)
