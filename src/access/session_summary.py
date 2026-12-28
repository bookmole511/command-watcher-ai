"""Scoped D04 reading only. All SQL timestamps are naive UTC, ranges [start, end).

W5 cursor pagination: timeline pages continue after the last returned
(scope, host, actor, session, occurred_at, event_id) key; user-change
evidence pages continue after the last returned evidence position.
Cursors are opaque, carry no authority, and every page re-applies the
caller's scope predicate, so a cursor can never widen access.
W6: user changes group by (scope_id, actor_id) by default; when host_id
is specified only that host's events are grouped and host_id is reported.
"""
import base64
from datetime import datetime, timedelta, timezone
from itertools import groupby
import json
from operator import itemgetter

from sqlalchemy import and_, case, func, literal, or_, select

from src.access.investigation import InvestigationRepository
from src.access.repository import ScopedRepository
from src.access.schema import alerts, alert_events, detections, events
from src.api.access import AccessFailure, READ_ROLES
from src.api.contracts import sanitize_public_payload

SESSION_GAP = timedelta(minutes=30)
MIN_SAMPLE = 3
EVIDENCE_LIMIT = 50
TIMELINE_LIMIT = 500


def _iso(value):
    return value.replace(tzinfo=timezone.utc).isoformat()


def encode_cursor(kind, value):
    raw = json.dumps({"k": kind, "v": value}, separators=(",", ":")).encode()
    return base64.urlsafe_b64encode(raw).decode().rstrip("=")


def decode_cursor(raw, kind):
    if raw is None:
        return None
    try:
        padded = raw + "=" * (-len(raw) % 4)
        payload = json.loads(base64.urlsafe_b64decode(padded.encode()))
        if not isinstance(payload, dict) or payload.get("k") != kind:
            raise ValueError("cursor kind")
        return payload["v"]
    except Exception:
        raise AccessFailure("INVALID_REQUEST", 422) from None


def _timeline_cursor_value(raw):
    value = decode_cursor(raw, "timeline")
    if value is None:
        return None
    if (not isinstance(value, list) or len(value) != 6
            or not all(isinstance(v, str) and len(v) <= 512 for v in value)):
        raise AccessFailure("INVALID_REQUEST", 422)
    try:
        stamp = datetime.fromisoformat(value[4])
    except ValueError:
        raise AccessFailure("INVALID_REQUEST", 422) from None
    if stamp.tzinfo is not None:
        raise AccessFailure("INVALID_REQUEST", 422)
    return [*value[:4], stamp, value[5]]


def _evidence_cursor_value(raw):
    value = decode_cursor(raw, "evidence")
    if value is None:
        return 0
    if not isinstance(value, int) or isinstance(value, bool) \
            or not 0 <= value <= 1000000:
        raise AccessFailure("INVALID_REQUEST", 422)
    return value


def timeline_query(ctx, filters, start, end, cursor=None):
    e = events.c
    session_key = func.coalesce(e.session_id, "")
    keys = (e.scope_id, e.host_id, e.actor_id, session_key,
            e.occurred_at, e.event_id)
    stmt = (select(e.scope_id, e.host_id, e.actor_id, e.session_id, e.event_id,
                   e.occurred_at, e.exit_code, e.command_redacted)
            .where(*ScopedRepository._filters(ctx, *filters),
                   e.occurred_at >= start, e.occurred_at < end))
    if cursor is not None:
        # Lexicographic "strictly after the cursor key" bound.
        bounds = []
        for index, (column, value) in enumerate(zip(keys, cursor)):
            bounds.append(and_(*[keys[i] == cursor[i] for i in range(index)],
                               column > value))
        stmt = stmt.where(or_(*bounds))
    return stmt.order_by(*keys).limit(TIMELINE_LIMIT + 1)


def timelines(rows):
    groups = []
    # Partition again by exact Python values, including trailing spaces which
    # some server collations treat as equal.
    partitions = {}
    for row in rows[:TIMELINE_LIMIT]:
        session = row.session_id if row.session_id and row.session_id.strip() else None
        key = row.scope_id, row.host_id, row.actor_id, session
        partitions.setdefault(key, []).append(row)
    for (scope, host, actor, session), entries in partitions.items():
        previous = None
        for row in sorted(entries, key=lambda e: (e.occurred_at, e.event_id)):
            if not session or previous is None or row.occurred_at - previous >= SESSION_GAP:
                groups.append(dict(scope_id=scope, host_id=host, actor_id=actor,
                                   session_id=session, unlinked=session is None, events=[]))
            groups[-1]["events"].append(dict(event_id=row.event_id,
                occurred_at=_iso(row.occurred_at), exit_code=row.exit_code,
                command_redacted=row.command_redacted))
            previous = row.occurred_at
    truncated = len(rows) > TIMELINE_LIMIT
    next_cursor = None
    if truncated:
        last = rows[TIMELINE_LIMIT - 1]
        next_cursor = encode_cursor("timeline", [
            last.scope_id, last.host_id, last.actor_id,
            last.session_id or "", last.occurred_at.isoformat(), last.event_id])
    return {"timelines": groups, "truncated": truncated,
            "next_cursor": next_cursor}


def summary_query(ctx, filters, baseline, evaluation, evidence_after=0,
                  host_grouped=False):
    """Count events before joining one-to-many alert evidence.

    New command executions are compared with the same actor's visible baseline.
    C05 publishes alert/normal, not a separate novelty verdict. Every
    (scope, actor[, host], period) group is returned with its full-window
    metrics; only the evidence rows are windowed by ``evidence_after``.
    """
    e, d = events.c, detections.c
    earlier = and_(e.occurred_at >= baseline[0], e.occurred_at < baseline[1])
    later = and_(e.occurred_at >= evaluation[0], e.occurred_at < evaluation[1])
    latest = (select(d.detection_id).where(d.scope_id == e.scope_id, d.event_id == e.event_id)
              .order_by(d.created_at.desc(), d.detection_id.desc()).limit(1)
              .correlate(events).scalar_subquery())
    command = func.coalesce(e.raw_text_redacted, e.command_redacted)
    actor_partition = (e.scope_id, e.actor_id) + ((e.host_id,) if host_grouped else ())
    seen = func.max(case((earlier, 1), else_=0)).over(
        partition_by=(*actor_partition, e.command_representation, command, e.argv_redacted))
    source = (select(e.scope_id, e.actor_id,
                     e.host_id.label("host_id") if host_grouped
                     else literal(None).label("host_id"),
                     e.event_id, e.occurred_at, e.exit_code,
                     d.detection_id, d.decision, d.status,
                     case((earlier, "baseline"), else_="evaluation").label("period"),
                     case((and_(later, command.is_not(None), seen == 0), 1),
                          else_=0).label("novel"))
              .select_from(events.outerjoin(detections, and_(
                  d.scope_id == e.scope_id, d.event_id == e.event_id, d.detection_id == latest)))
              .where(*ScopedRepository._filters(ctx, *filters), or_(earlier, later))).subquery()
    s = source.c
    partition = (s.scope_id, s.actor_id, s.host_id, s.period)

    def tally(condition, name):
        return func.count(case((condition, 1))).over(partition_by=partition).label(name)

    ranked = select(
        source, func.count().over(partition_by=partition).label("commands"),
        tally(s.exit_code != 0, "failures"), tally(s.exit_code.is_(None), "unknown_exit"),
        tally(s.decision == "alert", "anomalies"), tally(s.decision.is_(None), "undecided"),
        tally(s.novel == 1, "new_commands"),
        func.row_number().over(partition_by=partition, order_by=(
            s.occurred_at.desc(), s.event_id.desc())).label("position"),
    ).subquery()
    r = ranked.c
    groups = (select(r.scope_id, r.actor_id, r.host_id, r.period, r.commands,
                     r.failures, r.unknown_exit, r.anomalies, r.undecided,
                     r.new_commands)
              .distinct().subquery())
    g = groups.c

    # A multi-event alert is visible only if every linked event is authorized.
    visible = InvestigationRepository._visible_alert_ids(ctx, roles=READ_ROLES).subquery()
    a, link = alerts.c, alert_events.c
    evidence = (select(a.scope_id, a.alert_id, link.detection_id)
                .select_from(alerts.join(alert_events, and_(
                    a.scope_id == link.scope_id, a.alert_id == link.alert_id))
                    .join(visible, and_(a.scope_id == visible.c.scope_id,
                                        a.alert_id == visible.c.alert_id)))).subquery()
    page = (select(ranked, evidence.c.alert_id)
            .select_from(ranked.outerjoin(evidence, and_(
                r.scope_id == evidence.c.scope_id, r.detection_id == evidence.c.detection_id)))
            .where(r.position > evidence_after,
                   r.position <= evidence_after + EVIDENCE_LIMIT)).subquery()
    pg = page.c
    return (select(g.scope_id, g.actor_id, g.host_id, g.period, g.commands,
                   g.failures, g.unknown_exit, g.anomalies, g.undecided,
                   g.new_commands, pg.event_id, pg.detection_id, pg.decision,
                   pg.status, pg.novel, pg.exit_code, pg.position, pg.alert_id)
            .select_from(groups.outerjoin(page, and_(
                g.scope_id == pg.scope_id, g.actor_id == pg.actor_id,
                or_(g.host_id == pg.host_id,
                    and_(g.host_id.is_(None), pg.host_id.is_(None))),
                g.period == pg.period)))
            .order_by(g.scope_id, g.actor_id, g.host_id, g.period,
                      pg.position, pg.alert_id))


METRICS = ("commands", "failures", "unknown_exit", "anomalies", "undecided", "new_commands")


def _period():
    return dict.fromkeys(METRICS, 0) | {
        "evidence": [], "evidence_truncated": False, "insufficient_sample": True}


def summaries(rows, baseline, evaluation, evidence_after=0, host_grouped=False):
    rows = list(rows)
    users = []
    next_cursor = None
    for (scope, actor, host), records in groupby(
            rows, itemgetter("scope_id", "actor_id", "host_id")):
        user = dict(scope_id=scope, actor_id=actor,
                    baseline=_period(), evaluation=_period())
        if host_grouped:
            user["host_id"] = host
        for period, period_rows in groupby(records, itemgetter("period")):
            period_rows = list(period_rows)
            window = user[period]
            first = period_rows[0]
            window.update({key: first[key] for key in METRICS})
            window["insufficient_sample"] = first["commands"] < MIN_SAMPLE
            window["evidence_truncated"] = (
                first["commands"] > evidence_after + EVIDENCE_LIMIT)
            if window["evidence_truncated"]:
                next_cursor = encode_cursor(
                    "evidence", evidence_after + EVIDENCE_LIMIT)
            evidence_rows = [row for row in period_rows if row["event_id"]]
            for event_id, links in groupby(evidence_rows, itemgetter("event_id")):
                links = list(links)
                row = links[0]
                window["evidence"].append(dict(
                    event_id=event_id, detection_id=row["detection_id"],
                    alert_ids=[link["alert_id"] for link in links if link["alert_id"]],
                    decision=row["decision"], status=row["status"],
                    new_command=bool(row["novel"]), exit_code=row["exit_code"]))
        past, current = user["baseline"], user["evaluation"]
        user["insufficient_sample"] = past["insufficient_sample"] or current["insufficient_sample"]
        user["delta"] = {key: current[key] - past[key] for key in METRICS}
        if not past["commands"]:
            current["new_commands"] = user["delta"]["new_commands"] = None
            for record in current["evidence"]:
                record["new_command"] = None
        users.append(user)
    return {"users": users, "minimum_sample": MIN_SAMPLE,
            "baseline": list(map(_iso, baseline)), "evaluation": list(map(_iso, evaluation)),
            "evidence_next_cursor": next_cursor}


class SessionRepository(ScopedRepository):
    def report(self, filters, *, baseline=None, evaluation, cursor=None):
        before = self.context()
        if baseline is None:
            bound = _timeline_cursor_value(cursor)

            def read(conn, ctx):
                stmt = timeline_query(ctx, filters, *evaluation, cursor=bound)
                return timelines(conn.execute(stmt).all())
            operation = "sessions.timeline"
        else:
            evidence_after = _evidence_cursor_value(cursor)
            host_grouped = filters[1] is not None

            def read(conn, ctx):
                stmt = summary_query(ctx, filters, baseline, evaluation,
                                     evidence_after=evidence_after,
                                     host_grouped=host_grouped)
                return summaries(conn.execute(stmt).mappings(), baseline,
                                 evaluation, evidence_after=evidence_after,
                                 host_grouped=host_grouped)
            operation = "users.changes"
        result = self._run(operation, read, filters)
        after = self.context()
        if (before.access_version, before.digest) != (after.access_version, after.digest):
            raise AccessFailure("ACCESS_DENIED", 403)
        return sanitize_public_payload(result)
