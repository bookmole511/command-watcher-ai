"""Scoped D04 reading only. All SQL timestamps are naive UTC, ranges [start, end)."""
from datetime import timedelta, timezone
from itertools import groupby
from operator import itemgetter

from sqlalchemy import and_, case, func, or_, select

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


def timeline_query(ctx, filters, start, end):
    e = events.c
    return (select(e.scope_id, e.host_id, e.actor_id, e.session_id, e.event_id,
                   e.occurred_at, e.exit_code, e.command_redacted)
            .where(*ScopedRepository._filters(ctx, *filters),
                   e.occurred_at >= start, e.occurred_at < end)
            .order_by(e.scope_id, e.host_id, e.actor_id, e.session_id,
                      e.occurred_at, e.event_id)
            .limit(TIMELINE_LIMIT + 1))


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
    return {"timelines": groups, "truncated": len(rows) > TIMELINE_LIMIT}


def summary_query(ctx, filters, baseline, evaluation):
    """Count events before joining one-to-many alert evidence.

    New command executions are compared with the same actor's visible baseline.
    C05 publishes alert/normal, not a separate novelty verdict.
    """
    e, d = events.c, detections.c
    earlier = and_(e.occurred_at >= baseline[0], e.occurred_at < baseline[1])
    later = and_(e.occurred_at >= evaluation[0], e.occurred_at < evaluation[1])
    latest = (select(d.detection_id).where(d.scope_id == e.scope_id, d.event_id == e.event_id)
              .order_by(d.created_at.desc(), d.detection_id.desc()).limit(1)
              .correlate(events).scalar_subquery())
    command = func.coalesce(e.raw_text_redacted, e.command_redacted)
    seen = func.max(case((earlier, 1), else_=0)).over(
        partition_by=(e.scope_id, e.actor_id, e.command_representation, command, e.argv_redacted))
    source = (select(e.scope_id, e.actor_id, e.event_id, e.occurred_at, e.exit_code,
                     d.detection_id, d.decision, d.status,
                     case((earlier, "baseline"), else_="evaluation").label("period"),
                     case((and_(later, command.is_not(None), seen == 0), 1),
                          else_=0).label("novel"))
              .select_from(events.outerjoin(detections, and_(
                  d.scope_id == e.scope_id, d.event_id == e.event_id, d.detection_id == latest)))
              .where(*ScopedRepository._filters(ctx, *filters), or_(earlier, later))).subquery()
    s = source.c
    partition = (s.scope_id, s.actor_id, s.period)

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

    # A multi-event alert is visible only if every linked event is authorized.
    visible = InvestigationRepository._visible_alert_ids(ctx, roles=READ_ROLES).subquery()
    a, link = alerts.c, alert_events.c
    evidence = (select(a.scope_id, a.alert_id, link.detection_id)
                .select_from(alerts.join(alert_events, and_(
                    a.scope_id == link.scope_id, a.alert_id == link.alert_id))
                    .join(visible, and_(a.scope_id == visible.c.scope_id,
                                        a.alert_id == visible.c.alert_id)))).subquery()
    r = ranked.c
    return (select(ranked, evidence.c.alert_id)
            .select_from(ranked.outerjoin(evidence, and_(
                r.scope_id == evidence.c.scope_id, r.detection_id == evidence.c.detection_id)))
            .where(r.position <= EVIDENCE_LIMIT)
            .order_by(r.scope_id, r.actor_id, r.period, r.position, evidence.c.alert_id))


METRICS = ("commands", "failures", "unknown_exit", "anomalies", "undecided", "new_commands")


def _period():
    return dict.fromkeys(METRICS, 0) | {
        "evidence": [], "evidence_truncated": False, "insufficient_sample": True}


def summaries(rows, baseline, evaluation):
    users = []
    for (scope, actor), records in groupby(rows, itemgetter("scope_id", "actor_id")):
        user = dict(scope_id=scope, actor_id=actor, baseline=_period(), evaluation=_period())
        for (period, event_id), links in groupby(records, itemgetter("period", "event_id")):
            row = next(links)
            window = user[period]
            window.update({key: row[key] for key in METRICS})
            window["insufficient_sample"] = row["commands"] < MIN_SAMPLE
            window["evidence_truncated"] = row["commands"] > EVIDENCE_LIMIT
            ids = [row["alert_id"]] if row["alert_id"] else []
            ids.extend(link["alert_id"] for link in links if link["alert_id"])
            window["evidence"].append(dict(event_id=event_id, detection_id=row["detection_id"],
                alert_ids=ids, decision=row["decision"], status=row["status"],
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
            "baseline": list(map(_iso, baseline)), "evaluation": list(map(_iso, evaluation))}


class SessionRepository(ScopedRepository):
    def report(self, filters, *, baseline=None, evaluation):
        def read(conn, ctx):
            if baseline is None:
                stmt = timeline_query(ctx, filters, *evaluation)
                return timelines(conn.execute(stmt).all())
            stmt = summary_query(ctx, filters, baseline, evaluation)
            return summaries(conn.execute(stmt).mappings(), baseline, evaluation)

        before = self.context()
        result = self._run("sessions.timeline" if baseline is None else "users.changes",
                           read, filters)
        after = self.context()
        if (before.access_version, before.digest) != (after.access_version, after.digest):
            raise AccessFailure("ACCESS_DENIED", 403)
        return sanitize_public_payload(result)
