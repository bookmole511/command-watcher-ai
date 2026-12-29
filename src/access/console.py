"""On-demand context for a single authorized, undeleted event."""
from sqlalchemy import and_, exists, func, or_, select

from src.access.investigation import (
    InvestigationRepository, _MISSING, _grant_terms, _iso, _masked_command)
from src.access.schema import (
    alert_events, alerts, detections, events, index_deletions, index_members)
from src.access.session_summary import SESSION_GAP
from src.api.access import READ_ROLES
from src.api.contracts import sanitize_public_payload


def live():
    d, e = index_deletions.c, events.c
    return ~exists().where(d.scope_id == e.scope_id, d.event_id == e.event_id)


class Console(InvestigationRepository):
    def index_status(self):
        def read(conn, ctx):
            e, i = events.c, index_members.c
            stamp = conn.scalar(select(func.max(i.indexed_at)).select_from(
                events.join(index_members, and_(i.scope_id == e.scope_id,
                                                i.event_id == e.event_id)))
                .where(_grant_terms(ctx, READ_ROLES), live()))
            return {"last_indexed": _iso(stamp)}
        return self._run("console.index", read, roles=READ_ROLES)

    def context_for(self, scope_id, event_id):
        def read(conn, ctx):
            e, d, a, l = events.c, detections.c, alerts.c, alert_events.c
            allowed = (_grant_terms(ctx, READ_ROLES), live(), e.scope_id == scope_id)
            row = conn.execute(select(events).where(
                *allowed, e.event_id == event_id)).mappings().first()
            if row is None:
                return _MISSING
            same = (*allowed, e.actor_id == row["actor_id"], e.host_id == row["host_id"])
            stamp = row["occurred_at"]
            session = row["session_id"]
            timeline = []
            if session and session.strip():
                for previous in (True, False):
                    compare = (lambda col, val: col < val) if previous else (
                        lambda col, val: col > val)
                    order = (lambda col: col.desc()) if previous else (lambda col: col.asc())
                    neighbors = select(events).where(*same, e.session_id == session,
                        or_(compare(e.occurred_at, stamp), and_(e.occurred_at == stamp,
                            compare(e.event_id, event_id)))).order_by(
                                order(e.occurred_at), order(e.event_id)).limit(3)
                    last = stamp
                    for item in conn.execute(neighbors).mappings():
                        if abs(item["occurred_at"] - last) >= SESSION_GAP:
                            break
                        last = item["occurred_at"]
                        timeline.append(dict(before=previous, at=_iso(last),
                                             command=_masked_command(item)))
            visible = self._visible_alert_ids(ctx, roles=READ_ROLES, scope_id=scope_id).subquery()
            base = (select(a.alert_id, a.state, e.occurred_at, e.event_id)
                    .select_from(events.join(detections, and_(
                        e.scope_id == d.scope_id, e.event_id == d.event_id))
                        .join(alert_events, and_(d.scope_id == l.scope_id,
                                                d.detection_id == l.detection_id))
                        .join(alerts, and_(a.scope_id == l.scope_id, a.alert_id == l.alert_id))
                        .join(visible, and_(a.scope_id == visible.c.scope_id,
                                           a.alert_id == visible.c.alert_id)))
                    .where(*same).distinct().order_by(e.occurred_at.desc(), a.alert_id, e.event_id))
            def links(condition):
                return [dict(alert_id=r.alert_id, state=r.state, at=_iso(r.occurred_at))
                        for r in conn.execute(base.where(condition).limit(5))]
            return sanitize_public_payload(dict(
                command=_masked_command(row), actor_name=row["actor_name"],
                timeline=sorted(timeline, key=lambda x: x["at"]),
                linked=links(e.event_id == event_id), previous=links(e.occurred_at < stamp)))
        return self._run("console.context", read, roles=READ_ROLES)
