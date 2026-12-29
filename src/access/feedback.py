"""Read-time review recommendations. Never alter detections or baselines."""
from collections import defaultdict
from datetime import timedelta
from hashlib import sha256
import json

from sqlalchemy import and_, insert, select
from sqlalchemy.exc import IntegrityError

from src.access.investigation import (
    InvestigationRepository, _DENIED, _MISSING, _PRECONDITION, _iso, _masked_command,
)
from src.access.schema import (alert_history, alerts, alert_events, detections,
                               events, feedback_reviews, index_deletions, users)
from src.api.access import AccessFailure, READ_ROLES

APPROVERS = frozenset({"baseline_approver"})


def digest(value):
    return sha256(json.dumps(value, sort_keys=True, default=str).encode()).hexdigest()


class FeedbackRepository(InvestigationRepository):
    def _groups(self, conn, ctx, target=None):
        # Never include even part of a deleted or partially authorized alert.
        visible = self._visible_alert_ids(ctx, roles=READ_ROLES).subquery()
        a, l, d, e, tomb = (t.c for t in
                            (alerts, alert_events, detections, events, index_deletions))
        stmt = (select(a.scope_id, a.alert_id, a.state, a.lock_version,
                       e.host_id, e.actor_id, e.event_id, e.argv_redacted,
                       e.raw_text_redacted, e.command_redacted, e.occurred_at,
                       d.detection_id, d.rule_ids, d.rule_version, d.score,
                       tomb.event_id.label("deleted"))
                .select_from(alerts.join(visible, and_(
                    visible.c.scope_id == a.scope_id, visible.c.alert_id == a.alert_id))
                    .join(alert_events, and_(l.scope_id == a.scope_id, l.alert_id == a.alert_id))
                    .join(detections, and_(d.scope_id == l.scope_id, d.detection_id == l.detection_id))
                    .join(events, and_(e.scope_id == d.scope_id, e.event_id == d.event_id))
                    .outerjoin(index_deletions, and_(tomb.scope_id == e.scope_id,
                                                    tomb.event_id == e.event_id))))
        if target:
            stmt = stmt.where(a.scope_id == target[0], a.alert_id == target[1])
        groups = defaultdict(list)
        for row in conn.execute(stmt.limit(10001)).mappings():
            groups[row["scope_id"], row["alert_id"]].append(row)
        if sum(map(len, groups.values())) > 10000:
            raise AccessFailure("ACCESS_STORE_UNAVAILABLE", 503)
        return {k: sorted(rows, key=lambda r: r["detection_id"])
                for k, rows in groups.items() if not any(r["deleted"] is not None for r in rows)}

    def _candidate(self, conn, ctx, rows, now):
        first = rows[0]
        if first["state"] != "resolved":
            return None
        h = alert_history.c
        history = conn.execute(select(alert_history, users.c.username)
            .join(users, users.c.user_id == h.user_id)
            .where(h.scope_id == first["scope_id"], h.alert_id == first["alert_id"])
            .order_by(h.version.desc()).limit(1)).mappings().first()
        if not history or history["state"] != "resolved" or not history["feedback"]:
            return None
        key = dict(scope_id=first["scope_id"], alert_id=first["alert_id"],
                   version=history["version"])
        review = conn.execute(select(feedback_reviews, users.c.username)
            .select_from(feedback_reviews.join(users, users.c.user_id == feedback_reviews.c.reviewer))
            .where(*(feedback_reviews.c[k] == v for k, v in key.items()))).mappings().first()
        fingerprint = digest([dict(r) for r in rows])
        status = review["decision"] if review else "pending"
        if review and (review["evidence_key"] != fingerprint or
                       now >= review["reviewed_at"] + timedelta(days=30)):
            status = "expired"
        return dict(**key, feedback=history["feedback"], proposer=history["username"],
                    decision=status, evidence_key=fingerprint,
                    reviewer=review["username"] if review else None,
                    reviewed_at=_iso(review["reviewed_at"]) if review else None,
                    can_review=not review and ctx.user_id != history["user_id"]
                    and self._covers_all_events(ctx, rows, APPROVERS))

    def decide(self, scope_id, alert_id, version, evidence_key, decision):
        def write(conn, ctx):
            row = self._authorize_alert(conn, ctx, alert_id, scope_id=scope_id,
                                        write_roles=APPROVERS, lock=True)
            if row is _DENIED or row is _MISSING:
                return row
            key = (scope_id, alert_id)
            rows = self._groups(conn, ctx, key).get(key)
            if not rows:
                return _MISSING
            now = self._store.now(conn)
            item = self._candidate(conn, ctx, rows, now)
            if (not item or item["version"] != version or item["evidence_key"] != evidence_key
                    or item["decision"] != "pending"):
                return _PRECONDITION
            if not item["can_review"]:
                return _DENIED
            try:
                with conn.begin_nested():
                    conn.execute(insert(feedback_reviews).values(
                        scope_id=scope_id, alert_id=alert_id, version=version,
                        evidence_key=evidence_key, decision=decision,
                        reviewer=ctx.user_id, reviewed_at=now))
            except IntegrityError:
                return _PRECONDITION
            self._store.audit(conn, operation="feedback." + decision, outcome="success",
                              reason=None, request_id=self._request_id, user_id=ctx.user_id)
            return {"decision": decision}
        return self._run("feedback.review", write, roles=APPROVERS)

    def report(self):
        def read(conn, ctx):
            now = self._store.now(conn)
            counts = defaultdict(lambda: [0, 0])
            effects = defaultdict(set)
            pending, active = [], defaultdict(list)
            for rows in self._groups(conn, ctx).values():
                first = rows[0]
                scope = first["scope_id"]
                item = self._candidate(conn, ctx, rows, now)
                rules = set()
                for r in rows:
                    if isinstance(r["rule_ids"], list):
                        rules.update((r["rule_version"], rid) for rid in r["rule_ids"]
                                     if isinstance(rid, str))
                for rule in rules:
                    count = counts[scope, rule]
                    count[0] += 1
                    count[1] += int(bool(item and item["feedback"] == "normal"))
                # Conservative similarity: no fuzzy, multi-event or unkeyed match.
                command = _masked_command(first)
                signature = (scope, first["host_id"], first["actor_id"], command,
                             tuple(sorted(rules)))
                if item:
                    pending.append(dict(**item, host=first["host_id"], command=command,
                                        evidence_count=len(rows)))
                    if item["decision"] == "approved" and len(rows) == 1 and command:
                        effects[signature].add(item["feedback"])
                elif first["state"] != "resolved" and len(rows) == 1 and command:
                    active[signature].append(first["alert_id"])
            groups = []
            for sig, ids in active.items():
                if effects[sig]:
                    groups.append(dict(scope_id=sig[0], host=sig[1], command=sig[3],
                                       alert_ids=sorted(ids),
                                       priority="abnormal" in effects[sig]))
            groups.sort(key=lambda x: (not x["priority"], -len(x["alert_ids"]), x["alert_ids"]))
            return dict(candidates=pending, groups=groups, rates=[
                dict(scope_id=scope, rule=rule, rule_version=version, total=n, normal=k)
                for (scope, (version, rule)), (n, k) in sorted(counts.items())])
        return self._run("feedback.report", read, roles=READ_ROLES)
