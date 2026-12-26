"""Durable E03 queue. No database transaction spans an inference call."""
import asyncio
from datetime import timedelta
import re
from uuid import uuid4

from sqlalchemy import and_, insert, or_, select, tuple_, update

from src.access.db import configured_engine
from src.access.grounding import Facts, verify
from src.access.repository import event_predicate
from src.access.schema import analyses, events, explanations, grants, index_deletions, users
from src.api.access import AccessContext, AccessFailure, AccessStore, Grant, READ_ROLES, ROLES
from src.llm import InferenceConfig, InternalLlamaClient, Priority

q = explanations.c
RETRIES = ("retry_pending", "dead_letter")


def denied():
    raise AccessFailure("ACCESS_DENIED", 403)


def current_owner(conn, owner):
    # Match D01 lock order. A scheduled worker needs no stored bearer token.
    user = conn.execute(select(users.c.username, users.c.access_version).where(
        users.c.user_id == owner, users.c.enabled.is_(True)).with_for_update()).first()
    if user is None:
        denied()
    g = grants.c
    rows = conn.execute(select(g.scope_id, g.host_id, g.actor_id, g.role).where(
        g.user_id == owner, g.enabled.is_(True)).with_for_update())
    return AccessContext(owner, user.username, user.access_version,
                         tuple(Grant(*row) for row in rows if row.role in ROLES))


def facts_for(conn, ctx, analysis_id):
    a = analyses.c
    data = conn.scalar(select(a.result).where(a.analysis_id == analysis_id,
        a.owner_id == ctx.user_id, a.access_version == ctx.access_version,
        a.grant_digest == ctx.digest).with_for_update())
    if not data or not ctx.can_read:
        denied()
    scopes = {g.scope_id for g in ctx.grants if g.role in READ_ROLES}
    if not set(data.get("scope_ids", ())) <= scopes:
        denied()
    audit = data.get("compliance", {})
    rows = data.get("items", []) if data.get("operation") == "list_logs" else []
    refs = {(row["scope_id"], row["event_id"]) for row in rows + (audit.get("violations") or [])}
    e, d = events.c, index_deletions.c
    # Older aggregates lack full membership. Fail closed on any tombstone
    # in the contributing scopes instead of guessing an event set.
    deleted = select(d.event_id).where(d.scope_id.in_(data.get("scope_ids") or scopes))
    if rows:
        deleted = deleted.where(tuple_(d.scope_id, d.event_id).in_(list(refs)))
    if conn.execute(deleted.limit(1).with_for_update()).first():
        denied()
    ordered = sorted(refs)
    for i in range(0, len(ordered), 200):
        keys = ordered[i:i+200]
        visible = conn.execute(select(e.scope_id, e.event_id).where(
            event_predicate(ctx), tuple_(e.scope_id, e.event_id).in_(keys))).all()
        if len(visible) != len(keys):
            denied()
    if data.get("status") not in ("complete", "empty"):
        raise AccessFailure("WORKFLOW_UNAVAILABLE", 503)
    # No raw command, identity, session or caller-controlled strings.
    ids = [key for _, key in ordered if re.fullmatch(r"[a-zA-Z0-9_-]{1,64}", key)][:5]
    stats = data.get("recommendation", {}).get("summary_stats", {})
    return Facts(analysis_id=analysis_id, status=data["status"], result_count=data["result_count"],
                 event_ids=ids, success_rate=stats.get("success_rate"),
                 rule_hit_count=audit.get("rule_hit_count"), severity=audit.get("highest_severity"))


def enqueue(repo, analysis_id):
    def create(conn, ctx):
        facts_for(conn, ctx, analysis_id)
        now = repo._store.now(conn)
        key = str(uuid4())
        conn.execute(insert(explanations).values(explanation_id=key, analysis_id=analysis_id,
            owner_id=ctx.user_id, status="queued", created_at=now, updated_at=now))
        return key
    return repo._run("explanations.create", create)


def read(repo, key=None):
    def fetch(conn, ctx):
        stmt = select(explanations).where(q.owner_id == ctx.user_id)
        if key is None:
            stmt = stmt.where(q.status.in_(RETRIES)).order_by(q.created_at.desc())
        else:
            stmt = stmt.where(q.explanation_id == key)
        items = []
        for row in conn.execute(stmt).mappings().all():
            try:
                facts = facts_for(conn, ctx, row.analysis_id)
            except AccessFailure:
                if key is None:
                    continue
                raise
            item = {name: row[name] for name in ("explanation_id", "analysis_id", "status",
                    "attempt_count", "max_attempts", "last_error_code", "rejection_reason")}
            item["next_retry_at"] = row.next_retry_at.isoformat() + "Z" if row.next_retry_at else None
            if row.status in ("verified", "fallback"):
                if facts.report() != row.report:
                    denied()
                item.update(report=facts.report(), text=None)
                if row.status == "verified":
                    item["text"] = verify(row.verified_text, facts)
                    if not item["text"]:
                        denied()
            items.append(item)
        if key is None:
            return {"items": items, "result_count": len(items)}
        if not items:
            denied()
        return items[0]
    return repo._run("explanations.read", fetch)


def claim_statement(now, key=None):
    stmt = select(explanations).where(or_(q.status == "queued",
        and_(q.status == "retry_pending", q.next_retry_at <= now),
        and_(q.status == "running", q.lease_until <= now)))
    if key:
        stmt = stmt.where(q.explanation_id == key)
    return stmt.order_by(q.created_at, q.explanation_id).limit(1).with_for_update(skip_locked=True)


class ExplainWorker:
    def __init__(self, store, client):
        self.store, self.client = store, client

    def claim(self, key=None):
        with self.store.engine.begin() as conn:
            now = self.store.now(conn)
            row = conn.execute(claim_statement(now, key)).mappings().first()
            if not row:
                return None
            fence = update(explanations).where(q.explanation_id == row.explanation_id,
                q.status == row.status, q.attempt_count == row.attempt_count)
            if row.attempt_count >= row.max_attempts:
                conn.execute(fence.values(status="dead_letter", updated_at=now,
                    lease_token=None, lease_until=None, last_error_code="LEASE_EXPIRED"))
                return None
            values = dict(status="running", attempt_count=row.attempt_count + 1,
                          lease_token=str(uuid4()), lease_until=now + timedelta(seconds=60),
                          next_retry_at=None, updated_at=now)
            if conn.execute(fence.values(**values)).rowcount == 1:
                return dict(row, **values)

    def _facts(self, conn, job):
        return facts_for(conn, current_owner(conn, job["owner_id"]), job["analysis_id"])

    def _finish(self, job, values, facts=None):
        with self.store.engine.begin() as conn:
            if facts is not None and self._facts(conn, job) != facts:
                denied()
            now = self.store.now(conn)
            if values["status"] == "retry_pending":
                values["next_retry_at"] = now + timedelta(seconds=5 * 2**(job["attempt_count"] - 1))
            return conn.execute(update(explanations).where(
                q.explanation_id == job["explanation_id"], q.status == "running",
                q.lease_token == job["lease_token"], q.lease_until > now).values(
                    updated_at=now, lease_token=None, lease_until=None, **values)).rowcount == 1

    def _retry(self, job, code):
        dead = code == "ACCESS_DENIED" or job["attempt_count"] >= job["max_attempts"]
        return self._finish(job, dict(status="dead_letter" if dead else "retry_pending",
                                      last_error_code=code))

    async def run_once(self, key=None):
        job = self.claim(key)
        if not job:
            return False
        code = "STORAGE_ERROR"
        try:
            with self.store.engine.begin() as conn:
                facts = self._facts(conn, job)
            code = "INFERENCE_UNAVAILABLE"
            # W15: alert-related explanations (rule hits / severity) use
            # the alert priority on the shared single slot, including via
            # the explanation API's inline worker path.
            priority = (Priority.ALERT
                        if facts.rule_hit_count or facts.severity
                        else Priority.INTERACTIVE)
            response = await asyncio.wait_for(
                self.client.generate(facts.prompt(), priority=priority), 50) \
                if self.client else {}
            if response.get("status") in ("empty", "rejected"):
                # W20: empty (or W16-rejected) model output gets the fixed
                # table fallback immediately, not 503/retry_pending.
                code = "STORAGE_ERROR"
                return self._finish(job, dict(
                    status="fallback", verified_text=None,
                    report=facts.report(), last_error_code=None,
                    rejection_reason=("EMPTY_OUTPUT"
                                      if response["status"] == "empty"
                                      else "OUTPUT_REJECTED")), facts)
            if response.get("status") != "complete":
                return self._retry(job, code)
            text = verify(response.get("text"), facts)
            code = "STORAGE_ERROR"
            return self._finish(job, dict(status="verified" if text else "fallback",
                verified_text=text, report=facts.report(), last_error_code=None,
                rejection_reason=None if text else "EVIDENCE_MISMATCH"), facts)
        except AccessFailure:
            return self._retry(job, "ACCESS_DENIED")
        except Exception:
            # A second independent transaction records write failures. If the DB
            # remains down the committed lease becomes reclaimable on expiry.
            return self._retry(job, code)


def main():
    try:
        store = AccessStore(configured_engine())
        try:
            client = InternalLlamaClient(InferenceConfig.from_env())
        except (ValueError, OSError):
            client = None
        asyncio.run(ExplainWorker(store, client).run_once())
        return 0
    except Exception:
        print("Explanation worker unavailable")
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
