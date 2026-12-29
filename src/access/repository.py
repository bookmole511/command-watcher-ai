"""D01 scope enforcement at SQL construction, never filter unscoped results."""
from __future__ import annotations

from datetime import timezone
from uuid import uuid4

from sqlalchemy import and_, case, false, func, insert, or_, select

from src.api.access import AccessFailure, AccessStore, Identity, READ_ROLES
from src.access.schema import events, analyses

_MISSING = object()

# Never expose detector fingerprint, raw input, or any new column by accident.
_PUBLIC_COLUMNS = tuple(events.c[name] for name in (
    "event_id","scope_id","host_id","actor_id","actor_name","actor_realm","session_id",
    "command_representation","command_redacted","argv_redacted","raw_text_redacted",
    "exit_code","occurred_at","received_at","ingest_status",
))


def _public(row):
    value=dict(row)
    for key in ("occurred_at","received_at"):
        time=value[key]
        value[key]=(time.replace(tzinfo=timezone.utc) if time.tzinfo is None
                    else time.astimezone(timezone.utc)).isoformat()
    return value


def event_predicate(context):
    """OR each exact grant tuple, not the Cartesian product of permissions."""
    terms=[]
    for grant in context.grants:
        if grant.role not in READ_ROLES:
            continue
        conditions=[events.c.scope_id==grant.scope_id]
        if grant.host_id is not None:
            conditions.append(events.c.host_id==grant.host_id)
        if grant.actor_id is not None:
            conditions.append(events.c.actor_id==grant.actor_id)
        terms.append(and_(*conditions))
    return or_(*terms) if terms else false()


class ScopedRepository:
    """A principal-bound facade. No arbitrary SQL, scope supplied only as filter."""
    def __init__(self, store: AccessStore, identity: Identity, request_id: str):
        self._store,self._identity,self._request_id=store,identity,request_id

    def context(self):
        return self._store.current(self._identity,self._request_id,require_read=True)

    def _run(self, operation, action, filters=None):
        failure=None
        with self._store.engine.begin() as conn:
            ctx=self._store.context(conn,self._identity)
            if ctx is None:
                failure=AccessFailure("AUTH_REQUIRED",401)
                reason="invalid_session"
            elif not ctx.can_read:
                failure=AccessFailure("ACCESS_DENIED",403)
                reason="role_not_allowed"
            else:
                if filters is not None and not self._filter_allowed(ctx, *filters):
                    # Explicit out-of-scope filter: return the same empty
                    # result as no matching data, but record denial internally.
                    self._store.audit(conn,operation=operation,outcome="denied",
                        reason="filter_out_of_scope",request_id=self._request_id,
                        user_id=self._identity.user_id)
                value=action(conn,ctx)
                if value is _MISSING:
                    failure=AccessFailure("OBJECT_NOT_FOUND",404)
                    reason="not_found_or_out_of_scope"
            if failure:
                self._store.audit(conn,operation=operation,outcome="denied",reason=reason,
                    request_id=self._request_id,user_id=self._identity.user_id)
        if failure:
            raise failure
        return value

    @staticmethod
    def _filter_allowed(ctx, scope_id, host_id, actor_id):
        return any(g.role in READ_ROLES
                   and (scope_id is None or g.scope_id == scope_id)
                   and (host_id is None or g.host_id is None or g.host_id == host_id)
                   and (actor_id is None or g.actor_id is None or g.actor_id == actor_id)
                   for g in ctx.grants)

    @staticmethod
    def _filters(ctx,scope_id=None,host_id=None,actor_id=None):
        cond=[event_predicate(ctx)]
        for column, value in ((events.c.scope_id,scope_id),(events.c.host_id,host_id),(events.c.actor_id,actor_id)):
            if value is not None:
                cond.append(column==value)
        return cond

    def list_events(self, *, scope_id=None, host_id=None, actor_id=None, limit=50):
        if not isinstance(limit,int) or not 1<=limit<=200:
            raise ValueError("Invalid limit")
        def read(conn,ctx):
            stmt=select(*_PUBLIC_COLUMNS).where(*self._filters(ctx,scope_id,host_id,actor_id)).order_by(
                events.c.occurred_at.desc(),events.c.event_id.desc(),events.c.scope_id).limit(limit)
            return [_public(row) for row in conn.execute(stmt).mappings()]
        return self._run("events.list",read,(scope_id,host_id,actor_id))

    def detail(self,event_id,*,scope_id=None):
        def read(conn,ctx):
            rows=conn.execute(select(*_PUBLIC_COLUMNS).where(*self._filters(ctx,scope_id),
                events.c.event_id==event_id).limit(2)).mappings().all()
            return _public(rows[0]) if len(rows)==1 else _MISSING
        return self._run("events.detail",read)

    def _summary(self,conn,ctx,scope_id,host_id,actor_id):
        def count_when(condition):
            return func.coalesce(func.sum(case((condition,1),else_=0)),0)
        stmt=select(func.count().label("total"),count_when(events.c.exit_code==0).label("success"),
            count_when(events.c.exit_code!=0).label("failure"),
            count_when(events.c.exit_code.is_(None)).label("unknown_exit")).select_from(events).where(
                *self._filters(ctx,scope_id,host_id,actor_id))
        return {k:int(v) for k,v in conn.execute(stmt).mappings().one().items()}

    def summary(self,*,scope_id=None,host_id=None,actor_id=None):
        return self._run("events.summary",lambda c,ctx:self._summary(c,ctx,scope_id,host_id,actor_id),
                         (scope_id,host_id,actor_id))

    def save_summary(self,*,scope_id=None,host_id=None,actor_id=None):
        """Internal typed example; D03 will call scoped plans, not raw history writes."""
        def write(conn,ctx):
            result={"summary":self._summary(conn,ctx,scope_id,host_id,actor_id)}
            analysis_id=str(uuid4())
            conn.execute(insert(analyses).values(analysis_id=analysis_id,owner_id=ctx.user_id,
                access_version=ctx.access_version,grant_digest=ctx.digest,result=result,created_at=self._store.now(conn)))
            return {"analysis_id":analysis_id,**result}
        return self._run("analyses.save_summary",write,(scope_id,host_id,actor_id))

    def get_analysis(self,analysis_id):
        def read(conn,ctx):
            # A result may contain aggregates larger than a displayed sample.
            # Conservatively invalidate the whole object on any policy change.
            result=conn.scalar(select(analyses.c.result).where(
                analyses.c.analysis_id==analysis_id,analyses.c.owner_id==ctx.user_id,
                analyses.c.access_version==ctx.access_version,analyses.c.grant_digest==ctx.digest))
            return _MISSING if result is None else {"analysis_id":analysis_id,**result}
        return self._run("analyses.detail",read)

    def run_analysis(self, plan):
        """Read and persist under the same revalidated grant snapshot."""
        from src.access.query_execution import execute_plan

        def run(conn, ctx):
            from src.graph.workflow import ReportPlan
            if getattr(plan, "user_name", None):
                # W2: an actor that exists only outside the caller's scope
                # is recorded as a denied lookup in the audit ledger. The
                # response stays identical to a nonexistent actor; the
                # unscoped existence check yields only this boolean and
                # never returns out-of-scope data to the caller.
                c = events.c
                scoped = select(c.actor_id).where(
                    event_predicate(ctx), c.actor_name == plan.user_name)
                anywhere = select(c.actor_id).where(c.actor_name == plan.user_name)
                if plan.host_id:
                    scoped = scoped.where(c.host_id == plan.host_id)
                    anywhere = anywhere.where(c.host_id == plan.host_id)
                if conn.execute(scoped.limit(1)).first() is None and \
                        conn.execute(anywhere.limit(1)).first() is not None:
                    self._store.audit(
                        conn, operation="analyses.execute", outcome="denied",
                        reason="actor_out_of_scope", request_id=self._request_id,
                        user_id=self._identity.user_id)
            output = execute_plan(conn, ctx, plan)
            if output is None:
                return None
            if isinstance(plan, ReportPlan):
                result = output
            else:
                size = output[0].get("event_count", output[0].get("user_count", len(output))) if output else 0
                result = {"operation": plan.operation, "items": output, "result_count": size,
                          "status": "complete" if size else "empty"}
            from src.api.contracts import sanitize_public_payload
            result["conditions"] = sanitize_public_payload({
                key: getattr(plan, key) for key in
                ("user_name", "host_id", "outcome", "exit_code", "limit")
                if getattr(plan, key, None) is not None})
            # Never echo arbitrary command arguments from the query.
            if getattr(plan, "command_contains", None):
                result["conditions"]["command_filter"] = True
            if (isinstance(plan, ReportPlan) and plan.operation == "compliance"
                    and plan.start and plan.end and result.get("score") is not None):
                result["previous_score"] = None
                try:
                    previous = plan.model_copy(update={
                        "start": plan.start - (plan.end - plan.start), "end": plan.start})
                    with conn.begin_nested():
                        prior = execute_plan(conn, ctx, previous)
                    if prior and prior.get("status") == "complete":
                        result["previous_score"] = prior.get("score")
                except (OverflowError, ValueError):
                    # A prior interval before the representable date range.
                    pass
            if not isinstance(plan, ReportPlan):
                result["collection"] = "unknown"
                if plan.start and plan.end:
                    from src.access.query_execution import collection_health, _filters
                    try:
                        with conn.begin_nested():
                            health = collection_health(conn, _filters(plan, ctx), plan)
                        result["collection"] = "gap" if health["gap"] else "checked"
                    except Exception:
                        # Missing ledger must not look like a complete window.
                        result["collection"] = "unknown"
            result["scope_ids"] = sorted({g.scope_id for g in ctx.grants if g.role in READ_ROLES})
            if plan.start:
                result.update(start_utc=plan.start.isoformat(), end_utc_exclusive=plan.end.isoformat())
            analysis_id = str(uuid4())
            conn.execute(insert(analyses).values(
                analysis_id=analysis_id, owner_id=ctx.user_id, access_version=ctx.access_version,
                grant_digest=ctx.digest, result=result, created_at=self._store.now(conn)))
            return {"analysis_id": analysis_id, **result}

        return self._run("analyses.execute", run, (None, plan.host_id, None))
