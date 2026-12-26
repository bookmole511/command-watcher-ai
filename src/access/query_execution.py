"""D03 SQLAlchemy Core compiler for the detector's redacted event projection."""
from datetime import timezone

from sqlalchemy.ext.compiler import compiles
from sqlalchemy.sql.functions import FunctionElement
from sqlalchemy import Integer, and_, case, distinct, func, or_, select

from src.access.repository import event_predicate
from src.access.schema import collector_rows, events, rule_hits
from src.agents.compliance_agent import compliance_report
from src.agents.recommendation_agent import CATALOG, recommendation_report
from src.graph.workflow import ReportPlan
from src.agents.query_planner import Aggregate, CountEvents, Logs
from src.api.contracts import sanitize_public_payload


class JsonArrayLength(FunctionElement):
    type = Integer()
    inherit_cache = True


@compiles(JsonArrayLength, "mysql")
@compiles(JsonArrayLength, "mariadb")
def _mysql_length(element, compiler, **kw):
    return "JSON_LENGTH(%s)" % compiler.process(element.clauses, **kw)


@compiles(JsonArrayLength, "sqlite")
def _sqlite_length(element, compiler, **kw):
    return "json_array_length(%s)" % compiler.process(element.clauses, **kw)


def _filters(plan, ctx, actor_id=None):
    c = events.c
    predicates = [event_predicate(ctx)]
    if plan.user_name:
        predicates.append(c.actor_name == plan.user_name)
    if actor_id is not None:
        predicates.append(c.actor_id == actor_id)
    if plan.host_id:
        predicates.append(c.host_id == plan.host_id)
    if plan.start:
        predicates.extend((c.occurred_at >= plan.start.astimezone(timezone.utc).replace(tzinfo=None),
                           c.occurred_at < plan.end.astimezone(timezone.utc).replace(tzinfo=None)))
    return predicates


def compile_plan(plan, ctx, *, actor_id=None):
    c = events.c
    predicates = _filters(plan, ctx, actor_id)
    outcome = {"failure": c.exit_code != 0, "success": c.exit_code == 0,
               "unknown": c.exit_code.is_(None)}.get(plan.outcome)
    if plan.exit_code is not None:
        outcome = c.exit_code == plan.exit_code
    legacy = None
    if plan.command_contains:
        tokens = plan.command_contains.split()
        argv = [c.command_redacted == tokens[0]]
        argv.extend(c.argv_redacted[i].as_string() == token
                    for i, token in enumerate(tokens[1:], 1))
        legacy = c.raw_text_redacted.contains(plan.command_contains, autoescape=True)
        if isinstance(plan, CountEvents):
            # Exact counts require B02 argv (executable at index zero).
            argv.append(JsonArrayLength(c.argv_redacted) == len(tokens))
            argv.append(c.argv_redacted[0].as_string() == tokens[0])
        predicates.append(or_(and_(*argv), legacy))

    if isinstance(plan, CountEvents):
        eligible = [c.event_id.is_not(None)]
        if legacy is not None:
            eligible.append(c.raw_text_redacted.is_(None))
        matched = eligible if outcome is None else [*eligible, outcome]

        def tally(conditions, name):
            return func.count(case((and_(*conditions), 1))).label(name)

        counts = [tally(matched, "event_count"),
                  tally([*eligible, c.exit_code.is_(None)], "unknown_exit")]
        if legacy is not None:
            counts.append(tally([legacy], "excluded_raw_text"))
        return select(*counts).where(*predicates)
    if outcome is not None:
        predicates.append(outcome)

    command = func.coalesce(c.raw_text_redacted, c.command_redacted).label("command")
    if isinstance(plan, Logs):
        stmt = select(c.scope_id, c.event_id, c.host_id, c.actor_name.label("user_name"),
                      command, c.argv_redacted, c.occurred_at, c.exit_code)
        return stmt.where(*predicates).order_by(
            c.occurred_at.desc(), c.scope_id, c.event_id).limit(plan.limit)
    if not isinstance(plan, Aggregate):
        raise ValueError("invalid operation")
    if plan.operation == "user_count":
        return select(func.count(distinct(c.actor_id)).label("user_count")).where(*predicates)
    if plan.operation == "user_list":
        return select(c.actor_name.label("user_name")).distinct().where(
            *predicates).order_by(c.actor_name).limit(plan.limit)
    user = c.actor_name.label("user_name")
    columns, label = {
        "command_count_by_user": ([user], "command_count"),
        "failed_count_by_user": ([user], "failed_count"),
        "host_frequency": ([c.host_id], "command_count"),
        "client_ip_frequency": ([c.client_ip], "access_count"),
        "command_frequency": ([command, c.argv_redacted], "command_count"),
    }[plan.operation]
    count = func.count().label(label)
    return select(*columns, count).where(*predicates).group_by(*columns).order_by(
        count.desc(), *columns).limit(plan.limit)


def execute_plan(conn, ctx, plan):
    actor_id = None
    if plan.user_name:
        c = events.c
        lookup = select(c.actor_id).where(event_predicate(ctx), c.actor_name == plan.user_name)
        if plan.host_id:
            lookup = lookup.where(c.host_id == plan.host_id)
        actors = conn.scalars(lookup.distinct().limit(2)).all()
        if len(actors) > 1:
            return None
        if actors:
            actor_id = actors[0]

    if isinstance(plan, ReportPlan):
        return sanitize_public_payload(_report(conn, ctx, plan, actor_id))

    items = []
    for row in conn.execute(compile_plan(plan, ctx, actor_id=actor_id)).mappings():
        item = dict(row)
        if "occurred_at" in item:
            item["occurred_at"] = item["occurred_at"].replace(tzinfo=timezone.utc).isoformat()
        argv = item.pop("argv_redacted", None)
        if argv:
            item["command"] = " ".join(argv)
        items.append(sanitize_public_payload(item))
    return items


def _counts():
    code = events.c.exit_code
    return (func.count().label("total_events"), func.count(code).label("known"),
            func.count(case((code == 0, 1))).label("success_count"))


def _rates(row):
    stats = dict(row)
    known, success = stats["known"], stats["success_count"]
    rate = round(100 * success / known, 1) if known else None
    stats.update(unknown=stats["total_events"] - known, failure_count=known - success,
                 success_rate=rate, success_rate_display=f"{rate:.1f}%" if known else None)
    return stats


def event_stats(conn, filters):
    return _rates(conn.execute(select(*_counts()).where(*filters)).mappings().one())


def audit_hits(conn, filters):
    e, h = events.c, rule_hits.c
    return conn.execute(select(e.scope_id, e.event_id, e.occurred_at, e.actor_name,
        h.rule_hit_id, h.rule_id, h.severity).select_from(events.join(rule_hits, and_(
            e.scope_id == h.scope_id, e.event_id == h.event_id))).where(*filters).order_by(
            e.occurred_at, e.scope_id, e.event_id, h.rule_hit_id)).all()


def collection_health(conn, filters, plan):
    # B05 sequence numbers start at one. A heartbeat advertises a watermark,
    # but cannot fill a missing delivery. Retries count once per collector.
    e, r = events.c, collector_rows.c
    covered = select(r.line_no).where(
        r.scope_id == e.scope_id, r.collector_id == e.collector_id,
        r.event_id == e.event_id, r.outcome.in_(("accepted", "duplicate")),
        r.sequence_no.is_not(None)).correlate(events).exists()
    visible = select(e.scope_id, e.collector_id,
        func.count(case((~covered, 1))).label("missing")).where(*filters).group_by(
            e.scope_id, e.collector_id).subquery()
    v = visible.c
    start, end = (t.astimezone(timezone.utc).replace(tzinfo=None) for t in (plan.start, plan.end))
    delivered = case((r.outcome != "heartbeat", r.sequence_no))
    error = and_(r.received_at >= start, or_(r.outcome.in_(("conflict", "quarantine")),
                                           r.gap_start.is_not(None), r.gap_end.is_not(None)))
    stmt = select(v.missing, func.count(r.line_no).label("entries"),
                  func.max(r.sequence_no).label("watermark"),
                  func.count(distinct(delivered)).label("delivered"),
                  func.count(case((error, 1))).label("errors")).select_from(
        visible.outerjoin(collector_rows, and_(v.scope_id == r.scope_id,
            v.collector_id == r.collector_id, r.received_at < end))).group_by(
                v.scope_id, v.collector_id, v.missing)
    gap = any(row.missing or not row.entries or row.errors or row.watermark is None or
              row.watermark != row.delivered for row in conn.execute(stmt))
    return {"gap": gap}


def _commands(conn, filters):
    col = events.c.command_redacted
    stmt = select(col.label("command"), *_counts()).where(
        *filters, col.in_(CATALOG)).group_by(col).order_by(func.count().desc(), col)
    return [dict(_rates(row), use_count=row["total_events"])
            for row in conn.execute(stmt).mappings() if row["command"] in CATALOG]


def _report(conn, ctx, plan, actor_id):
    filters = _filters(plan, ctx, actor_id)
    if plan.operation == "compliance":
        def read(source, *args):
            try:
                return source(conn, filters, *args)
            except Exception:
                # A failed statement is never evidence of zero matches.
                return None

        return compliance_report(plan, read(event_stats), read(audit_hits),
                                 read(collection_health, plan))

    stats = event_stats(conn, filters)
    commands = _commands(conn, filters)
    scope = plan.model_copy(update={"user_name": None})
    candidates = _commands(conn, _filters(scope, ctx)) if plan.user_name else commands
    reliable = [dict(item, total_uses=item["total_events"]) for item in candidates
                if item["known"] >= 2 and item["success_rate"] >= 70]
    c = events.c
    recent = conn.execute(select(c.command_redacted, c.occurred_at, c.exit_code).where(
        *filters, c.command_redacted.in_(CATALOG)).order_by(
            c.occurred_at.desc(), c.scope_id, c.event_id).limit(25))
    sequence = [dict(command=cmd, timestamp=t.replace(tzinfo=timezone.utc).isoformat(),
                     exit_code=code) for cmd, t, code in recent if cmd in CATALOG]
    return recommendation_report(plan, stats, commands, sequence, reliable)
