"""D03 SQLAlchemy Core compiler for the detector's redacted event projection."""
from datetime import timezone

from sqlalchemy.ext.compiler import compiles
from sqlalchemy.sql.functions import FunctionElement
from sqlalchemy import Integer, and_, case, distinct, func, or_, select

from src.access.repository import event_predicate
from src.access.schema import events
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


def compile_plan(plan, ctx, *, actor_id=None):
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
