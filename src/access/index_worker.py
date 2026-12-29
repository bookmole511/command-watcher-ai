"""Single-writer E01 projection. SQL checkpoints commit after vector writes."""
import argparse
from datetime import datetime, timezone
import json

from sqlalchemy import delete, insert, or_, select, tuple_, update

from src.access.db import configured_engine
from src.access.migrations import apply_migrations
from src.access.schema import events, index_deletions, index_members, index_runs
from src.tools.chroma_retriever import open_index


def now():
    return datetime.now(timezone.utc).replace(tzinfo=None)


def recorded(table):
    c = table.c
    return select(c.event_id).where(c.scope_id == events.c.scope_id,
                                    c.event_id == events.c.event_id).exists()


def run(engine, index=None, *, rebuild=False):
    with engine.begin() as conn:
        run_id = conn.execute(insert(index_runs).values(
            started_at=now(), status="running")).inserted_primary_key[0]
    try:
        index = index if index is not None else open_index(create=True)
        # Invalidate the checkpoint before destructive work. An interrupted
        # rebuild will replay all live rows on the next run.
        if rebuild or index.collection.count() == 0:
            with engine.begin() as conn:
                conn.execute(delete(index_members))
            if rebuild:
                index.rebuild()
        with engine.begin() as conn:
            r, e, d = index_runs.c, events.c, index_deletions.c
            last = conn.execute(select(r.watermark, r.scope_id, r.event_id).where(
                r.status == "complete", r.watermark.is_not(None)).order_by(
                    r.run_id.desc()).limit(1)).first()
            mark = tuple(last) if last and not rebuild else None
            position = tuple_(e.received_at, e.scope_id, e.event_id)
            # The anti-join additionally catches earlier, late-committing rows.
            eligible = ~recorded(index_members)
            if mark:
                eligible = or_(position > mark, eligible)
            stmt = select(e.scope_id, e.event_id, e.host_id, e.actor_id, e.occurred_at,
                          e.received_at, e.command_redacted).where(
                eligible, ~recorded(index_deletions)).order_by(e.received_at, e.scope_id, e.event_id)
            indexed = removed = 0
            cursor = None
            while True:
                page = stmt if cursor is None else stmt.where(position > cursor)
                rows = conn.execute(page.limit(256)).all()
                if not rows:
                    break
                index.upsert(rows)
                conn.execute(insert(index_members), [
                    dict(scope_id=row.scope_id, event_id=row.event_id, indexed_at=now())
                    for row in rows])
                indexed += len(rows)
                tail = rows[-1]
                cursor = (tail.received_at, tail.scope_id, tail.event_id)
                mark = max(mark, cursor) if mark else cursor
            while True:
                keys = conn.execute(select(d.scope_id, d.event_id).where(
                    d.applied_at.is_(None)).limit(256)).all()
                if not keys:
                    break
                index.remove(keys)
                conn.execute(update(index_deletions).where(
                    tuple_(d.scope_id, d.event_id).in_(keys)).values(applied_at=now()))
                m = index_members.c
                conn.execute(delete(index_members).where(tuple_(m.scope_id, m.event_id).in_(keys)))
                removed += len(keys)
            stamp, scope, event = mark or (None, None, None)
            result = dict(status="complete", indexed_count=indexed, deleted_count=removed,
                          watermark=stamp, scope_id=scope, event_id=event)
            conn.execute(update(index_runs).where(r.run_id == run_id).values(
                finished_at=now(), **result))
            return dict(run_id=run_id, **result)
    except Exception:
        with engine.begin() as conn:
            conn.execute(update(index_runs).where(index_runs.c.run_id == run_id).values(
                finished_at=now(), status="failed"))
        raise RuntimeError("Index update unavailable") from None


def main():
    parser = argparse.ArgumentParser(description="Update the investigation index")
    parser.add_argument("--init", action="store_true",
                        help="Apply watcher schema migrations (provisions E01 tables)")
    parser.add_argument("--rebuild", action="store_true")
    args = parser.parse_args()
    try:
        engine = configured_engine()
        if args.init:
            apply_migrations(engine)
            return 0
        print(json.dumps(run(engine, rebuild=args.rebuild), default=str))
        return 0
    except Exception:
        print('{"status":"unavailable"}')
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
