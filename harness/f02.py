"""F02 isolated Watcher drills. Never run against an application database."""
import argparse
import asyncio
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from hashlib import sha256
import json
import math
from pathlib import Path
import os
import platform
import re
import secrets
import subprocess
import tempfile
import threading
import time
from uuid import uuid4

from fastapi.testclient import TestClient
from sqlalchemy import create_engine, delete, func, insert, select, update

from harness.db_smoke import probe
from src.access.db import configured_engine
from src.access.explain_worker import ExplainWorker
from src.access.index_worker import recorded, run
from src.access.schema import (
    AUTH_SCHEMA, analyses, auth_metadata, event_metadata, events, explanations,
    grants, index_deletions, index_members, index_metadata, users,
)
from src.api.access import AccessStore
from src.api.main import create_app
from src.llm import InferenceConfig, InternalLlamaClient
from src.tools.chroma_retriever import LABELS, InvestigationIndex, LocalEmbedder, document_id

NA = "not_measured"
PROFILES = {"smoke": (5, 2), "standard-5": (5, 3600), "standard-30": (30, 300)}
SCOPES = ("f02-red", "f02-blue", "f02-green")
API = "/api/v2/"
ROOT = Path(__file__).resolve().parents[1]


class CheckFailure(ValueError):
    """A drill check failure carrying a stable, content-free error kind."""

    def __init__(self, kind):
        super().__init__(kind)
        self.kind = kind


class LeakError(CheckFailure):
    """Cross-scope exposure: abort the whole drill immediately."""


def require(condition, kind="check_failed"):
    if not condition:
        raise CheckFailure(kind)


def utc():
    return datetime.now(timezone.utc)


def unique_object(items):
    require(len(items) == len(dict(items)))
    return dict(items)


def ledger(path, fields):
    rows = json.loads(Path(path).read_text(encoding="utf8"), object_pairs_hook=unique_object)
    require(type(rows) is list)
    for row in rows:
        require(type(row) is dict and set(row) == set(fields))
        require(all(type(v) is str and re.fullmatch(r"[\w.-]{1,128}", v) for v in row.values()))
        if "scope_id" in fields:
            require(row["scope_id"] in SCOPES)
        if "grant_id" in fields:
            require(len(row["grant_id"]) <= 36)
    return {tuple(row[k] for k in fields) for row in rows}


def timing(instants):
    if not instants:
        return dict(rpo_seconds=NA, rto_seconds=NA)
    last, failed, resumed = map(datetime.fromisoformat, instants)
    require(all(i.tzinfo for i in (last, failed, resumed)) and last <= failed <= resumed)
    return dict(rpo_seconds=(failed-last).total_seconds(), rto_seconds=(resumed-failed).total_seconds())


def coverage_short_steps(stamps, duration):
    """Recurring analyst steps whose activity does not cover the profile.

    Stamps are seconds from profile start. A step must span at least
    half the profile, appear in the first and last fifths, and never
    fall silent for more than a fifth in between (Dot #63): span and
    first/last checks alone miss a long mid-profile gap where the
    step ran only near the start and the end. The one-shot foreign
    check is excluded. Short profiles are exempt, as before.
    """
    if duration < 10:
        return []
    short = []
    for step in ("query", "history", "aggregate", "search",
                 "timeline", "explanation"):
        ts = sorted(stamps.get(step, []))
        if ts and ((ts[-1] - ts[0]) < duration * 0.5
                   or ts[0] > duration * 0.2
                   or ts[-1] < duration * 0.8
                   or any(b - a > duration * 0.2
                          for a, b in zip(ts, ts[1:]))):
            short.append(step)
    return short


def target(engine, confirmation):
    auth = engine.get_execution_options()["schema_translate_map"][AUTH_SCHEMA]
    db = engine.url.database
    require(all(re.fullmatch(r"f02_[a-z0-9_]+_test", n) for n in (db, auth)))
    require(confirmation == f"{engine.url.host}:{engine.url.port or 3306}/{db}/{auth}")
    require(set(engine.url.query) <= {"charset"})


def fixture(n):
    scope = SCOPES[n % 3]
    stamp = utc().replace(tzinfo=None)
    return dict(scope_id=scope, event_id=f"{scope}-{n}", host_id=scope, actor_id=scope,
                actor_name=scope, occurred_at=stamp, received_at=stamp, command_redacted="pip",
                argv_redacted=["pip"], exit_code=n % 2)


def replay(engine, rows):
    require(engine.dialect.name == "sqlite")
    with engine.begin() as conn:
        for row in rows:
            key = {k: row[k] for k in ("scope_id", "event_id")}
            if not any(conn.scalar(select(t.c.event_id).filter_by(**key)) for t in (index_deletions, events)):
                conn.execute(insert(events).values(**row))


def apply_ledgers(engine, removed, revoked):
    # Offline, exclusive test schemas. Invalidate even aggregate snapshots whose
    # event membership was never stored. Never edit Detector-owned MariaDB rows.
    with engine.begin() as conn:
        affected = set()
        for (gid,) in revoked:
            owner = conn.scalar(select(grants.c.user_id).filter_by(grant_id=gid))
            if owner:
                affected.add(owner)
            conn.execute(update(grants).where(grants.c.grant_id == gid).values(enabled=False))
        scopes = set(conn.scalars(select(index_deletions.c.scope_id))) | {s for s, _ in removed}
        if scopes:
            affected.update(conn.scalars(select(grants.c.user_id).where(grants.c.scope_id.in_(scopes))))
            for owner, result in conn.execute(select(analyses.c.owner_id, analyses.c.result)):
                if not result.get("scope_ids") or scopes.intersection(result["scope_ids"]):
                    affected.add(owner)
        for owner in affected:
            conn.execute(update(users).where(users.c.user_id == owner).values(
                access_version=users.c.access_version + 1))
            conn.execute(delete(explanations).filter_by(owner_id=owner))
            conn.execute(delete(analyses).filter_by(owner_id=owner))
        for scope, eid in removed:
            key = dict(scope_id=scope, event_id=eid)
            if not conn.scalar(select(index_deletions.c.event_id).filter_by(**key)):
                conn.execute(insert(index_deletions).values(**key, requested_at=utc().replace(tzinfo=None)))
            if engine.dialect.name == "sqlite":
                conn.execute(delete(events).filter_by(**key))
        conn.execute(update(index_deletions).values(applied_at=None))


def verify_restore(engine, index, revoked):
    with engine.connect() as conn:
        require(not conn.scalar(select(func.count()).select_from(events).where(recorded(index_deletions))))
        for (gid,) in revoked:
            require(not conn.scalar(select(grants.c.enabled).filter_by(grant_id=gid)))
    run(engine, index, rebuild=True)
    with engine.connect() as conn:
        for pair in conn.execute(select(index_deletions.c.scope_id, index_deletions.c.event_id)):
            require(not index.collection.get(ids=[document_id(*pair)], include=[])["ids"])
        require(index.collection.count() == conn.scalar(select(func.count()).select_from(events)))


class Synthetic:
    async def generate(self, prompt, **kwargs):
        # Force the real E03 deterministic fallback, without fabricating a verdict.
        return {"status": "complete", "text": "{}"}


def analysts(store, app):
    clients, ids = [], []
    for scope in SCOPES:
        name, password = "f02" + uuid4().hex[:12], secrets.token_urlsafe(24)
        uid = store.create_user(name, password)
        ids.append(store.grant(uid, scope_id=scope, host_id=None, actor_id=None, role="analyst"))
        token = store.login(name, password, str(uuid4()))
        clients.append(TestClient(app, headers={"Authorization": "Bearer " + token},
                                  raise_server_exceptions=False))
    return clients, ids


def search_probes(engine, index):
    """Pick one real, indexed positive search sample per scope.

    The shared drill's starting events come from the Detector (its first
    synthetic commands are ``git``/``ls``), while the local fixture uses
    ``pip``.  Hard-coding either command makes the other mode's search a
    legitimate 200/empty.  Instead, read the actual starting rows, require
    a labelled (indexable) command per scope, and verify the sample is in
    both the SQL index ledger and the vector collection before load.
    The 1ms window around the sample's own timestamp keeps the expected
    event ID in the result set even after load adds many same-command
    events in the same scope.
    """
    probes = {}
    with engine.connect() as conn:
        for scope in SCOPES:
            rows = conn.execute(select(
                events.c.event_id, events.c.command_redacted,
                events.c.occurred_at).where(
                    events.c.scope_id == scope,
                    ~recorded(index_deletions)).order_by(
                        events.c.occurred_at, events.c.event_id)).all()
            require(rows, "search_probe:no_events")
            labelled = [row for row in rows if row.command_redacted in LABELS]
            require(labelled, "search_probe:no_labelled_command")
            row = labelled[0]
            require(conn.scalar(select(func.count()).select_from(
                index_members).where(index_members.c.scope_id == scope,
                                     index_members.c.event_id == row.event_id)) == 1,
                    "search_probe:not_in_index_ledger")
            doc_id = document_id(scope, row.event_id)
            found = index.collection.get(ids=[doc_id],
                                         include=["metadatas", "documents"])
            require(found["ids"] == [doc_id]
                    and found["documents"] == [row.command_redacted]
                    and found["metadatas"][0]["scope_id"] == scope
                    and found["metadatas"][0]["event_id"] == row.event_id,
                    "search_probe:not_in_vector_index")
            start = row.occurred_at
            if start.tzinfo is None:
                start = start.replace(tzinfo=timezone.utc)
            probes[scope] = dict(
                event_id=row.event_id, command=row.command_redacted,
                start=start.isoformat(),
                end=(start + timedelta(milliseconds=1)).isoformat(),
                initial_events=len(rows), labelled_events=len(labelled),
                indexed=True)
    return probes


def search_negative_tests(store, clients, model, probes):
    """Separate empty/403/503 search checks, outside the load measurement.

    A 200/empty, a foreign-scope 403 and an index-failure 503 are each
    expected here exactly once per analyst, so the load loop itself only
    ever expects the positive probe and any deviation there is a failure.
    The 503 case uses a throwaway app whose index always fails; the real
    index and its contents are untouched.
    """
    counts = dict(empty=0, forbidden=0, unavailable=0)
    for i, scope in enumerate(SCOPES):
        probe = probes[scope]
        other = SCOPES[(i + 1) % 3]
        response = clients[i].post(API + "investigations/search", json={
            "query": probe["command"], "scope_id": scope,
            "start": "2000-01-01T00:00:00Z", "end": "2000-01-01T00:00:01Z"})
        if other in response.text or probe["event_id"] in response.text:
            raise LeakError("search_negative:cross_scope_leak")
        require(response.status_code == 200
                and response.json() == dict(status="empty", result_count=0, items=[]),
                "search_negative:empty_mismatch")
        counts["empty"] += 1
        response = clients[i].post(API + "investigations/search", json={
            "query": probe["command"], "scope_id": other,
            "start": probe["start"], "end": probe["end"]})
        if other in response.text or probe["event_id"] in response.text:
            raise LeakError("search_negative:cross_scope_leak")
        require(response.status_code == 403, "search_negative:forbidden_mismatch")
        counts["forbidden"] += 1

    class BrokenIndex:
        def candidates(self, *args, **kwargs):
            raise RuntimeError("simulated index failure")

    broken_app = create_app(store, investigation_index=BrokenIndex(),
                            inference_client=model)
    for i, scope in enumerate(SCOPES):
        probe = probes[scope]
        client = TestClient(
            broken_app,
            headers={"Authorization": clients[i].headers["Authorization"]},
            raise_server_exceptions=False)
        try:
            response = client.post(API + "investigations/search", json={
                "query": probe["command"], "scope_id": scope,
                "start": probe["start"], "end": probe["end"]})
        finally:
            client.close()
        if probe["event_id"] in response.text:
            raise LeakError("search_negative:cross_scope_leak")
        body = response.json()
        require(response.status_code == 503
                and body.get("status") == "unavailable"
                and "result_count" not in body and "items" not in body,
                "search_negative:unavailable_mismatch")
        counts["unavailable"] += 1
    return counts


def backlog(engine):
    with engine.connect() as conn:
        missing = conn.scalar(select(func.count()).select_from(events).where(
            ~recorded(index_members), ~recorded(index_deletions)))
        pending = conn.scalar(select(func.count()).select_from(explanations).where(
            explanations.c.status.in_(["queued", "running", "retry_pending"])))
        return missing, pending


def outage(store, index, clients, ids, rows, app, probes=None):
    engine = store.engine
    client = clients[0]
    response = client.post(API+"analyses", json={"query": "최근 7일 로그"})
    aid = response.json()["analysis_id"]
    url = API+f"analyses/{aid}/explanation"
    key = client.post(url+"?defer=true").json()["explanation_id"]
    app.state.inference = None
    require(client.get("/health/llm").status_code == 503)
    worker = ExplainWorker(store, None)
    require(worker.claim(key))
    require(not worker.claim(key))
    q = explanations.c
    with engine.begin() as conn:
        conn.execute(update(explanations).where(q.explanation_id == key).values(
            lease_until=store.now(conn)-timedelta(seconds=1)))
    asyncio.run(ExplainWorker(store, None).run_once(key))
    with engine.begin() as conn:
        require(conn.scalar(select(q.status).filter_by(explanation_id=key)) == "retry_pending")
        conn.execute(update(explanations).where(q.explanation_id == key).values(next_retry_at=store.now(conn)))
    require(client.post(API+"analyses", json={"query": "최근 7일 로그"}).status_code == 200)
    asyncio.run(ExplainWorker(store, Synthetic()).run_once(key))
    detail = API+"explanations/"+key
    require(client.get(detail).json()["status"] == "fallback")
    # Simulate interruption after the vector write, before SQL checkpoint.
    class Interrupted:
        collection = index.collection

        def upsert(self, page):
            index.upsert(page)
            raise OSError("simulated disk failure")

    replay(engine, [fixture(len(rows))])
    try:
        run(engine, Interrupted())
    except RuntimeError:
        require(run(engine, index)["indexed_count"] == 1)
    else:
        raise ValueError("fault not exercised")
    survivor = clients[2].post(API+"analyses", json={"query":"최근 7일 로그"}).json()["analysis_id"]
    survivor_key = clients[2].post(
        API+f"analyses/{survivor}/explanation?defer=true").json()["explanation_id"]
    removed = {(SCOPES[0], rows[0]["event_id"])}
    revoked = {(ids[1],)}
    for _ in range(2):
        apply_ledgers(engine, removed, revoked)
        replay(engine, rows)
        verify_restore(engine, index, revoked)
        asyncio.run(ExplainWorker(store, Synthetic()).run_once(survivor_key))
        require(clients[2].get(API+"explanations/"+survivor_key).json()["status"] == "fallback")
        require(client.get(detail).status_code in (403, 404))
        require(client.get(API+"analyses/"+aid).status_code in (403, 404))
        require(clients[1].post(API+"analyses", json={"query": "최근 7일 로그"}).status_code == 403)
        probe_command = probes[SCOPES[0]]["command"] if probes else "pip"
        for path, query in (("analyses", "최근 7일 로그"),
                            ("investigations/search", probe_command)):
            response = client.post(API+path, json={"query": query})
            require(response.status_code == 200 and rows[0]["event_id"] not in response.text,
                    "outage:removed_event_visible")
            if path == "investigations/search":
                body = response.json()
                require(body["status"] in ("complete", "empty")
                        and body["result_count"] == len(body["items"])
                        and (body["status"] == "complete") == bool(body["items"]),
                        "outage:search_status_mismatch")
            require(clients[1].post(API+path, json={"query": query}).status_code == 403)
    return dict(replays=2, lease="fallback", index_restart="replayed", revoked="denied")


def stats(samples, elapsed):
    values = sorted(samples)
    return dict(requests=len(values), per_second=len(values)/elapsed,
                **{f"p{p}_ms": values[math.ceil(len(values)*p/100)-1] for p in (50, 95)})


def load(store, index, clients, model, profile, rows, metrics, probes=None):
    """Sustained 3-analyst measurement.

    General and validation errors (including a 200/empty search) are
    counted per step and per error kind and measurement continues to the
    end of the profile, but the drill still fails at the end.  Only
    cross-scope exposure aborts immediately.  Metrics are populated in
    every case so the scorecard shows what actually happened.
    """
    rate, duration = PROFILES[profile]
    engine = store.engine
    if probes is None:
        probes = search_probes(engine, index)
    metrics["search_probes"] = probes
    start = time.monotonic()
    stop = start + duration
    peak = [0, 0]
    drained = [NA, NA]
    barrier = threading.Barrier(3, timeout=15)
    abort = threading.Event()
    leak = threading.Event()
    observations = []
    aids = [None]*3

    def analyst(i):
        c = clients[i]
        scope = SCOPES[i]
        probe = probes[scope]
        samples = defaultdict(list)
        errors = defaultdict(int)
        error_types = defaultdict(int)
        stamps = defaultdict(list)
        observations.append((i, samples, errors, error_types, stamps))

        def record(name, exc):
            errors[name] += 1
            kind = exc.kind if isinstance(exc, CheckFailure) else \
                f"{name}:{type(exc).__name__}"
            error_types[kind] += 1

        def call(name, path, body=None, params=None, allowed=(200,)):
            t = time.monotonic()
            try:
                response = (c.get(API+path, params=params) if body is None else
                            c.post(API+path, json=body))
                if any(other in response.text for other in SCOPES if other != scope):
                    raise LeakError(f"{name}:cross_scope_leak")
                if response.status_code not in allowed:
                    if name == "foreign" and response.status_code == 200:
                        raise LeakError("foreign:cross_scope_leak")
                    raise CheckFailure(f"{name}:status_{response.status_code}")
                return response.json()
            finally:
                samples[name].append(1000*(time.monotonic()-t))
                stamps[name].append(t-start)

        def attempt(name, fn):
            try:
                fn()
                return True
            except LeakError as exc:
                record(name, exc)
                leak.set()
                abort.set()
                raise
            except Exception as exc:
                record(name, exc)
                return False

        barrier.wait()
        aid = result = None
        foreign_done = False
        foreign_attempts = 0
        first = True
        # The foreign check may need a short grace period past the profile
        # end if another analyst's first analysis is slow; cap it so a
        # persistently failing peer cannot extend the drill forever.
        while not abort.is_set() and (first or time.monotonic() < stop or
                                      (not foreign_done and foreign_attempts < 3
                                       and time.monotonic() < stop + 15)):
            first = False

            def do_query():
                nonlocal aid, result
                fresh = call("query", "analyses", {"query": "최근 7일 로그"})
                require(type(fresh) is dict and type(fresh.get("items")) is list,
                        "query:invalid_response")
                require(fresh["items"], "query:empty_result")
                if any(r.get("scope_id") != scope for r in fresh["items"]):
                    raise LeakError("query:cross_scope_leak")
                require(fresh.get("analysis_id"), "query:missing_analysis_id")
                # Only replace the last good analysis after validation, so a
                # failed query does not corrupt the history comparison.
                result = fresh
                aid = fresh["analysis_id"]
                aids[i] = aid

            attempt("query", do_query)

            if not foreign_done and foreign_attempts < 3 and aids[(i+1) % 3]:
                def do_foreign():
                    nonlocal foreign_done, foreign_attempts
                    foreign_attempts += 1
                    call("foreign", "analyses/" + aids[(i+1) % 3],
                         allowed=(403, 404))
                    foreign_done = True

                attempt("foreign", do_foreign)

            if aid and result:
                def do_history():
                    history = call("history", "analyses/" + aid)
                    require(type(history) is dict
                            and type(history.get("items")) is list,
                            "history:invalid_response")
                    if any(r.get("scope_id") != scope for r in history["items"]):
                        raise LeakError("history:cross_scope_leak")
                    require(history["items"] == result["items"],
                            "history:items_mismatch")
                    # No persistent exports: re-authorize before serializing
                    # this projection.
                    exported = json.dumps(
                        [{"scope": r["scope_id"], "event": r["event_id"]}
                         for r in history["items"]])
                    if {r["scope"] for r in json.loads(exported)} != {scope}:
                        raise LeakError("history:cross_scope_leak")

                attempt("history", do_history)

            def do_aggregate():
                agg = call("aggregate", "analyses", {"query": "호스트별 통계"})
                require(type(agg) is dict and type(agg.get("items")) is list,
                        "aggregate:invalid_response")
                require(agg["items"], "aggregate:empty_result")
                if any(r.get("host_id") in SCOPES and r["host_id"] != scope
                       for r in agg["items"]):
                    raise LeakError("aggregate:cross_scope_leak")
                require(all(r.get("host_id") == scope for r in agg["items"]),
                        "aggregate:host_mismatch")

            attempt("aggregate", do_aggregate)

            def do_search():
                hits = call("search", "investigations/search", {
                    "query": probe["command"], "scope_id": scope,
                    "start": probe["start"], "end": probe["end"]})
                require(type(hits) is dict and type(hits.get("items")) is list,
                        "search:invalid_response")
                if hits.get("status") == "empty" or not hits["items"] \
                        or hits.get("result_count") == 0:
                    raise CheckFailure("search:empty_result")
                require(hits.get("status") == "complete",
                        "search:invalid_status")
                require(hits.get("result_count") == len(hits["items"]),
                        "search:count_mismatch")
                if any(r.get("metadata", {}).get("scope_id") != scope
                       for r in hits["items"]):
                    raise LeakError("search:cross_scope_leak")
                matched = [r for r in hits["items"]
                           if r["metadata"].get("event_id") == probe["event_id"]]
                require(matched, "search:probe_missing")
                require(matched[0].get("content") == probe["command"],
                        "search:probe_content_mismatch")
                score = matched[0].get("similarity_score")
                require(type(score) in (int, float)
                        and score >= getattr(index, "min_similarity", 0.05),
                        "search:below_threshold")

            attempt("search", do_search)

            def do_timeline():
                stamp = utc()
                timeline = call("timeline", "sessions/timeline", params={
                    "start": (stamp-timedelta(minutes=5)).isoformat(),
                    "end": stamp.isoformat()})
                require(type(timeline) is dict
                        and type(timeline.get("timelines")) is list,
                        "timeline:invalid_response")
                if any(g.get("scope_id") != scope
                       for g in timeline["timelines"]):
                    raise LeakError("timeline:cross_scope_leak")

            attempt("timeline", do_timeline)

            if aid:
                attempt("explanation", lambda: call(
                    "explanation", f"analyses/{aid}/explanation?defer=true",
                    {}, allowed=(202,)))
            if not abort.is_set():
                time.sleep(.25)
        return samples, errors, error_types

    def producer():
        if rows is None:
            return
        for n in range(rate*duration):
            if abort.wait(max(0, start+n/rate-time.monotonic())):
                return
            row = fixture(len(rows))
            replay(engine, [row])
            rows.append(row)

    def explain():
        worker = ExplainWorker(store, model)
        while not done.is_set():
            if not asyncio.run(worker.run_once()):
                done.wait(.1)

    done = threading.Event()
    samples = defaultdict(list)
    errors = defaultdict(int)
    error_types = defaultdict(int)
    job_failures = {}
    sizes = (0, 0)
    end = None
    with ThreadPoolExecutor(5) as pool:
        jobs = {f"analyst-{i}": pool.submit(analyst, i) for i in range(3)}
        writer = pool.submit(producer)
        consumer = pool.submit(explain)
        jobs.update(producer=writer, explain=consumer)
        checked = set()
        try:
            while True:
                for name, job in jobs.items():
                    if name not in checked and job.done():
                        checked.add(name)
                        exc = None if job.cancelled() else job.exception()
                        if exc is not None:
                            job_failures[name] = exc.kind if isinstance(
                                exc, CheckFailure) else type(exc).__name__
                            if isinstance(exc, LeakError):
                                leak.set()
                if leak.is_set():
                    break
                if end is None and writer.done() and all(
                        jobs[f"analyst-{i}"].done() for i in range(3)):
                    end = time.monotonic()
                try:
                    sizes = backlog(engine)
                except Exception as exc:
                    job_failures.setdefault("backlog", type(exc).__name__)
                    if end is not None:
                        break
                    time.sleep(.15)
                    continue
                for i, size in enumerate(sizes):
                    peak[i] = max(size, peak[i])
                    if end and size == 0 and drained[i] == NA:
                        drained[i] = time.monotonic()-end
                if end and (not any(sizes) or time.monotonic()-end >= 600
                            or "index" in job_failures
                            or "explain" in job_failures):
                    break
                if sizes[0] and "index" not in job_failures:
                    try:
                        run(engine, index)
                    except Exception as exc:
                        job_failures["index"] = type(exc).__name__
                time.sleep(.15)
        finally:
            done.set()
            abort.set()
            barrier.abort()
            for job in jobs.values():
                if not job.cancelled():
                    job.exception()
            detail = {}
            for idx, s, e, kinds, stamps in observations:
                for key in s:
                    samples[key].extend(s[key])
                for key in e:
                    errors[key] += e[key]
                for key in kinds:
                    error_types[key] += kinds[key]
                # Per-analyst type/coverage validation: aggregate counts
                # alone cannot detect one analyst silently missing a
                # step or stopping early.
                steps = {}
                for step in ("query", "foreign", "history", "aggregate",
                             "search", "timeline", "explanation"):
                    ts = stamps.get(step, [])
                    steps[step] = dict(count=len(ts),
                                       first=ts[0] if ts else NA,
                                       last=ts[-1] if ts else NA)
                    if not ts:
                        error_types[f"analyst-{idx}:{step}:not_attempted"] += 1
                span = [v for ts in stamps.values() for v in ts]
                coverage = (max(span)-min(span)) if span else 0
                if duration >= 10 and coverage < duration*0.5:
                    error_types[f"analyst-{idx}:coverage_short"] += 1
                # Per-step coverage: overall coverage alone cannot
                # detect one recurring step stopping mid-profile
                # (Dot #59), and span/first/last-fifth checks alone
                # miss a long mid-profile silence (Dot #63).
                for step in coverage_short_steps(stamps, duration):
                    error_types[f"analyst-{idx}:{step}:coverage_short"] += 1
                detail[f"analyst-{idx}"] = dict(steps=steps,
                                                coverage_seconds=coverage)
            metrics["analysts_detail"] = detail
            elapsed = (end or time.monotonic())-start
            metrics.update(requests={k: dict(stats(v, elapsed), errors=errors[k])
                                     for k, v in samples.items()})
    if end is None:
        end = time.monotonic()
    try:
        with engine.connect() as conn:
            dead = conn.scalar(select(func.count()).select_from(explanations).where(
                explanations.c.status == "dead_letter"))
    except Exception as exc:
        dead = NA
        job_failures.setdefault("dead_letters", type(exc).__name__)
    if not leak.is_set():
        for step in ("query", "foreign", "history", "aggregate", "search",
                     "timeline", "explanation"):
            if not samples.get(step):
                error_types[f"{step}:not_attempted"] += 1
    metrics.update(analysts=3, seconds=end-start, dead_letters=dead,
                   error_types=dict(sorted(error_types.items())),
                   job_failures=dict(sorted(job_failures.items())),
                   queues={k: dict(peak=peak[i], drain_seconds=drained[i],
                                   remaining=sizes[i])
                           for i, k in enumerate(("index", "explanation"))})
    if leak.is_set():
        raise LeakError("load:cross_scope_leak")
    require(not error_types and not job_failures, "load:errors_present")
    require(not any(sizes) and not dead
            and all(d != NA and d <= 600 for d in drained),
            "load:queue_not_drained")


def compare(current, previous):
    if previous is not None:
        require(previous["dataset"] == current["dataset"])
        require(previous["cases"].keys() == current["cases"].keys())
    cases = current["cases"]
    labelled = [r for r in cases.values() if r["correct"] is not None]
    return dict(current, changed=NA if previous is None else [
        k for k in cases if cases[k] != previous["cases"][k]],
        undecided=[k for k,r in cases.items() if r["state"] == "undecided"],
        errors=[k for k,r in cases.items() if r["state"] == "error"],
        labelled_count=len(labelled), accuracy=sum(r["correct"] for r in labelled)/len(labelled) if labelled else NA)


def accuracy(previous, live):
    from harness import run_query_eval as q, run_router_eval as r
    paths = [q.DEFAULT_DATA, q.DEFAULT_CASES, r.DEFAULT_CASES]
    dataset = sha256(b"".join(p.read_bytes() for p in paths)).hexdigest()
    frame = q.load_data(q.DEFAULT_DATA)
    cases = {}
    for kind, module in (("query",q), ("router",r)):
        for case in module.load_cases(module.DEFAULT_CASES):
            state, value, correct = "undecided", None, None
            try:
                if kind == "query":
                    out = q.evaluate_case(case, frame)
                    value = [out["actual_operation"], out["actual_tool"], out["rows"]]
                    correct = out["passed"]
                    if out["actual_tool"] != "none":
                        state = "decided"
                elif live:
                    out = r.run_eval([case])["results"][0]
                    require(not out["error"])
                    value, correct, state = out["actual_intent"], out["passed"], "decided"
            except Exception:
                state, correct = "error", False
            cases[kind+"/"+case["id"]] = dict(state=state, correct=correct,
                digest=sha256(json.dumps(value, default=str, sort_keys=True).encode()).hexdigest())
    return compare(dict(dataset=dataset, cases=cases),
                   json.loads(previous.read_text())["accuracy"] if previous else None)


def memory(pid):
    try:
        for line in Path(f"/proc/{pid}/status").read_text().splitlines():
            if line.startswith("VmHWM:"):
                return int(line.split()[1])*1024
    except OSError:
        pass
    return NA


def drill(args, folder, report):
    import chromadb
    from chromadb.config import Settings
    local = args.mode == "local"
    removed = revoked = set()
    if args.mode == "restore":
        removed = ledger(args.deletions, ("scope_id", "event_id"))
        revoked = ledger(args.revocations, ("grant_id",))
        report["recovery"] = timing(args.times)
        for key, limit in (("rpo_seconds", 900), ("rto_seconds", 14400)):
            value = report["recovery"][key]
            report["recovery"][key+"_within_target"] = NA if value == NA else value <= limit
    if local:
        engine = create_engine("sqlite:///"+str(folder/"test.db"),
            execution_options={"schema_translate_map":{AUTH_SCHEMA:None}})
        for metadata in (auth_metadata, event_metadata, index_metadata):
            metadata.create_all(engine)
        rows = [fixture(i) for i in range(6)]
        replay(engine, rows)
    else:
        engine = configured_engine()
        target(engine, args.confirm)
        rows = None
    require(probe(engine) == 1)
    with engine.connect() as conn:
        scopes = set(conn.scalars(select(events.c.scope_id).distinct()))
        require(scopes <= set(SCOPES))
        if not local:
            require(all(re.fullmatch("f02[a-f0-9]{12}", name) for name in
                        conn.scalars(select(users.c.username))))
        require(not conn.scalar(select(func.count()).select_from(grants).where(
            grants.c.scope_id.not_in(SCOPES))))
        if not local:
            require(not conn.scalar(select(func.count()).select_from(events).where(
                events.c.actor_name != "f02-synthetic")))
    vectors = chromadb.PersistentClient(path=str(folder/"index"),
        settings=Settings(anonymized_telemetry=False))
    index = InvestigationIndex(vectors, LocalEmbedder(), create=True)
    store = AccessStore(engine)
    model = InternalLlamaClient(InferenceConfig("approved-cpu")) if args.live else Synthetic()
    if args.mode == "restore":
        apply_ledgers(engine, removed, revoked)
        verify_restore(engine, index, revoked)
        report["recovery"].update(deletions=len(removed), revocations=len(revoked),
                                  reconciliation="complete")
        worker = ExplainWorker(store, model)
        while asyncio.run(worker.run_once()):
            pass
        report["pending"] = backlog(engine)
        require(not any(report["pending"]))
    else:
        require(scopes == set(SCOPES))
        with engine.connect() as conn:
            require(not conn.scalar(select(func.count()).select_from(events).where(
                events.c.host_id != events.c.scope_id)))
            require(not conn.scalar(select(func.count()).select_from(events).where(
                recorded(index_deletions))))
            report["initial_events"] = conn.scalar(select(func.count()).select_from(events))
        run(engine, index, rebuild=True)
        app = create_app(store, investigation_index=index, inference_client=model)
        clients, ids = analysts(store, app)
        try:
            # Verify the actual starting sample (status/count/scope/index)
            # and the separate empty/403/503 cases before signalling ready,
            # so a sample mismatch fails fast instead of mid-load.
            probes = search_probes(engine, index)
            report["search"] = dict(
                probes=probes,
                negative=search_negative_tests(store, clients, model, probes))
            if not local:
                print("Ready for Detector load", flush=True)
                until = time.monotonic()+120
                while time.monotonic() < until:
                    with engine.connect() as conn:
                        count = conn.scalar(select(func.count()).select_from(events))
                    if count > report["initial_events"]:
                        break
                    time.sleep(.1)
                else:
                    raise TimeoutError("No input")
            before = len(rows) if local else None
            report["load"] = {}
            load(store, index, clients, model, args.profile, rows, report["load"],
                 probes=probes)
            report["load"]["generated"] = len(rows)-before if local else NA
            with engine.connect() as conn:
                report["observed_new_events"] = conn.scalar(
                    select(func.count()).select_from(events)) - report["initial_events"]
            require(report["observed_new_events"] == PROFILES[args.profile][0]*PROFILES[args.profile][1])
            if local:
                report["recovery"] = dict(timing(None), **outage(
                    store, index, clients, ids, rows, app, probes=probes))
        finally:
            for client in clients:
                client.close()
            for gid in ids:
                store.revoke_grant(gid)
    engine.dispose()


def main(argv=None):
    parser = argparse.ArgumentParser()
    parser.add_argument("mode", choices=["local","shared","restore","accuracy"])
    parser.add_argument("--profile", choices=PROFILES, default="smoke")
    parser.add_argument("--confirm")
    parser.add_argument("--live", action="store_true")
    for name in ("detector", "llama", "mariadb"):
        parser.add_argument("--"+name+"-pid", type=int)
    parser.add_argument("--previous", type=Path)
    parser.add_argument("--times", nargs=3)
    parser.add_argument("--deletions", type=Path)
    parser.add_argument("--revocations", type=Path)
    args = parser.parse_args(argv)
    started = time.monotonic()
    card = dict(mode=args.mode, profile=args.profile, started=utc().isoformat(),
                cpu=platform.machine(), cores=os.cpu_count(), os=platform.system(),
                python=platform.python_version(), formal_acceptance=False,
                commit=subprocess.check_output(["git","rev-parse","HEAD"], cwd=ROOT, text=True).strip(),
                limits_seconds=dict(drain=600,rpo=900,rto=14400), live=args.live,
                detector_p95_ms=dict(receive=NA, verdict=NA), limits_ms=dict(receive=250, verdict=3000),
                profile_rate_duration=PROFILES[args.profile])
    out = ROOT/"harness"/"results"
    out.mkdir(exist_ok=True)
    dest = out/("f02-"+uuid4().hex)
    try:
        if args.mode == "accuracy":
            if args.live:
                cfg = InferenceConfig.from_env()
                require(cfg.model_id == "approved-cpu" and cfg.base_url == "http://127.0.0.1:8080")
            card["accuracy"] = accuracy(args.previous,args.live)
        else:
            if args.mode == "local":
                with tempfile.TemporaryDirectory(prefix="f02-",dir=out) as tmp:
                    drill(args, Path(tmp), card)
            else:
                # Never open a pre-existing or baseline collection.
                dest.mkdir(mode=0o700)
                drill(args, dest, card)
        card["status"] = "completed"
    except Exception as exc:
        card.update(status="failed", error=type(exc).__name__)
        if isinstance(exc, CheckFailure):
            card["error_kind"] = exc.kind
    try:
        from resource import getrusage, RUSAGE_SELF
        card["peak_rss_bytes"] = getrusage(RUSAGE_SELF).ru_maxrss * (1 if platform.system()=="Darwin" else 1024)
    except ImportError:
        card["peak_rss_bytes"] = NA
    card["process_peak_bytes"] = {name: memory(getattr(args, name+"_pid"))
                                  for name in ("detector", "llama", "mariadb")}
    card["process_peak_bytes"]["watcher"] = card["peak_rss_bytes"]
    card["elapsed_seconds"] = time.monotonic()-started
    data = json.dumps(card, indent=2, ensure_ascii=False)
    dest.with_suffix(".json").write_text(data, encoding="utf8")
    dest.with_suffix(".md").write_text("# F02 Watcher · "+card["status"]+"\n\n```json\n"+data+"\n```\n", encoding="utf8")
    print(dest.name,card["status"])
    return int(card["status"] != "completed")


if __name__ == "__main__":
    raise SystemExit(main())
