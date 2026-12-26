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
from src.tools.chroma_retriever import InvestigationIndex, LocalEmbedder, document_id

NA = "not_measured"
PROFILES = {"smoke": (5, 2), "standard-5": (5, 3600), "standard-30": (30, 300)}
SCOPES = ("f02-red", "f02-blue", "f02-green")
API = "/api/v2/"
ROOT = Path(__file__).resolve().parents[1]


def require(condition):
    if not condition:
        raise ValueError("F02 check failed")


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


def backlog(engine):
    with engine.connect() as conn:
        missing = conn.scalar(select(func.count()).select_from(events).where(
            ~recorded(index_members), ~recorded(index_deletions)))
        pending = conn.scalar(select(func.count()).select_from(explanations).where(
            explanations.c.status.in_(["queued", "running", "retry_pending"])))
        return missing, pending


def outage(store, index, clients, ids, rows, app):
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
        for path, query in (("analyses", "최근 7일 로그"), ("investigations/search", "pip")):
            response = client.post(API+path, json={"query": query})
            require(response.status_code == 200 and rows[0]["event_id"] not in response.text)
            require(clients[1].post(API+path, json={"query": query}).status_code == 403)
    return dict(replays=2, lease="fallback", index_restart="replayed", revoked="denied")


def stats(samples, elapsed):
    values = sorted(samples)
    return dict(requests=len(values), per_second=len(values)/elapsed,
                **{f"p{p}_ms": values[math.ceil(len(values)*p/100)-1] for p in (50, 95)})


def load(store, index, clients, model, profile, rows, metrics):
    rate, duration = PROFILES[profile]
    engine = store.engine
    start = time.monotonic()
    stop = start + duration
    peak = [0, 0]
    drained = [NA, NA]
    barrier = threading.Barrier(3, timeout=15)
    abort = threading.Event()
    observations = []
    aids = [None]*3

    def analyst(i):
        c = clients[i]
        scope = SCOPES[i]
        samples = defaultdict(list)
        errors = defaultdict(int)

        observations.append((samples, errors))

        def call(name, path, body=None, params=None, allowed=(200,)):
            t = time.monotonic()
            try:
                response = (c.get(API+path, params=params) if body is None else
                            c.post(API+path, json=body))
                require(response.status_code in allowed)
                require(all(other not in response.text for other in SCOPES if other != scope))
                return response.json()
            except Exception:
                errors[name] += 1
                raise
            finally:
                samples[name].append(1000*(time.monotonic()-t))

        barrier.wait()
        first = True
        while not abort.is_set() and (first or time.monotonic() < stop):
            result = call("query", "analyses", {"query":"최근 7일 로그"})
            require(result["items"] and all(r["scope_id"] == scope for r in result["items"]))
            aid = result["analysis_id"]
            if first:
                aids[i] = aid
                barrier.wait()
                call("foreign", "analyses/"+aids[(i+1)%3], allowed=(403,404))
                first = False
            history = call("history", "analyses/"+aid)
            # No persistent exports: re-authorize before serializing this projection.
            require(history["items"] == result["items"])
            exported = json.dumps([{"scope": r["scope_id"], "event": r["event_id"]}
                                   for r in history["items"]])
            require({r["scope"] for r in json.loads(exported)} == {scope})
            agg = call("aggregate", "analyses", {"query":"호스트별 통계"})
            require(agg["items"] and all(r["host_id"] == scope for r in agg["items"]))
            hits = call("search", "investigations/search", {"query":"pip"})
            require(hits["items"] and all(r["metadata"]["scope_id"] == scope for r in hits["items"]))
            stamp = utc()
            timeline = call("timeline", "sessions/timeline", params={
                "start": (stamp-timedelta(minutes=5)).isoformat(), "end":stamp.isoformat()})
            require(all(g["scope_id"] == scope for g in timeline["timelines"]))
            call("explanation", f"analyses/{aid}/explanation?defer=true", {}, allowed=(202,))
            time.sleep(.25)
        return samples, errors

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
    with ThreadPoolExecutor(5) as pool:
        jobs = [pool.submit(analyst, i) for i in range(3)]
        writer = pool.submit(producer)
        consumer = pool.submit(explain)
        try:
            end = None
            while True:
                for job in [*jobs, writer, consumer]:
                    if job.done():
                        job.result()
                if end is None and writer.done() and all(j.done() for j in jobs):
                    end = time.monotonic()
                sizes = backlog(engine)
                for i, size in enumerate(sizes):
                    peak[i] = max(size, peak[i])
                    if end and size == 0 and drained[i] == NA:
                        drained[i] = time.monotonic()-end
                if end and (not any(sizes) or time.monotonic()-end >= 600):
                    break
                if sizes[0]:
                    run(engine, index)
                time.sleep(.15)
        finally:
            done.set()
            abort.set()
            barrier.abort()
            for job in jobs:
                if not job.cancelled():
                    job.exception()
            for s, e in observations:
                for key in s:
                    samples[key].extend(s[key])
                    errors[key] += e[key]
            elapsed = (end or time.monotonic())-start
            metrics.update(requests={k:dict(stats(v, elapsed), errors=errors[k])
                                     for k,v in samples.items()})
    with engine.connect() as conn:
        dead = conn.scalar(select(func.count()).select_from(explanations).where(
            explanations.c.status == "dead_letter"))
    metrics.update(analysts=3, seconds=end-start, dead_letters=dead,
                queues={k:dict(peak=peak[i], drain_seconds=drained[i], remaining=sizes[i])
                        for i,k in enumerate(("index","explanation"))})
    require(not any(sizes) and not dead and all(d != NA and d <= 600 for d in drained))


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
            load(store, index, clients, model, args.profile, rows, report["load"])
            report["load"]["generated"] = len(rows)-before if local else NA
            with engine.connect() as conn:
                report["observed_new_events"] = conn.scalar(
                    select(func.count()).select_from(events)) - report["initial_events"]
            require(report["observed_new_events"] == PROFILES[args.profile][0]*PROFILES[args.profile][1])
            if local:
                report["recovery"] = dict(timing(None), **outage(store, index, clients, ids, rows, app))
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
