"""F01 startup sequence and observability.

Startup order is database -> vector -> detection -> api -> optional and it
runs from the application lifespan, not on dashboard/metrics requests.
Probes are read-only: no migration, no schema creation, no data deletion.
A stage that is not ready gates every later dependent stage. The shared
llama-server is optional: its failure degrades only the optional stage and
never blocks SQL query, alert, audit, or investigation-search paths.
Unmeasurable metric values stay ``None`` (rendered ``unavailable``), never 0.
No command text, user data, credentials, DB connection details, or internal
paths are ever placed in statuses, labels, or rendered output.
"""
from __future__ import annotations

import os
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

STARTUP_ORDER = ("database", "vector", "detection", "api", "optional")
PROJECT_ROOT = Path(__file__).resolve().parents[2]
TEMPLATES = PROJECT_ROOT / "templates"
STATIC = PROJECT_ROOT / "src" / "api" / "static"
VECTOR_DIR = PROJECT_ROOT / "data" / "investigation_index"
EMBEDDING_MODEL_DIR = PROJECT_ROOT / "models" / "embedding"

AUTH_TABLES = ("watcher_users", "watcher_sessions", "watcher_grants")
DETECTOR_TABLES = ("events", "detections", "alerts")


def apply_offline_env() -> None:
    """Process-scope offline settings; never touches global configuration."""
    os.environ.setdefault("HF_HUB_OFFLINE", "1")
    os.environ.setdefault("TRANSFORMERS_OFFLINE", "1")
    os.environ.setdefault("HF_HUB_DISABLE_TELEMETRY", "1")
    os.environ.setdefault("ANONYMIZED_TELEMETRY", "False")
    os.environ.setdefault("CHROMA_TELEMETRY", "False")


@dataclass(frozen=True)
class ComponentStatus:
    name: str
    status: str  # ready | not_ready | degraded | disabled
    reason: str = ""

    def as_dict(self):
        return {"name": self.name, "status": self.status, "reason": self.reason}


def _gate(statuses: dict[str, ComponentStatus]) -> dict[str, ComponentStatus]:
    """Later dependent stages must not read ready behind a failed stage."""
    chain = ["database", "vector", "detection", "api"]
    blocker = None
    for name in chain:
        current = statuses[name]
        if blocker and current.status == "ready":
            statuses[name] = ComponentStatus(name, "not_ready", f"{blocker}_not_ready")
        elif current.status == "not_ready" and blocker is None:
            blocker = name
    return statuses


def _tables_present(engine, names) -> bool:
    from sqlalchemy import inspect
    from src.access.schema import AUTH_SCHEMA
    inspector = inspect(engine)
    translate = {}
    try:
        translate = engine.get_execution_options().get("schema_translate_map") or {}
    except Exception:
        translate = {}
    auth_schema = translate.get(AUTH_SCHEMA, AUTH_SCHEMA)
    if auth_schema is None:
        auth_schema = None
    auth_tables = set(inspector.get_table_names(schema=auth_schema)) if auth_schema else set()
    if not auth_tables:  # sqlite tests translate the auth schema to default
        auth_tables = set(inspector.get_table_names())
    detector_tables = set(inspector.get_table_names())
    return all(n in auth_tables for n in AUTH_TABLES) and \
        all(n in detector_tables for n in DETECTOR_TABLES)


def probe_database(engine) -> ComponentStatus:
    if engine is None:
        return ComponentStatus("database", "not_ready", "database_unconfigured")
    try:
        from sqlalchemy import text
        with engine.connect() as conn:
            conn.execute(text("SELECT 1"))
        if not _tables_present(engine, AUTH_TABLES + DETECTOR_TABLES):
            return ComponentStatus("database", "not_ready", "required_tables_missing")
    except Exception:
        return ComponentStatus("database", "not_ready", "database_unavailable")
    return ComponentStatus("database", "ready")


def probe_vector(index, *, vector_dir: Path = VECTOR_DIR,
                 embedding_dir: Path = EMBEDDING_MODEL_DIR,
                 require_embedding_model: bool = False) -> ComponentStatus:
    if index is not None:
        return ComponentStatus("vector", "ready")
    if require_embedding_model and not (embedding_dir.is_dir()
                                        and any(embedding_dir.iterdir())):
        return ComponentStatus("vector", "not_ready", "embedding_model_missing")
    if vector_dir.is_dir() and any(vector_dir.iterdir()):
        return ComponentStatus("vector", "ready")
    return ComponentStatus("vector", "not_ready", "vector_index_missing")


def probe_detection(engine) -> ComponentStatus:
    """Detector data must be queryable; read-only SELECT, never a write."""
    if engine is None:
        return ComponentStatus("detection", "not_ready", "database_unconfigured")
    try:
        from sqlalchemy import select
        from src.access.schema import detections
        with engine.connect() as conn:
            conn.execute(select(detections.c.detection_id).limit(1))
    except Exception:
        return ComponentStatus("detection", "not_ready", "detector_data_unavailable")
    return ComponentStatus("detection", "ready")


def probe_api(*, templates: Path = TEMPLATES, static: Path = STATIC) -> ComponentStatus:
    if not (templates / "index.html").is_file():
        return ComponentStatus("api", "not_ready", "template_missing")
    if not static.is_dir() or not any(static.iterdir()):
        return ComponentStatus("api", "not_ready", "static_assets_missing")
    return ComponentStatus("api", "ready")


async def run_startup_sequence(app) -> dict[str, ComponentStatus]:
    """Run DB -> vector -> detection -> API -> optional at app startup."""
    apply_offline_env()
    store = getattr(app.state, "access_store", None)
    engine = getattr(store, "engine", None)
    if engine is None:
        try:
            from src.access.db import configured_engine
            engine = configured_engine()
            app.state.startup_engine = engine
        except Exception:
            engine = None
    statuses: dict[str, ComponentStatus] = {}
    order: list[str] = []
    for name, probe in (
        ("database", lambda: probe_database(engine)),
        ("vector", lambda: probe_vector(getattr(app.state, "investigation_index", None))),
        ("detection", lambda: probe_detection(engine)),
        ("api", probe_api),
    ):
        order.append(name)
        statuses[name] = probe()
    order.append("optional")
    client = getattr(app.state, "inference", None)
    if client is None:
        statuses["optional"] = ComponentStatus("optional", "disabled", "llm_disabled")
    else:
        try:
            healthy = await client.health()
        except Exception:
            healthy = False
        statuses["optional"] = (ComponentStatus("optional", "ready") if healthy
                                else ComponentStatus("optional", "degraded",
                                                     "llama_server_unavailable"))
    statuses = _gate(statuses)
    app.state.startup_order = tuple(order)
    app.state.startup_components = statuses
    return statuses


# ---------------------------------------------------------------- metrics

@dataclass
class MetricsSnapshot:
    index_worker_heartbeat_age_seconds: float | None = None
    explain_worker_heartbeat_age_seconds: float | None = None
    oldest_pending_job_age_seconds: float | None = None
    pending_jobs: float | None = None
    undetermined_rate: float | None = None
    retries_total: float | None = None
    database_bytes: float | None = None
    vector_bytes: float | None = None

    def as_dict(self):
        return {k: ("unavailable" if v is None else v)
                for k, v in self.__dict__.items()}


def _age(now: datetime, stamp) -> float | None:
    if stamp is None:
        return None
    if stamp.tzinfo is not None:
        stamp = stamp.astimezone(timezone.utc).replace(tzinfo=None)
    return max(0.0, (now - stamp).total_seconds())


def _dir_bytes(path: Path) -> float | None:
    try:
        if not path.is_dir():
            return None
        return float(sum(p.stat().st_size for p in path.rglob("*") if p.is_file()))
    except OSError:
        return None


def collect_metrics(engine, *, now: datetime | None = None,
                    vector_dir: Path = VECTOR_DIR) -> MetricsSnapshot:
    """Aggregate-only metrics; no scope/user/command labels, ever."""
    snap = MetricsSnapshot(vector_bytes=_dir_bytes(vector_dir))
    if engine is None:
        return snap
    now = now or datetime.now(timezone.utc).replace(tzinfo=None)
    try:
        from sqlalchemy import case, func, select
        from src.access.schema import detections, explanations, index_runs
        with engine.connect() as conn:
            last_index = conn.scalar(select(func.max(
                func.coalesce(index_runs.c.finished_at, index_runs.c.started_at))))
            snap.index_worker_heartbeat_age_seconds = _age(now, last_index)
            snap.explain_worker_heartbeat_age_seconds = _age(
                now, conn.scalar(select(func.max(explanations.c.updated_at))))
            pending = explanations.c.status.in_(("queued", "retry_pending"))
            snap.pending_jobs = float(conn.scalar(
                select(func.count()).where(pending)) or 0)
            snap.oldest_pending_job_age_seconds = _age(now, conn.scalar(
                select(func.min(explanations.c.created_at)).where(pending)))
            # First attempt is not a retry: only attempts beyond the first.
            snap.retries_total = float(conn.scalar(select(func.coalesce(func.sum(
                case((explanations.c.attempt_count > 1,
                      explanations.c.attempt_count - 1), else_=0)), 0))) or 0)
            total = conn.scalar(select(func.count()).select_from(detections)) or 0
            if total:
                undetermined = conn.scalar(select(func.count()).where(
                    detections.c.status.in_(("partial", "unavailable")))) or 0
                snap.undetermined_rate = undetermined / total
            if engine.dialect.name in ("mysql", "mariadb"):
                from sqlalchemy import text
                value = conn.scalar(text(
                    "SELECT COALESCE(SUM(data_length + index_length), 0) "
                    "FROM information_schema.tables "
                    "WHERE table_schema = DATABASE()"))
                snap.database_bytes = float(value) if value is not None else None
    except Exception:
        # Keep whatever was measured; the rest stays unavailable, not 0.
        pass
    return snap


_PROMETHEUS_FIELDS = (
    ("watcher_index_worker_heartbeat_age_seconds", "index_worker_heartbeat_age_seconds",
     "Seconds since the index worker last recorded a run"),
    ("watcher_explain_worker_heartbeat_age_seconds", "explain_worker_heartbeat_age_seconds",
     "Seconds since the explain worker last updated a job"),
    ("watcher_oldest_pending_job_age_seconds", "oldest_pending_job_age_seconds",
     "Age of the oldest pending explanation job"),
    ("watcher_pending_jobs", "pending_jobs", "Pending explanation jobs"),
    ("watcher_undetermined_rate", "undetermined_rate",
     "Share of detections partial or unavailable"),
    ("watcher_retries_total", "retries_total",
     "Actual retries; first attempts are not counted"),
    ("watcher_database_bytes", "database_bytes", "Database storage bytes"),
    ("watcher_vector_bytes", "vector_bytes", "Vector index storage bytes"),
)


def render_prometheus(snap: MetricsSnapshot,
                      statuses: dict[str, ComponentStatus] | None = None) -> str:
    from prometheus_client import CollectorRegistry, Gauge, generate_latest
    registry = CollectorRegistry()
    for metric, field, help_text in _PROMETHEUS_FIELDS:
        value = getattr(snap, field)
        if value is None:  # unmeasurable series are omitted, never faked as 0
            continue
        Gauge(metric, help_text, registry=registry).set(value)
    if statuses:
        gauge = Gauge("watcher_component_ready", "1 when the component is ready",
                      ["component"], registry=registry)
        for name in STARTUP_ORDER:
            status = statuses.get(name)
            if status is not None and status.status != "disabled":
                gauge.labels(component=name).set(1 if status.status == "ready" else 0)
    return generate_latest(registry).decode("utf-8")
