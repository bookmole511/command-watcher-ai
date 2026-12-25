"""Project-local MariaDB connection; lazy, no auth schema creation on startup."""
from pathlib import Path
import shlex
import re

from sqlalchemy import create_engine, event
from sqlalchemy.engine import URL, make_url
from src.access.schema import AUTH_SCHEMA

PROJECT_ENV = Path(__file__).resolve().parents[2] / ".env"


def local_settings(path=PROJECT_ENV):
    values = {}
    try:
        lines = Path(path).read_text(encoding="utf-8-sig").splitlines()
    except FileNotFoundError:
        return values
    for line in lines:
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        key, value = key.strip(), value.strip()
        if value.startswith(("'", '"')):
            parts = shlex.split(value, comments=True)
            if len(parts) != 1:
                raise ValueError("Invalid local configuration")
            value = parts[0]
        values[key] = value
    return values


def configured_engine(path=PROJECT_ENV):
    cfg = local_settings(path)
    try:
        if cfg.get("DB_URL"):
            url = make_url(cfg["DB_URL"])
        else:
            url = URL.create("mariadb+pymysql", username=cfg["DB_USER"],
                             password=cfg["DB_PASSWORD"], host=cfg["DB_HOST"],
                             port=int(cfg.get("DB_PORT","3306")), database=cfg["DB_NAME"])
        auth_db = cfg["WATCHER_AUTH_DB"]
        if (not re.fullmatch(r"[A-Za-z0-9_]{1,64}", auth_db)
                or auth_db.casefold() == (url.database or "").casefold()):
            raise ValueError
        if (url.drivername != "mariadb+pymysql" or not url.host or not url.username
                or not url.database or (url.port is not None and not 1 <= url.port <= 65535)
                or url.query.get("charset","utf8mb4") != "utf8mb4"):
            raise ValueError
    except Exception:
        raise ValueError("Configure common MariaDB 10.6+ in project .env") from None
    engine = create_engine(url.update_query_dict({"charset":"utf8mb4"}),
                           pool_pre_ping=True, hide_parameters=True, echo=False,
                           execution_options={"schema_translate_map": {AUTH_SCHEMA: auth_db}})
    @event.listens_for(engine,"engine_connect")
    def check(connection):
        dialect=connection.dialect
        if not dialect.is_mariadb or tuple(dialect.server_version_info or ()) < (10,6):
            raise RuntimeError("MariaDB 10.6+ is required")
    return engine
