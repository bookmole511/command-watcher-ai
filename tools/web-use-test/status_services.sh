#!/usr/bin/env bash
# Watcher 상태: pidfile이 아니라 포트 8000 응답으로 판단 (uvicorn 래퍼 pid 변경 대응).
set -uo pipefail
if curl -sf -m 3 http://127.0.0.1:8000/health/live >/dev/null 2>&1; then
  echo "watcher: 실행 중 (port 8000 응답)"
else echo "watcher: 중지됨"; fi
echo -n "Watcher live: "; curl -s -m 3 http://127.0.0.1:8000/health/live || echo "응답 없음"; echo

# 조사 인덱스 상태 (의미 검색 가능 여부). 비밀값은 출력하지 않는다.
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
WAT="$(cd "$SCRIPT_DIR/../.." && pwd)"
echo -n "조사 인덱스: "
( cd "$WAT" && .venv/bin/python - <<'PYEOF' 2>/dev/null
from sqlalchemy import select
from src.access.db import configured_engine
from src.access.schema import index_runs
try:
    with configured_engine().connect() as conn:
        row = conn.execute(select(index_runs.c.status, index_runs.c.indexed_count, index_runs.c.finished_at).order_by(index_runs.c.run_id.desc()).limit(1)).first()
    print("실행 기록 없음 (의미 검색 사용 불가)" if row is None else f"최근 실행 {row[0]}, indexed={row[1]}, finished={row[2]}")
except Exception:
    print("unavailable (조회 실패, 의미 검색 사용 불가 가능)")
PYEOF
) || echo "unavailable (조회 실패, 의미 검색 사용 불가 가능)"
