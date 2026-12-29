#!/usr/bin/env bash
# Watcher 상태: pidfile이 아니라 포트 8000 응답으로 판단 (uvicorn 래퍼 pid 변경 대응).
set -uo pipefail
if curl -sf -m 3 http://127.0.0.1:8000/health/live >/dev/null 2>&1; then
  echo "watcher: 실행 중 (port 8000 응답)"
else echo "watcher: 중지됨"; fi
echo -n "Watcher live: "; curl -s -m 3 http://127.0.0.1:8000/health/live || echo "응답 없음"; echo
