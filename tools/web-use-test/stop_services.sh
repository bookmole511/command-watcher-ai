#!/usr/bin/env bash
# Watcher만 중지. uvicorn 자식까지 포트 8000 해제 여부로 확인.
set -uo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
WAT="$(cd "$SCRIPT_DIR/../.." && pwd)"
mkdir -p "$SCRIPT_DIR/logs"
# 종료 전 마지막 색인: 마지막 실행 이후 들어온 이벤트까지 반영한다.
# 실패해도 종료는 막지 않되 크게 알린다.
echo "조사 인덱스 최종 실행 중 (종료 전 반영)..."
if ( cd "$WAT" && .venv/bin/python -m src.access.index_worker ) >> "$SCRIPT_DIR/logs/index.log" 2>&1; then
  echo "조사 인덱스 완료: $(tail -1 "$SCRIPT_DIR/logs/index.log")"
else
  echo "경고: 조사 인덱스 실패 — 의미 검색 색인이 최신이 아닐 수 있습니다. 로그: logs/index.log" >&2
fi
pidfile="$SCRIPT_DIR/run/watcher.pid"
if [ -f "$pidfile" ] && kill -0 "$(cat "$pidfile")" 2>/dev/null; then
  kill "$(cat "$pidfile")" 2>/dev/null || true
  for i in $(seq 1 10); do kill -0 "$(cat "$pidfile")" 2>/dev/null || break; sleep 1; done
  kill -9 "$(cat "$pidfile")" 2>/dev/null || true
  echo "watcher 중지"
else echo "watcher 실행 중 아님"; fi
rm -f "$pidfile"
if curl -sf -m 2 http://127.0.0.1:8000/health/live >/dev/null 2>&1; then
  echo "watcher 포트 8000 잔존 프로세스 종료"
  if command -v fuser >/dev/null 2>&1; then fuser -k 8000/tcp 2>/dev/null || true;
  elif command -v ss >/dev/null 2>&1; then
    pid="$(ss -ltnp 'sport = :8000' 2>/dev/null | grep -o 'pid=[0-9]*' | head -1 | cut -d= -f2)"
    [ -n "${pid:-}" ] && kill "$pid" 2>/dev/null || true
  fi
  sleep 2
  curl -sf -m 2 http://127.0.0.1:8000/health/live >/dev/null 2>&1 \
    && echo "경고: 8000 여전히 응답" || echo "8000 해제 확인"
fi
