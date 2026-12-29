#!/usr/bin/env bash
# Watcher 웹만 기동 (0.0.0.0:8000, VM NAT 포트 포워딩용).
# Detector 기동은 command-anomaly-detector/tools/web-use-test/start_services.sh 담당.
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
WAT="$(cd "$SCRIPT_DIR/../.." && pwd)"
mkdir -p "$SCRIPT_DIR/run" "$SCRIPT_DIR/logs"
if curl -sf -m 3 http://127.0.0.1:8000/health/live >/dev/null 2>&1; then
  echo "watcher 이미 실행 중 (port 8000 응답)"; exit 0; fi
( cd "$WAT" && nohup .venv/bin/uvicorn src.api.main:app --host 0.0.0.0 --port 8000 \
    >> "$SCRIPT_DIR/logs/watcher.log" 2>&1 & echo $! > "$SCRIPT_DIR/run/watcher.pid" )
echo "watcher 기동 (pid $(cat "$SCRIPT_DIR/run/watcher.pid"))"
sleep 3; "$SCRIPT_DIR/status_services.sh" || true
echo "Watcher: http://127.0.0.1:8000 (Windows 브라우저, 포트 포워딩 8000->8000 필요)"
