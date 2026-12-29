#!/usr/bin/env bash
# Watcher 웹만 기동 (0.0.0.0:8000, VM NAT 포트 포워딩용).
# Detector 기동은 command-anomaly-detector/tools/web-use-test/start_services.sh 담당.
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
WAT="$(cd "$SCRIPT_DIR/../.." && pwd)"
mkdir -p "$SCRIPT_DIR/run" "$SCRIPT_DIR/logs"
# 승인 모델 이름은 .env의 WATCHER_LLM_MODEL_ID가 단일 원본이다(프로세스
# 환경변수가 우선). .env를 source하지 않고 해당 키만 읽는다.
env_value() { # key file
  [ -f "$2" ] || return 0
  sed -n "s/^$1=//p" "$2" | tail -1 | tr -d '\r' | sed -e 's/^"//' -e 's/"$//' -e "s/^'//" -e "s/'$//"
}
LLM_MODEL_ID="${WATCHER_LLM_MODEL_ID:-$(env_value WATCHER_LLM_MODEL_ID "$WAT/.env")}"
LLM_MODEL_ID="${LLM_MODEL_ID:-approved-cpu}"
LLM_BASE_URL="${WATCHER_LLM_BASE_URL:-$(env_value WATCHER_LLM_BASE_URL "$WAT/.env")}"
LLM_BASE_URL="${LLM_BASE_URL:-http://127.0.0.1:8080}"
LLM_BASE_URL="${LLM_BASE_URL%/}"
# 외부 기동된 llama-server가 떠 있으면 /v1/models 이름이 설정과 같은지
# 확인한다. 불일치면 설명이 실패하므로 크게 경고하되, 웹 기동은 막지
# 않는다(조회 등 핵심 기능은 LLM 없이 동작).
if MODELS_JSON="$(curl -sf -m 3 "$LLM_BASE_URL/v1/models" 2>/dev/null)"; then
  PY="$WAT/.venv/bin/python"; [ -x "$PY" ] || PY=python3
  SERVED_MODELS="$(printf '%s' "$MODELS_JSON" | "$PY" -c '
import json, sys
try:
    data = json.load(sys.stdin).get("data") or []
    print(",".join(str(m.get("id", "")) for m in data if isinstance(m, dict)))
except Exception:
    pass
' 2>/dev/null || true)"
  if printf '%s' "$SERVED_MODELS" | tr ',' '\n' | grep -Fxq "$LLM_MODEL_ID"; then
      echo "llama-server 모델 이름 일치 ($LLM_MODEL_ID)"
  else
      echo "경고: llama-server 모델 이름이 설정과 다릅니다. 설명 기능이 동작하지 않습니다." >&2
      echo "  설정(WATCHER_LLM_MODEL_ID): $LLM_MODEL_ID" >&2
      echo "  서버 $LLM_BASE_URL/v1/models 이름: ${SERVED_MODELS:-확인 불가}" >&2
      echo "  조치: llama-server를 --alias $LLM_MODEL_ID 로 재기동하거나 .env의" >&2
      echo "        WATCHER_LLM_MODEL_ID를 서버 이름과 같게 고친 뒤 Watcher를 재시작하세요." >&2
  fi
fi
# 조사 인덱스(의미 검색용) 증분 실행: 상시 워커가 아니라 1회 실행이다.
# 실패해도 웹 기동은 막지 않되, 의미 검색 사용 불가를 크게 알린다.
echo "조사 인덱스 실행 중 (의미 검색용, 증분)..."
if ( cd "$WAT" && .venv/bin/python -m src.access.index_worker ) >> "$SCRIPT_DIR/logs/index.log" 2>&1; then
  echo "조사 인덱스 완료: $(tail -1 "$SCRIPT_DIR/logs/index.log")"
else
  echo "경고: 조사 인덱스 실패 — 의미 검색을 사용할 수 없습니다. 로그: logs/index.log" >&2
fi
if curl -sf -m 3 http://127.0.0.1:8000/health/live >/dev/null 2>&1; then
  echo "watcher 이미 실행 중 (port 8000 응답)"; exit 0; fi
( cd "$WAT" && nohup .venv/bin/uvicorn src.api.main:app --host 0.0.0.0 --port 8000 \
    >> "$SCRIPT_DIR/logs/watcher.log" 2>&1 & echo $! > "$SCRIPT_DIR/run/watcher.pid" )
echo "watcher 기동 (pid $(cat "$SCRIPT_DIR/run/watcher.pid"))"
sleep 3; "$SCRIPT_DIR/status_services.sh" || true
echo "Watcher: http://127.0.0.1:8000 (Windows 브라우저, 포트 포워딩 8000->8000 필요)"
