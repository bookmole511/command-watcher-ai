#!/usr/bin/env bash
# Watcher 스키마 마이그레이션 + 테스트 계정 생성.
# 비밀번호는 환경변수로만 받습니다. 이 저장소는 공개이므로 값을 커밋하지 마세요.
# 사용법:
#   ANALYST1_PASSWORD=... ADMIN1_PASSWORD=... LIMITED1_PASSWORD=... ./setup_accounts.sh [scope]
# 통합 세팅(command-security-docs/tools/web-use-test)이 생성한 값을 넘겨 호출합니다.
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
WAT="$(cd "$SCRIPT_DIR/../.." && pwd)"
SCOPE="${1:-ops}"
: "${ANALYST1_PASSWORD:?ANALYST1_PASSWORD 환경변수 필요}"
: "${ADMIN1_PASSWORD:?ADMIN1_PASSWORD 환경변수 필요}"
: "${LIMITED1_PASSWORD:?LIMITED1_PASSWORD 환경변수 필요}"
cd "$WAT"
# 인증·사건·인덱스 테이블은 WATCHER_AUTH_DB에 마이그레이션으로 생성 (수동 생성 금지)
.venv/bin/python -m src.access.admin migrate
.venv/bin/python -m src.access.admin schema-version
.venv/bin/python -m src.access.admin init
# create-user는 대화형 터미널(getpass)을 요구하므로 pty로 비밀번호를 전달합니다.
create_user() {
  WU_USER="$1" WU_PASS="$2" .venv/bin/python - <<'PY' || true
import os, pty, sys
user, password = os.environ["WU_USER"], os.environ["WU_PASS"]
pid, fd = pty.fork()
if pid == 0:
    os.execvp(".venv/bin/python", [".venv/bin/python", "-m", "src.access.admin",
                                    "create-user", user])
sent = 0; buf = b""
while True:
    try: chunk = os.read(fd, 1024)
    except OSError: break
    if not chunk: break
    buf += chunk
    if chunk.rstrip().endswith(b":") and sent < 2:
        os.write(fd, (password + "\n").encode()); sent += 1
os.waitpid(pid, 0)
sys.stdout.write(buf.decode("utf-8", "replace"))
PY
}
create_user analyst1 "$ANALYST1_PASSWORD"
create_user admin1   "$ADMIN1_PASSWORD"
create_user limited1 "$LIMITED1_PASSWORD"
.venv/bin/python -m src.access.admin grant analyst1 --scope "$SCOPE" --role analyst      --all-hosts --all-actors || true
.venv/bin/python -m src.access.admin grant admin1   --scope "$SCOPE" --role admin        --all-hosts --all-actors || true
.venv/bin/python -m src.access.admin grant admin1   --scope "$SCOPE" --role investigator --all-hosts --all-actors || true
# 경보 상태 변경(triage PATCH)은 assigner 역할이 필요합니다. 없으면 403이라
# 웹 사용 테스트에서 상태 저장이 막히므로 두 계정 모두에 부여합니다.
.venv/bin/python -m src.access.admin grant admin1   --scope "$SCOPE" --role assigner     --all-hosts --all-actors || true
.venv/bin/python -m src.access.admin grant analyst1 --scope "$SCOPE" --role assigner     --all-hosts --all-actors || true
.venv/bin/python -m src.access.admin grant limited1 --scope "$SCOPE" --role analyst      --host srv-web01 --all-actors || true
echo "계정 준비 완료: analyst1 / admin1 / limited1 (비밀번호는 호출 측 accounts.txt 참고)"
