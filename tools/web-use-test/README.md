# 웹 사용 테스트 — Watcher 쪽 도구

Watcher 웹(8000)의 기동/중지/상태와 스키마 마이그레이션·테스트 계정 생성만 담당합니다.
Detector 쪽은 `command-anomaly-detector/tools/web-use-test/`,
통합 세팅은 `command-security-docs/tools/web-use-test/setup_web_env.sh`가 담당합니다.

## 파일
- `start_services.sh` / `stop_services.sh` / `status_services.sh` — Watcher만.
  상태는 pidfile이 아니라 포트 8000 응답으로 판단합니다
  (uvicorn 래퍼가 exec로 pid를 바꿔 pidfile이 낡을 수 있음).
  중지 시 포트 잔존 프로세스까지 확인해 종료합니다.
- 기동(`start_services.sh`)과 종료(`stop_services.sh`) 때 조사 인덱스
  (`python -m src.access.index_worker`, 상시 워커가 아닌 1회 증분 실행)를
  각각 실행합니다. 의미 검색은 이 색인이 있어야 동작합니다. 색인 실패 시
  웹 기동/종료는 막지 않지만 경고를 출력하고, `status_services.sh`가
  최근 색인 실행 상태를 보여줍니다. 새 데이터가 쌓인 뒤 의미 검색에
  반영하려면 기동을 다시 하거나 인덱스를 직접 실행하세요.
- `setup_accounts.sh` — `admin migrate`(인증·사건·인덱스 테이블을 `WATCHER_AUTH_DB`에 생성)
  + `schema-version` 확인 + analyst1/admin1/limited1 생성·권한 부여.
  비밀번호는 환경변수로만 받습니다. 이 저장소는 공개이므로 실제 값을 커밋하지 마세요.

## 전제
- 저장소 루트에 `.venv`와 `.env`(DB_HOST/DB_NAME/WATCHER_AUTH_DB 등)가 있어야 합니다.

## 중복 관리 주의
Detector 저장소에도 같은 이름의 start/stop/status 스크립트가 있지만 내용이 다릅니다
(각자 자기 서비스·포트·명령만 다룸). 공통 로직을 복사해 두지 않았으므로,
한쪽을 고칠 때 다른 쪽에 같은 수정이 필요한지 확인하세요.

스크립트 실행 권한이 없으면 `chmod +x tools/web-use-test/*.sh`를 먼저 실행하세요.
