# Command Watcher AI

Command Watcher AI는 서버 명령어 실행 이력을 MySQL과 Chroma Vector DB에 저장하고, 자연어 질문으로 로그 조회, 이상 행동 탐지, 워크플로우 추천, 컴플라이언스 점검, 인시던트 분석을 수행하는 FastAPI 기반 분석 도구입니다.

## F01 오프라인 설치 및 관측

폐쇄망 반입 묶음(manifest schema_version 1) 생성·검증·설치, 기동 순서
(DB → 벡터 → 탐지 → API → 선택 기능), admin 전용 지표·대시보드는
[`docs/F01_OFFLINE_INSTALL.md`](docs/F01_OFFLINE_INSTALL.md)를 참고하세요.

## D01–D04 운영 API

D01은 공통 MariaDB 10.6+에 저장된 탐지기의 마스킹 이벤트를 인증된 사용자의 범위 안에서만 조회합니다. D02는 탐지기가 발행한 경보를 같은 권한 범위에서 조회·상태 변경하고, 허용된 근거 스냅숏으로 사건을 등록합니다. `/query`는 D03 권한 검증과 바인딩된 조회 계획을 사용합니다. 아래의 기존 기능 및 설치 설명은 개발·평가용 레거시 경로이며 운영 시작 절차가 아닙니다.

- 같은 MariaDB 서버의 기존 탐지기 DB를 `DB_NAME`으로 설정합니다. Detector Alembic은 기존 DB의 테이블만 소유합니다.
- 인증·세션·권한·감사·분석 이력은 동일 서버의 별도 `WATCHER_AUTH_DB` 스키마에 둡니다. 신규 서비스나 SSO/LLM 서버는 필요하지 않습니다.
- 운영 계정에는 탐지기 `events`, `detections`, `alerts`, `alert_events`, `rule_hits` SELECT와 경보 분류를 위한 `alerts`의 `state`/`assignee`/`lock_version`/`updated_at` UPDATE만, 인증 스키마에는 필요한 SELECT/INSERT/UPDATE만 부여합니다. 탐지기 Alembic 테이블을 이 저장소가 만들거나 변경하지 않습니다. 스키마 생성 권한은 초기 설정을 수행하는 운영자 계정에만 부여합니다. 실제 비밀번호와 접속 정보는 로컬 `.env`에만 저장합니다.
- MariaDB 관리자가 문자셋 `utf8mb4`, 콜레이션 `utf8mb4_bin`인 별도 인증 DB를 생성한 뒤 아래를 실행합니다. 기존 탐지기 DB는 B01 이상 마이그레이션되어 있어야 합니다.

```bash
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements-d01.txt
# .env.example을 .env로 복사하여 실제 DB 이름/접속 정보 설정
.venv/bin/python -m src.access.admin init
.venv/bin/python -m src.access.admin create-user analyst1
.venv/bin/python -m src.access.admin grant analyst1 --scope ops --role analyst --host srv-07 --all-actors
.venv/bin/python main.py
```

### Watcher 스키마 마이그레이션

Watcher 소유 테이블(인증·세션·권한·감사·사건과 조사 인덱스 테이블
`index_runs`/`index_deletions`/`index_members`)은 전부 `WATCHER_AUTH_DB`에
있으며, 탐지기 이벤트 DB(`DB_NAME`)에는 만들지 않습니다. 스키마는
`src/access/migrations.py`의 버전 마이그레이션으로 관리하고 적용 버전은
`watcher_schema_migrations` 테이블에 기록합니다.

- 설치 순서: 탐지기 DB 마이그레이션(Detector Alembic) → `WATCHER_AUTH_DB`
  생성 → `.venv/bin/python -m src.access.admin init` (마이그레이션 적용) →
  `create-user`/`grant` → 기동.
- 업그레이드: 새 버전 배포 후 기동 전에
  `.venv/bin/python -m src.access.admin migrate`를 실행합니다(`init`과 동일,
  멱등). 현재/최신 버전은 `admin schema-version`으로 확인합니다.
- 기동 probe는 마이그레이션을 자동 실행하지 않습니다(읽기 전용 원칙).
  인덱스 테이블이 없거나 기록된 버전이 최신보다 낮으면 데이터베이스 상태가
  `not_ready`/`schema_migration_required`로 표시되니 `admin migrate`를
  실행하세요. 마이그레이션 이전 방식(`create_all`)으로 만든 기존 배포도
  `admin migrate` 한 번으로 기존 테이블·데이터를 유지한 채 편입됩니다.
  기록된 버전이 최신이어도 Watcher 소유 테이블·트리거가 누락돼 있으면
  `admin migrate`가 누락분만 다시 만들고 `repaired:`로 표시합니다(기존
  데이터·버전 기록은 건드리지 않음).

비밀번호는 대화형 입력(15자 이상)으로 입력하며 명령행 인자에 넣지 않습니다. `--actor`에는 탐지기 이벤트의 `actor_id`를 사용합니다. 범위 전체 허용은 명시적으로 `--all-hosts`, `--all-actors`를 지정해야 합니다. 권한 회수는 `list-grants analyst1`로 ID를 찾고 `revoke <grant_id>`를 실행합니다. `disable-user`는 모든 세션을 폐기합니다. `admin`만으로 조회 권한이 자동 부여되지 않습니다.

| API | D01 동작 |
|---|---|
| POST /api/v2/auth/login | JSON username/password, 불투명 Bearer 토큰 발급 |
| GET /api/v2/auth/me | 현재 서버 신원 및 역할 |
| POST /api/v2/auth/logout | 세션 폐기 |
| GET /api/v2/events | 현재 범위 내 마스킹 이벤트 목록 |
| GET /api/v2/events/{event_id} | 범위 내 상세, 범위 밖 또는 없는 ID는 404 |
| GET /api/v2/events/summary | 동일 권한 조건으로 전체/성공/실패/미상 집계 |
| GET /api/v2/analyses/{analysis_id} | 소유자와 현재 권한 버전 일치 검증; 신규 분석은 POST /api/v2/analyses |
| POST /query | D03 분석의 A03 호환 응답 |
| GET /api/v2/alerts | 현재 범위 내 경보 목록. status/severity/페이지 |
| GET /api/v2/alerts/{alert_id} | 경보 상세와 근거 스냅숏. 범위 밖은 404 |
| PATCH /api/v2/alerts/{alert_id} | If-Match 또는 expected_version 필수. 불일치 412 |
| POST /api/v2/cases | 조사자가 허용된 경보로 사건과 불변 근거를 등록 |
| GET /api/v2/cases, GET /api/v2/cases/{case_id} | 범위 안 사건 목록·상세 |
| GET /api/v2/sessions/timeline | start, end 구간의 세션별 사건 타임라인 |
| GET /api/v2/users/changes | baseline_start, baseline_end, evaluation_start, evaluation_end 구간별 계정 변화 |

### 경보 처리 화면

업데이트 전 Watcher 인증 DB를 백업하고 승인된 환경에서 `.venv/bin/python -m src.access.admin migrate`로 버전 2를 적용합니다. `watcher_alert_history`에 적용 이후의 상태 변경과 판단을 기록합니다. 이전 재개 횟수는 추정하지 않습니다. API와 정적 화면을 함께 갱신합니다. 이전 버전으로 복귀할 때 기록 테이블을 삭제하지 마세요.

- 목록 점수는 해당 경보에 연결된 판정 중 최고 점수입니다. 동점이면 최근 실행, 판정 ID 내림차순으로 대표 행을 정합니다. 점수 필터와 정렬은 페이지를 나누기 전에 적용합니다. 상세는 최고 점수와 각 판정의 점수를 구분합니다.
- 상태 저장은 assigner 권한이 필요합니다. 조사 중 저장 시 열린 사건이 없으면 생성하고, 열린 사건 한 건에 결론을 입력하고 해결로 저장하면 함께 닫습니다. 사건 쓰기는 동일 근거 전체에 investigator 권한도 필요합니다. 여러 사건은 개별 처리합니다. 재개는 경보를 다시 열며 재조사 시 이전 결론을 덮어쓰지 않습니다.
- 통합 PATCH는 `workflow=true`, 경보 버전 및 상세에서 받은 `case_versions`를 사용합니다. 버전 충돌은 412로 거부하며 전체 변경을 취소합니다. 기존 독립 사건 API는 유지합니다.
- 해결 시 정상·비정상 선택은 검토 후보 기록만 남깁니다. 후속 설계는 현재 읽기 권한과 삭제 대장을 다시 확인한 뒤 범위·규칙 버전·마스킹된 명령 유형별로 경보당 최신 유효 판단 한 건만 집계합니다. 재개 건은 제외합니다. 반복 정상은 오탐 통계와 만료 가능한 예외 또는 기준선 후보로 제안하고 독립 승인과 검증을 거칩니다. 비정상은 유사 경보 묶음의 검토 순서에만 반영할 계획입니다. 현재 통계·묶음·순위 조정은 미구현이며 점수, 정책, 학습 데이터는 수정하지 않습니다.

로그인 이후 HTTP 요청의 `Authorization: Bearer <token>` 헤더에 토큰을 전달합니다. 토큰을 브라우저 영구 저장소에 넣지 않습니다. 토큰은 DB에 SHA-256 다이제스트로만 저장하고 세션 만료 및 권한 변경을 매 조회마다 검사합니다. 기본 바인딩은 루프백(127.0.0.1:8000)이며 원격 운영에선 배포 전에 내부 TLS와 전송 보안을 구성해야 합니다. `/` 는 인증된 경보·사건 화면이며 정적 자산은 `/static`에서만 제공합니다.

D01 빠른 시험: `.venv/bin/python -m unittest discover -s tests -p test_d01_access.py -v`. D02 빠른 시험: `.venv/bin/python -m unittest discover -s tests -p test_d02_investigation.py -v`. 전체 레거시 회귀 시험에는 아래 개발 의존성이 추가로 필요합니다. 실제 MariaDB 통합 시험은 같은 서버에 이름이 `watcher_d01_test_`로 시작하는 두 개의 빈 테스트 DB를 준비하고, 로컬 `.env.d01-test`에 DB_NAME, WATCHER_AUTH_DB 및 접속 정보(해당 테스트 DB만 접근 가능한 계정)를 설정한 뒤 `.venv/bin/python -m unittest discover -s tests -p test_d01_mariadb.py -v`로 실행합니다. 테스트 전용 DB가 비어 있지 않으면 작업을 중단하며 운영 DB에는 테스트를 수행하지 않습니다.

### D04 세션 조사와 사용자 변화

두 GET 요청 모두 시간대가 있는 ISO 8601 시각을 사용합니다. 시작 시각은 포함하고 종료 시각은 제외합니다. 기준 구간은 평가 구간 시작 전에 끝나야 하며 경계 시각이 같아도 됩니다. 선택 필터 `scope_id`, `host_id`, `actor_id`는 로그인 권한 안에서만 동작합니다.

- `/api/v2/sessions/timeline?start=2026-01-01T00:00:00Z&end=2026-01-02T00:00:00Z`는 범위·호스트·계정·세션별로 발생 시각과 이벤트 ID 순으로 정렬합니다. 30분 이상 공백이면 분리하며 미상 세션은 한 건씩 표시합니다. 한 페이지는 500건이며 `truncated`가 참이면 응답의 `next_cursor`를 `cursor` 쿼리로 넘겨 다음 페이지를 가져옵니다. 커서는 권한을 넓히지 않으며 매 페이지 현재 범위를 다시 적용합니다.
- `/api/v2/users/changes?baseline_start=2026-01-01T00:00:00Z&baseline_end=2026-01-02T00:00:00Z&evaluation_start=2026-01-02T00:00:00Z&evaluation_end=2026-01-03T00:00:00Z`는 범위와 계정별 평가 건수에서 기준 건수를 뺀 변화량을 제공합니다. 어느 한 구간이라도 3건 미만이면 `insufficient_sample`을 표시합니다. 집계는 전체 구간을 사용하고 근거는 구간별 최신 50건까지 제공하며, 이후 근거는 `evidence_next_cursor`를 `cursor` 쿼리로 넘겨 가져옵니다(집계는 모든 페이지에서 전체 구간 기준). 기본 묶음은 (scope_id, actor_id)이고 `host_id`를 지정하면 해당 호스트만 묶어 `host_id`를 함께 표시합니다.
- `new_commands`는 같은 계정의 기준 구간에 없던 마스킹 명령과 인자 조합의 실행 건수입니다. 기준 표본이 없으면 평가값은 null입니다. `anomalies`는 이벤트별 최신 C05 판정이 alert인 건수입니다. 판정 미상과 종료 코드 미상은 별도로 집계합니다. 관련 이벤트 전체에 읽기 권한이 있는 경보 ID만 공개합니다.

## 주요 기능

- 자연어 로그 조회: 사용자, 명령어, 기간, IP 기준 조회와 집계
- Chroma 의미 검색: 비슷한 운영 패턴이나 관련 로그 검색
- 이상 행동 분석: C05 판정과 계정별 기준·평가 구간 비교
- 인시던트 분석: 의심 세션 타임라인, 공격 경로 단서, 근본 원인 후보 정리
- 컴플라이언스 점검: 위험 명령어, 실패 로그, 사용자별 위반 통계 요약
- 추천 Agent: 사용자별 명령어 사용 패턴을 기반으로 개선 워크플로우 제안

## 구성

```text
.
├── src/
│   ├── api/                  # FastAPI 엔드포인트
│   ├── agents/               # Router, Query, Anomaly, Incident 등 Agent
│   ├── graph/                # LangGraph 워크플로우
│   ├── tools/                # MySQL, Chroma, 이상 탐지 도구
│   ├── config.py             # 환경변수 로딩 및 설정
│   └── llm.py                # 내부 llama-server HTTPX 클라이언트
├── templates/index.html      # 웹 UI
├── data/                     # CSV 입력 데이터, git ignore 대상
├── chroma_db/                # Chroma 영속 저장소, git ignore 대상
├── build_vector_db.py        # MySQL 로그를 Chroma DB로 빌드
├── import_csv.py             # CSV를 MySQL command_history에 적재
├── csv_maker.py              # 샘플 로그 CSV 생성
└── tests/                    # 빠른 단위 테스트
```

## 요구사항

- Python 3.10 이상 권장
- MySQL 또는 MariaDB
- 선택 기능인 설명에는 내부 llama-server와 승인 GGUF 한 개가 필요합니다.

현재 저장소에는 `requirements.txt`가 없으므로, 새 환경에서는 아래 패키지가 필요합니다.

```powershell
.\.venv\Scripts\python.exe -m pip install fastapi uvicorn httpx argon2-cffi pandas sqlalchemy pymysql scikit-learn chromadb langchain langchain-core langchain-community langchain-chroma langchain-huggingface langgraph sentence-transformers
```

## 빠른 시작

### 1. 가상환경 준비

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
```

필요 패키지를 설치합니다.

```powershell
.\.venv\Scripts\python.exe -m pip install fastapi uvicorn httpx argon2-cffi pandas sqlalchemy pymysql scikit-learn chromadb langchain langchain-core langchain-community langchain-chroma langchain-huggingface langgraph sentence-transformers
```

### 2. 선택 기능인 내부 추론 준비

[CPU 서버 운영 및 순차 평가](ops/llama-server/README.md)를 따릅니다.
추론 서버 없이도 SQL 조회와 사건 조사를 사용할 수 있습니다.

### 3. 환경변수 설정

`.env.example`을 복사해 `.env`를 만들고 DB 접속 정보를 수정합니다.

```powershell
Copy-Item .env.example .env
```

주요 설정:

```env
WATCHER_LLM_MODEL_ID=approved-cpu
DB_HOST=localhost
DB_PORT=3306
DB_USER=cmd_admin
DB_PASSWORD=change-me
DB_NAME=cmd_watcher
CHROMA_PERSIST_DIR=./chroma_db
CHROMA_COLLECTION_NAME=command_logs
EMBEDDING_MODEL=BAAI/bge-m3
API_PORT=8000
```

### 4. MySQL 테이블 생성

`build_vector_db.py`는 `id`와 `created_at` 컬럼도 조회하므로, CSV를 넣기 전에 테이블을 명시적으로 만들어 두는 것이 안전합니다.

```sql
CREATE DATABASE IF NOT EXISTS cmd_watcher;

CREATE TABLE IF NOT EXISTS cmd_watcher.command_history (
  id BIGINT AUTO_INCREMENT PRIMARY KEY,
  user_name VARCHAR(128) NOT NULL,
  command TEXT NOT NULL,
  timestamp DATETIME NOT NULL,
  current_dir VARCHAR(512),
  client_ip VARCHAR(64),
  server_ip VARCHAR(64),
  exit_code INT NOT NULL DEFAULT 0,
  session_id VARCHAR(128),
  created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
  INDEX idx_timestamp (timestamp),
  INDEX idx_user_name (user_name),
  INDEX idx_session_id (session_id),
  INDEX idx_client_ip (client_ip)
);
```

### 5. 샘플 데이터 적재

기본 입력 파일은 `data/command_history_with_hacker.csv`입니다.

이미 파일이 있다면 바로 적재합니다.

```powershell
.\.venv\Scripts\python.exe import_csv.py
```

새 샘플을 만들려면:

```powershell
.\.venv\Scripts\python.exe csv_maker.py
New-Item -ItemType Directory -Force data
Move-Item command_history_with_hacker.csv data\command_history_with_hacker.csv
.\.venv\Scripts\python.exe import_csv.py
```

### 6. Chroma Vector DB 빌드

```powershell
.\.venv\Scripts\python.exe build_vector_db.py
```

빌드 확인:

```powershell
.\.venv\Scripts\python.exe check_chroma_db.py
```

### 7. 서버 실행

```powershell
.\.venv\Scripts\python.exe main.py
```

브라우저에서 접속:

```text
http://localhost:8000
```

API 직접 호출:

```powershell
Invoke-RestMethod -Method Post `
  -Uri http://localhost:8000/query `
  -ContentType "application/json" `
  -Body '{"query":"최근 7일 인시던트 근본 원인 분석"}'
```

## 질문 예시

```text
chroma_db에는 몇 명의 사용자가 있어?
전체 사용자 수 알려줘
지난 7일간 sudo를 가장 많이 사용한 사람은 누구야?
실패한 명령어가 가장 많은 사용자는 누구야?
docker와 비슷한 운영 패턴 로그를 찾아줘
최근 7일 이상 행동 분석해줘
hacker 세션 hacked-1c9cf9 인시던트 분석
user01에게 추천할 효율적인 명령어 워크플로우를 알려줘
최근 sudo 사용 로그가 규정 위반인지 감사 관점에서 확인해줘
```

## Agent 동작 방식

요청은 먼저 RouterAgent가 의도를 분류한 뒤 전문 Agent로 전달됩니다.

- `query`: 정확한 통계와 필터링은 MySQL, 의미 기반 검색은 Chroma 사용
- `anomaly`: 요청별 학습을 종료하고 인증된 D04 사용자 변화 API로 전환
- `incident`: 인증된 D04 세션 타임라인에서 근거 확인
- `recommendation`: 사용자별 최근 명령어, 실패 패턴, 안정적인 전역 명령어 분석
- `compliance`: 위험 명령어와 실패 로그를 감사 관점으로 요약

사용자 수처럼 정확한 집계가 필요한 질문은 Chroma similarity search가 아니라 MySQL 또는 Chroma metadata 집계 경로를 사용합니다.

## 테스트

빠른 단위 테스트:

```powershell
.\.venv\Scripts\python.exe -m unittest discover -s tests
```

Router live eval:

```powershell
.\.venv\Scripts\python.exe harness\run_router_eval.py
```

Query planner eval:

```powershell
.\.venv\Scripts\python.exe harness\run_query_eval.py
```

DB 연결 확인:

```powershell
.\.venv\Scripts\python.exe harness\db_smoke.py
```

## 운영 메모

- `.env`, `data/`, `chroma_db/`는 git ignore 대상입니다.
- `build_vector_db.py`는 MySQL의 최신 로그를 읽어 Chroma를 다시 구성합니다.
- `MAX_ROWS_FOR_ANALYSIS`로 Chroma에 넣을 최대 행 수를 조절할 수 있습니다.
- 임베딩 모델은 기본 `BAAI/bge-m3`입니다. 최초 실행 시 모델 다운로드가 필요할 수 있습니다.
- Chroma 검색은 유사 로그 검색용입니다. 전체 건수, 사용자 수, 사용자 목록 같은 정확한 집계는 metadata 집계나 MySQL을 사용해야 합니다.

## 문제 해결

### MySQL 연결 실패

- `.env`의 `DB_HOST`, `DB_PORT`, `DB_USER`, `DB_PASSWORD`, `DB_NAME` 확인
- 데이터베이스와 `command_history` 테이블이 생성되어 있는지 확인
- `harness\db_smoke.py`로 연결 상태 확인

### Chroma DB가 비어 있음

- `import_csv.py`로 MySQL에 데이터가 들어갔는지 먼저 확인
- `build_vector_db.py`를 다시 실행
- `.env`의 `CHROMA_PERSIST_DIR`, `CHROMA_COLLECTION_NAME` 확인

### 설명 생성 실패

`/health/live`와 `/health/llm`을 따로 확인하고 승인 모델 별칭과 설정을 대조합니다.

## 보안 주의

이 프로젝트는 샘플 로그 분석용 도구입니다. 실제 운영 환경에 연결할 경우 DB 계정 권한을 읽기 전용 또는 최소 권한으로 제한하고, `.env`와 로그 파일에 민감 정보가 포함되지 않도록 관리하세요.
