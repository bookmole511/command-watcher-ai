# F02 Watcher 부하·정확도와 복구 훈련

모든 실행은 합성 전용이다. 성적표는 `harness/results/f02-<실행 ID>.json` 및 같은 이름의 Markdown이다.
`completed`는 절차 종료만 뜻하며 정식 인수 여부는 항상 false다. 미측정값은 `not_measured`다.
실행 전 프로젝트 .venv에 F01 오프라인 의존성, pytest, ChromaDB, 평가용 pandas와 LangChain을 준비한다.
기본 경로는 CPU LocalEmbedder와 의도적으로 근거 검증에서 탈락하는 합성 응답을 사용한다.
`--live`만 내부 127.0.0.1:8080 approved-cpu 한 프로세스(-np 1)에 연결한다.

## 단독 실행

저장소 루트에서 실행한다. local은 자동 생성한 임시 디렉터리의 SQLite와 Chroma만 쓴다.

```bash
.venv/bin/python -m harness.f02 local
.venv/bin/python -m harness.f02 local --profile standard-5
.venv/bin/python -m harness.f02 local --profile standard-30
.venv/bin/python -m pytest -q tests/test_f02_load_accuracy_recovery.py
```

smoke는 초기 6건 외에 5건/초로 2초, standard-5는 5건/초로 1시간,
standard-30은 30건/초로 5분이다. Watcher 단독 입력은 이미 마스킹한 이벤트의 SQL 투영이다.
분석가 세 명은 서로 다른 scope에 로그인하고 장벽에서 함께 출발한다.
FastAPI TestClient로 목록, 타인 이력 거부, 본인 이력, 호스트 집계, 검색, 타임라인,
설명 접수를 반복한다. 별도 영구 캐시·내보내기 API가 없어 내보내기는 재인가한 이력의
scope와 이벤트 ID를 메모리에서 JSON으로 직렬화해 검사한다. 운영 캐시나 파일의 삭제 증빙은 별도다.

검색 양성 표본은 명령을 하드코딩하지 않는다. local 초기 표본은 `pip`이지만 Detector가
넣는 shared 초기 표본은 `git`/`ls`라서, 고정 검색어는 다른 쪽에서 정상적인 200/empty가 된다.
부하 시작 전에 scope별 실제 초기 행을 읽어 색인 가능한 명령의 표본을 고르고, SQL 색인
대장과 벡터 컬렉션 양쪽에 그 이벤트가 있는지 확인한 뒤 성적표 `search.probes`에
이벤트 ID·명령·초기 건수를 기록한다. 부하 중 검색은 그 표본의 1ms 구간을 조회해
상태 `complete`, `result_count`와 항목 수 일치, 본인 scope, 표본 이벤트 ID와 명령,
유사도 임계값 이상을 매번 대조한다. empty(과거 구간 200/empty), 타 scope 지정 403,
색인 실패 503은 부하 측정과 분리해 분석가별로 한 번씩 음성 시험하고
`search.negative`에 건수를 기록한다(503은 항상 실패하는 임시 앱으로 만들며 실제
색인은 건드리지 않는다). 검증 오류를 포함한 일반 오류는 단계별·유형별
(`load.error_types`, 예: `search:empty_result`, `search:status_503`)로 집계하고
프로파일 끝까지 측정을 지속하되 최종 판정은 실패로 유지한다. 타 scope 노출만
즉시 전체를 중단하며, 어느 경우든 성적표에 측정값과 오류 집계가 남는다.

요청 지연은 ms 단위 최근접 순위 p50/p95이며 처리량은 관측 구간 초당 요청 수다.
설명은 접수 지연과 큐 해소를 분리한다. 적체 최고치는 표본값이다. 중단·거부 시 종료 코드와
오류 상태를 먼저 확인한다. 잔여 큐, dead letter, 해소 시간 600초 초과는 확인이 필요하다.
같은 프로세스 내 API·워커의 RSS는 합산된다. Linux에서 외부 프로세스의 VmHWM을
기록하려면 `--detector-pid`, `--llama-pid`, `--mariadb-pid`로 각 PID를 준다.
프로세스 기동 이후의 최고치이므로 비교 시험 사이에는 동일한 초기 상태를 사용한다.

## Detector 동시 실행

1. 전용 MariaDB 10.6+ 복제본에 Detector 마이그레이션과 Watcher D01/E01/E03 테이블을 준비한다.
   두 DB 이름 모두 `f02_<소문자·숫자·밑줄>_test` 형식이어야 한다. Watcher .env에
   DB_URL(mariadb+pymysql), WATCHER_AUTH_DB를 설정한다. 실서비스와 격리하고 전용 계정만 사용한다.
   이전 Watcher 사용자나 다른 워커가 없는 빈 훈련 환경에서 시작한다.
2. Detector에서 f02-red, f02-blue, f02-green을 각각 scope와 동일한 host_id로 등록한다.
   각 scope별로 별도 수집기, 승인 기준선과 탐지 워커를 준비한다. 각 팀에 아래 Detector 명령을
   해당 ID로 바꿔 `--profile smoke --rate 1 --duration 1`로 먼저 실행해 당일 합성 표본을 넣는다.
3. Watcher에서 아래 명령을 실행하고 `Ready for Detector load` 출력 후 120초 안에
   Detector 저장소에서 같은 프로파일의 생산자를 시작한다. 한 팀에만 신규 부하를 주고 나머지
   두 팀은 권한 비교용 고정 사건을 조회한다. 두 표준 프로파일은 별도 실행한다.

```bash
# Watcher
.venv/bin/python -m harness.f02 shared --profile standard-5 --live \
  --confirm 127.0.0.1:3306/f02_events_test/f02_auth_test
# Detector
.venv/bin/python run_f02_drill.py load --mode db --profile standard-5 \
  --confirm-test-database f02_events_test --scope-id f02-red \
  --collector-id f02-red-collector --host-id f02-red
```

shared smoke에서는 Detector에 `--profile smoke --rate 5 --duration 2`를 준다.
유입 증가분이 목표와 다르면 실패로 기록한다. 중앙 수신 p95 250ms, 판정 p95 3초,
수락 이벤트 유실 0건은 Detector 성적표와 함께 확인한다. 외부 서버의 실제 HTTP 왕복 시간은 별도 측정한다.

## 동일 보류 자료 비교

```bash
.venv/bin/python -m harness.f02 accuracy --live
.venv/bin/python -m harness.f02 accuracy --live --previous harness/results/f02-OLD.json
```

각 버전의 동일 harness로 순차 실행한다. 이전 버전에 harness가 없으면 훈련용 작업 트리에
동일한 harness와 db_smoke 모듈만 준비한다. 두 cases 파일과 sample_commands.csv의 지문 및
사례 키가 일치해야 한다. run_query_eval과 run_router_eval 결과의 해시, 정오, 오류, 미판정과
변경 사례를 비교한다. live 생략 시 라우터는 미판정으로 두고 정확도 분모에서 제외한다.
동일 코드 반복은 재현성 확인이다. 비교할 구버전 성적표가 없으면 변경 건수는 미측정이다.

## AT-06 및 AT-13 복구 기록

local은 벡터 쓰기 후 SQL 체크포인트 직전 오류, 설명 임대 만료, 추론 불가와 재시도,
고정 보고서 복구를 모의한다. 삭제·권한 회수 후 두 번 중복 재생하고 영향 없는 작업도 확인한다.
실제 프로세스 강제 종료, 디스크 고갈, 백업 복원은 전용 장비에서 따로 훈련한다.

1. 외부 접근과 모든 워커를 멈추고 마지막 복구 가능 시각과 장애 시각을 기록한다.
   기존 MariaDB 백업과 binlog로 양쪽 테스트 DB를 같은 시점까지 복원한다.
   신뢰 가능한 최신 삭제·인가 대장을 백업과 분리된 매체에서 확보한다.
2. Detector에서 안정적인 collector_id 및 source_event_id 삭제 키와 수집 권한 대장을 먼저 적용한다.
   Watcher용 삭제 파일은 `[{"scope_id":"f02-red","event_id":"synthetic-1"}]`,
   인가 파일은 철회할 grant_id 목록 `[{"grant_id":"synthetic-grant"}]`이다.
   둘 다 필수이며 의도적으로 빈 대장은 `[]`로 쓴다. 잘못된 파일은 DB 접속 전에 거부한다.
3. 아래 restore를 먼저 실행한다. 전용 복제본에서만 철회와 삭제 표식을 기록하고 영향받은 계정의
   인가 버전을 올려 과거 분석·설명을 폐기한다. 삭제 이벤트가 SQL에 남아 있으면 재색인을 중단한다.
   Detector 소유 행은 Watcher가 쓰지 않는다. 원본 키와 이벤트 ID 대응은 Detector 대장에서 유지한다.
4. Detector 복구 절차로 중복 구간을 재생한다. 같은 두 대장으로 restore를 다시 실행한다.
   새 실행 전용 디렉터리의 index만 재구축하고 SQL 건수와 삭제 ID 부재를 확인한다.
   유효한 설명 작업을 재처리한다. 미도래 재시도는 대기 후 재확인한다. 이전 벡터 디렉터리,
   외부 캐시와 내보내기는 격리·폐기하고 영향받은 보고서는 현재 권한으로 다시 요청한다.
   철회 권한, 삭제 원천 키, 검색, 설명, 내보내기 검증이 끝나기 전에는 서비스를 개방하지 않는다.
5. 실제 재개 후 아래 예시 시각을 실제 UTC 기록으로 바꿔 전용 복제본에서 재검증한다.
   --times 순서는 마지막 복구 가능 시각, 장애, 재개다. RPO 900초와 RTO 14400초 이내인지 확인한다.
   시각을 생략하면 두 값은 미측정이다. 복구 기록은 성적표의 recovery 항목이다.

```bash
.venv/bin/python -m harness.f02 restore --confirm 127.0.0.1:3306/f02_events_test/f02_auth_test \
  --deletions /mnt/drill/deleted.json --revocations /mnt/drill/revoked.json --live \
  --times 2026-01-01T00:00:00Z 2026-01-01T00:10:00Z 2026-01-01T01:00:00Z
```
