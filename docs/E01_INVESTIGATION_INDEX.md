# E01 조사 검색 운영

Watcher 전용 `data/investigation_index` 아래 `investigation_events`만 사용한다.
기존 build_vector_db.py는 E01 진입점이 아니다. Detector 모델과 정상 기준선 저장소를 연결하지 않는다.
Chroma의 기본 임베딩 함수와 익명 통계를 끄고 CPU에서 동작하는 로컬 명령 분류 및 토큰 임베더를 사용한다.
등록한 실행 파일 이름과 한영 개념어 중심의 유사도이므로 범용 문장 모델 수준의 의미 해석을 기대하지 않는다.
기본 색인 본문은 허용 목록의 command_redacted만 사용한다. 미등록 명령과 문자열 이력은
[redacted]로 대체한다. 인자와 원문, 경로, IP, 사용자 표시 이름은 색인하지 않는다.

## 설치와 실행

기존 D01 의존성 외에 폐쇄망에서 승인된 chromadb 패키지가 필요하다. 시험 버전은 1.5.9다.
프로젝트 .env의 DB 연결과 WATCHER_AUTH_DB 설정을 사용한다.
관리자는 E01 테이블만 한 번 생성한다. 워커는 events 읽기와 E01 테이블 읽기·쓰기,
API는 D01 권한 외에 index_deletions 읽기 권한이 필요하다.

```sh
.venv/bin/python -m src.access.index_worker --init
.venv/bin/python -m src.access.index_worker
.venv/bin/python -m src.access.index_worker --rebuild
```

첫 명령은 테이블만 생성한다. 두 번째 명령은 증분 실행, 마지막 명령은 전체 복구용이다.
로컬 영속 Chroma는 단일 쓰기 프로세스로 운영한다. CLI index-worker가 로컬 색인을 다시 쓴 뒤에는
실행 중 API가 다음 검색 전에 파일 변경을 감지해 클라이언트·컬렉션을 다시 열므로 재시작이 필요 없다.
외부에서 컬렉션이 삭제·재생성된 경우도 다시 열어 복구하며, 삭제만 된 경우 빈 컬렉션을 만들어
다음 워커 실행이 다시 채운다. 동시 운영이 필요하면 동일한 내부 Chroma 서버에 연결하는
클라이언트를 InvestigationIndex에 주입하고 워커 실행은 직렬화한다.
모델 변경 시 동일한 embed_query 구현을 워커와 API에 주입하고 전체 재구축한다.

index_runs에서 상태, 시작·종료 UTC, 수신 시각과 scope_id 및 event_id로 구성한 마지막 위치,
indexed_count 및 deleted_count를 확인한다. index_members는 늦게 커밋된 행을 찾는 대조표다.
삭제할 때는 원본 제거 전에 index_deletions에 scope_id, event_id, requested_at(UTC)을 등록한다.
등록 즉시 검색에서 제외되며 워커는 물리 삭제 확인 후 applied_at을 기록한다.
삭제 대장은 재구축 후에도 보존한다. 실패 시 종료 코드 1이며 마지막 성공 위치에서 재실행한다.
비정상 종료로 running이 남으면 워커가 종료됐는지 확인하고 재실행한다.
외부에서 벡터 파일을 변경했거나 부분 손실이 의심되면 전체 재구축한다.

## API

Bearer 세션으로 POST /api/v2/investigations/search에 아래와 같은 JSON을 보낸다.

```json
{"query":"패키지 설치","scope_id":"a","start":"2026-03-01T00:00:00Z","end":"2026-04-01T00:00:00Z","top_k":6}
```

query만 필수다. 시작 포함, 종료 제외이며 top_k는 1~50이다. 후보는 요청 건수의 4배까지 조회한다.
DB 재인가 후 결과가 요청 수보다 적을 수 있다. items에는 content, metadata, similarity_score가 있다.
유사도는 코사인 거리로부터 계산하며 탐지 점수로 사용하지 않는다. 유사도 기준
`WATCHER_INDEX_MIN_SIMILARITY`(프로젝트 로컬 .env, 기본 0.05, -1~1) 미만 후보는 결과가 아니며,
전부 기준 미만이면 complete가 아니라 empty를 반환한다. 잘못된 기준값은 검색을 503으로 실패시킨다.
성공은 200 complete 또는 empty다. 인증 실패는 401, 권한 부족은 403, 저장소·임베더·검색 장애는
503 unavailable이다. 장애 시 결과 건수를 0으로 해석하지 않는다.
