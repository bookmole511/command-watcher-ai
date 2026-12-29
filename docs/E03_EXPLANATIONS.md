# E03 근거 검증과 재처리

프로젝트 .env에 D01 DB 및 E02 내부 서버를 설정한다. 운영자가 아래 순서로 Watcher 전용 테이블과 E01 삭제 대장을 준비한다. Detector 테이블은 변경하지 않는다.

```sh
.venv/bin/python -m src.access.admin init
.venv/bin/python -m src.access.index_worker --init
.venv/bin/python -m src.access.explain_worker
```

마지막 명령은 처리할 작업을 한 건까지 실행하고 종료한다. 대기열을 처리하려면 운영 스케줄러에서 반복 실행한다.
별도 모델을 적재하지 않는다. E02의 단일 서버 슬롯을 사용한다. 규칙 적중·심각도가 있는
경보 관련 설명은 설명 API의 인라인 처리 경로에서도 alert 우선순위를 사용한다. 별도
explain-worker 프로세스를 여러 개 실행하면 각 프로세스가 자체 대기열을 가지며, 공유
llama-server의 `-np 1`이 프로세스 간 생성을 직렬화하므로 프로세스 간 우선순위는 보장되지 않는다.

| 요청 | 결과 |
|---|---|
| POST /api/v2/analyses/{analysis_id}/explanation | 먼저 queued를 커밋한다. 검증 성공 시 verified, 잘못된 출력은 fallback 및 text=null이다. |
| 같은 POST에 ?defer=true | 202와 explanation_id를 받고 워커에서 처리한다. |
| GET /api/v2/explanations/{explanation_id} | 현재 권한으로 다시 확인한 상태와 결과를 반환한다. |
| GET /api/v2/explanations/retries | 소유자 본인의 재시도 예정 및 검토 대기 건을 반환한다. |

추론 서비스 장애 시 기존 503 unavailable 응답을 유지한다. 모델 출력이 비어 있거나 한국어·URL
검증에서 거부되면 재시도하지 않고 고정 표 fallback(`EMPTY_OUTPUT`/`OUTPUT_REJECTED`)을 반환한다. 접수 후 응답의 Location으로 상태를 확인한다.
접수 트랜잭션 자체가 실패한 요청은 접수되지 않는다. DB 전체 장애 중에는 마지막 커밋 상태가 유지되며
복구 후 만료된 임대를 다시 점유한다. 생성 예산 상한은 50초, 임대는 60초이고 오래된 토큰으로는 쓸 수 없다.
총 3회까지 시도하며 첫 실패 후 5초, 두 번째 실패 후 10초를 기다린다. 최종 실패는 dead_letter에 남는다.
파일 출력은 사용하지 않는다. 결과 저장 실패는 독립 트랜잭션으로 기록한다.

## 검증 경계

저장된 분석 스냅샷에서 분석 ID, 건수와 상태, 재인가한 이벤트 ID 최대 5개, 해당되는 성공률·규칙 적중 건수·심각도만 사용한다.
원문과 사용자 질의는 보내지 않는다. 모델은 제공된 사실을 정확히 반복하고 허용된 한국어 문장 하나를 text로 선택한다.
E02 평문도 동일 문장과 정확히 일치할 때만 허용한다. 임의 서술, 미지원 경보·사건 ID, 판정, SQL, 중복 키나 추가 필드는
전체 폐기한다. 표는 서버가 직접 만든다. 모델 출력은 SQL이나 권한 변경에 사용되지 않는다.

권한 버전이나 범위가 변하면 403으로 차단한다. 작업자는 세션 토큰을 보관하지 않고 현재 계정과 권한을 다시 확인한다.
목록은 해당 이벤트의 삭제 대장을 대조한다. 전체 구성 이벤트가 기록되지 않은 과거 집계는 해당 범위에 삭제 기록이
하나라도 있으면 보수적으로 설명을 차단한다. 삭제 또는 권한 회수로 차단된 작업은 일반 사용자 대장에서도 숨긴다.

## 탐지 설명 표시 (Detector migration 008, 읽기 전용)

위 E03 분석 설명 대기열(Watcher 소유 `explanations` 테이블, `explain_worker`)과 탐지 설명은 별개다.
탐지 설명은 Detector의 explain worker가 Detector DB의 `detection_explanations` 테이블(migration 008)에
쓰고, Watcher는 경보 상세의 증거 항목마다 `evidence[].explanation`으로 **읽기만** 한다.
Watcher는 이 테이블을 만들거나 마이그레이션하거나 쓰지 않으며, Detector Alembic이 스키마 소유자다.
탐지·경보·정확한 SQL 조사는 설명 상태와 무관하게 동작하고, 설명이 없거나 실패해도 경보 조회는
실패하지 않고 아래 상태로 구분해 표시한다.

표시 객체는 `{status, text, fallback_text, severity, detection_status, model_id, error_code,
updated_at, completed_at}`이다. 이미 권한이 확인된 증거 행에 대해서만, 같은 scope의 탐지 ID로
조회하고 scope·detection·event가 모두 일치할 때만 본문을 노출한다. 불일치하면 본문 없이
`unavailable`이다. 다른 scope의 설명은 조회 자체를 하지 않는다.

| status | 표시 |
|---|---|
| `generated` | `text`에 생성된 설명. `fallback_text`는 null |
| `fallback` | 모델 출력이 거부돼 고정 폴백 사용. `text`는 null, `fallback_text` 표시 |
| `deferred_capacity` | 용량 부족으로 연기됨(LLM OFF 포함). `fallback_text` 표시 |
| `busy` | 모델 슬롯이 바빠 대기 중. `fallback_text` 표시 |
| `dead` | 재시도 소진으로 종료. `fallback_text`와 `error_code` 표시 |
| `queued` / `running` | 대기·생성 중. 본문 없음 |
| `unavailable` | 설명 없음·사용 불가. 본문 없음 |

Detector가 아직 migration 007이거나 008을 롤백해 테이블이 없으면, 행이 없을 때와 마찬가지로
`unavailable`로 표시하고 경보 조회와 사건 등록은 계속 동작한다. Watcher는 테이블을 만들거나
지우지 않으므로 008 적용·롤백은 Detector Alembic만으로 완결되며, 롤백 후 재적용해도 Watcher
변경은 필요 없다. 알 수 없는 status 값도 본문 없이 `unavailable`(`error_code=unknown_status`)로
닫는다.

E01 삭제 대장(`index_deletions`)에 해당 scope·event의 삭제 요청이 있으면 설명 본문을 숨기고
`unavailable`(`error_code=deletion_requested`)로 표시한다. 삭제 대장 테이블이나 컬럼이 없으면
삭제 기록이 없는 것으로 추정하지 않고 fail-closed로 닫는다: 본문·폴백 없이
`unavailable`(`error_code=deletion_ledger_unavailable`)로 표시한다. 그 외 DB 오류는
`unavailable`로 위장하지 않고 그대로 전파한다.

사건 등록 시 증거 스냅샷에는 등록 시점의 설명 객체가 함께 동결되며, 저장된 스냅샷은
불변이라 이후 설명 갱신이나 삭제 요청으로 다시 쓰이지 않는다. 다만 사건 응답(등록·목록·조회)은
매번 삭제 대장을 다시 대조한다: 삭제 대장이 없거나 해당 event에 삭제 요청이 있으면 응답 속
스냅샷 설명만 억제된 `unavailable` 객체로 교체하고, 저장된 원본은 그대로 둔다. 권한 없는
증거를 포함한 사건은 기존과 같이 전체가 숨겨진다.
