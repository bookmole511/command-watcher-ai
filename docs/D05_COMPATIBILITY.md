# D05 분석 및 수집 전환

## Watcher

두 POST 모두 Bearer 세션과 읽기 권한을 먼저 검증한다. 예를 들어
`{"query":"최근 30일 감사 보고서"}`, `{"query":"어제 user01에게 명령어 추천"}`을 보낸다.
기간 생략 시 최근 30일을 사용한다. UTC 시작 시각은 포함하고 종료 시각은 제외한다.

| 구형 POST /query | POST /api/v2/analyses | 전환 정책 |
|---|---|---|
| query, thread_id | query, 선택 thread_id | thread_id로 세션이나 권한을 선택할 수 없다. |
| intent, response | operation, summary | 감사 compliance, 추천 recommendation, 일반 조회는 D03 연산명과 결과 건수를 사용한다. |
| structured_response.analysis_id | analysis_id | GET /api/v2/analyses/{id}로 저장 시점 결과를 읽는다. |
| execution_time, tool_results | 공개 집계와 근거 ID | 처리 시간은 호환용 초 단위다. 도구 원본과 SQL은 반환하지 않는다. |
| success, status, compliance_score | status, score, compliance.compliance_score | complete만 확정 점수를 허용한다. empty는 점수 없이 반환한다. |
| structured_response.needs_confirmation | clarification_needed | 지원하지 않는 조건은 확인 후 다시 요청한다. ASCII 입력도 503이 아니라 같은 clarification 응답이며, 구형 최상위 `success=false`, `status=clarification_needed`로 본문과 일치한다(HTTP 200). |
| HTTP 401, 403 | 동일 | 세션 만료 또는 읽기 권한 부족. 타 소유자, 권한 버전이나 범위 변경, 없는 ID는 상세 조회 시 404다. |
| HTTP 503, success=false | HTTP 503, unavailable, score=null | 장애와 수집 공백은 정상 완료로 처리하지 않는다. 저장 가능하면 불완전한 결과도 기록한다. GET의 200은 기록 조회 성공만 의미한다. |

감사 점수는 100 × (전체 이벤트 수 − 규칙에 적중한 고유 이벤트 수) / 전체 이벤트 수다.
같은 스코프와 이벤트 ID의 적중이 여러 개여도 한 번만 차감한다. rule_hit_count에는 모두 센다.
필수 조회 실패 시 해당 집계는 null이고 incomplete_sources로 원인을 분류한다.
Detector 006과 collector_rows 읽기 권한이 필요하다. 대상 이벤트별 수신 기록과 연속 번호를 확인한다.
보이는 수집기별 1부터 기간 종료 전 최고 번호까지 재전송은 한 번만 세고 heartbeat는 최고 번호에만 반영한다.
기간 내 발견된 공백은 이후 복구되어도 해당 기간 감사에서 보수적으로 판정을 보류한다.
충돌, 격리, 대장 보존 기간 부족, 번호 없는 자료도 판정을 보류한다.
다만 구간 종료 이후에 수신된 수집 행은 늦은 배달일 뿐 그 자체로 공백이 아니며, 구간 최고 순번보다
높은 순번의 누락·오류는 이후 구간의 문제로 보아 해당 구간을 공백으로 만들지 않는다.
추천도 수집 공백 중에는 complete가 아니라 unavailable(`collection_gap`)을 반환한다.
격리(quarantined) 이벤트는 감사·추천 합계에서 제외하고 `quarantined_events`로 별도 표시한다.

성공률은 종료 코드 0인 수를 종료 코드가 알려진 수로 나눈다. 성공 2건, 실패 1건, 미상 1건이면
66.7%이고 미상은 1건이다. 분모가 0이면 null이다. 추천 목록은 허용 명령 이름만 사용하며 인자는 제외한다.
global_top_reliable도 현재 읽기 권한과 기간 안에서만 계산한다. 알려진 시도 2회 이상, 성공률 70% 이상이 기준이다.

## Detector 수집 전환

아래는 Detector 호출자 전환 정책이다. Watcher에는 수집 라우트를 설치하지 않는다.

| POST /api/v1/events/command | v2 단건 수집 또는 POST /api/v2/events/batch 각 행 | 주의사항 |
|---|---|---|
| event_id | source_event_id | 관측마다 고유하고 재시도해도 동일한 원천 키가 필요하다. 서버 자동 생성 UUID에 의존하는 호출자는 전환 전에 업그레이드한다. 키 누락 행은 보완 후 재생한다. |
| actor_id, actor_team, source | actor.name, actor.realm, host_id | 실제 계정과 호스트를 확인한다. scope_id와 collector_id는 인증 레지스트리가 정한다. |
| timestamp | occurred_at | 시간대 필수. 수신 시각과 구분한다. |
| command, args, metadata | command, args, exit_code | 인자 경계를 보존하고 실행 파일은 args에 중복하지 않는다. 미상 종료 코드는 null이다. 임의 메타데이터와 원문을 전달하지 않는다. |
| stored, event_id | outcome, event_id | accepted와 duplicate는 수신 완료다. 단건 conflict는 409로 원천 키와 내용을 점검한다. 배치는 성공 응답이어도 격리와 충돌을 대조한다. |
| async_queued, is_anomaly, hybrid_score | detection_status, explanation_status | v1 호환 전환 시 최초 판정은 제한 시간만 기다리고 미완료는 pending으로 구분한다. 미확정을 정상 판정으로 해석하지 않는다. |
| 수집 불가 503 | 503 | 동일 키로 재시도한다. 대장과 원천을 대조하고 운영 차단된 v1로 우회하지 않는다. |
