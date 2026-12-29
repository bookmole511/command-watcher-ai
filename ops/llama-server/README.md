# E02 단일 CPU 서버

폐쇄망에 반입한 CPU 전용 llama-server와 승인 GGUF 한 개의 해시를 승인 대장과 대조한다.
바이너리와 모델은 저장소 밖에 둔다. 호스트 방화벽에서 외부 DNS와 인터넷 송신을 차단하고
루프백 통신만 허용한다. 모델 자동 다운로드와 원격 대체 공급자는 사용하지 않는다.

프로젝트 .env에 llama-server.env.example의 설정을 병합한다. 서버와 Watcher는 각각 프로세스
한 개만 실행한다. 생성 슬롯과 Watcher 동시 생성 수는 각각 1이다.

승인 모델 이름의 단일 원본은 프로젝트 `.env`의 `WATCHER_LLM_MODEL_ID`다.
llama-server의 `--alias`에는 같은 값을 그대로 넘긴다(별칭을 따로 적지 않는다).
Detector의 `CAD_LLM_MODEL_ID`도 같은 값이어야 하며, 웹 사용 테스트 통합
세팅(docs `setup_web_env.sh`)은 `APPROVED_LLM_MODEL_ID` 하나로 양쪽 `.env`를
기록하고 서버 `/v1/models` 이름과 대조한다.

```sh
cd ~/command-watcher-ai
set -a; . ./.env; set +a
: "${WATCHER_LLM_MODEL_ID:?WATCHER_LLM_MODEL_ID가 .env에 없습니다}"
/opt/llama/llama-server -m /opt/models/approved.gguf --alias "$WATCHER_LLM_MODEL_ID" -ngl 0 -np 1 --host 127.0.0.1 --port 8080
```

기동 후 다른 터미널에서 이름이 일치하는지 확인한다. `data[].id`가
`WATCHER_LLM_MODEL_ID`와 다르면 설명 요청이 모델 불일치로 실패하므로,
`--alias`를 고쳐 재기동한다.

```sh
curl -s http://127.0.0.1:8080/v1/models
```

다른 터미널에서 프로젝트 루트의 `.venv/bin/python main.py`를 실행한다.
모델 ID는 서버 별칭과 정확히 일치해야 한다. 설정 변경 후 Watcher를 재시작한다.
기본 주소는 루프백이다. 별도 내부 장비를 승인한 경우에만 네트워크 정책을 해당 목적지로 제한하고
WATCHER_LLM_ALLOWED_HOSTS에 사설 IP, 사설 CIDR 또는 고정 별칭을 쉼표로 나열한다.
예를 들어 `llama.internal=10.8.0.7`은 DNS 없이 사용한다. 공유망이나 공인 주소는 허용하지 않는다.
HTTP 프록시와 리디렉션은 비활성화된다. HTTP 평문이므로 신뢰한 격리망에서만 사용한다.

- GET /health/live는 Watcher 자체만 확인한다. GET /health/llm은 단일 생성 슬롯을 거쳐(백그라운드 우선순위) 최대 2초 동안 서버 상태를 조회하므로, 생성 중에는 슬롯을 기다리다 unavailable이 될 수 있다.
- 인증 후 POST /api/v2/analyses/{analysis_id}/explanation은 본인의 저장된 분석에서 [E03 허용 근거](../../docs/E03_EXPLANATIONS.md)만 설명한다.
  권한을 재확인하며 추론 장애 시 503 unavailable, 근거 불일치 시 200 fallback을 반환한다.
- 시간 단위는 초다. 전체 시간에는 대기와 HTTP 호출이 포함된다. 경보, 대화형 요청, 백그라운드 순으로
  대기열을 처리한다. 같은 등급은 도착 순서다. 진행 중인 생성을 우선순위만으로 중단하지 않는다.
  취소 이벤트는 대기표를 제거하거나 진행 중 HTTP 요청을 취소한다. 대기열은 폴링이 아니라
  슬롯 보유자가 깨우는 이벤트 대기를 사용한다. 시간 초과·취소 시 HTTP 연결은 닫히지만,
  공유 llama-server를 종료하지 않고 서버 측 생성을 중단하는 API가 없어 서버 측 연산 종료
  시점은 서버가 연결 끊김을 감지하거나 생성을 마칠 때까지로 남는다(보류, 문서화).

## 같은 장비에서 순차 비교

1. 동일 CPU 스레드 수, 컨텍스트, 출력 상한과 고정된 마스킹 시험 자료를 기록한다.
2. 기존 모델만 실행해 워밍업 후 한국어 근거 일치율, 누락 및 허위 설명, 지연 p50/p95, RSS 최대치,
   시간 초과·취소 수를 기록한다. 서버 중단 중에도 핵심 API와 탐지기가 동작하는지 별도로 확인한다.
3. 기존 서버를 종료하고 PID, 포트 및 메모리 해제를 확인한다. 두 모델을 동시에 적재하지 않는다.
4. 승인된 신규 후보 한 개로 경로와 별칭을 교체하고 동일한 시험을 반복한다.
   동일 장비에서 분석가 3명, 5건/초 1시간 및 30건/초 5분 조건도 별도 측정한다.
5. 승인 기준을 충족하지 못하면 후보를 종료한 뒤 기존 모델과 설정을 복원한다.
