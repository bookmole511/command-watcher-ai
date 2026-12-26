# F01 오프라인 설치 및 관측 (command-watcher-ai)

폐쇄망·CPU 전용 환경에서 반입 묶음으로 설치하고, 기동 상태와 지표를
관측하는 절차다. Detector F01과 같은 `manifest.json` 형식
(`schema_version: 1`)을 쓴다.

## 반입 묶음 구성

| 묶음 경로 | 종류(kind) | 설치 위치 |
|---|---|---|
| `wheels/*.whl` | `wheel` | pip `--find-links`로만 사용, 복사하지 않음 |
| `models/embedding/**` | `embedding_model` | `models/embedding/` |
| `models/gguf/*.gguf` | `gguf_model` | `models/gguf/` |
| `static/**` | `static_asset` | `static/` |
| `licenses/**` | `license` | `licenses/` |

`gguf_model`은 Watcher가 추가한 파일 종류다. 승인된 GGUF 모델을 반입
대장에 기록하기 위한 것이며, 추론은 Detector와 공유하는 llama-server
하나만 사용한다. 이 저장소는 두 번째 추론 서버를 띄우거나 모델을 직접
로드하지 않는다.

`templates/`와 `src/api/static/`에는 외부 CDN, 외부 글꼴, 외부 스크립트가
없다(F01에서 확인). 대시보드도 외부 자산 없이 동작하고 기존
Content-Security-Policy를 그대로 따른다.

## 반입 대장(manifest.json) 예시

```json
{
  "schema_version": 1,
  "release_version": "2026.12.26",
  "commit": "4df4a500bfb63ccda93df96b648d223fdd4f7f4e",
  "created_at": "2026-12-26T00:00:00+00:00",
  "target": {"os": "linux", "arch": "x86_64", "python": "3.12"},
  "optional_components": {
    "shared_llama_server": {"single_server": true, "gguf_recorded": true}
  },
  "licenses": [{"name": "fastapi", "version": "0.168.4", "license": "MIT"}],
  "model_terms": [{"name": "approved-gguf", "license": "Apache-2.0",
                   "terms": "폐쇄망 내부에서만 사용한다."}],
  "files": [
    {"path": "wheels/fastapi-0.168.4-py3-none-any.whl", "size": 123,
     "sha256": "<hex>", "kind": "wheel"},
    {"path": "models/gguf/approved.gguf", "size": 456,
     "sha256": "<hex>", "kind": "gguf_model"}
  ]
}
```

대장에는 릴리스 버전, 커밋, 대상 OS/CPU 아키텍처/Python 버전, 파일별
상대 경로·크기·SHA-256, 라이선스 고지, 모델 사용 조건이 기록된다. 라이선스는 고정된
의존성별 실제 SPDX 식별자를 기록하고, 모델을 포함하면 `--model-term NAME|LICENSE|TERMS`로
실제 모델 조건을 명시해야 한다. "see bundled license notices" 같은 일반 문구는 빌드·검증에서 거부한다.

## 묶음 만들기 (외부망)

```bash
.venv/bin/python build_offline_bundle.py \
  --output ./bundle --release-version 2026.12.26 --commit <sha> \
  --download-wheels \
  --embedding-model-dir ./models/embedding \
  --gguf-model ./models/approved.gguf \
  --static-dir ./static \
  --license-file ./licenses/NOTICE.txt
```

`--download-wheels`는 `pip wheel`로 고정된 의존성(`requirements-d01.txt`,
`prometheus_client==0.27.0` 포함)을 wheel로 만든다. 네트워크를 쓰는 단계는
이 명령뿐이다.

## 설치 (폐쇄망)

새 PC에 가상환경이 없어도 된다. 설치 명령을 실행하는 Python으로 프로젝트
로컬 `.venv`를 만들고, 묶음의 wheel만으로 설치한다.

```bash
python3 install_offline_bundle.py ./bundle --project .
# 검증만:
python3 install_offline_bundle.py ./bundle --verify-only
```

설치 전에 대장을 먼저 검증한다. 파일 누락, 크기·SHA-256 불일치, 대상
환경(OS/아키텍처/Python) 불일치, 대장에 없는 파일, 경로 이탈(`../`,
절대 경로), 묶음 밖을 가리키는 심볼릭 링크가 있으면 중단한다. 설치는
프로젝트 로컬 `.venv`에 `pip --no-index --find-links`로만 하며, 실패해도
온라인 설치로 전환하지 않는다.

재설치해도 기존 `.env`, 사용자·인증 DB, 분석 데이터, 벡터 데이터는
삭제·덮어쓰기 하지 않는다. 내용이 다른 기존 파일은 보존하고
`preserved_existing`으로 보고한다.

설치 후 프로젝트 로컬 `.env`에 공통 MariaDB와 인증 DB를 설정한다
(`.env.example` 참고). DB 스키마는 이 작업에서 변경하지 않는다.

## 기동 절차

운영 앱이 시작될 때 lifespan에서 다음 순서로 확인한다. 대시보드·지표 요청 시에도
동기 확인 단계(database~api)는 요청 시점에 다시 계산한다. optional 단계는 단일 생성
슬롯을 차지하므로 기동 시 값을 유지한다.

1. **database**: 인증 DB와 Detector 공통 MariaDB 연결, 필요한 테이블 확인
2. **vector**: 조사 색인(벡터) 준비 여부. 임베딩 모델이 필요한 구성에서
   모델이 없으면 준비 실패로 표시
3. **detection**: Detector 데이터(탐지) 조회 가능 여부
4. **api**: 템플릿·정적 자산 존재 여부
5. **optional**: 공유 llama-server 상태

앞 단계가 준비되지 않으면 이후 단계 확인은 실행하지 않고 `skipped`로 표시한다.
벡터 준비 상태는 디렉터리가 비어 있지 않은지만 보지 않고, Chroma 저장소를 읽기 전용으로
열어 조사 컬렉션이 실제로 있는지 확인한다. explain-worker heartbeat는 작업 등록이 아니라
워커가 처리한 작업(attempt_count>0)의 갱신 시각 기준이다.
기동 중 자동 마이그레이션이나 데이터 삭제는 하지 않는다. llama-server가
꺼져 있으면 선택 기능만 `degraded`로 표시되고 SQL 조회·경보·감사·조사
검색은 계속 동작한다. 비활성화한 기능은 `disabled`로 구분한다. 오프라인
설정과 텔레메트리 비활성화는 프로세스 범위에서 적용된다.

기존 `/health/live`, `/health/llm` 계약은 그대로다.

## 지표와 대시보드 (admin 전용)

기존 자체 인증의 `admin` 역할만 접근할 수 있다. 미인증은 401, 권한 없음은
403이다. 집계값만 노출하며 명령 원문, 사용자 정보, 비밀번호, DB 접속
정보, 내부 경로는 라벨·화면·로그·오류 어디에도 넣지 않는다.

- `GET /api/v2/ops/metrics` — 구성 요소 상태와 지표(JSON)
- `GET /api/v2/ops/metrics/prometheus` — Prometheus 형식
- `GET /ops/dashboard` — 상태 대시보드(외부 자산 없음)

지표: index-worker heartbeat, explain-worker heartbeat, 대기 작업 최대
대기 시간, 대기 작업 수, 미판정률(부분·판정불가 탐지 비율), 실제 재시도
횟수(첫 시도는 세지 않음), DB·벡터 저장량. 측정할 수 없는 값은 0이
아니라 `unavailable`로 표시하고 Prometheus에서는 해당 시리즈를 생략한다.
