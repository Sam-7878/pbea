# Task 206 완료 보고서 (논문 내용 항목)

- 작성일: 2026-11-29
- 작업지시서: `docs/work_reports/pbea/206/PBEA_206_Electronics_Hardening_Work_Order.md`
- 범위: 사용자 지시에 따라 **논문 내용과 관련된 항목만** 수행했다(W01 G1/G5, W02, W03, W04, W05, W07, W08 일부). 저자 결정 사항 D1–D9와 그에 의존하는 W00(저장소 정리), D3–D6(front/back matter), W08의 release·Zenodo, W09는 지도교수 미팅 후 정리될 결정을 받아 반영한다.
- 차단: **W06(WSL 밖 Linux)** — 사용할 수 있는 장비가 없어 수행하지 않았다. 원고 한계 절과 결론에 그대로 적었다.
- 브랜치: `main`(push하지 않음). 최종 데이터 commit `eb27b73`.
- 플랫폼: Linux 6.18.33.2(WSL2, Landlock ABI 7), i9-13900HX; OpenBSD 7.9 Hyper-V 게스트(SSH 원격 모드); agent 실험은 RTX 3090 24GB(모든 모델 GPU 전량 적재, CPU offload 없음).

## 1. 요약

- **자가 복구와 계획 단위 결합(W02)**: drift 시나리오를 시간축(1초, 4/6 ms 간격)으로 다시 실행했다. Linux와 OpenBSD 각 1,530 trial이다. 결합 모드는 C1(결함 있는 mapper)을 빼면 SF 0이다. P-heal의 MTTR 중앙값은 Linux 32.7–40.9 ms, OpenBSD 79.5–87.9 ms(SSH 세션 포함)이다. P-plan은 보안 이득 없는 거절(D3a)을 없앴다. 잘못된 선언(H1)에서는 교체 90회가 모두 실패했지만 fail-closed를 유지했다. 운영 O2에서 AF 구간은 P 523 ms → P-heal 28 ms로 줄었다.
- **정책 엔진 기준선 B4(W04)**: OPA 1.23.0이 전이를 결정하는 구성은 B3와 정확히 같은 drift 실패(SF 150, EM 1,020)를 냈다. P는 0이다. 결정 비용은 OPA HTTP 왕복으로 클라이언트 중앙값 620.8 µs이고, 이 중 OPA 결정이 527.1 µs다.
- **모델 검사(W05)**: TLA+/TLC 11개 검사가 모두 사전 동결한 기대 결과와 일치했다. P-heal과 P-plan-heal은 수렴(liveness)을 만족한다(각 325,827 / 429,018 상태).
- **agent 연구 v2(W03)**: 36개 과제 × 3개 변형 × 3개 시드로 실행했다. Qwen3-4B와 Ministral 3 14B는 각 1,656 episode다. Qwen3.8-27B는 사전 규칙에 따른 pilot을 거쳐 seed 1개로 552 episode를 실행했다. 세 모델 모두 위반 시도는 모드와 무관했고, 실제 효과는 B0 → B3 → P 0으로 줄었다. B3의 효과는 drift worker 과제에서만 났다. P-heal은 agent가 거부 뒤에도 계속 진행할 때만 도움이 되었다. 27B 모델은 P에서 재시도 11건이 거부되었고, P-heal에서는 교체된 worker가 이후 호출 20건을 처리했다(18건 커밋).
- **원고 재구성(W07)**
  - 본문 표를 13개에서 9개로 줄였다. 구현 세부, 평가 세부, 커널 매핑, TLC, 운영 시나리오, profile 표, 증거 레코드 예시는 Supplementary(14쪽)로 옮겼다.
  - MDPI 본문은 27쪽에서 약 22.6쪽이 되었다(결론이 23쪽 중간에서 끝남). 목표 20–22쪽에 약 0.6쪽(약 300단어) 못 미친다. 아래 4절 참고.
  - 초록은 199단어다.
  - 한국어 읽기본에도 모두 반영했다.
- **Preprint v1(W01)**: G1/G5만 적용한 동결 snapshot을 `--final`로 빌드했다(28쪽). 소스 zip이 단독으로 빌드됨을 확인했다. `submission/author_records/206/exact_file_approval_206_v1.md`는 저자 서명 전 상태다.

## 2. 항목별 처리 결과

| ID | 상태 | 결과 |
| --- | --- | --- |
| W00 | 보류(D 결정 대기) | 저장소 정리는 D1/D2 결정 후 |
| W01 G1/G5 | 완료 | G1 궤적 증거, sampling preflight, preprint v1 snapshot `--final`(28쪽), `packages/package_preprint_v1.json`, 서명 전 해시 기록 |
| W02 | 완료 (Linux, OpenBSD) | `scenarios_heal.json` 동결, `supervisor.py`, `run_heal.py`, `analyze_heal.py`; drift 1,530 trial × 2 플랫폼, ops 400 trial(Linux). Rust P-plan 모드와 테스트 2개 |
| W03 | 완료 | `agent_v2/tasks_v2.json`(36과제, 동결), main 3,312 + pilot 32 + 27B 552 episode, 포함 규칙 자동 판정(`inclusion_decision.json`) |
| W04 | 완료 | B4(OPA 1.23.0, Rego v2), 비용 실행. 1차 구성은 선언된 amendment로 교체(아래 3절) |
| W05 | 완료 | `model/PBEABinding.tla`, 11개 검사 일치, 원고 Security 절과 Supplementary 표 |
| W06 | 차단 | WSL 밖 Linux 장비 없음 |
| W07 | 완료(분량 목표 근접) | 본문 재구성, Supplementary 분리, 한국어판 갱신, DoS·resilience·compliance 논의. ISO/IEC 27001·ISMS-P 단락은 원문 확인이 필요해 추가하지 않음. 문헌 재확인(2027년 1월 말)은 예정 |
| W08 | 일부 완료 | validator(테스트 15개, 음성 fixture 포함), claim–evidence matrix(E22–E36), 재현 패키지(사용자 정보 치환, 비밀 검사, 격리 재생성 42개 파일 동일). release·Zenodo 절차서는 D7 결정 후 |
| W09 | 보류 | 저자 결정 후 |

## 3. 편차와 사고(모두 원시 기록 보존)

- **OpenBSD 자가 복구 캠페인 1차**: 반복 4회째에 SSH 다중화 채널에서 stdio 응답 1건이 사라졌다. 응답 타임아웃이 없어 약 66분 정지했다. 10초 응답 타임아웃과 trial 단위 재시도(최대 2회)를 넣고(`8788bb4`) 30회 전체를 다시 실행했다. 재실행에서는 재시도가 필요한 trial이 없었다(harness fault 0). 1차는 `raw/heal/openbsd/attempt1_hung_response/`에 README와 함께 보존했다.
- **B4 1차 구성**: Rego 정책이 endpoint allowlist를 평가하지 않았다. 또 worker가 자체 접근 allowlist를 시작 버전으로 유지해 D5/D6에서 B3와 달랐다. 엔진과 무관한 하네스 문제다. 선언된 amendment(2026-11-28)로 고쳤고, 1차는 `raw/b4_engine/linux_attempt1_spec_v1/`에 보존했다. 원고 RQ2에 서술했다.
- **TLC 1·2차**: 명세 오류(이력 변수 미할당, 문자열–숫자 비교)로 속성 평가 전에 중단되었다. 속성과 기대 결과는 바꾸지 않고 고쳤다. 두 시도는 보존했고 Supplementary에 적었다.
- **운영 캠페인 1차 거부**: 커밋되지 않은 변경 때문에 실행기가 시작을 거부했다(로그 보존). 커밋 후 실행했다.
- **agent 실행 commit**: main은 `79efdc5`, 27B pilot과 전체 실행은 `beb4e3c`에서 시작했다. 두 commit 사이의 변경은 preprint 패키징 스크립트와 기록 파일뿐이고, agent 하네스와 worker는 같다.
- **모델 식별**: 모든 실행의 `agent.meta.json`에 GGUF blob digest가 기록되어 있다. 세 모델 모두 실행 간 digest가 같다. 205와 달리 27B 모델은 RTX 3090에 전량 적재되어 CPU offload가 없었다.
- **원고 오류 정정**: Method에 Ministral이 "대부분의 도구 호출을 텍스트로 반환"한다고 되어 있었으나, 실제 비율은 31%여서 고쳤다. 205용 모델명 매크로(`agent.models.secondary` = "Ministral 3 14B and Qwen3.8-27B")를 206 전용 `av2.models.*`로 바꿨다.

## 4. 남은 일과 저자 결정이 필요한 점

1. **MDPI 본문 분량**
   - 약 22.6쪽으로, 목표 22쪽까지 약 300단어를 더 줄여야 한다.
   - 남은 산문은 모두 내용상 의미가 있어 우선순위 판단이 필요하다.
   - 후보: Related Work 소절 일부 병합, Security 절의 계약 속성 서술 압축, Method의 효과군 fixture 목록을 부록으로 이동.
   - MDPI 최종 조판에서는 쪽수가 달라진다.
2. **D1–D9** 결정 반영. front/back matter(D3–D6), release와 Zenodo(D7), 원고 소스 공개 여부(D2)가 해당한다.
3. **preprint v1 서명**과 Preprints.org 게시, DOI 발급, MDPI판에 DOI 삽입(남은 `\AuthorTODO` 1개)은 저자가 한다.
4. **문헌 재확인**은 2027년 1월 말에 한다(W07.6).
5. **ISO/IEC 27001:2022 또는 ISMS-P 단락**은 저자가 원문을 확인할 수 있을 때 추가한다.

## 5. 산출물 위치

- 결과: `results/206_electronics_hardening/`
  - `raw/`, `generated/`, `qa/manuscript_checks.json`, `claim_evidence_matrix.md`
  - `packages/package_report.json`, `manifests/`
- 원고(git 미추적): `papers/shared/`, `papers/supplement/`, `papers/{preprints,mdpi_electronics,korean}/`, `papers/snapshots/preprint_v1/`
- 빌드 산출물(git 미추적): `papers/build/206_electronics_hardening/`
  - `output/`: `PBEA_supplement.pdf`, `PBEA_preprint.pdf`, `PBEA_electronics.pdf`, `PBEA_preprint_ko.pdf`, `PBEA_preprint_v1.pdf`
  - `packages/pbea-206-reproduction.tar.gz`
  - 쪽별 QA 이미지
- 재현 패키지: sha256 `552756cd7715d39e5bbdfefd6571677a2f32c393177eae879f7f99651a07f9b5`, source commit `eb27b73`.
