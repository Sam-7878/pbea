# Task 208 완료 보고서 (투고 전 보강, 1차)

- 작성일: 2026-12-06
- 작업지시서: `docs/work_reports/pbea/208/PBEA_208_Pre_Submission_Work_Order.md`
- 실행 계획: `docs/work_reports/pbea/208/208_execution_plan.md`
- 브랜치: `main`(이번 작업분은 push하지 않음). 최종 데이터 commit: `f5e41f2`(W06·D19 포함, 재현 패키지 기준; 1차는 `39dbd67`)
- 원고: `projects/pbea/papers`(로컬 git). 저자 기록: `projects/pbea/submission`(로컬 git). bundle 백업: `/mnt/d/_Work/goat_bank/backups/pbea_manuscript`.
- 플랫폼: 208의 새 측정은 Linux 6.18.33.2(WSL2, Landlock ABI 7)에서 했다. OpenBSD 부분집합(W06)은 저자가 SSH 키를 새로 만든 뒤 OpenBSD 7.9 게스트에서 원격 모드로 측정했다(2026-12-06 17:14–17:20, source `20afe23`).

## 1. 요약

- **책임 범위(W02, 핵심)**: 원고는 "거절하지만 책임을 묻지 않는다"고 썼다. 실제로 이것은 평면 사이의 불일치에만 맞았다. worker는 digest 불일치를 요청자의 위반으로 센다.
  - 기존 데이터(205–207 raw)를 분석 규칙을 먼저 동결한 뒤 다시 셌다. O1에서는 모든 모드에서 trial마다 정상 사용자 1명이 배포 원인으로 격리되었다. D3b P-heal에서는 `agent`와 `clerk`가 오래된 클라이언트로 매 trial 격리되었다.
  - 새 worker 모드 `pnb`와 supervisor를 더해 **P-heal-nb**를 만들었다. 기존 모드는 바꾸지 않았다.
  - 새 시나리오 **D7**(전이 평면만 선언에서 벗어남)을 측정했다.
    - 기존 모드: AF 약 5,245, 정상 사용자 격리 60건, 치유 없음.
    - P-heal-nb: AF 190, MTTR 32.8 ms, 격리 0건.
  - O1과 D3b의 격리도 0건이 되었다. 다른 시나리오에서는 SF 0, EM 0이고 AF는 P-heal의 0.99–1.07배였다.
  - 원고 4.2·8.6·9.5절, C1, 위협 표, 치유 표 주석, 결론을 실제 범위에 맞게 고쳤다(영문·한국어).
- **비교의 공정성(W03)**:
  - SF/AF/EM 비교표: P-heal은 B5t 0.1 s보다 거부가 1.2–2.5배 많은 대신 SF와 EM이 0이다.
  - 표 10의 K6 칸마다 출처(B6-block, B6-alert, B7)를 표시했다.
  - 결합 모드(P-heal + B5t)는 O4의 SF를 741에서 116으로 줄였다. 다만 예상하지 못한 대가가 있었다. 오래된 클라이언트가 되어 정상 사용자 40건이 격리되었다.
  - 민감도 캠페인(1,820 trial)을 돌렸고, 한계 절에 "Comparison baselines" 문단을 더했다.
- **자체 보안(W04)**:
  - T-flap 전이 평면 재시험(240 trial): P-heal은 교체 0회에 격리가 생겼고, P-heal-nb는 격리가 없었다.
  - 키 체인: 재계산 위조를 키 없이 30/30 탐지했다. 끝부분 자르기는 외부 anchor가 있어야 탐지된다. HMAC은 기록당 1.07 µs다. 첫 실행은 하네스 버그로 무효였고, 그 기록은 보존했다.
- **원고 기술 결함(W01)**:
  - 참고문헌 13건을 고쳤다(연도, "Proceedings of the Proceedings", 저자). 접속일 20건은 URL에 실제로 접속해 확인한 뒤 넣었다.
  - 문헌 도구가 연도를 빠뜨리던 원인을 고쳤다.
  - 빌드는 상호 참조가 안정될 때까지 다시 돌고, PDF Title을 넣는다. 점검기는 이런 문제를 실패로 본다.
  - 사전 문의 초안을 207 실측으로 고쳤다(249단어).
- **OpenBSD 부분집합(W06)**: A2, D1, D3b, D5 × 6개 모드(B3, B5t 0.1 s, B6-block, B7, P-heal, P-heal-nb) × 10회 = 240 trial. 결과는 동결한 예상과 같고, Linux와 같은 양상이다.
  - P-heal-nb: SF 0, EM 0, 정상 사용자 격리 0건. D3b에서는 strike 없이 오래된 클라이언트 거부 1,512건.
  - P-heal: D3b에서 오래된 클라이언트 격리 20건(trial마다 2건). MTTR은 두 모드 모두 79–86 ms로, 교체 worker가 SSH로 시작하므로 Linux(약 33 ms)보다 길다.
  - B6-block은 A2에서 정상 요청 236건을 막고 D3b·D5를 놓쳤다. B7은 D1, D3b, D5의 모든 trial에서 `agent`를 격리했다(D3b·D5는 예상 문구에 없었지만 Linux와 같다).
  - 측정 전 smoke 시험에서 하네스 문제를 찾아 고쳤다(3절 7번). 원고 7.7절·9.6절(영문·한국어)과 부록 표 S8에 넣었다.
- **제품 확인(W05, P2)**: Falco의 modern eBPF는 탐지가 되고, Tetragon의 kprobe Sigkill은 강제가 된다. 반환값 변경과 BPF-LSM은 이 커널에서 쓸 수 없다. 표 10의 K5 칸은 여전히 "구성상"이다.
- **원고 상태**: 네 판 모두 BibTeX 경고 0, rerun 0, 넘치는 줄 0, 정의되지 않은 참조 0, 빠진 수치 0이다. 초록은 199단어다. MDPI판은 42쪽(본문 1–38쪽, D19 반영 후; 그전 40쪽)이다.

- **재구축 방향(D19, 2026-12-07 저자 결정)**: 서론 첫 문단과 그림 1("덧씌운 보안" 대 "정책 결합 실행 계층 위의 응용"), 4.1절 문단, 9.8절 "Implications for renewing existing systems", 결론 두 문장을 영문·한국어로 넣었다. AI 공격 동향은 1차 출처로 확인한 인용 4건으로만 썼다. 9.8절의 수치는 이미 있는 매크로만 쓴다. 쪽수: preprint 40, MDPI 42, 한국어 41, 부록 18. 근거표 E67.

## 2. 항목별 처리 결과

| 항목 | 결과 | 산출물 |
| --- | --- | --- |
| W00 시작 상태, 기록 정리 | 완료. push 상태(이미 push됨), papers 삭제 commit, bundle 백업. OpenBSD SSH 실패 | `logs/start_state.txt`, README의 "Before Task 208" |
| W01.1 참고문헌 | 완료. bib_lint 0, 문헌 도구 수정, 정정 메모 | `evaluation/p208/bib_lint.py`, `papers/references_208.bib`, `literature/` |
| W01.2 빌드·메타데이터·점검기 | 완료 | `evaluation/p205/build_papers.py`, `check_manuscript.py` |
| W01.3 사전 문의 초안 | 완료(발송은 저자, 12/15 전후) | `submission/author_records/208/presubmission_inquiry_draft.md` |
| W02.1 기존 데이터 분석 | 완료(규칙 동결 후 집계) | `evaluation/p208/blame_spec.json`, `blame_analysis.py`, `generated/blame_existing.json` |
| W02.2 P-heal-nb | 완료(Rust 단위 테스트 4개, Python 5개, 전체 테스트·clippy 통과) | `crates/.../p205.rs`(모드 `pnb`), `evaluation/p208/supervisor_nb.py` |
| W02.3 D7·재측정·T-flap 전이 평면 | 완료 | `raw/blame/linux/`, `raw/selftest/flap_transition.jsonl.gz` |
| W02.4 원고 정정 | 완료(영문·한국어) | 새 절 8.4, 4.2·8.7·9.5·C1·위협 표·치유 표·결론 |
| W03.1 공정성 표 | 완료 | `fairness.tex`, 표 12, K6 출처 |
| W03.2 결합 모드 | 완료(예상하지 못한 대가 포함) | 8.7절 마지막 문단, 부록 표 S6 |
| W03.3 민감도 | 완료 | `raw/fairness/linux/`, 부록 표 S7 |
| W03.4 한계 문단 | 완료(D18 한 줄 포함) | 9.6절 "Comparison baselines" |
| W04 키 체인 | 완료(첫 실행 무효, 기록 보존) | `crates/.../bin/evidence_signer.rs`, `raw/selftest/keyed/` |
| W05 제품 가능 여부 | 확인 완료. 따로 관리하는 계층으로 시나리오를 실행하는 일은 다음 단계(목표 1/16) | `raw/products/feasibility.md` |
| W06 OpenBSD 부분집합 | 완료(240 trial, 예상과 일치, validator 통과) | `evaluation/p208/campaign_spec_openbsd.json`, `raw/openbsd/`, `evidence_openbsd.py`, 부록 표 S8, matrix E66 |
| W07 원고 통합, 읽는 길 | 통합 완료. 읽는 길 후보 목록은 저자 결정(D17) | `docs/work_reports/pbea/208/d17_reading_path_candidates.md` |
| W08 validator, matrix, 패키지, 절차서 | 완료. 패키지는 `f5e41f2` 기준(W06·D19 포함), 비밀·사용자 정보 검사 통과(홈 경로·원격 사용자 32개 파일 치환), 격리 재생성 56개 파일 동일, validator와 단위 테스트 통과(106 MB, sha256 `813ab90f…`, git 제외). 문헌 재확인은 1월 말 예정 | `validate_p208.py`(음성 fixture 11개), `claim_evidence_matrix.md`, `package_p208.py`, `docs/.../208/release_zenodo_procedure.md` |
| W09 게시·투고 | 저자 작업 대기 | — |

## 3. 편차와 사고(모두 원시 기록 보존)

1. **결합 모드의 예상하지 못한 대가**: O4에서 B5t 조회가 클라이언트보다 먼저 worker를 새 선언으로 옮겼다. 그래서 digest 검사가 정상 사용자를 오래된 클라이언트로 격리했다(40건). 동결한 예상에는 이 대가가 없었다. 원고 8.7절과 matrix에 그대로 썼다. P-heal-nb와 결합한 모드는 재지 않았다.
2. **키 체인 첫 실행 무효**: MAC을 레코드 안에 저장했는데, 그 MAC이 키 없는 해시 계산에 들어갔다. 그 결과 변조하지 않은 로그(T0)까지 실패로 나왔다. 하네스를 고쳐 다시 실행했고, 첫 실행은 `raw/selftest/keyed/attempt1_mac_in_hash/`에 보존했다.
3. **책임 분석 구현 오류(smoke에서 발견, 본 실행 전 수정)**: `pnb`의 digest 거부를 strike로 세고 있었다. 동결한 명세는 "strike 아님"이므로 규칙 변경이 아니라 구현 오류다. 거부 레코드의 표시로 구별하도록 고쳤다.
4. **캠페인 commit 혼재**: 캠페인 묶음마다 시작 commit이 다르다(drift `844fb8c` … T-flap `b6b5c7e`). 그 사이 캠페인 관련 파일의 변경은 새 binary `evidence_signer` 하나뿐이고, worker binary 해시는 모두 같다(README).
5. **실행 중 binary 교체 시도 차단**: 캠페인 도중 키 체인 빠른 시험이 worker binary를 다시 복사하려 했다. "Text file busy"로 실패해 binary는 바뀌지 않았다. 해시와 최근 기록을 확인했다.
6. **사전 문의 초안 단어 수**: 첫 갱신이 257단어였다. 내용은 그대로 두고 표현을 줄여 249단어로 맞췄다.
7. **OpenBSD smoke 시험에서 찾은 하네스 문제(본 실행 전 수정, smoke 출력은 데이터가 아님)**:
   - 실행기에 `b6-block` 정의가 없었다. 명세에 "207 정의를 쓴다"는 설명을 더하고 실행기가 207 정의를 읽게 했다.
   - Linux 정책 backend(Landlock)가 선택되어 worker가 시작하지 못했다. OpenBSD backend를 쓰도록 고쳤다(`3cd886f`).
   - A2에서 17901 포트로 보낸 요청이 모든 모드에서 관측되지 않았다(AF 23). 앞서 중단된 smoke 실행 두 번이 게스트에 `nc` 수신기를 남겼고, 그 로그 파일은 이미 지워진 상태였다. OpenBSD `nc`는 `SO_REUSEPORT`로 듣기 때문에 남은 수신기가 연결을 가져갔다. 실행기가 남은 수신기를 정리하고, 포트마다 수신기가 정확히 하나인지 확인한 뒤에만 시작하게 했다(`20afe23`, meta의 `receiver_listeners`). 본 실행은 이 수정 뒤에 시작했다.
8. **부록 표 번호 이동**: 표 S8(OpenBSD)이 들어가면서 뒤의 부록 표 번호가 하나씩 밀렸다. matrix의 번호(S16 T-flap, S26 키 체인)를 aux에서 다시 확인해 고쳤다.

## 4. 남은 일과 저자 결정이 필요한 점

- **저자 결정**:
  - D2: 비공개 원격 저장소.
  - D3–D5: 소속, 연구비, AI 공개. 1/16까지 확인.
  - D13: 사전 문의 발송. 교수님과 논의한 뒤 정함(저자, 2026-12-06).
  - D16: preprint 제출일.
  - D17: 보류. 38쪽 안팎이면 많지 않다고 보고, 읽어 본 뒤 교수님과 상의해 조정(저자, 2026-12-06). 후보 목록은 그대로 둠.
  - D19: 결정(진행). 교수님 검토 후 조정 가능.
  - D18: B6 agent 부분집합을 하지 않는 것으로 확정할지. 원고에는 "하지 않았다"는 한 줄을 넣었다.
- **저자 작업**: push, release, Zenodo DOI, preprint 게시, 투고.
- **다음 작업(에이전트)**:
  - W05.3: Tetragon을 따로 관리하는 정책 계층으로 두고 D1, D5, D6, O2를 측정한다. 명세를 먼저 동결한다.
  - W08.1: 1월 말 문헌 재확인.
  - W09: 제출 패키지와 승인 파일 초안.
  - 선택: P-heal-nb와 B5t의 결합 측정.

## 5. 산출물 위치

- 코드:
  - `crates/poa-verifier-example/src/p205.rs`(모드 `pnb`), `src/bin/evidence_signer.rs`
  - `projects/pbea/evaluation/p208/`(명세, 실행기, 분석, 증거, validator, 패키지, bib_lint)
- 원시 기록: `results/208_pre_submission/raw/`
- 생성 결과: `results/208_pre_submission/generated/`
- 근거표: `results/208_pre_submission/claim_evidence_matrix.md`
- PDF(git 제외): `projects/pbea/papers/build/208_pre_submission/output/pbea_208_*.pdf`
