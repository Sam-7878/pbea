# Task 209 완료 보고서 (외부 리뷰 반영, 1차)

- 작성일: 2026-12-11
- 작업지시서: `docs/work_reports/pbea/209_gemini_review/PBEA_209_Gemini_Review_Work_Order.md`
- 실행 계획: `docs/work_reports/pbea/209_gemini_review/209_execution_plan.md`
- 저자 결정: `projects/pbea/submission/author_records/209/decisions_209.md` (D2, D16, D17, D18, D20, D20 보충, D21)
- 저장소별 상태
  - PBEA 저장소(`main`): 209 commit은 이 PC의 `main`에 있다. push는 저자가 한다(W03 raw는 저자가 `7deed50`으로 commit·push함).
  - papers, submission: 원격이 없는 로컬 git이다(D2). bundle 백업을 함께 남긴다.
- 플랫폼: Linux 6.18.33.2(WSL2, Landlock ABI 7). OpenBSD 측정은 209에 없다.

## 1. 요약

- **외부 리뷰(Gemini) 서술 결함(W01)**: 확인된 지적 7건을 영문·한국어판에 반영했다. 변경 전후 문장은 `qa/text_changes.md`에 있다.
  - 연구 질문 개수: 넷 → 다섯. 점검기가 이제 선언한 개수와 RQ 나열을 비교한다.
  - Algorithm 1: P-heal-nb 분기를 넣었다. 효과 연산(파일·네트워크·helper)은 후보 없이 커널 계획 아래 바로 실행된다는 실제 경로로 고쳤다.
  - "abort 전 전송은 되돌리지 않음": 무엇을 가리키는지 보관 corpus의 probe(30/30)로 구체적으로 썼다. outbox·saga는 "평가하지 않음".
  - mapper: 크기 158줄(변환), 560줄(설치 포함)을 넣었다. self-test는 고정 시험 정책만 본다고 사실대로 고쳤다. 독립 재유도 검사는 향후 과제.
  - 9.5절 폭주 부하 한 문장(속도 제한은 평가하지 않음), seccomp deny-list 한 문장(sysfilter 결합은 평가하지 않음), 표 9 캡션(B7 자체 격리는 이 열에 없음).
  - 숫자 표현을 원고 전체에서 훑었다. 불일치는 RQ 개수 하나뿐이었다(`qa/number_word_scan.md`).
- **모델 검사(W02)**: TLA+ 모델에 P-heal-nb, strike 기록, 성질 셋을 더했다. 동결한 예상 18건이 모두 그대로 나왔다.
  - 기존 11건(206)은 결과가 같다.
  - P와 P-heal은 최신 클라이언트에 strike를 붙인다(반례 2상태).
  - P-heal은 D7처럼 전이 평면만 어긋나면 수렴하지 않는다(반례 4상태).
  - P-heal-nb는 안전 성질, 책임 성질, 두 수렴 성질을 모두 만족한다.
  - `ConvergeNB`는 지시서 초안의 "예외 없음" 대신 "클라이언트가 선언보다 뒤처진 경우만 예외"로 정의했다. 뒤처진 클라이언트에 대해서는 P-heal-nb가 일부러 치유하지 않기 때문이다. 정의와 이유는 실행 전에 동결했다.
- **결합 모드 P-heal-nb + B5t(W03)**: 1,200 trial을 측정했다. 8.7절의 "재지 않았다"를 실측으로 바꿨다.
  - O4: 회수된 읽기가 741 → 117(B5t 122, P-heal+B5t 105)이 되었고, 격리는 0이다(P-heal+B5t는 O4 40, D7 43).
  - 뒤처진 클라이언트 거부는 2,181건이고 strike는 0이다. 다른 drift에서는 SF 0, EM 0, AF는 P-heal-nb 수준이다.
  - 1 s 조회는 예상보다 덜 줄었다(579. 208의 P-heal+B5t-1000은 431, 다른 캠페인). 그대로 썼다.
- **범위 결정(D21)**: W04(Tetragon 정책 계층)와 W05(폭주 부하)는 실행하지 않았다. 원고에는 "향후 과제/평가하지 않음"으로만 썼다. 실제 DB 작업 부하도 한계 절에 한 구절 더했다(W07.7).
- **교수님 검토 자료(W06)**: `docs/work_reports/pbea/209_gemini_review/advisor_review_packet.md`. 내용은 207 이후 변경, Gemini 반영 표, 일정, D13·D17·D19(R9 두 문장 제안)·D3–D5 질문이다.
- **원고 상태**: 네 판 모두 BibTeX 경고 0, rerun 0, 넘치는 줄 0, 정의되지 않은 참조 0, 빠진 수치 0이다. RQ 개수 검사(영문·한국어)도 통과했다. 초록은 199단어로 그대로다. 쪽수는 preprint 41, MDPI 42, 한국어 41, 부록 19쪽이다(`pbea_209_*.pdf`).

## 2. 항목별 처리 결과

| 항목 | 결과 | 산출물 |
| --- | --- | --- |
| W00 시작 상태, 기록 정리 | 완료. 저장소별 push 상태, bundle HEAD, 툴체인, 208 validator WSL 재실행 통과 | `logs/start_state.txt`, README "Before Task 209" |
| W01 원고 서술 결함 | 완료(영문·한국어) | `evaluation/p209/apply_w01.py`, `qa/text_changes.md`, `generated/mapper_loc.json`, 점검기 `rq_count` |
| W02 TLA+ P-heal-nb | 완료(18/18 예상대로) | `evaluation/p206/model/PBEABinding.tla`(확장), `evaluation/p209/run_model_209.py`, `raw/model/`, 5.4절, 부록 모델 절과 표 |
| W03 P-heal-nb + B5t | 완료(1 s 조회 O4는 예상보다 덜 줄어 "부분 일치"로 기록) | `evaluation/p209/campaign_spec_209.json`, `run_p209.py`, `raw/combined_nb/`, 8.7절, 부록 표 `tab:s-combined-nb` |
| W04 Tetragon 정책 계층 | **실행 안 함(D21)**. 9.6절에 향후 과제 한 구절 | — |
| W05 폭주 부하 | **실행 안 함(D21)**. 9.5절 문장만 | — |
| W06 교수님 검토 자료 | 완료 | `advisor_review_packet.md` |
| W07 원고 통합 | 부분: W01–W03 통합, 한국어판, 점검기 통과. 교수님 의견 반영과 전 페이지 눈 확인은 면담 뒤 | — |
| W08 validator, matrix, 패키지 | validator(음성 fixture 7개)와 matrix(E68–E77) 완료. 패키지는 최종 commit에서 다시 만듦. 문헌 재확인은 1/26–1/30 | `evaluation/p209/validate_p209.py`, `claim_evidence_matrix.md` |
| W09 게시·투고 | 저자 작업 대기. 동결 뒤 release·Zenodo 스냅샷을 `projects/pbea/submission/release_snapshot/`에 둔다(D20 보충) | — |

## 3. 편차와 사고(모두 기록 보존)

1. **ops family 첫 시작 거부**: drift family가 도는 동안 분석 스크립트(`evidence_combined_nb.py`)를 `evaluation/p209`에 만들었다. 그래서 ops family가 dirty tree로 거부되었다. 이 검사는 의도대로 동작한 것이다. 스크립트를 commit한 뒤 ops만 다시 돌렸다. 거부 기록은 `raw/combined_nb/ops_attempt1_refused_dirty_tree.log`에 있다. 두 family의 시작 commit은 다르고(`9e63078`, `9d3c938`), 차이는 이 분석 스크립트 하나다.
2. **ConvergeNB 정의 조정(실행 전)**: 지시서 초안의 "예외 없는 수렴"은 P-heal-nb의 설계(뒤처진 클라이언트에는 치유하지 않음)와 맞지 않았다. 예외를 "client ≠ w[s].t"(= D7)에서 "client ≠ declared"(클라이언트가 뒤처짐)로 바꿔 동결했다.
3. **LoC 도구**: tokei 설치가 이 호스트의 권한 정책으로 허용되지 않았다. 세는 규칙을 명시한 스크립트(`mapper_loc.py`)로 대신했다.
4. **툴체인 변경**: rustc가 1.99.0에서 1.100.1로 바뀌었다. 전체 테스트를 통과시킨 뒤 worker를 다시 빌드했다. 209 결과는 209 캠페인 안에서만 비교한다.
5. **W03 1 s 조회**: O4 SF 579는 예상(208의 P-heal+B5t-1000 431 수준)보다 컸다. 다른 캠페인의 값과 비교한 예상이었으므로 "부분 일치"로 기록하고 원고에 그대로 썼다.

## 4. 남은 일과 저자 결정

- **교수님 면담(12/12 목표)**: D13(사전 문의), D17(부록 이동), D19(재구축 문단 유지 여부와 R9 두 문장), D3–D5(소속, 연구비, AI 공개). 결정이 오면 원고에 반영한다.
- **저자 결정**: D16(preprint 제출일, 교수님 확인 후), D2(submission private 저장소 생성).
- **에이전트 다음 작업**
  - 교수님 의견 반영과 전 페이지 눈 확인(W07).
  - 1/26–1/30 문헌 재확인(W08.1).
  - 최종 commit 기준 재현 패키지와 release·Zenodo 절차서 갱신(W08.4–5).
  - 동결 뒤 스냅샷을 submission 폴더에 둔다(D20 보충).
  - 제출 패키지와 승인 파일 초안(W09).
- **후속 연구로 남긴 것(D21)**: Tetragon을 따로 관리하는 정책 계층으로 측정, 틀린 digest 폭주 부하 측정, 정규화된 정책에서 계획을 독립적으로 다시 유도하는 검사, outbox·saga 결합, sysfilter allowlist 결합.
