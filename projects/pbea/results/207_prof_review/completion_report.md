# Task 207 완료 보고서 (지도교수 리뷰 반영)

- 작성일: 2026-12-06
- 작업지시서: `docs/work_reports/pbea/207_prof_review/PBEA_207_Prof_Review_Work_Order.md`
- 실행 계획: `docs/work_reports/pbea/207_prof_review/207_execution_plan.md`
- 브랜치: `main`(push하지 않음). 최종 데이터 commit: `ce51fca`(재현 패키지 기준; ISO crosswalk 반영 후 다시 만듦)
- 원고: `projects/pbea/papers`(로컬 git, D2), 저자 기록: `projects/pbea/submission`(로컬 git). bundle 백업은 `/mnt/d/_Work/goat_bank/backups/pbea_manuscript`.
- 플랫폼(D14): Linux 6.18.33.2(WSL2, Landlock ABI 7), i9-13900HX. 207의 새 측정은 모두 Linux에서 했다. OpenBSD 결과는 206 그대로다.

## 1. 요약

- **기존 방어와의 비교(W02, W03)**: Related Work를 방어 종류 K1–K8로 다시 정리하고 Table 1에 "요청마다 적재된 정책 버전을 검사하는가"와 "측정 방식" 열을 더했다. 새 기준선 B5f(파일 기반 reconciler), B5t(텔레메트리 기반 reconciler), B6(학습한 행동 profile, block/alert, 재학습 변형), B7(거절을 공격으로 세는 격리)을 사양과 예상 결과를 먼저 동결한 뒤 실행했다. drift 3,900 trial(요청 951,917건), ops 1,040 trial(379,513건), 13개 모드다.
  - 놓침: D5에서 회수된 고객 기록 읽기는 B3 540, B5f 540, B6-block 540, B5t-100 57(탐지 중앙값 53.3 ms), P 0. 상속 부모만 바뀐 D3b에서 B5f는 2,100건을 모두 놓쳤다.
  - 오탐: 정당한 v2 배포(A2)에서 B6-block은 허용 요청 1,050건을 거부했다(trial당 35). 재학습은 alert만 절반으로 줄였다(540). B7은 D1에서 30/30 trial에서 `agent`를 격리했고 허용 요청 4,139건을 거부했다(그중 4,014건은 치유 뒤). PBEA는 거절하지만 책임을 묻지 않는다(misblame 0).
  - PBEA의 한계: O4(재시작만으로 회수)에서 P는 739건, B5t는 122건. C1(mapper 결함)에서 P는 1,032건, B6-block은 0건. 본문에 그대로 썼다.
- **표 해석 안내(W04)**: 본문과 부록의 표 38개 모두에 단위·좋은 방향·읽는 예·주의를 넣었고, 원고 점검기에 자동 검사(`table_guides`)를 더했다.
- **향후 과제(W05)**: 클라우드·LLM 연동을 Discussion의 향후 연구 절로 썼다(후속 논문 메모: `followup_orchestration_notes.md`).
- **보안 분석(W06)**: 공격자 등급 A1–A5, 보안 목표 G1–G3, 위협 표의 STRIDE·공격자·목표 열, PBEA 자체 공격 시험을 더했다.
  - T-canon 11/11 통과(첫 실행의 시험 설계 오류 3건 기록 보존).
  - T-race 메시지 100,000개, 재적재 1,036회, 커밋 8,772건, 위반 0.
  - T-flap 160 trial: 재시도 한도만으로는 5초에 교체 중앙값 93.5회(최대 97), token bucket은 7회(최대 7, 상한 8). 대가로 AF 639 → 841. SF 0.
  - T-fuzz: 요청 경로(worker의 검사 순서 그대로), 정책 경로, 상속 해석을 각각 4시간 fuzzing했다. 입력 126,266,747개(요청 98,909,625, 정책 16,980,873, 상속 10,376,249) 가운데 crash, hang, 메모리 초과는 0건이다. corpus는 `raw/selftest/fuzz_corpus.tar.gz`에 보관했다.
  - 준수: NIST SP 800-53 통제에 CSF 2.0 하위 범주(공식 informative reference)와 ISO/IEC 27001:2022 항목(NIST 공식 OLIR crosswalk, 2023-10-12판, 저자 다운로드)을 붙였다. crosswalk는 16개 통제 중 11개에 ISO 항목을 제시한다(SC-24, SC-39, SI-7, SI-10, SI-17은 없음). 회복력 표(SP 800-160 Vol. 2)와 사고 재구성(O2 재분석: B3는 효과 4,371건 중 1,483건(34%)의 정책을 잘못 기록, 회수된 읽기 363건 모두 오기; P는 0건)을 넣었다.
  - 데이터 보호는 "회수가 실제로 적용되었는가"로 묶었고, 실험 데이터가 모두 합성이라는 문장을 Method와 Data Availability에 넣었다.
- **원고 통합(W07)**: 초록 199단어(비교 결과 한 문장 포함), 기여 C5와 RQ5, 키워드에 "post-authorization security". 영문 세 판과 한국어판 모두 빌드했다. 정의되지 않은 참조 0, 넘치는 줄 0(네 판 모두), 내부 용어 0, "오탐 없음" 표현 0. MDPI판 36쪽, preprint판 34쪽, 한국어판 35쪽, 부록 15쪽(기록만).
- **206 잔여(W08)**: 플랫폼 범위 문장(D14), 207 validator와 음성 fixture 18개, claim–evidence matrix E37–E53, 재현 패키지, release·Zenodo 절차서.

## 2. 항목별 처리 결과

| 항목 | 결과 | 산출물 |
| --- | --- | --- |
| W00 시작 상태, D2 | 완료 | `logs/start_state.txt`, papers/submission 로컬 git, `evaluation/p207/backup_manuscript.sh` |
| W01 결정 기록, v1 동결 처리, 날짜 매크로, B4 문장, 제목 후보 | 완료(D3–D6, D11은 저자 확인 대기) | `submission/author_records/207/decisions_207.md`, `preprint_v1_superseded.md` |
| W02 Related Work K1–K8, Table 1 새 열 | 완료 | `shared/sections/related.tex`, `literature/references_207_verified.bib` |
| W03 B5f/B5t/B6/B7, 비교표, RQ5 절 | 완료(제품 실행 W03.4는 선택 항목으로 미실행, 표에 "구성상"으로 표시) | `evaluation/p207/baselines_spec.json`, `raw/baselines/linux/`, `compare.tex` |
| W04 표 해석 안내 | 완료(38/38) | 점검기 `table_guides` |
| W05 클라우드·LLM 향후 과제 | 완료 | Discussion `sec:future-orchestration`, `followup_orchestration_notes.md` |
| W06.1 공격자·목표·STRIDE | 완료 | `tab:attackers`, `tab:threats` |
| W06.2 자체 공격 시험 | T-digest, T-canon, T-race, T-flap, T-super 완료; T-fuzz 완료(발견 0건); T-evid는 205 결과 사용(P2 keyed chain 미실행) | `evaluation/p207/selftest_*.py`, `raw/selftest/` |
| W06.3 준수 매핑 | 800-53 + CSF 2.0 + ISO/IEC 27001:2022(OLIR 직접 crosswalk) 완료. ISMS-P(선택) 미실행 | `raw/compliance/`, `generated/compliance_csf2.json`, `generated/compliance_iso27001.json`, `evaluation/p207/olir_map.py` |
| W06.4 회복력 표 | 완료 | `tab:resilience` |
| W06.5 사고 재구성 | 완료(새 측정 없음) | `generated/forensics_o2.json`, `tab:forensics` |
| W06.6 AI·데이터 보호 서술 | 완료 | Discussion 첫 절, Method, Data Availability |
| W07 통합과 쉬운 문장 | 완료. 제목 확정(D11, 2026-12-06): "Policy-Bound Execution for Post-Authorization Security: Rejecting Requests When Business Rules, Process Confinement, and Audit Disagree" | 네 판 PDF: `papers/build/207_prof_review/output/pbea_207_{preprint,electronics,korean,supplement}.pdf`(각 판 폴더에도 같은 이름으로 남음) |
| W08.1 플랫폼 범위 | 완료(내부 메모는 `decisions_207.md` D14) | Method, Limitations |
| W08.2 문헌 재확인 | 2027년 1월 말 예정 | — |
| W08.3 validator, matrix | 완료 | `evaluation/p207/validate_p207.py`, `test_validate_p207.py`, `claim_evidence_matrix.md` |
| W08.4 재현 패키지 | 완료: `ce51fca` 기준, 비밀·사용자 정보 검사 통과(홈 경로 28개 파일 치환), 격리 재생성 45개 파일 동일, validator·음성 fixture 통과. 패키지 69.9 MB(git 제외, `papers/build/207_prof_review/packages/`), sha256 `749677d5…` | `packages/package_report.json` |
| W08.5 release·Zenodo 절차서 | 완료(업로드와 DOI는 저자) | `docs/work_reports/pbea/207_prof_review/release_zenodo_procedure.md` |
| W09 preprint·투고 준비 | 저자 작업 대기(게시, 제출은 저자) | — |

## 3. 편차와 사고(모두 원시 기록 보존)

1. **T-flap 첫 실행**: 공격자가 전이 평면을 바꾸게 했더니 요청이 digest 검사에서 "오래된 client"로 거부될 뿐 교체가 한 번도 일어나지 않았다(160 trial 모두 0회, SF 0). supervisor는 digest 불일치를 일부러 치유하지 않기 때문이다. 기록(`flap_attempt1_transition.jsonl`)을 남기고, 증거 평면을 바꾸도록 선언한 수정(`selftest_spec.json` amendments)을 한 뒤 다시 실행했다. 본문에도 썼다.
2. **T-canon 첫 실행**: 시험 설계 오류 3건(스키마 상수 필드를 변이 대상으로 넣음, 순열 뒤 변이, uniqueItems가 중복 집합 원소를 거부)으로 실패했다. 시험을 고쳐 11/11 통과. 첫 로그 보존.
3. **B7 예상과 관측의 차이**: 예상은 `agent`와 `clerk` 모두 격리였지만 `agent`만 격리되었다. D1에서 `clerk`는 치유 전까지 trial당 identity 불일치 거부를 1건만 받아 기준(3건)에 못 미쳤다. matrix에 기록했다.
4. **B6-block의 예상하지 못한 결과**: D1, D6, O3의 금지된 읽기도 막았고(SF 0), v2를 선언한 D2, D5, O4에서 카탈로그 읽기를 오탐으로 거부했다. 본문 RQ5 절에 막은 경우와 대가를 함께 썼다.
5. **fuzz 대상 수정(실행 전)**: request 대상이 처음에는 정책 schema를 썼다. worker의 실제 요청 경로(serde_json 파싱 → 크기·깊이 제한 → `pbea205-request.json` → `Request205`)를 따르도록 고쳤고, jsonschema 버전과 기능 집합을 workspace와 같게 맞췄다(0.33.0, default features 끔). 동결 사양의 "strict JSON" 표현은 정책 경로에 해당한다. request 대상은 두 파서를 모두 돌린다(`fuzz_summary.json`의 note).
6. **OLIR crosswalk**: NIST OLIR API 조회는 자동 권한 판단에서 거부되어 중단했다. 800-53 → ISO 27001:2022 crosswalk는 저자가 브라우저로 내려받아 넣었고(2026-12-06), 그 파일로 ISO 열을 채웠다. 기존 참고문헌 항목 `nist2026olir`의 형식 오류(빈 booktitle, 연도)도 파일에 맞게 고쳤다.

## 4. 남은 일과 저자 결정이 필요한 점

- **저자 결정**: D3–D5(저자, 소속, 연구비, AI 공개 최종 확인), D13 사전 문의 발송(초안 제목 갱신함)(초안 `submission/presubmission_inquiry_draft.md`, 244단어).
- **저자 작업**: GitHub push와 release, Zenodo DOI(preprint 게시 때 진행하기로 함), preprint v1 게시(2027-02-02 전후), Electronics 투고(2027-02-05~10).
- **예정**: 2027년 1월 말 문헌 재확인(W08.2), preprint 게시일을 `\PBEAPreprintDate`에 입력, DOI 반영 후 `--final` 빌드.
- **선택 항목(미실행)**: W03.4 제품 실행(AppArmor·Tetragon 등; WSL2에는 securityfs가 없음), B6 agent 부분집합(GPU), T-evid P2(keyed chain), ISMS-P 대응.
- **심사 대응 메모**: 심사자가 WSL 밖 Linux 결과를 요구하면 수정 단계에서 대응한다(원고에는 쓰지 않음).

## 5. 산출물 위치

- 실험 코드: `projects/pbea/evaluation/p207/`(사양, 실행기, 분석, 증거 생성, validator, 패키지, fuzz 실행기), fuzz 대상: `crates/poa-protocol/fuzz/`, 정규화 시험: `crates/poa-protocol/tests/canon_207.rs`
- 원시 기록: `results/207_prof_review/raw/`(baselines, selftest, compliance)
- 생성 결과: `results/207_prof_review/generated/`(JSON, TeX; `numbers_207.tex`)
- 점검: `results/207_prof_review/qa/manuscript_checks.json`, `logs/build_summary.json`
- 근거표: `results/207_prof_review/claim_evidence_matrix.md`
- PDF(git 제외): `projects/pbea/papers/build/207_prof_review/output/`
