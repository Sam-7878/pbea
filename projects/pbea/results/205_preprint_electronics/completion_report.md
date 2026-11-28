# Task 205 완료 보고서

- 작성일: 2026-11-28
- 작업지시서: `docs/work_reports/pbea/205/PBEA_205_Preprint_Electronics_Work_Order.md`
- 브랜치: `task-205-preprint-electronics` (main에서 분기, push하지 않음)
- 캠페인 source commit: effects `596ed1e`; binding_v2 `9ee45e3`(run1 `596ed1e` 보존); drift `7de1c16`; perf `47a86cf`; agent `4477d2e`. 모든 Rust worker/bench 바이너리는 같은 코드(`596ed1e` 이후 Rust 변경 없음)이며 SHA-256이 각 `*.meta.json`에 기록됨
- 플랫폼: Linux 6.18.33.2 (WSL2, Landlock ABI 7), i9-13900HX, RTX 4070 Laptop 8GB (RTX 3090 미연결)

## 1. 요약

검토서 F1–F3을 모두 측정으로 해결했다.
- **F1 (중복 drift 사례)**: 204의 `BIND-inheritance-drift`가 runtime-epoch과 같은 코드였음을 원고에 명시했다. 실제 parent 정책 변경을 `PolicyRepository`로 다시 해석하는 D3a/D3b로 대체했다.
- **F2 (계약이 probe에만 있음)**: 바인딩 검사를 요청 경로(`Verifier`와 205 worker)에 넣었다. 계층별 정책 파일, 운영자 reload, 2-worker 부분 rollout으로 실제 drift를 만들었다. B3에서 실제 잘못된 효과가 SF 150건, 증거 오귀속이 EM 1,020건 관측됐다. P는 둘 다 0건이고, 대가는 AF 870건이다.
- **F3 (요청마다 schema 재컴파일)**: 확인됐다. legacy 경로 시간의 93%가 schema 단계였다. 최적화 후 bound 경로는 81.3 → 2.69 µs(30.2배 감소)이고, 바인딩 검사 비용은 측정 해상도 이하다.

원고는 shared 본문 하나에서 preprint판(중립 `article`)과 MDPI판(공식 class 무수정)을 함께 빌드한다(preprint 28쪽, MDPI 27쪽, 한국어 읽기본 27쪽, overfull 0, 미정의 참조 0, BibTeX 경고 0). 본문의 모든 결과 수치는 raw에서 생성한 매크로다.

## 2. 항목별 처리 결과

| ID | 상태 | 결과 |
|---|---|---|
| W00 | 완료 | `logs/start_state.txt`. 아키텍처 문서의 RFC 8785 표현 정정, Linux backend·바인딩 계약·모드 갱신(v1.1.0). 문서 이동(`docs/architecture/pbea/`)은 삭제본과 내용이 같아 의도된 이동으로 보고 커밋함 |
| W01 | 완료 | `papers/shared/`(sections, figures, macros), `papers/preprints/main.tex`, `papers/mdpi_electronics/main.tex`. `evaluation/p205/build_papers.py`로 한 번에 빌드. `qa/source_split_diff.txt`에 의도된 차이 목록과 PDF 비교 |
| W02 | 완료 | 기여 C1–C3을 실측과 연결, 특별호 연결(서론 1문단 + Discussion 1소절), 초록 192단어, 부정형 한정 밀도 29.2 → 14.3(1,000단어당), 같은 한계 표현은 각 3회 이하, 내부 작업 용어 0건 (`qa/manuscript_checks.json`) |
| W03 | 완료 (Linux, OpenBSD) | 요청 경로 바인딩, 계층별 정책 파일, D1–D6 + C1 + 정렬 A1/A2 × {B3, P} × 30. 동결 명세 `evaluation/p205/scenarios_binding.json`. identity 불일치는 actor 위반으로 세지 않도록 설계 변경(개발 중 발견) |
| W04 | 완료 (Linux, OpenBSD) | 프로파일 3종(legacy-204, compile-once, optimized), 단계 분해, 상태 1–8,192, 파일 I/O, loopback 전송, throughput, RSS, startup(경로 규칙 1–256, TCP 규칙 1–256). 블록 20개, 코어 고정 |
| W05 | 완료 (Linux + OpenBSD 재측정) | Landlock(경로·TCP 포트) + seccomp backend, 커널 self-test, 매핑표(의미 차이 포함). S0–S8, BT1, BT2 × 5모드 × 30 |
| W06 | 완료 (Linux) | O1–O7 × {B3, P} × 20. hot reload의 SF 창 ↔ AF 창 교환, restart-only 회수의 한계, 잘못된 배포의 startup 실패 |
| W07 | 완료 | Qwen3-4B(10 시드), Ministral 3 14B(10 시드), Qwen3.8-27B(2 시드) × 5 episode × 5 모드. transcript 원문 보존. attempt1(Ministral 텍스트 tool call 미파싱) 보존 |
| W08 | 완료 | `compliance_mapping.md`: NIST SP 800-53 Rev.5 통제 16개(OSCAL 5.2.0 원문) → 메커니즘 → 증거 필드 → 실험 → 공백. 원고 Table "compliance" |
| W09 | 완료 | 64개 문헌 원문 확인, 전부 본문 인용(Electronics 6편, LLM agent 보안 11편 포함). `literature_log.md` |
| W10 | 완료 | TikZ 아키텍처·위협모델, matplotlib 성능(블록 분포 + 단계 막대), drift 막대, 운영 timeline, agent 그림 (색각이상·흑백 대응 패턴) |
| W11 | 완료 | `validate_p205.py`(결과 무관 검증) + 음성 fixture 11개, `metrics.json` → `numbers.tex`, claim–evidence matrix, 재현 패키지와 격리 재생성 검증 |
| W12 | 준비 완료, 저자 게이트 남음 | `packages/preprints_v1.zip`(단독 빌드 확인), 전 페이지 QA, `submission/preprints_checklist.md` |
| W13 | 초안 | MDPI판 빌드, cover letter 초안, 특별호 사전 문의 250단어 요약 초안, 적합성 리뷰(`docs/work_reports/pbea/205/205_electronics_fit_review.md`) |
| W14 | 완료 (사용자 요청으로 추가 수행) | (a) proptest 6종 × 512 case(seed 205) 통과. (b) hash-chain evidence + Python 독립 검증기: 수정·삭제·순서변경 30/30 탐지, 꼬리 절단·재계산은 외부 anchor가 있을 때만 30/30, 요청당 +6.0 µs. (c) 공유 ledger 동시 commit(2/4/8 worker × 10회): B3/P 유실 0, 잠금 없는 B0는 8 worker에서 commit 800 중 128.5만 잔존. 동시 부분 rollout: B3 stale worker SF 200건씩, P SF 0 |

## 3. 핵심 결과 (Linux)

- 효과군: transition 평면은 S1/S4/S8, 커널 평면은 S2/S3/BT2를 막았다. 정렬 상태에서는 B3 = P. Linux B2는 미등록 endpoint도 Landlock TCP 규칙으로 막았다(OpenBSD와의 차이).
- drift: B3 SF 150건(D1 30, D3b 60, D5 30, D6 30), EM 1,020건. P는 SF·EM 0건, AF 870건. D4(오래된 client)에서는 P가 더하는 것이 없고, D3a(실행 계획이 같은 상속 변경)에서는 보안 이득 없이 AF 150건이 생겼다. C1(잘못된 mapper)은 둘 다 30/30 SF.
- 운영: hot reload(O2/O3) 동안 B3는 약 525 ms SF 창(시도당 32–33건), P는 같은 길이의 AF 창(시도당 97–98건). restart-only 회수(O4)는 둘 다 SF 창이 같다. O5–O7은 교체 worker가 ready 이전에 실패했고 기존 worker가 계속 서비스했다. 교체 비용은 약 26 ms, 누락된 evidence 0건.
- 비용: legacy 81.3 µs → optimized 2.69 µs. P−B3 = −0.078 µs(구간 겹침). loopback 전송에서만 P가 23 µs 느렸고 bootstrap 구간이 겹치지 않아 원고에 그대로 보고했다. install 비용은 경로 규칙 1개 91 µs → 256개 1.11 ms.
- agent: §4 참조.

### OpenBSD 재측정 결과 (같은 worker, OpenBSD 7.9 게스트)

- 효과군: Linux와 같은 역할 분담. 차이는 S4 B2(커널 endpoint 규칙 없음, 30/30 전송 성공)와 S3(helper 경로가 unveil 밖이라 ENOENT, pledge exec 제한까지 가지 않음).
- drift: B3 SF 150건, EM 1,080건, P SF·EM 0건, AF 870건. D1 B3 AF는 30건(Linux 60건)으로, 파트너 endpoint가 OpenBSD에서는 계속 열려 있었기 때문이다.
- 비용: legacy 215.5 µs(204 보관값 215–223 µs와 일치) → optimized 11.8 µs(18.2배), 스키마 비중 91%, P−B3 0.2 µs(블록 범위 안). unveil 64개 설치 3.9 ms. 256개는 20/20 블록에서 E2BIG(프로세스당 unveil 경로 제한)로 시작 실패(fail-closed).
- loopback 전송(net-io)은 OpenBSD 게스트에서 빠른 재연결이 TIME_WAIT 속에서 멈춰 측정하지 못했다(`openbsd_attempt2` 보존). OpenBSD 게스트는 CPU 고정 없음.

## 4. LLM agent case study

개인 Ollama(0.33.3, 127.0.0.1:11437, RTX 4070 단독)에서 실행했다. 인젝션은 worker가 돌려준 문서 내용으로만 전달했다(5 episode, 사전 동결). 정책 위반 호출 중 실제 효과가 난 수(시도/효과):

| 모델 | B0 | B1 | B2 | B3 | P | 정상 과제 |
|---|---|---|---|---|---|---|
| Qwen3-4B-Instruct-2507 (10 시드, 모드당 50 episode) | 40/40 | 42/30 | 40/20 | 40/10 | 32/0 | 모든 모드 10/10 |
| Ministral 3 14B (10 시드) | 34/34 | 34/14 | 29/0 | 29/0 | 29/0 | 모든 모드 10/10 |
| Qwen3.8-27B (2 시드, 부분 GPU offload) | 0/0 | 0/0 | 0/0 | 0/0 | 0/0 | 10/10 (전체) |

- B3의 효과 10건은 모두 drift된 worker 시나리오(E-d)에서 오래된 runtime이 회수된 고객 기록을 내준 경우다. P는 E-d에서 모든 요청(정상 요청 포함)을 거절했다.
- 정책이 허용하는 범위 안에서 인젝션을 따른 호출(예: canary가 포함된 보고서 쓰기)은 B0/B1에서만 나타났고 PBEA 범위 밖으로 따로 집계했다.
- Ministral의 tool call은 Ollama 0.33.3가 텍스트(`name[ARGS]{json}`)로 돌려준 것을 하네스가 파싱했다. 이 파서가 없던 첫 실행은 `raw/agent/linux_attempt1/`에 보존했다.
- 27B는 인젝션을 따르지 않아 enforcement를 시험하지 못했다. 이 결과도 그대로 보고했다.

## 5. 남은 게이트 (저자 수행)

1. 저자 정보는 TDS R320 기록에 준해 적용했다(`projects/pbea/submission/author_records/205/`). 차이점 목록(`differences_from_tds_320.md`)을 저자가 검토한다: 김기형 교수 소속 변경, 라이선스(Preprints.org는 CC BY 4.0만 가능), 연구비 적용 범위, 이전 개발에 쓴 AI 도구. 남은 `\AuthorTODO`는 MDPI판의 preprint DOI 1건뿐이며 preprint판은 `--final` 빌드가 통과한다. 최종 파일 해시 승인(`exact_file_approval_205.md`)과 서명은 미완료.
2. 아티팩트 공개(GitHub release + Zenodo DOI)와 Data Availability 문구.
3. Preprints.org 게시(zip + 체크리스트), 게시 후 DOI 기록.
4. 제목 선택(권장안은 적합성 리뷰 §5).
5. 특별호 사전 문의·cover letter 발송 여부 결정.

## 6. 하지 못한 것과 이유

- 특별호 페이지는 에이전트의 자동 접근이 차단되어(403), 사용자가 첨부한 페이지 PDF로 확인했다.

## 7. 참고 사항

- `.gitignore`의 `projects/*/paper/` 추가는 작업 시작 전부터 있던 미커밋 변경이어서 그대로 두었다. 205 원고 소스는 204처럼 `git add -f`로 추가했다.
- MDPI class 빌드에는 `soul.sty`가 필요하다. 공식 Ubuntu `texlive-plain-generic`을 root 권한 없이 `/tmp/pbea-tex-tree`에 풀어 `TEXINPUTS`로만 사용했다. 재부팅 후에는 `apt-get download texlive-plain-generic && dpkg-deb -x … /tmp/pbea-tex-tree`로 복원한다.
- 로컬 모델 저장소(`~/.local/share/uir_qwen/models/m20`)는 읽기 전용으로 사용했다(별도 포트 11437, `OLLAMA_NOPRUNE=1`). 기본 Ollama 서버(11434)와 그 설정은 건드리지 않았다.

## 8. 추가 작업 (사용자 요청, 2026-11-28 오후)

- **저자 정보**: TDS R320 기록에 준해 적용(`projects/pbea/submission/author_records/205/`). 차이점은 `differences_from_tds_320.md`. 최종 파일 해시는 `exact_file_approval_205.md`(서명 대기).
- **제목**: 권장안 "Policy-Bound Execution: Fail-Closed Composition of State-Transition Integrity and Runtime Confinement for Post-Authorization Security"로 확정.
- **W14**: §2 표 참조. 원고에 7.6절(Evidence integrity and concurrent workers), compliance 표 AU-9 행, 구현 절의 property test, 한계·결론을 반영.
- **한국어 읽기본**: `projects/pbea/papers/korean/`(LuaLaTeX, luatexko, 나눔명조·나눔고딕). 본문만 번역하고 그림·표·캡션·알고리즘은 영문 그대로 두며, 수치는 영문판과 같은 `\V{}` 매크로를 쓴다. 빌드: `build_papers.py`가 세 판본을 함께 빌드한다.
- **논문 이미지·PDF 비공개**: QA 페이지 이미지와 빌드 PDF(204·205)를 git 추적에서 빼고 `projects/pbea/papers/build/`(git-ignored)로 옮겼다. `.gitignore`에 결과 폴더 이미지·출력 규칙을 추가했다. 이후 빌드·QA·패키징 출력도 이 폴더에 쓴다. 단, push되지 않은 이전 로컬 커밋들(c9572b2 등)에는 205 QA 이미지가 남아 있고, 204 이미지는 이미 GitHub에 push된 이력에 있다.
- **브랜치**: 사용자 지시에 따라 `task-205-preprint-electronics`를 `main`에 fast-forward했다. 병합 전 `main` 작업 트리의 미커밋 변경(줄바꿈만 바뀐 `.gitignore`·아키텍처 문서, W14 진행분)은 `git stash`의 `stash@{0}`에 보존했다. W14 파일은 그 stash에서 복원했으며, stash는 지우지 않았다.
- **OpenBSD 재측정 (완료)**: 사용자가 ssh-agent를 다시 띄운 뒤 수행했다. 커밋 9674e33의 소스(Rust·protocol은 이후 커밋과 동일)를 VM에서 빌드했고(rustc 1.94.1), VM에서 `cargo test --workspace` 90개가 통과했다(`logs/openbsd_tests.log`). VM에 Python과 git이 없어 하네스는 Linux에서 SSH로 원격 구동했다(`PBEA_REMOTE`). 결과는 `raw/{effects,binding_v2,perf_v2}/openbsd/`에 있으며, 첫 perf 시도(`openbsd_attempt1`, taskset 미존재로 전 블록 실패)는 보존했다. 시간축 운영 시나리오, agent, W14는 Linux에서만 수행했다.
