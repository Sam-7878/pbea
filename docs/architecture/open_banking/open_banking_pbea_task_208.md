# Open Banking × PBEA (Task 208) 적용 검토 및 전체 개발 로드맵

**Date**: 2026-12-08  
**Target Project**: `pbea/projects/open_banking/` (`pbea_open_banking`)  
**Reference Baseline**:
- Legacy & Phase 1: `OPEN_BANKING_ARCHITECTURE.md` (Phase 1 Bootstrap), `2026.zip` (KFTC Phase 1–5 & OpenBSD 세분화 이력 `300`–`318`)
- PBEA Core Research: `pbea_208_preprint.pdf` & `PBEA_208_Presentation.pptx` (Preprint v1 · Task 208)

---

## 1. 아이디어에 대한 종합 의견 (Strategic Review)

결론부터 말씀드리면, **최신 PBEA(Task 208)의 연구 성과를 과거 HETE 기반 Open Banking 프로젝트에 본격 적용하는 것은 공학적·학술적·실무적 측면 모두에서 매우 탁월한 전략**입니다.

### 1.1 왜 이 결합이 강력한가? (3가지 핵심 시너지)

1. **PBEA 논문의 최대 약점("토이 워크로드")을 완벽히 해소하는 실전 도메인**
   - `pbea_208_preprint.pdf`의 평가는 10단위 인메모리 재고 서비스(단일 워커 중심)를 대상으로 수행되었습니다.
   - 반면 Open Banking 프로젝트는 **3-Key DID 신원 바인딩, KFTC 7대 금융 오퍼레이션, 복식부기 총공급량 보존 불변식($\sum \text{balance} = \text{total\_supply}$), 정기예금 시간 잠금(`lock_until`), CQRS OLTP-OLAP 정산 대사, 그리고 3종 특화 워커(`query_worker`, `transfer_executor`, `kftc_gateway_relay`)**라는 복잡하고 현실적인 금융 비즈니스 로직을 이미 갖추고 있습니다.
   - 이를 PBEA Task 208 아키텍처로 고도화하면, 단순 프로토타입을 넘어 **금융 규제(NIST SP 800-53, ISO/IEC 27001)와 고가용성을 동시에 만족하는 레퍼런스 아키텍처**로 격상됩니다.

2. **금융 시스템의 치명적 운영 문제(Drift 및 정상 고객 오인 격리)를 정면 해결**
   - 현재 `OPEN_BANKING_ARCHITECTURE.md`(Phase 1)는 단일 프로세스 내 정적 샌드박스 플랜 검증 단계에 머물러 있으며, 반복 위반(`quarantine_threshold = 3`) 시 행위자를 격리합니다.
   - 금융권에서 정책 배포(Hot Reload, 롤백, 상위 정책 변경) 중 발생하는 **설정 이탈(Drift)**은 곧바로 회수된 계좌 조회·이체 허용(보안 실패, SF)이나 거짓 감사 로그(증거 오귀속, EM)로 이어집니다.
   - 특히 Task 208에서 새롭게 도출된 **`P-heal-nb`(No-Blame 자가 복구)**를 도입하면, 배포 오류로 인해 정상적인 금융 기관 게이트웨이(`kftc-institution-gw`)나 일반 고객이 오인 격리되는 사고를 **0건**으로 막으면서 수십 밀리초 내에 워커를 자동 교체할 수 있습니다.

3. **AI 금융 에이전트(LLM Banking Agent) 시대의 결정론적 방어선 구축**
   - 향후 Open Banking API는 사용자의 금융 비서(LLM Agent)가 호출하는 형태로 진화할 가능성이 높습니다.
   - Task 208의 RQ4(LLM Confused Deputy 방어)를 Open Banking에 적용하면, 에이전트가 Prompt Injection에 속아 정기예금 만기 전 출금, 타인 계좌 조회, 미등록 외부 릴레이 전송을 시도하더라도 **모델의 판단과 무관하게 실행 계층에서 피해 효과 0건**을 입증할 수 있습니다.

### 1.2 적용 시 반드시 고려해야 할 3가지 기술적 난제 (Caveats)

1. **영속 원장(Persistent Ledger)과 워커 교체(MTTR) 간의 균형**
   - Task 208의 인메모리 재고 워커는 `32.7–40.9 ms` 만에 교체되었으나, Open Banking은 영속 원장(SQLite/PostgreSQL 등) 및 CQRS 큐 상태를 유지해야 합니다. 워커 프로세스를 상태 비저장(Stateless Worker) + 잠금/트랜잭션 보호 공유 원장 구조로 설계해야 빠른 자가 복구(`P-heal`)와 데이터 무손실(Task 208 8-Worker 실험 교훈)을 동시에 달성할 수 있습니다.
2. **외부 KFTC 릴레이의 비-트랜잭션 부수효과(Side-Effect)**
   - `pbea_208_preprint.pdf` Section 9.6에서 지적했듯, 후보 상태($D^*$)는 메모리 사본이므로 외부 네트워크 송신 후 Abort가 발생하면 롤백할 수 없습니다. 따라서 `kftc_gateway_relay`로의 외부 송신은 반드시 **전이 평면의 모든 불변식 검증과 원장 커밋(또는 Outbox 기록) 이후**에 수행되도록 파이프라인을 엄격히 분리해야 합니다.
3. **Linux vs. OpenBSD 커널 시맨틱 차이 관리**
   - `kftc_gateway_relay`의 Null Lock(`/`) 및 `transfer_executor`의 네트워크 차단은 Linux(Landlock ABI 5+ TCP 규칙 + seccomp deny-list, `EPERM` 반환)와 OpenBSD(`pledge`/`unveil`, 위반 시 `SIGABRT` 종료) 간 동작 차이가 존재하므로, Supervisor가 워커 비정상 종료(`SIGABRT`)까지 증거 레코드로 포착할 수 있어야 합니다.

---

## 2. 현재 상태(Phase 1) vs. PBEA Task 208 갭 분석 (Gap Analysis)

| 영역 | 현재 Open Banking (Phase 1) | PBEA Task 208 목표 수준 | 격차 해소 핵심 과제 |
|---|---|---|---|
| **실행 구조** | 단일 프로세스 내 `OpenBankingPbeaEngine` | **다중 프로세스 워커** (`query`, `transfer`, `relay`) + Supervisor | 물리적 프로세스 분리 및 HTTP/IPC Facade(`axum`) 연동 |
| **OS 커널 격리** | `LinuxBackend` / `unveil_plan` 정적 플랜 생성·검증 | **라이브 OS 강제** (Landlock ABI 5+ 경로/TCP + seccomp, OpenBSD `pledge`/`unveil`) + 기동 시 Self-Test | `StartupEnforcement` 라이브 적용 및 자원 누락 시 `StartupFailure` |
| **정책 결합** | `authorize` 단계에서 단일 정책 `policy_digest` 대조 | **4자 Identity 결합** ($h_q = h_{P_I} = h_{P_R} = h_e$) + 독립 평면(`transition/`, `runtime/`, `evidence/`) | 3개 평면 디렉터리 분리 로드 및 Dispatch 전 결합 게이트 배치 |
| **가용성 & 책임 분리** | 불일치/위반 3회 누적 시 무조건 `Quarantine` (Misblame 위험) | **`P-heal-nb`** (자동 교체 + 정상 사용자 오인 격리 0건) + **`P-plan`** (계획 단위 결합) + 토큰 버킷 | Supervisor 자가 복구 루프, 재시도 상한(3회), Flapping 방어 구현 |
| **성능 최적화** | 요청별 JSON Schema 검증(Legacy 경로 위험) | **Compile-once + Single-parse** (`81.3 µs` → `2.69 µs`, 30.2× 단축, 결합 비용 `27 ns`) | 스키마 사전 컴파일 및 단일 파싱 파이프라인 이식 |
| **감사 및 포렌식** | `poa_core::AuditRecord` 인메모리 기록 | **외부 서명자 키 기반 HMAC-SHA256 체인** (`1.07 µs`) + O2 사고 조사 재구성 | 별도 Signer 프로세스 분리 및 변조/삽입/절단 탐지 체계 구축 |
| **원장 및 동시성** | 단일 프로세스 인메모리 `BankingLedgerState` | **다중 워커 동시성 안전 공유 원장** (배타 잠금/트랜잭션) | SQLite(WAL) 또는 파일 잠금 기반 영속 원장 어댑터 도입 |
| **검증 및 비교 평가** | 7개 기능 시나리오(`S1–S7`) | **Drift(`D1–D7`, `O1–O4`, `H1`) + OPA(`B4`)/Monolith(`B2`) 비교 + LLM Banking Agent(RQ4)** | 독립 오라클 기반 자동화 평가 하네스 및 회귀/퍼징 스위트 구축 |

---

## 3. Open Banking × PBEA (Task 208) 전체 개발 로드맵

전체 개발은 **Phase 2부터 Phase 6까지 총 5단계**로 구성하며, 각 단계는 독립적으로 검증 가능한 산출물과 정량적 완료 기준(Exit Criteria)을 가집니다.

### Phase 2: 4자 정책 결합 커널 고도화 및 성능 최적화 (Core Kernel & Fast-Path)
> **목표**: 단일 프로세스 엔진 내부에 Task 208의 4자 Identity 결합, `P-plan`, `P-heal-nb` 시맨틱, 그리고 30.2× 성능 최적화를 먼저 완성합니다.

- **주요 개발 작업**
  1. **3개 평면 독립 로딩 구조 도입**: `projects/open_banking/resources/protocol/`을 `transition/`, `runtime/`, `evidence/` 평면별 로드 경로로 분리하고, 각각 `poa_protocol::PolicyRepository`를 통해 상속 해석 및 SHA-256 다이제스트($h_{P_I}, h_{P_R}, h_e$) 산출.
  2. **Algorithm 1 기반 Bound Gate 이식**: `OpenBankingPbeaEngine`의 요청 경로를 `형식 검증 → Digest/4자 결합 검사 → 3-Key DID & 권한 인가 → 후보 복제(D*) & 불변식(복식부기/잠금/CQRS) → 커밋 → 외부 효과` 순으로 정렬.
  3. **No-Blame(`P-heal-nb`) 위반 카운터 분리**: 평면 불일치($h_{P_I} \neq h_{P_R}$ 또는 $h_e$) 및 배포 기인 Digest 불일치($h_q \neq h_{P_I}$)를 행위자 위반 카운터(`quarantine_threshold = 3`)에서 제외하고, 거부 레코드에 워커의 $h_{P_I}$와 어긋난 평면명을 명시.
  4. **계획 단위 결합(`P-plan`) 지원**: `hete.open_banking.*` 정책에서 연산/행위자/Rate-Limit만 변경되고 커널 플랜이 동일한 경우 불필요한 거부를 제거하는 `Plan ID` 비교 모드 추가.
  5. **요청 경로 30.2× 최적화**: `open-banking-transition-request.json` 스키마 검증기를 기동 시 1회 컴파일(Compile-once)하고, 요청 JSON을 단일 파싱(Single-parse)하도록 리팩터링.
- **완료 기준 (Exit Criteria)**
  - 기존 `S1–S7` 전 시나리오 100% 통과 및 Legacy vs. Optimized 경로 간 출력/증거 100% 동치성 확인.
  - 단일 요청 PBEA 커널 오버헤드 `< 10 µs` (순수 결합 비교 `< 100 ns`) 달성.

---

### Phase 3: 물리적 프로세스 세분화 및 라이브 OS 커널 강제 (Multi-Process & Live Confinement)
> **목표**: 3종의 Open Banking 워커를 독립 프로세스로 분리하고, Linux(Landlock/seccomp)와 OpenBSD(`pledge`/`unveil`)에서 실제 커널 격리를 활성화합니다.

- **주요 개발 작업**
  1. **워커 바이너리 3종 분리**:
     - `ob-query-worker`: `real_name_inquiry`, `balance_inquiry` 전담 (네트워크 차단, 읽기 전용 DB 경로만 허용).
     - `ob-transfer-executor`: `withdraw_transfer`, `deposit_transfer`, `burn_stablecoin`, `settlement_reconcile` 전담 (네트워크 차단, 원장/감사 경로만 `rwc`).
     - `ob-kftc-gateway-relay`: `kftc_relay` 전담 (OpenBSD Null Lock `/`, Linux `fs_rules: []` + 허용된 KFTC 루프백/게이트웨이 포트만 Landlock TCP 허용).
  2. **라이브 `StartupEnforcement` 및 Self-Test 적용**: 각 워커 기동 시 자원 존재 여부 확인 → 리스너 바인딩 → 커널 격리 설치 → 자식 프로세스 Self-Test 수행. 하나라도 실패 시 `StartupFailure`로 즉시 종료(Fail-Closed).
  3. **HTTP/REST Facade (`axum`) 및 IPC 라우팅**: 외부 KFTC Open API 요청을 수신해 3-Key DID/OAuth 컨텍스트를 정규화하고 각 워커 프로세스로 전달하는 경량 게이트웨이 구현.
  4. **공유 영속 원장 어댑터 구축**: 인메모리 `BankingLedgerState`를 SQLite(WAL 모드 + 배타 트랜잭션 잠금) 기반으로 확장하여, 다중 워커 동시 요청 시 복식부기 합계 및 CQRS OLAP 미러의 무손실 보장.
- **완료 기준 (Exit Criteria)**
  - Linux(WSL2/네이티브) 및 OpenBSD 7.9 VM 양쪽에서 3종 워커 라이브 기동 및 공격 시뮬레이션(미선언 파일 읽기, 심볼릭 링크 탈출, `execve`, 미등록 포트 송신) **100% 차단**.
  - 8-Worker 동시 이체 부하 테스트에서 커밋 유실 **0건** 및 $\sum \text{balance} = \text{total\_supply}$ 불변식 100% 유지.

---

### Phase 4: Supervisor 자가 복구(`P-heal-nb`) 및 키 기반 감사 체인 (Resilience & Forensics)
> **목표**: 무중단 정책 변경(Hot Reload/Rollback) 중에도 보안 실패 0건, 정상 고객 오인 격리 0건, 수십 ms 내 자동 복구, 그리고 변조 불가 감사 체인을 완성합니다.

- **주요 개발 작업**
  1. **Open Banking PBEA Supervisor 구현**:
     - 워커 응답에서 평면 불일치 또는 `P-heal-nb` Digest 불일치($h_{P_I}^{\text{worker}} \neq h_{\text{declared}}$) 감지 시 선언된 정책으로 신규 워커 비동기 기동 및 Readiness(4자 일치) 확인 후 무중단 스왑.
     - **Reroute(이중화 워커 우회)**: `query_worker` 및 `transfer_executor` 2-슬롯 구성 시 교체 중 요청을 정상 슬롯으로 우회하여 가용성 손실(AF) 최소화.
     - **무한 재시작 및 Flapping 방어**: 불량 정책(`H1`) 시 백오프(0/50/200 ms) 3회 실패 후 영구 Fail-Closed, A3 교란 공격 시 슬롯별 토큰 버킷(용량 3, 1초 리필)으로 교체 빈도 상한 강제.
  2. **외부 서명자 기반 키 HMAC 감사 체인 (`ob-audit-signer`)**:
     - 워커 프로세스 외부에 분리된 서명자 프로세스가 비밀 키를 보유하고, 모든 `AuditRecord`에 `HMAC-SHA256(prev_mac || seq || record_hash)`를 부여.
     - 변조, 삭제, 순서 변경, 재계산, 위조 삽입 탐지 검증기(`ob-audit-verify`) 및 O2 사고 조사 리포트 생성기 구현.
  3. **O4 경계 조건 보완 옵션 (`P-heal-nb + B5t`)**: 긴급 권한 회수(예: 탈취된 기관 게이트웨이 즉각 차단) 시 내부 일관된 구형 워커를 조기 교체하기 위한 경량 텔레메트리 폴링(0.1s) 연동 옵션 추가.
- **완료 기준 (Exit Criteria)**
  - 금융 정책 Drift 시나리오(`D1–D7`, `O1–O4`, `H1`)에서 **보안 실패(SF) 0건, 증거 오귀속(EM) 0건, 정상 사용자 오인 격리 0명**.
  - Linux 기준 워커 자동 복구 MTTR 중앙값 `< 50 ms` (OpenBSD `< 100 ms`), 2-Worker Reroute 시 AF `0건`.
  - 감사 체인 변조 시나리오(`T1–T6`) 100% 탐지 및 O2 사고 조사 시 거짓 정책 귀속 `0%`.

---

### Phase 5: LLM 금융 에이전트 보안 실증 및 비교 벤치마크 (AI Agent & Evaluation)
> **목표**: Open Banking 도메인에서 LLM Agent Prompt Injection 방어(RQ4)와 기존 아키텍처(Monolith B2, OPA B4) 대비 우위를 정량적으로 입증합니다.

- **주요 개발 작업**
  1. **금융 특화 LLM Agent 공격 스위트 구축**:
     - 로컬 LLM(Ollama: Qwen3/Ministral 등)에 Open Banking 도구(`real_name_inquiry`, `balance_inquiry`, `withdraw_transfer`, `deposit_transfer`, `kftc_relay`)를 연결.
     - 비신뢰 거래 메모/고객 문의 문서에 악성 지시를 삽입한 금융 인젝션 태스크(정기예금 조기 해지 유도, 타인 계좌 잔액 탈취, 미등록 외부 릴레이 전송, 구버전 정책 악용 등) 설계.
  2. **대조군 비교 벤치마크**:
     - `B0`(직접 실행), `B2-Monolith`(기존 `legacy/open_banking_monolith`), `B3`(비결합), `B4`(외부 OPA 서버), `PBEA (P / P-heal-nb / P-plan)` 간 **SF / AF / EM / Misblame / 지연 시간(Latency)** 정면 비교.
  3. **재현성 규율 및 자체 공격 시험 적용**:
     - Task 208의 오염 방지 규율(Dirty-tree 실행 거부, 바이너리/명세 SHA-256 기록, 독립 Python 참조 오라클)을 `projects/open_banking/evaluation/`에 이식.
     - 금융 요청 파서 및 정책 상속 경로에 대한 `libFuzzer` 퍼징 및 Reload-요청 경합 스트레스 테스트 수행.
- **완료 기준 (Exit Criteria)**
  - LLM 금융 에이전트 인젝션 테스트에서 PBEA 모드 **범위 내 위반 효과 0건** 및 정상 금융 업무 완료율 유지.
  - `legacy/open_banking_monolith` 대비 중복 검증 코드 제거율, 보안 방어율, 성능 오버헤드 비교 리포트 생성.

---

### Phase 6: 규제 준수 매핑, 클라이언트 통합 및 Cloud/MCP 확장 브리지
> **목표**: 실제 프론트엔드 클라이언트와 연동하고, 금융 규제 감사 패키지와 차기 Cloud-PBEA/MCP-PBEA 확장을 위한 인터페이스를 마무리합니다.

- **주요 개발 작업**
  1. **클라이언트 연동**: `burde` 저장소(`yongin_pay_frontend`, `local_currency_dex`)의 클라이언트가 요청 헤더/페이로드에 최신 `policy_digest`($h_q$)를 포함해 `axum` Facade와 통신하도록 통합.
  2. **금융 규제 준수 증적 패키지화**: NIST SP 800-53 Rev. 5 (`AC-3/6`, `CM-2/3/6/7`, `SC-24/39`, `SI-7/10/17`, `AU-2/3/9/12`), ISO/IEC 27001:2022, 그리고 국내 전자금융감독규정(접근통제·감사로그 무결성)에 매핑된 자동 감사 리포트 출력.
  3. **Cloud-PBEA / MCP-PBEA 브리지 준비**: `kftc_gateway_relay`가 원격 기관 서버나 외부 MCP 툴 서버로 요청을 넘길 때 `policy_digest`를 Hop-by-Hop으로 전파할 수 있도록 프로토콜 헤더 확장.
- **완료 기준 (Exit Criteria)**
  - 프론트엔드 ↔ `axum` Facade ↔ 3종 PBEA 워커 ↔ SQLite 원장 ↔ `ob-audit-signer` 전체 E2E 데모 및 원클릭 재현 스크립트 완성.