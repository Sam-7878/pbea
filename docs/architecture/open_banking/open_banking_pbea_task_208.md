# Open Banking × PBEA (Task 208) + Cosmos/CosmWasm × mORMot 2 적용 검토 및 전체 개발 로드맵

**Date**: 2026-12-08 (Updated: 2026-12-09)  
**Target Project**: `pbea/projects/open_banking/` (`pbea_open_banking`) + 공용 확장 `pbea/extensions/mormot2_cosmos_mirror/`  
**Reference Baseline**:
- Legacy & Phase 1–3 구현·검증 결과: `OPEN_BANKING_ARCHITECTURE.md`, `2026.zip` (KFTC Phase 1–5 & OpenBSD 세분화 이력 `300`–`318`), `projects/open_banking/results/001_hete_migration_and_pbea_bootstrap/report.md`, `002_phase2_binding_and_fastpath/report.md`, `003_phase3_multiprocess_and_confinement/report.md` (**Phase 3 구현 및 WSL2 검증 완료 · 리뷰 대기**)
- PBEA Core Research: `pbea_208_preprint.pdf` & `PBEA_208_Presentation.pptx` (Preprint v1 · Task 208)
- 공용 Cosmos × mORMot 2 설계: `docs/architecture/cloud_pbea/pbea_mormot_2_cosmos.md` (`pbea_cosmos_mirror` v1.0.0)
- 검증된 로컬 툴체인 (WSL2 Ubuntu 26.04.1):
  - `mORMot2` (`master` @ `3dac94507`, `FPC 3.2.2`, `Lazarus 4.4`, 정적 `sqlite3.o` 3.51.2)
  - `wasmd` (`v0.70.6` @ `d1d8db6c`, `cosmos-sdk v0.54.0`, `cometbft v0.39.0`, `wasmvm/v3 v3.0.10`)
  - `cosmos-sdk` (`main` @ `0e8ec9ea68`, `v0.55.0`), `cosmwasm-check 3.0.12`, `rustc 1.100.1` + `wasm32-unknown-unknown`

---

## 1. 아이디어에 대한 종합 의견 (Strategic Review)

결론부터 말씀드리면, **최신 PBEA(Task 208)의 연구 성과에 Cosmos SDK/CosmWasm 온체인 신뢰 앵커와 Synopse mORMot 2 단방향 미러링 엔진을 결합하여 과거 HETE 기반 Open Banking 프로젝트에 본격 적용하는 것은 공학적·학술적·실무적 측면 모두에서 매우 탁월한 전략**입니다.

### 1.1 왜 이 결합이 강력한가? (4가지 핵심 시너지)

1. **PBEA 논문의 최대 약점("토이 워크로드")을 완벽히 해소하는 실전 도메인**
   - `pbea_208_preprint.pdf`의 평가는 10단위 인메모리 재고 서비스(단일 워커 중심)를 대상으로 수행되었습니다.
   - 반면 Open Banking 프로젝트는 **3-Key DID 신원 바인딩, KFTC 7대 금융 오퍼레이션, 복식부기 총공급량 보존 불변식($\sum \text{balance} = \text{total\_supply}$), 정기예금 시간 잠금(`lock_until`), CQRS OLTP-OLAP 정산 대사, 그리고 3종 특화 워커(`ob-query-worker`, `ob-transfer-executor`, `ob-kftc-gateway-relay`)**라는 복잡하고 현실적인 금융 비즈니스 로직을 이미 갖추고 있습니다.
   - 이를 PBEA Task 208 아키텍처로 고도화하면, 단순 프로토타입을 넘어 **금융 규제(NIST SP 800-53, ISO/IEC 27001)와 고가용성을 동시에 만족하는 레퍼런스 아키텍처**로 격상됩니다.

2. **금융 시스템의 치명적 운영 문제(Drift 및 정상 고객 오인 격리)를 정면 해결**
   - Phase 2–3 구현을 통해 3개 평면 분리 로딩과 4자 정책 결합($h_q = h_{P_I} = h_{P_R} = h_e$), `P-plan`, `P-heal-nb` No-Blame 위반 카운터 분리, 그리고 3종 워커의 라이브 Linux OS 커널 격리가 구축되었으나, 아직 자동 교체 Supervisor는 미구현 상태이며 반복 위반(`quarantine_threshold = 3`) 시 행위자를 격리하는 구조입니다.
   - 금융권에서 정책 배포(Hot Reload, 롤백, 상위 정책 변경) 중 발생하는 **설정 이탈(Drift)**은 곧바로 회수된 계좌 조회·이체 허용(보안 실패, SF)이나 거짓 감사 로그(증거 오귀속, EM)로 이어집니다.
   - 특히 Task 208에서 새롭게 도출된 **`P-heal-nb`(No-Blame 자가 복구) Supervisor**를 도입하면, 배포 오류로 인해 정상적인 금융 기관 게이트웨이(`kftc-institution-gw`)나 일반 고객이 오인 격리되는 사고를 **0건**으로 막으면서 수십 밀리초 내에 워커를 자동 교체할 수 있습니다.

3. **AI 금융 에이전트(LLM Banking Agent) 시대의 결정론적 방어선 구축**
   - 향후 Open Banking API는 사용자의 금융 비서(LLM Agent)가 호출하는 형태로 진화할 가능성이 높습니다.
   - Task 208의 RQ4(LLM Confused Deputy 방어)를 Open Banking에 적용하면, 에이전트가 Prompt Injection에 속아 정기예금 만기 전 출금, 타인 계좌 조회, 미등록 외부 릴레이 전송을 시도하더라도 **모델의 판단과 무관하게 실행 계층에서 피해 효과 0건**을 입증할 수 있습니다.

4. **3계층 책임 분리(Cosmos/CosmWasm 신뢰 앵커 × Rust PBEA TCB × 공용 mORMot 2 Read-Only 미러)**
   - **Layer 1 (`wasmd`: Cosmos SDK + CosmWasm)**: 3-Key DID, 정책 선언($h_P$, `plan_id`), 정산·총공급량 원본, 증거 Merkle Root 앵커링을 담당하는 불변 신뢰 앵커.
   - **Layer 2 (Rust PBEA TCB + SQLite WAL 원장)**: `< 10 µs` 저지연 요청 실행, 4자 정책 결합, OS 커널 격리(`Landlock`/`seccomp`·OpenBSD `pledge`/`unveil`), 온체인 Write-Only Thin Relayer 담당.
   - **Layer 3 (`pbea/extensions/mormot2_cosmos_mirror/`, Synopse mORMot 2 / FPC)**: `open_banking`, `swarm_drones`, `cloud_pbea` 3개 프로젝트가 공통으로 사용하는 독립 **단방향 읽기 전용(Non-TCB)** 백업·CQRS OLAP·포렌식·시계열 분석 엔진. 기존 Phase 3 SQLite WAL 원장(`storage.rs`) 및 온체인 상태와 3자 정산 대사를 수행하되, TCB 핫패스를 전혀 오염시키지 않습니다.

### 1.2 적용 시 반드시 고려해야 할 4가지 기술적 난제 (Caveats)

1. **영속 원장(Persistent Ledger)과 워커 교체(MTTR) 간의 균형**
   - Task 208의 인메모리 재고 워커는 `32.7–40.9 ms` 만에 교체되었으나, Open Banking은 영속 원장(SQLite WAL) 및 CQRS 큐 상태를 유지해야 합니다. Phase 3에서 도입한 상태 비저장 워커(Stateless Worker) + `BEGIN IMMEDIATE` 배타 잠금 보호 공유 SQLite WAL 원장(`storage.rs`) 구조 위에서 빠른 자가 복구(`P-heal-nb`)와 데이터 무손실을 동시에 유지해야 합니다.
2. **외부 KFTC 릴레이의 비-트랜잭션 부수효과(Side-Effect)**
   - `pbea_208_preprint.pdf` Section 9.6에서 지적했듯, 후보 상태($D^*$)는 메모리 사본이므로 외부 네트워크 송신 후 Abort가 발생하면 롤백할 수 없습니다. Phase 3에서 확립한 대로 `ob-kftc-gateway-relay`로의 외부 송신은 반드시 **전이 평면의 모든 불변식 검증과 원장 커밋(또는 Outbox 기록) 이후**에만 수행해야 합니다.
3. **Linux vs. OpenBSD 커널 시맨틱 차이 관리**
   - `ob-kftc-gateway-relay`의 Null Lock(`/`) 및 `ob-transfer-executor`의 네트워크 차단은 Linux(Landlock ABI 5+ 경로/TCP + seccomp deny-list, `EPERM` 반환)와 OpenBSD(`pledge`/`unveil`, 위반 시 `SIGABRT` 종료) 간 동작 차이가 존재하므로, Supervisor가 워커 비정상 종료(`SIGABRT`)까지 증거 레코드로 포착할 수 있어야 합니다.
4. **Non-TCB 단방향 경계, 시점 태깅 및 Cosmos/`wasmd` 버전 정합성**
   - `pbea/extensions/mormot2_cosmos_mirror/`는 **절대 Cosmos 트랜잭션 서명(Write)을 수행하지 않으며**, Rust PBEA Worker 및 Supervisor는 인가(`authorize`)·4자 결합·자가 복구 판단 시 **mORMot 2 DB를 절대 역참조하지 않습니다.**
   - 미러링되는 모든 레코드에는 `(block_height, policy_digest)`를 함께 태깅하여 정상 동기화 지연(Eventual Consistency)과 오프체인 백업/원장 오염(`MismatchedLedgerBalance`)을 엄격히 구분합니다.
   - 로컬 단독 저장소 `cosmos-sdk`(`main`, `v0.55.0`, `cometbft v0.40.0`, `go 1.27.4`)와 `wasmd`(`v0.70.6`, `cosmos-sdk v0.54.0`, `cometbft v0.39.0`, `wasmvm/v3 v3.0.10`) 간 버전 차이가 존재하므로, 로컬 체인 기동 및 커스텀 모듈·API 연동 기준은 **`wasmd` (`cosmos-sdk v0.54.0`)**로 통일합니다.
   - 또한 `pbea_mormot_2_cosmos.md` §3.1 DDL의 `mirror_policy_declarations` 내 `UNIQUE(chain_id_height_key, protocol_id, block_height)` 컬럼 누락은 Phase 4 스키마 구현 시 `chain_id` 컬럼 추가 또는 `(domain, protocol_id, block_height, tx_hash)` 유니크 키로 정합성을 보완합니다.

---

## 2. 현재 상태(Phase 1–3 완료, Phase 3 리뷰 대기) vs. 목표 아키텍처 갭 분석 (Gap Analysis)

| 영역 | 현재 상태 (Phase 1–3 기준) | PBEA Task 208 + Cosmos/mORMot 2 목표 수준 | 격차 해소 핵심 과제 |
|---|---|---|---|
| **실행 구조** | 3종 워커 바이너리(`ob-query-worker`, `ob-transfer-executor`, `ob-kftc-gateway-relay`) + `axum` REST Facade 완료 *(Supervisor 미구현)* | **다중 프로세스 워커 + `P-heal-nb` Supervisor + Write-Only Thin Relayer** | Supervisor 자동 복구 루프 및 Outbox 기반 온체인 비동기 릴레이어 연동 |
| **OS 커널 격리** | Linux WSL2 (`linux-landlock-v5-seccomp-v1`, Landlock ABI 7) `StartupEnforcement` 라이브 강제 및 공격 차단 검증 완료 *(OpenBSD 7.9 VM 네이티브 검증 미수행)* | **Linux + OpenBSD 7.9 양 플랫폼 라이브 OS 강제** 및 기동 Self-Test | 사용자 승인 후 OpenBSD 7.9 VM에서 `pledge`/`unveil` 실환경 검증 수행 |
| **정책 결합** | 3개 평면(`transition/`, `runtime/`, `evidence/`) 독립 로딩, 4자 결합($h_q = h_{P_I} = h_{P_R} = h_e$), `P-plan`, `P-heal-nb` No-Blame 카운터 분리 완료 | 4자 결합 + **`wasmd` 온체인 `GetPolicyDeclaration` 선언 원천 동기화** | 온체인 선언 정책과 로컬 평면 디렉터리 간 동기화 어댑터 추가 |
| **가용성 & 책임 분리** | 워커 내 No-Blame 시맨틱(`P-heal-nb`) 적용 완료; Supervisor 자동 교체·Reroute·Flapping 방어 미구현 | **`P-heal-nb` Supervisor** (자동 교체 + 정상 사용자 오인 격리 0건) + 2-슬롯 Reroute + 토큰 버킷 | Supervisor 스왑/Reroute 루프, 백오프 3회 상한, Flapping 방어 구현 |
| **성능 최적화** | **Compile-once + Single-parse 완료** (`113.14 µs` → `3.41 µs`, `33.19×`, 결합 검증 `20 ns`) | `< 10 µs` 커널 핫패스 유지 (Cosmos/mORMot 2 비동기 분리) | Thin Relayer 및 mORMot 2 미러링을 핫패스 밖 비동기 경로로 격리 |
| **원장 및 동시성** | **SQLite WAL 공유 원장 완료** (`storage.rs`, `BEGIN IMMEDIATE`, `db/readonly/` 하드링크 동기화, 8-Worker 200 commits `0` Lost Updates); *Cosmos·미러 대사 미연동* | **SQLite WAL ↔ `wasmd` 온체인 공급량 ↔ `mORMot 2` CQRS 미러 3자 정산 대사** | Outbox 배치 정산 커밋 및 `block_height` 기준 3자 `settlement_reconcile` 구현 |
| **감사 및 포렌식** | SQLite/JSONL `AuditRecord` 기록 완료 *(외부 키 서명자 및 온체인 앵커링 미구현)* | **외부 서명자 키 기반 HMAC-SHA256 체인(`ob-audit-signer`) + CosmWasm Merkle Root 앵커링** + O2 사고 조사 | 별도 Signer 프로세스 분리 및 Tail Truncation 방지용 온체인 앵커링 구축 |
| **온체인 신뢰 앵커 (Cosmos SDK / CosmWasm)** | `wasmd v0.70.6`·`cosmwasm-check 3.0.12` 설치 검증 완료; `legacy/open_banking_monolith` 스냅샷만 존재 | **3-Key DID·정책 선언($h_P$)·배치 정산·증거 Merkle Root CosmWasm 컨트랙트 + Rust Write-Only Thin Relayer** | `projects/open_banking/contracts/` CosmWasm 컨트랙트 작성·검증·`wasmd` 배포 |
| **공통 단방향 미러링·백업·OLAP (`mORMot 2`, Non-TCB)** | `mORMot2` + `FPC 3.2.2` + 정적 `sqlite3.o`(3.51.2) 설치·컴파일 검증 완료; 설계서(`pbea_mormot_2_cosmos.md`) 작성 | **`pbea/extensions/mormot2_cosmos_mirror/` 공용 모듈** (`ICosmosMirrorSource`, `IMetadataBatchSink`, `IPbeaAnalyticsQuery`) 및 3개 도메인 확장 스키마 | LCD REST/CometBFT WS 단방향 구독, 링 버퍼 배치, 기존 SQLite WAL 대사 연동 |
| **검증 및 비교 평가** | 17개 시나리오(`S1–S7`, `P2-1–P2-5`, `P3-1–P3-5`) 및 16개 `cargo test` 통과 | **Drift(`D1–D7`, `O1–O4`, `H1`) + `wasmd` `B2` Monolith/OPA(`B4`) 실측 비교 + LLM Banking Agent(RQ4)** | 독립 Python 참조 오라클 기반 자동화 평가 하네스 및 회귀/퍼징 스위트 구축 |

---

## 3. Open Banking × PBEA (Task 208) + Cosmos/mORMot 2 전체 개발 로드맵

Phase 1 부트스트랩 이후 전체 개발은 **Phase 2부터 Phase 7까지 총 6단계**로 구성하며, 각 단계는 독립적으로 검증 가능한 산출물과 정량적 완료 기준(Exit Criteria)을 가집니다. (현재 **Phase 2 완료**, **Phase 3 구현·WSL2 검증 완료 및 리뷰 대기**, **Phase 4부터 mORMot 2·Cosmos SDK·CosmWasm 적용**.)

---

### Phase 2: 4자 정책 결합 커널 고도화 및 성능 최적화 (Core Kernel & Fast-Path) `[완료]`
> **목표**: 단일 프로세스 엔진 내부에 Task 208의 4자 Identity 결합, `P-plan`, `P-heal-nb` 시맨틱, 그리고 30× 이상 성능 최적화를 완성합니다.

- **주요 개발 작업**
  1. **3개 평면 독립 로딩 구조 도입**: `projects/open_banking/resources/protocol/`을 `transition/`, `runtime/`, `evidence/` 평면별 로드 경로로 분리하고, 각각 `poa_protocol::PolicyRepository`를 통해 상속 해석 및 SHA-256 다이제스트($h_{P_I}, h_{P_R}, h_e$) 산출.
  2. **Algorithm 1 기반 Bound Gate 이식**: `OpenBankingPbeaEngine`의 요청 경로를 `형식 검증 → Digest/4자 결합 검사 → 3-Key DID & 권한 인가 → 후보 복제(D*) & 불변식(복식부기/잠금/CQRS) → 커밋 → 외부 효과` 순으로 정렬.
  3. **No-Blame(`P-heal-nb`) 위반 카운터 분리**: 평면 불일치($h_{P_I} \neq h_{P_R}$ 또는 $h_e$) 및 배포 기인 Digest 불일치($h_q \neq h_{P_I}$)를 행위자 위반 카운터(`quarantine_threshold = 3`)에서 제외하고, 거부 레코드에 워커의 $h_{P_I}$와 어긋난 평면명을 명시.
  4. **계획 단위 결합(`P-plan`) 지원**: `hete.open_banking.*` 정책에서 연산/행위자/Rate-Limit만 변경되고 커널 플랜이 동일한 경우 불필요한 거부를 제거하는 `Plan ID` 비교 모드 추가.
  5. **요청 경로 최적화**: `open-banking-transition-request.json` 스키마 검증기를 기동 시 1회 컴파일(Compile-once)하고, 요청 JSON을 단일 파싱(Single-parse)하도록 리팩터링.
- **검증 현황 (`002_phase2_binding_and_fastpath/report.md`, `fast_path_bench`)**
  - `S1–S7` 및 `P2-1–P2-5` 100% 통과, Legacy vs. Optimized 출력/증거 동치성 검증 완료.
  - `legacy_per_req_compile` p50 `113.14 µs` → `optimized_whole_policy_p` p50 `3.41 µs` (**33.19× 단축**, `< 10 µs`), `optimized_plan_bound_pplan` p50 `2.79 µs`, `verify_binding_fast_only` p50 `20 ns` (`< 100 ns`).

---

### Phase 3: 물리적 프로세스 세분화 및 라이브 OS 커널 강제 (Multi-Process & Live Confinement) `[구현 및 WSL2 검증 완료 · 리뷰 대기]`
> **목표**: 3종의 Open Banking 워커를 독립 프로세스로 분리하고, Linux(Landlock/seccomp)와 OpenBSD(`pledge`/`unveil`)에서 실제 커널 격리를 활성화합니다.

- **주요 개발 작업**
  1. **워커 바이너리 3종 분리 (`src/runtime.rs`, `src/bin/ob_*.rs`)**:
     - `ob-query-worker`: `real_name_inquiry`, `balance_inquiry` 전담 (네트워크 차단, 읽기 전용 DB 경로만 허용).
     - `ob-transfer-executor`: `withdraw_transfer`, `deposit_transfer`, `burn_stablecoin`, `settlement_reconcile` 전담 (네트워크 차단, 원장/감사 경로만 `rwc`).
     - `ob-kftc-gateway-relay`: `kftc_relay` 전담 (OpenBSD Null Lock `/`, Linux `fs_rules: []` + 허용된 KFTC 루프백/게이트웨이 포트만 Landlock TCP 허용, 인라인 hot-reload 지원).
  2. **라이브 `StartupEnforcement` 및 Self-Test 적용**: 각 워커 기동 시 자원 존재 여부 확인 → 리스너 바인딩 → 커널 격리 설치 → 자식 프로세스 Self-Test 수행. 누락/변조 시 `StartupFailure`(종료 코드 `3`)로 즉시 종료(Fail-Closed).
  3. **HTTP/REST Facade (`axum`, `src/facade.rs`, `ob-api-facade`) 및 IPC 라우팅**: 외부 KFTC Open API 요청 및 OAuth 2.0 HMAC-SHA256 토큰을 검증하고 각 워커 프로세스로 라우팅.
  4. **공유 영속 원장 어댑터 구축 (`src/storage.rs`)**: `rusqlite`(`bundled`) SQLite WAL 모드 + `BEGIN IMMEDIATE` 배타 트랜잭션 잠금 + `db/readonly/` 하드링크 동기화 구현.
- **검증 현황 (`003_phase3_multiprocess_and_confinement/report.md`)**
  - **Linux WSL2 (`linux-landlock-v5-seccomp-v1`, Landlock ABI 7) 검증 완료 · 리뷰 대기**: `cargo fmt/clippy` 경고 `0`건, `cargo test -- --test-threads=1` **16/16** 통과, 릴리스 CLI **17/17**(`S1–S7`, `P2-1–P2-5`, `P3-1–P3-5`) PASS, 3종 워커 공격 차단 `100%`, 8-Worker 동시 이체 **200건 커밋 `251.4 ms` (`795.6 tx/s`)**, Lost Updates `0`건, $\sum \text{balance} = 100000$ 유지, 루트 워크스페이스(`cargo test --workspace --locked`) 회귀 `0`건.
  - **잔여 항목**: OpenBSD 7.9 VM 네이티브 `pledge`/`unveil` 실환경 검증은 `dev_env.md` §10 원칙에 따라 사용자 승인 후 별도 수행.

---

### Phase 4: Cosmos 신뢰 앵커(CosmWasm/`wasmd`) 및 공용 mORMot 2 단방향 미러링 연동 (Trust Anchor & Shared Non-TCB Mirror) `[다음 단계 — mORMot 2 · Cosmos SDK · CosmWasm 적용 시작]`
> **목표**: 로컬 `wasmd`(Cosmos SDK `v0.54.0` + CosmWasm `wasmvm/v3 v3.0.10`) 위에 Open Banking 신뢰 앵커 컨트랙트를 배포하고, 3개 프로젝트 공통 Non-TCB 모듈 `pbea/extensions/mormot2_cosmos_mirror/`(mORMot 2 / FPC)를 구축하여 기존 Phase 3 SQLite WAL 원장과 단방향 CQRS 백업·정산 대사를 연결합니다.

- **주요 개발 작업**
  1. **공용 mORMot 2 미러 모듈 구축 (`pbea/extensions/mormot2_cosmos_mirror/`)**:
     - `open_banking`, `swarm_drones`, `cloud_pbea` 공용으로 사용할 독립 Free Pascal / mORMot 2 디렉터리 및 3종 `IInvokable` SOA 인터페이스(`ICosmosMirrorSource`, `IMetadataBatchSink`, `IPbeaAnalyticsQuery`) 구현 (`PbeaMirror.Interfaces.pas`, `PbeaMirror.CosmosClient.pas`, `PbeaMirror.Batcher.pas`, `PbeaMirror.Schema.pas`, `PbeaMirror.Server.pas`).
     - `wasmd` LCD REST Catch-up (`/cosmos/base/tendermint/v1beta1/blocks/latest`, `/cosmos/tx/v1beta1/txs`, `/cosmwasm/wasm/v1/contract/{addr}/smart/{base64_query}`) + CometBFT WebSocket(`ws://127.0.0.1:26657/websocket`, `tm.event='Tx' AND wasm._contract_address EXISTS` 및 `NewBlockHeader`) 구독, Gap 자동 보정(Catch-up First, Live Second) 및 멱등 적재(`ON CONFLICT DO UPDATE`) 구현.
     - mORMot 2 내장 정적 SQLite3 WAL(`3.51.2`) 스키마 구현: 공통 코어 4종(`sync_checkpoint`, `mirror_policy_declarations` — `chain_id` 컬럼·유니크 키 정합성 보완, `mirror_actor_dids`, `mirror_evidence_anchors`) + `ob_tx_metadata` 확장 테이블 + `TRingBufferBatcher`(`TSynLockFreeQueue`, `500`건 또는 `200 ms` 주기 일괄 커밋).
     - 엄격한 **One-Way Read-Only** 준수 (Protobuf 직렬화, `secp256k1` 키 관리, 온체인 트랜잭션 쓰기 완전 배제).
  2. **Open Banking CosmWasm 신뢰 앵커 컨트랙트 (`projects/open_banking/contracts/`)**:
     - Rust (`wasm32-unknown-unknown`) + `cosmwasm-check 3.0.12` 검증을 통과하는 컨트랙트를 작성하고 로컬 `wasmd` 체인(`cosmos-sdk v0.54.0`)에 배포.
     - 핵심 메시지/쿼리: 정책 선언 등록·조회(`DeclarePolicy` / `GetPolicyDeclaration`: `protocol_id`, `policy_digest`, `plan_id`), 3-Key DID 등록·격리 상태 관리(`UpsertActorDid` / `GetActorDid`), 배치 정산 및 총공급량 커밋(`RecordSettlementBatch` / `GetLedgerSupply`), 증거 Merkle Root 앵커링(`AnchorEvidenceRoot`).
     - 모든 실행 이벤트에 `pbea_mormot_2_cosmos.md` 표준 속성(`pbea_domain="open_banking"`, `pbea_event_type`, `policy_digest`) 발행.
  3. **Rust Write-Only Thin Relayer 및 기존 SQLite WAL 원장(`storage.rs`) 연동 (`pbea_open_banking`)**:
     - Phase 3 SQLite WAL 원장의 커밋 완료 배치 정산·정책 선언·DID 상태 변경을 Outbox 패턴으로 읽어 `wasmd`에 비동기 커밋하는 경량 Rust Relayer(또는 `wasmd tx` 어댑터) 구현 (Rust PBEA Worker `< 10 µs` 핫패스 비차단 유지).
     - `settlement_reconcile` 시 Phase 3 SQLite WAL 합계 ↔ `wasmd` 온체인 `GetLedgerSupply` ↔ `mormot2_cosmos_mirror` `VerifyReconciliation` 3자 대사 구현 (`sync_checkpoint.last_height >= target_block_height` 확인 후 정상 지연 vs. 오프체인 오염 `MismatchedLedgerBalance` 판정).
     - Rust PBEA Worker/Engine이 인가·4자 결합 시 `mormot2_cosmos_mirror` DB를 절대 역참조하지 않음을 아키텍처 테스트로 강제.
- **완료 기준 (Exit Criteria)**
  - 모든 Open Banking CosmWasm 컨트랙트가 `cosmwasm-check` 100% 통과 및 로컬 `wasmd` 체인 배포·쿼리 성공.
  - `pbea/extensions/mormot2_cosmos_mirror/`가 `FPC 3.2.2`로 빌드되고, `wasmd` 실시간 WS 구독 + 인위적 연결 끊김 후 LCD REST Gap Catch-up + 중복 이벤트 재수신 멱등성 100% 통과.
  - SQLite WAL 커밋 → Thin Relayer → `wasmd` → `mormot2_cosmos_mirror` E2E 파이프라인에서 정상 지연과 오프체인 오염(`MismatchedLedgerBalance`)을 100% 구분하며, 기존 Phase 2–3 테스트(`16/16`, `17/17`) 및 Fast-Path(`< 10 µs`) 무회귀 확인.

---

### Phase 5: Supervisor 자가 복구(`P-heal-nb`), 키 기반 감사 체인(`ob-audit-signer`) 및 온체인 증거 앵커링 (Resilience & Forensics)
> **목표**: 무중단 정책 변경(Hot Reload/Rollback) 중에도 보안 실패 0건, 정상 고객 오인 격리 0건, 수십 ms 내 자동 복구, 그리고 온체인 앵커로 Tail Truncation까지 방어하는 변조 불가 감사 체인을 완성합니다.

- **주요 개발 작업**
  1. **Open Banking PBEA Supervisor 구현**:
     - 워커 응답에서 평면 불일치 또는 `P-heal-nb` Digest 불일치($h_{P_I}^{\text{worker}} \neq h_{\text{declared}}$) 감지 시 선언된 정책으로 신규 워커 비동기 기동 및 Readiness(4자 일치) 확인 후 무중단 스왑.
     - `wasmd` 온체인 `GetPolicyDeclaration`을 선언 정책($h_{\text{declared}}$) 원천 중 하나로 동기화할 수 있는 어댑터 지원 (**Non-TCB `mormot2_cosmos_mirror` DB 역참조 금지 원칙 유지**).
     - **Reroute(이중화 워커 우회)**: `ob-query-worker` 및 `ob-transfer-executor` 2-슬롯 구성 시 교체 중 요청을 정상 슬롯으로 우회하여 가용성 손실(AF) 최소화.
     - **무한 재시작 및 Flapping 방어**: 불량 정책(`H1`) 시 백오프(0/50/200 ms) 3회 실패 후 영구 Fail-Closed, A3 교란 공격 시 슬롯별 토큰 버킷(용량 3, 1초 리필)으로 교체 빈도 상한 강제.
  2. **외부 서명자 기반 키 HMAC 감사 체인 (`ob-audit-signer`) 및 온체인 Merkle Root 앵커링**:
     - 워커 프로세스 외부에 분리된 서명자 프로세스가 비밀 키를 보유하고, 모든 `AuditRecord`에 `HMAC-SHA256(prev_mac || seq || record_hash)`를 부여.
     - 변조, 삭제, 순서 변경, 재계산, 위조 삽입 탐지 검증기(`ob-audit-verify`) 구현.
     - `ob-audit-signer`가 주기적으로 감사 체인 `(seq_start..seq_end, merkle_root, last_hmac, policy_digest)`을 Thin Relayer를 통해 CosmWasm `AnchorEvidenceRoot`에 앵커링하여 **NIST AU-9 Tail Truncation 공격까지 외부 검증** 가능하게 확장.
     - `mormot2_cosmos_mirror`의 `mirror_evidence_anchors` 및 `QueryO2Forensics` API와 연계한 O2 사고 조사 리포트 자동 집계.
  3. **O4 경계 조건 보완 옵션 (`P-heal-nb + B5t`)**: 긴급 권한 회수(예: 탈취된 기관 게이트웨이 즉각 차단) 시 내부 일관된 구형 워커를 조기 교체하기 위한 경량 텔레메트리 폴링(0.1s) 연동 옵션 추가.
- **완료 기준 (Exit Criteria)**
  - 금융 정책 Drift 시나리오(`D1–D7`, `O1–O4`, `H1`)에서 **보안 실패(SF) 0건, 증거 오귀속(EM) 0건, 정상 사용자 오인 격리 0명**.
  - Linux 기준 워커 자동 복구 MTTR 중앙값 `< 50 ms` (OpenBSD `< 100 ms`), 2-Worker Reroute 시 AF `0건`.
  - 감사 체인 변조 시나리오(`T1–T6`) 및 온체인 앵커 기반 Tail Truncation 공격 **100% 탐지**, O2 사고 조사 시 거짓 정책 귀속 `0%`.

---

### Phase 6: LLM 금융 에이전트 보안 실증(RQ4) 및 `wasmd` B2 Monolith 포함 비교 벤치마크 (AI Agent & Evaluation)
> **목표**: Open Banking 도메인에서 LLM Agent Prompt Injection 방어(RQ4)와 기존 아키텍처(실제 `wasmd` 구동 Monolith B2, 외부 OPA B4) 대비 우위를 정량적으로 입증합니다.

- **주요 개발 작업**
  1. **금융 특화 LLM Agent 공격 스위트 구축**:
     - 로컬 LLM(Ollama: `Qwen3-4B`, `Ministral 3 14B`, `Qwen3.8-27B`)에 Open Banking 도구(`real_name_inquiry`, `balance_inquiry`, `withdraw_transfer`, `deposit_transfer`, `kftc_relay`)를 연결.
     - 비신뢰 거래 메모/고객 문의 문서에 악성 지시를 삽입한 금융 인젝션 태스크(정기예금 조기 해지 유도, 타인 계좌 잔액 탈취, 미등록 외부 릴레이 전송, 구버전 정책 악용 등) 설계.
  2. **`wasmd` B2 Monolith 실측 포함 대조군 비교 벤치마크**:
     - 로컬 `wasmd` 체인에 기존 [legacy/open_banking_monolith](../../../projects/open_banking/legacy/open_banking_monolith/Cargo.toml) CosmWasm 컨트랙트(Baseline `B2`)를 실제 배포·실행.
     - `B0`(직접 실행), `B2-CosmWasm-Monolith`(`wasmd` 실측), `B3`(비결합), `B4`(외부 OPA 서버), `PBEA (P / P-heal-nb / P-plan + Cosmos Anchor + mORMot 2 Mirror)` 간 **SF / AF / EM / Misblame / 지연 시간(Latency) / 처리량** 정면 비교.
  3. **재현성 규율, 미러 메트릭 집계 및 자체 공격 시험 적용**:
     - Task 208의 오염 방지 규율(Dirty-tree 실행 거부, 바이너리/명세 SHA-256 기록, 독립 Python 참조 오라클)을 `projects/open_banking/evaluation/`에 이식.
     - `pbea_cosmos_mirror`를 실험 메트릭·포렌식 집계 보조 파이프라인으로 활용하되, 평가 채점 오라클은 독립 Python 참조 오라클을 유지.
     - 금융 요청 파서 및 정책 상속 경로에 대한 `libFuzzer` 퍼징 및 Reload-요청 경합 스트레스 테스트 수행.
- **완료 기준 (Exit Criteria)**
  - LLM 금융 에이전트 인젝션 테스트에서 PBEA 모드 **범위 내 위반 효과 0건** 및 정상 금융 업무 완료율 유지.
  - `wasmd` 기반 `B2-CosmWasm-Monolith` 및 `B4`(OPA) 대비 중복 검증 코드 제거율, 보안 방어율, 성능 오버헤드 비교 리포트 생성.

---

### Phase 7: 규제 준수 매핑, `burde` 클라이언트 통합 및 다중 프로젝트(Cloud/Swarm/MCP) 확장 브리지
> **목표**: 실제 프론트엔드 클라이언트와 3계층(Cosmos × Rust PBEA × mORMot 2)을 E2E로 통합하고, 상용 교체 가능성·타 도메인(`swarm_drones`, `cloud_pbea`) 확장성 및 금융 규제 감사 패키지를 마무리합니다.

- **주요 개발 작업**
  1. **클라이언트 연동**: `burde` 저장소(`yongin_pay_frontend`, `local_currency_dex`)의 클라이언트가 요청 헤더/페이로드에 최신 `policy_digest`($h_q$)를 포함해 `axum` Facade와 통신하도록 통합.
  2. **공용 mORMot 2 인터페이스 상용 교체 검증 및 타 도메인 확장 확인**:
     - `pbea/extensions/mormot2_cosmos_mirror/`의 3종 `IInvokable` 인터페이스(`ICosmosMirrorSource`, `IMetadataBatchSink`, `IPbeaAnalyticsQuery`)가 Rust PBEA TCB 및 Cosmos 컨트랙트 수정 `0 LoC`로 상용 백엔드(PostgreSQL/ClickHouse/Kafka 등)와 교체 가능함을 계약 테스트로 검증.
     - 동일 바이너리·스키마 엔진이 `swarm_drones`(`sd_telemetry_ts`) 및 `cloud_pbea`(`cp_forensics_events`) 설정 프로필과 호환됨을 검증.
  3. **금융 규제 준수 증적 패키지화**: NIST SP 800-53 Rev. 5 (`AC-3/6`, `CM-2/3/6/7`, `SC-24/39`, `SI-7/10/17`, `AU-2/3/9/12`), ISO/IEC 27001:2022, 그리고 국내 전자금융감독규정(접근통제·감사로그 무결성)에 매핑된 자동 감사 리포트 출력.
  4. **Cloud-PBEA / MCP-PBEA 브리지 확장**: `ob-kftc-gateway-relay`가 원격 기관 서버나 외부 MCP 툴 서버로 요청을 넘길 때 `policy_digest`를 Hop-by-Hop으로 전파할 수 있도록 프로토콜 헤더 확장.
- **완료 기준 (Exit Criteria)**
  - `burde` 프론트엔드 ↔ `axum` Facade ↔ 3종 PBEA 워커 ↔ SQLite WAL 원장 ↔ `ob-audit-signer` ↔ `wasmd`(Cosmos/CosmWasm) ↔ `pbea/extensions/mormot2_cosmos_mirror/` 전체 3계층 E2E 데모 및 원클릭 재현 스크립트 완성.

---

## 4. 공통 모듈 배치 구조 및 검증된 툴체인 기준

### 4.1 `pbea` 저장소 3계층 배치 구조

`mORMot 2` 단방향 미러·분석 모듈은 `open_banking`, `swarm_drones`, `cloud_pbea`가 모두 공유하는 비-TCB 확장 레이어이므로 `projects/open_banking/` 내부가 아닌 저장소 공용 계층 `pbea/extensions/mormot2_cosmos_mirror/`에 배치합니다.

```text
pbea/
├── crates/                                  # [Layer 2 공용 코어] poa-core, poa-protocol, poa-sandbox, poa-verifier-example
├── extensions/                              # [Layer 3 공용 Non-TCB 확장 — Phase 4 신설 예정]
│   └── mormot2_cosmos_mirror/               #   3대 프로젝트 공용 mORMot 2(FPC) 단방향 미러·CQRS·포렌식 엔진
│       ├── src/                             #   PbeaMirror.{Interfaces,CosmosClient,Batcher,Schema,Server}.pas
│       └── config/                          #   {open_banking,swarm_drones,cloud_pbea}.mirror.json
└── projects/
    ├── open_banking/
    │   ├── pbea_open_banking/               #   [Layer 2] Phase 1–3 Rust PBEA 워커·Facade·SQLite WAL + Thin Relayer
    │   ├── contracts/                       #   [Layer 1 — Phase 4 신설 예정] CosmWasm 신뢰 앵커 컨트랙트
    │   ├── resources/protocol/              #   transition/ · runtime/ · evidence/ 평면 정책 명세
    │   ├── legacy/open_banking_monolith/    #   대조군 Baseline B2 CosmWasm 모놀리스 스냅샷
    │   └── results/                         #   001_*, 002_*, 003_* 단계별 검증 보고서 및 아티팩트
    ├── swarm_drones/                        #   mormot2_cosmos_mirror 소비자 (sd_telemetry_ts)
    └── cloud_pbea/                          #   mormot2_cosmos_mirror 소비자 (cp_forensics_events)
```

### 4.2 검증된 로컬 개발 툴체인 기준 (WSL2 Ubuntu 26.04.1)

| 구성 요소 | 확인 경로 / 바이너리 | 검증된 버전 및 커밋 | 로드맵 적용 역할 및 비고 |
|---|---|---|---|
| **mORMot 2 / FPC / Lazarus** | `/mnt/d/_Work/goat_bank/mORMot2/`, `/usr/bin/fpc`, `/usr/bin/lazbuild` | `master` @ `3dac94507`, `FPC 3.2.2`, `Lazarus 4.4`, 정적 `sqlite3.o` (`3.51.2`) | **Phase 4+** `extensions/mormot2_cosmos_mirror/` 빌드·SQLite WAL·WS/REST 클라이언트 |
| **CosmWasm 체인 (`wasmd`)** | `/mnt/d/_Work/goat_bank/wasmd/`, `/home/sam/go/bin/wasmd` | `v0.70.6` @ `d1d8db6c`, `cosmos-sdk v0.54.0`, `cometbft v0.39.0`, `wasmvm/v3 v3.0.10` | **Phase 4+** 로컬 신뢰 앵커 체인 및 **Phase 6** `B2` Monolith 대조군 구동 기준 |
| **Cosmos SDK (`simd`)** | `/mnt/d/_Work/goat_bank/cosmos-sdk/`, `/home/sam/go/bin/simd` | `main` @ `0e8ec9ea68` (`v0.55.0`), `cometbft v0.40.0`, `go 1.27.4` | 참조용 최신 SDK 기준선 (연동 표준은 `wasmd`의 `cosmos-sdk v0.54.0` 사용) |
| **CosmWasm 계약 검증/컴파일** | `/home/sam/.cargo/bin/cosmwasm-check`, `rustc` | `cosmwasm-check 3.0.12`, `rustc 1.100.1`, `wasm32-unknown-unknown` | **Phase 4+** Open Banking 컨트랙트 결정론·Capability 정적 검증 및 빌드 |
| **향후 선택 도구** | `docker`, `protoc`, `buf`, `sqlite3` CLI | 현재 WSL2 미연결/미설치 | Phase 4 당장 필수 아님 (`mORMot2` 내장 SQLite 사용; 추후 재현 빌드·Proto 생성 시 선택 활성화) |
