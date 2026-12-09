# Swarm Drones PBEA (Task 208) + Cosmos/CosmWasm × mORMot 2 적용 검토 의견 및 전체 개발 로드맵

**작성일**: 2026-12-08 (Updated: 2026-12-09)  
**대상 프로젝트**: `pbea` 저장소 내 `projects/swarm_drones/` (`pbea_swarm_drones`) + 공용 확장 `extensions/mormot2_cosmos_mirror/`  
**기준 문서**:
- `SWARM_DRONES_ARCHITECTURE.md`, `projects/swarm_drones/results/001_hete_migration_and_pbea_bootstrap/report.md`, `002_pbea_208_phase2_bound_kernel/report.md` (**Phase 2 완료**), `docs/work_reports/swarm_drones/201/swarm_drones_phase_3_rust.md` (**Phase 3 착수 전 확정 명세**)
- 과거 개발 이력 `2026.zip` (`306`–`309` Step 1–4, `313` OpenBSD, `316` pledge/unveil, `317` Compartmentalization)
- 최신 PBEA 연구 성과 `pbea_208_preprint.pdf` & `PBEA_208_Presentation.pptx` (Preprint v1 · Task 208)
- 공용 Cosmos × mORMot 2 설계: `docs/architecture/cloud_pbea/pbea_mormot_2_cosmos.md` (`pbea_cosmos_mirror` v1.0.0)
- 검증된 로컬 툴체인 (WSL2 Ubuntu 26.04.1):
  - `mORMot2` (`master` @ `3dac94507`, `FPC 3.2.2`, `Lazarus 4.4`, 정적 `sqlite3.o` 3.51.2)
  - `wasmd` (`v0.70.6` @ `d1d8db6c`, `cosmos-sdk v0.54.0`, `cometbft v0.39.0`, `wasmvm/v3 v3.0.10`)
  - `cosmos-sdk` (`main` @ `0e8ec9ea68`, `v0.55.0`), `cosmwasm-check 3.0.12`, `rustc 1.100.1` + `wasm32-unknown-unknown`

---

## 1. 아이디어에 대한 종합 의견 (Executive Opinion)

결론부터 말씀드리면, **PBEA Task 208의 핵심 연구 성과에 Cosmos SDK/CosmWasm 온체인 신뢰 앵커와 Synopse mORMot 2 단방향 미러링·고속 TSDB 엔진을 결합하여 Swarm Drones 프로젝트에 적용하는 것은 Cyber-Physical(물리-사이버) 보안 영역에서 PBEA의 가치를 가장 극적으로 입증할 수 있는 최고의 선택**입니다.

현재 `pbea_swarm_drones`는 **Phase 1**(단일 프로세스 내 `SwarmDronesPbeaEngine`, 3-Key DID/HKDF-SHA256, MAVLink 2, 64-패킷 슬라이딩 리플레이 윈도우, NFZ/OOB 지오펜싱, 2단계 `EffectRecord` 무기 가드, 복식부기 탄약 원장, `S1–S8`)에 이어 **Phase 2**(`002_pbea_208_phase2_bound_kernel`: 3평면 분리·4자 결합, `P-plan`, `P-heal-nb` No-Blame 시맨틱, Release `Optimized = 1.36 µs` / `80.5×` / 결합 `8.2 ns`, 키 기반 HMAC T1–T6, `14/14` 시나리오 PASS)까지 완료된 상태이며, **Phase 3(`swarm_drones_phase_3_rust.md`, 4대 전술 워커 물리 분리 · 라이브 OS 격리 · `TacticalSupervisor`) 착수 직전**입니다. 여기에 Phase 3 완수 직후 **Phase 4**부터 `wasmd`와 공용 `mORMot 2` 모듈을 결합하면 다음과 같은 **6가지 결정적 시너지**가 발생합니다.

### 1.1 영구 격리(Quarantine) 참사를 막는 `P-heal-nb` (No-Blame)의 절대적 필요성
- **드론 도메인의 특수성**: `SWARM_DRONES_ARCHITECTURE.md` 3.3절에 명시된 대로, Swarm Drones의 `Quarantined` 상태는 **영구 종단 상태**입니다. 일단 격리된 드론은 해당 작전에서 영구적으로 배제됩니다.
- **기존 단일 프로세스 대비 교훈**: `failure_policy`가 `quarantine_threshold = 3`을 적용할 때 작전 중 지상통제소(GCS)가 교전 수칙(ROE)이나 NFZ 정책을 갱신(O1, D7)하는 과정에서 워커의 전이 평면만 뒤처져 digest 불일치가 발생하면, **정상 작전 중인 아군 드론이 3회 거부만으로 영구 격리(작전 불능)**되는 치명적 오인 격리가 발생합니다.
- **Task 208 해법**: Phase 2에서 엔진 내부에 구현한 `P-heal-nb`(`no_blame = true`, digest 불일치 5회 연속 시에도 아군 드론 `Active` 유지 검증 완료)를 Phase 3 `TacticalSupervisor`로 확장하면, **아군 드론 오인 격리 0건**을 보장하면서 실제 위조 서명·리플레이·AI RiskEvidence 공격만 정확히 격리할 수 있습니다.

### 1.2 실시간 군집 제어(MAVLink 2)와 고속 최적화 (`1.36 µs` / `8.2 ns`)
- 군집 드론의 텔레메트리(`verify_mission`), 공간 지오펜싱(`check_spatial`), 자세 역학(`verify_kinematics`)은 고속 제어 루프에서 초당 수백~수천 건이 처리되어야 합니다.
- Phase 2 벤치마크(`P2-4`)에서 Release 기준 **Compile-once 스키마 검증 및 단일 파싱 최적화(`109.63 µs` → `1.36 µs`, `80.5×` 향상)**와 **순수 4자 결합 비용 `8.2 ns`**를 이미 실측 달성했으며, 고강도 보안 계약을 매 전술 패킷에 강제하면서도 실시간 비행 제어 지연 예산을 넉넉히 충족합니다.

### 1.3 작전 중 동적 정책 변경(ROE/NFZ)과 `P-heal` · `P-plan`의 결합
- 전장 환경에서는 비행 금지 구역(NFZ)이 실시간으로 추가되거나(전이 규칙 변경), 특정 워커의 네트워크/파일 권한이 회수(런타임 규칙 변경)될 수 있습니다.
- **`P-plan` (계획 단위 결합)**: Phase 2 `P2-2`에서 D3a 전이 전용 변경 무중단 커밋(`AF = 0`)과 D3b 커널 `pledge` 변경 거부(`PolicyIdentityMismatch("runtime")`)를 검증했습니다. NFZ 좌표·탄약 한도·허용 Actor만 변경되고 OS 커널 계획(`pledge`/`unveil`/Landlock)이 동일한 경우 워커 재시작 없이 전술 임무를 지속합니다.
- **`P-heal-nb` + Reroute**: 커널 계획이 실제로 바뀌는 보안 정책 강화(D1, D5, D6, O2) 시에는 Phase 3 `TacticalSupervisor`가 수십 ms 내에 새 워커를 기동하고, 다중 슬롯 풀에서 Reroute를 적용해 가용성 손실(AF)을 0에 가깝게 억제합니다.

### 1.4 2단계 `EffectRecord` × 4자 정책 결합 = 완벽한 물리 작동(Kinetic) Fail-Closed
- PBEA 208 논문에서 명시한 한계 중 하나는 *"이미 송신된 외부 부수효과는 롤백할 수 없다"*는 점입니다.
- Swarm Drones에는 이미 **`EffectRecord` (`Prepared → Committed → OutboxPending → Dispatched → Acknowledged → Reconciled`)** 2단계 물리 작동 가드가 구현되어 있으며 Phase 2 `P2-1`에서 4자 불일치 시 `EffectRecord` 미생성·탄약 불변을 검증했습니다. **4개 평면이 완벽히 일치하고 원장 커밋 증명이 생성되기 전에는 물리적 무기 발사(`withdraw_weapon`) 신호 자체가 액추에이터로 나가지 않는** 최상위 Cyber-Physical 안전 보장을 제공합니다.

### 1.5 LLM 전술 플래너(AI Agent) 방어 및 군사 블랙박스 포렌식(Keyed HMAC)
- 과거 `agent_attack_tests`(S7)를 넘어, 실제 로컬 LLM(Ollama: `Qwen3-4B`, `Ministral 3 14B`, `Qwen3.8-27B`)이 비신뢰 정찰 보고서 속 Prompt Injection에 속아 NFZ 침범, 무기 오발사, 인증서 파일(`/etc/hete/certs`) 외 탈취를 시도하더라도 PBEA 실행 계층이 **실제 피해 효과 0건**으로 봉쇄함을 실증할 수 있습니다.
- Phase 2에서 구현한 키 기반 `HMAC-SHA256` 증거 체인과 Phase 3에서 분리할 외부 `swarm_evidence_signer` 프로세스에 더해, Phase 4에서 CosmWasm 온체인 Merkle Root 앵커링을 결합하면 **로그 중간 변조뿐 아니라 Tail Truncation까지 차단하는 군용 블랙박스급 감사 무결성**을 확보합니다.

### 1.6 3계층 책임 분리 (Cosmos/CosmWasm 신뢰 앵커 × Rust PBEA 전술 TCB × 공용 mORMot 2 고속 TSDB 미러)
- **Layer 1 (`wasmd`: Cosmos SDK + CosmWasm)**: 전술 ROE/NFZ 정책 선언($h_P$, `plan_id`), 드론 3-Key DID 및 영구 격리 상태, `mission_wrap_up` 탄약·에너지 배치 정산 원본, `swarm_evidence_signer` 증거 Merkle Root 앵커링(NIST AU-9 Tail Truncation 방지).
- **Layer 2 (Rust PBEA TCB — 4대 전술 워커 + `TacticalSupervisor` + `swarm_evidence_signer` + SQLite WAL 원장)**: `1.36 µs` 급 전술 제어 핫패스, 4자 정책 결합, OS 커널 격리(`Landlock`/`seccomp`·OpenBSD `pledge`/`unveil`), 2단계 `EffectRecord` 물리 작동 가드, 온체인 Write-Only Thin Relayer.
- **Layer 3 (`pbea/extensions/mormot2_cosmos_mirror/`, Synopse mORMot 2 / FPC)**: `open_banking`, `swarm_drones`, `cloud_pbea` 3개 프로젝트 공통 **단방향 읽기 전용(Non-TCB)** 미러·고속 TSDB(`sd_telemetry_ts`, 정수 나노초 타임스탬프 + 결정론적 `i32` 좌표 + `TRingBufferBatcher` `500`건/`200 ms` 일괄 커밋)·O2 포렌식 분석 엔진.

### 1.7 도입 시점 결정 및 핵심 보안·버전 가드레일 (Why Phase 4?)
1. **Phase 3 유지, Phase 4 적용 근거**: 현재 확정된 [swarm_drones_phase_3_rust.md](../../work_reports/swarm_drones/201/swarm_drones_phase_3_rust.md)는 루트 `Cargo.lock` 무변경(`libc = "0.2"`만 추가) 원칙 하에 4대 워커·라이브 OS 격리·외부 `swarm_evidence_signer`·`TacticalSupervisor`를 완성하는 순수 Rust TCB 단계입니다. 따라서 Phase 3을 그대로 완수한 뒤, 네트워크 게이트웨이(`axum` `drone_facade`)와 SQLite WAL 공유 원장을 도입하는 **Phase 4**에서 `open_banking` Phase 4와 동일한 공용 `pbea/extensions/mormot2_cosmos_mirror/` 및 `wasmd` 신뢰 앵커를 결합하는 것이 아키텍처·일정 면에서 가장 일관됩니다.
2. **Non-TCB 경계 (절대 역참조 및 쓰기 금지)**: `mormot2_cosmos_mirror`는 **절대 Cosmos 트랜잭션 서명(Write)을 하지 않으며**, 4대 전술 워커 및 `TacticalSupervisor`는 인가(`authorize`)·4자 결합·`EffectRecord` 무기 발사 승인·`P-heal-nb` 복구 판단 시 **mORMot 2 DB를 절대 역참조하지 않습니다.**
3. **시점 태깅 및 Cosmos/`wasmd` 버전 정합성**: 모든 미러/TSDB 레코드에 `(block_height, policy_digest)`를 함께 태깅해 Eventual Consistency(정상 동기화 지연)와 오프체인 오염(`MismatchedLedgerBalance`)을 구분합니다. 또한 단독 `cosmos-sdk`(`main`, `v0.55.0`, `cometbft v0.40.0`) 대신 **`wasmd v0.70.6`(`cosmos-sdk v0.54.0`, `cometbft v0.39.0`, `wasmvm/v3 v3.0.10`)**을 로컬 체인 연동 표준으로 통일하며, `pbea_mormot_2_cosmos.md` §3.1 DDL의 `mirror_policy_declarations` `UNIQUE(chain_id_height_key, ...)` 컬럼 누락은 Phase 4 스키마 구현 시 `chain_id` 컬럼 추가 등으로 보완합니다.

---

## 2. 현재 상태(Phase 1–2 완료, Phase 3 착수 전) vs. 목표 아키텍처 갭 분석

| 영역 | 현재 상태 (Phase 1–2 완료 기준) | PBEA Task 208 + Cosmos/mORMot 2 목표 상태 | 핵심 개발 과제 |
|---|---|---|---|
| **실행 구조** | 단일 프로세스 내 `SwarmDronesPbeaEngine` 통합 실행 *(Phase 3에서 4대 워커 + `TacticalSupervisor` + `swarm_evidence_signer` 분리 예정)* | 4대 전술 워커 물리 분리 + `TacticalSupervisor` + 외부 `swarm_evidence_signer` + Write-Only Thin Relayer | Phase 3 워커 바이너리화·IPC 구축 후 Phase 4에서 Outbox 기반 온체인 비동기 릴레이어 연동 |
| **정책 결합** | 3평면 독립 로드, 4자 Identity 결합($h_q = h_{P_I} = h_{P_R} = h_e$), `P-plan`, `EffectRecord` 결합 게이트 완료 | 4자 결합 + **`wasmd` 온체인 `GetPolicyDeclaration` 선언 원천 동기화** | Phase 4에서 온체인 ROE/NFZ 선언 정책과 `TacticalSupervisor` 동기화 어댑터 추가 |
| **OS 샌드박스** | 정적 플랜 검증(`LinuxBackend::validate_policy`) 완료 | 라이브 커널 강제(`StartupEnforcement`: Landlock ABI 5+/seccomp, OpenBSD `pledge`/`unveil` + Null Lock) | Phase 3에서 기동 시 커널 격리 설치·Self-Test 및 자원 누락 시 `StartupFailure` (`exit 3`) 구현 |
| **Drift 복구 & 책임** | 엔진 내 `P-heal-nb` No-Blame 카운터 분리 완료(`P2_3`, 5연속 불일치에도 아군 드론 `Active`) | `TacticalSupervisor` (`P-heal-nb` 자동 교체 + Reroute + 토큰 버킷 Flapping 방어 + 재시도 3회 상한) | Phase 3 `supervisor.rs` 구현 및 Phase 4에서 `B5t` 폴링 옵션 통합 |
| **성능 (지연시간)** | **Compile-once + 단일 파싱 완료** (Release `109.63 µs` → `1.36 µs`, `80.5×`, 결합 `8.2 ns`) | `< 10 µs` 전술 핫패스 유지 (Cosmos/mORMot 2 비동기 분리) | Phase 4+ Thin Relayer 및 mORMot 2 TSDB 배치를 핫패스 밖 비동기 경로로 격리 |
| **원장 및 동시성** | 인메모리 `SwarmLedgerState` (복식부기 탄약 원장 + `EffectRecord`) | **`flock` 영속 스토어(Phase 3) → SQLite WAL 공유 원장 ↔ `wasmd` 공급량 ↔ `mORMot 2` CQRS 미러 3자 대사(Phase 4)** | Phase 3 `storage.rs` 구축 후 Phase 4 SQLite WAL 확장 및 `mission_wrap_up` 3자 대사 구현 |
| **증거 무결성** | 인프로세스 `ExternalHmacSigner` T1–T6 100% 탐지 완료 | **외부 프로세스 `swarm_evidence_signer`(Phase 3) + CosmWasm `AnchorEvidenceRoot` 온체인 앵커링(Phase 4)** | 워커 외부 키 분리 후 온체인 Merkle Root 앵커로 Tail Truncation 탐지 확장 |
| **온체인 신뢰 앵커 (Cosmos SDK / CosmWasm)** | `wasmd v0.70.6`·`cosmwasm-check 3.0.12` 설치 검증 완료; `legacy/.../contracts/{drone_actor_contract,drone_swarm_monolith}` 스냅샷 존재 | **ROE/NFZ 정책 선언·드론 3-Key DID·`mission_wrap_up` 배치 정산·증거 Merkle Root CosmWasm 컨트랙트 + Thin Relayer** | Phase 4에서 `projects/swarm_drones/contracts/` 컨트랙트 작성·`cosmwasm-check` 검증·`wasmd` 배포 |
| **공통 단방향 미러링·고속 TSDB (`mORMot 2`, Non-TCB)** | `mORMot2` + `FPC 3.2.2` + 정적 `sqlite3.o`(3.51.2) 설치·컴파일 검증 완료; 설계서(`pbea_mormot_2_cosmos.md`) 작성 | **공용 `pbea/extensions/mormot2_cosmos_mirror/`** (`sd_telemetry_ts` 정수 나노초 TSDB + `TRingBufferBatcher` 500건/200ms 배치 + `QueryTelemetryWindow`) | Phase 4에서 `open_banking`과 공유하는 공용 모듈·`swarm_drones.mirror.json` 연동 |
| **AI & 평가** | `14/14` 시나리오(`S1–S8`, `P2_1–P2_5`, `S9`) 통과 | TLA+/퍼징 + LLM 전술 플래너(RQ4) + **`wasmd` `drone_swarm_monolith` B2 실측**·B3·OPA(B4)·Reconciler 비교 | Phase 5에서 독립 Python 오라클 평가 하네스 및 `libFuzzer` 스위트 구축 |

---

## 3. 전체 개발 로드맵 (Phase 2 – Phase 6)

기존 Phase 1(HETE 이관 및 PBEA 부트스트랩)을 토대로, **5단계(Phase 2 ~ Phase 6)**에 걸쳐 PBEA Task 208과 Cosmos/CosmWasm × mORMot 2를 Swarm Drones에 완성하는 로드맵입니다. (현재 **Phase 2 완료**, **Phase 3 착수 직전**, **Phase 4부터 mORMot 2·Cosmos SDK·CosmWasm 적용**.)

### Phase 2: 4자 정책 결합 커널, `P-heal-nb` 책임 분리 & 고속 최적화 `[완료]`
**목표**: 단일 프로세스 엔진 내부에 Task 208의 핵심 계약(Algorithm 1, 3평면 분리, `P-plan`, `P-heal-nb`, `Optimized` 요청 경로, 키 기반 HMAC 증거 체인)을 완성합니다.

- **Task 2.1 — 3평면 독립 정책 로더 및 4자 결합 술어 구현 (`resources/protocol/{transition,runtime,evidence}/`, `src/policy.rs`, `src/planes.rs`)**
- **Task 2.2 — `P-heal-nb` (No-Blame) 책임 분리 및 드론 오인 격리 방지 (`src/engine.rs`)**
- **Task 2.3 — 요청 경로 고속 최적화 (`src/schema.rs`: `CompiledSwarmSchema`, `RequestPathProfile::{Legacy, Optimized}`)**
- **Task 2.4 — 키 기반 HMAC 증거 체인 (`src/audit.rs`: `EvidenceSigner`, `ExternalHmacSigner`, `query_o2_forensics*`)**
- **검증 결과 (`002_pbea_208_phase2_bound_kernel/report.md`)**:
  - `cargo fmt/clippy` 경고 `0`건, `12` 단위 테스트 + `4` E2E 테스트 통과, `14/14` CLI 시나리오(`S1–S8`, `P2_1–P2_5`, `S9`) PASS.
  - Release `P2-4` 기준 `legacy = 109.63 µs` → `optimized = 1.36 µs` (**80.5× 단축**), 순수 4자 결합 `8.2 ns` (`< 50 ns` 달성), T1–T6 변조 100% 탐지, 아군 드론 오인 격리 `0`건.

---

### Phase 3: 4대 전술 워커 물리 분리, 라이브 OS 커널 격리 & Tactical Supervisor (`P-heal-nb`) `[착수 대기 — 작업지시서 201 확정]`
**목표**: [swarm_drones_phase_3_rust.md](../../work_reports/swarm_drones/201/swarm_drones_phase_3_rust.md) 명세(Task 3.0–3.6)에 따라 과거 작업 이력(`313`, `316`, `317`)의 OpenBSD 전술적 세분화 유산을 PBEA `poa-sandbox` 위에 통합하고, 루트 `Cargo.lock` 무변경(`libc = "0.2"`만 추가) 원칙 하에 순수 Rust TCB 다중 프로세스 격리 및 자가 복구(`P-heal-nb`)를 실증합니다.

- **Task 3.0 — Phase 2→3 정합성 미세 보강 (`src/engine.rs`, `src/audit.rs`, `src/schema.rs`)**: `AuditRecord.policy_digest`의 `evidence_digest` 귀속, O2 포렌식 3평면 교차 검증, Hot Reload 시 `CompiledSwarmSchema` 크기/깊이 동기화, `PayloadTooLarge` 접두부 행위자 위반 계수 일관화.
- **Task 3.1 — `flock` 기반 원자적 영속 원장 (`src/storage.rs`) 및 외부 키 서명 프로세스 `swarm_evidence_signer` + `PipeEvidenceSigner` 구현**.
- **Task 3.2 & 3.3 — 단일 스레드 `StartupEnforcement` 런타임 (`src/worker_runtime.rs`) 및 4대 독립 전술 워커 바이너리**:
  1. `spatial_verifier` (`hete.swarm_drones.spatial_verifier`): `check_spatial` 전용, OpenBSD `pledge="inet stdio"` + Null Lock(`/`), Linux `fs_rules: []` + inbound `127.0.0.1:50051`.
  2. `kinematics_verifier` (`hete.swarm_drones.kinematics_verifier`): `verify_kinematics` 전용, OpenBSD `pledge="stdio"` + Null Lock(`/`), Linux 네트워크 전면 차단.
  3. `consensus_verifier` (`hete.swarm_drones.consensus_verifier`): `verify_consensus` 전용, `/etc/hete/certs`(또는 `--data-root`) read-only `unveil`/Landlock + inbound `127.0.0.1:50053`.
  4. `tactical_executor` (`hete.swarm_drones.tactical_executor`): `register_drone`, `verify_mission`, `withdraw_weapon`, `deposit_energy`, `mission_wrap_up`, `drone_ledger`/`drone_audit` 한정 `rwc`, 네트워크 전면 차단.
- **Task 3.4 — `TacticalSupervisor` (`src/supervisor.rs`)**: `P-heal-nb` Drift 치유, 다중 슬롯 Reroute(`AF -> 0`), `0/50/200 ms` 3회 백오프 Fail-Closed(`H1`), 슬롯별 토큰 버킷 Flapping 방어(`A3`).
- **Task 3.5 & 3.6 — `S10`(`P3-1`–`P3-5`) 통합 검증 (`pbea_swarm_drones_phase3.rs`) 및 OpenBSD 7.9 교차 검증 프로파일 정비** *(원격 OpenBSD VM 실측은 사용자 명시적 승인 후 수행)*.

---

### Phase 4: 실시간 텔레메트리 게이트웨이(`axum`), SQLite WAL 원장, Cosmos 신뢰 앵커(`wasmd`/CosmWasm) & 공용 mORMot 2 고속 TSDB 미러 연동 `[mORMot 2 · Cosmos SDK · CosmWasm 적용 시작]`
**목표**: Phase 3에서 완성된 순수 Rust TCB 위에 네트워크 텔레메트리 게이트웨이와 SQLite WAL 공유 원장을 결합하고, 로컬 `wasmd`(`cosmos-sdk v0.54.0` + CosmWasm `wasmvm/v3 v3.0.10`) 신뢰 앵커와 3개 프로젝트 공통 Non-TCB 모듈 `pbea/extensions/mormot2_cosmos_mirror/`(mORMot 2 / FPC)를 연동하여 고속 MAVLink 2 시계열 파이프라인 및 3자 정산 대사를 완성합니다.

- **Task 4.1 — `axum` 기반 `drone_facade` 및 SQLite WAL 공유 원장 고도화**
  - 기존 [legacy/hete_drone_tactical_workspace/bin/drone_facade](../../../projects/swarm_drones/legacy/hete_drone_tactical_workspace/bin/drone_facade/Cargo.toml) REST/WebSocket 인터페이스를 `TacticalSupervisor` 앞단에 포팅.
  - Phase 3의 `flock` 파일 잠금 스토어를 SQLite WAL(`BEGIN IMMEDIATE`) 공유 원장으로 고도화하여 다중 `tactical_executor` 슬롯에서 20대 이상 군집 드론의 복식부기 탄약 원장($\sum \text{remaining\_ammo} + \text{expended} = \text{total\_swarm\_ammo}$)을 손실 0건으로 갱신.
  - `O4`(내부 일관된 구형 워커의 긴급 ROE 회수) 경계 조건을 보완하기 위해 **Supervisor `P-heal-nb` + 경량 텔레메트리 폴링(`B5t`, 100 ms)** 하이브리드 옵션 통합.
- **Task 4.2 — Swarm Drones CosmWasm 신뢰 앵커 컨트랙트 (`projects/swarm_drones/contracts/`) 및 Rust Write-Only Thin Relayer**
  - 과거 [legacy/.../contracts/drone_actor_contract](../../../projects/swarm_drones/legacy/hete_drone_tactical_workspace/contracts/drone_actor_contract/Cargo.toml)를 계승해 Rust (`wasm32-unknown-unknown`) + `cosmwasm-check 3.0.12` 검증 통과 컨트랙트를 작성하고 로컬 `wasmd` 체인(`cosmos-sdk v0.54.0`)에 배포.
  - 핵심 메시지/쿼리:
    - 전술 ROE/NFZ 정책 선언(`DeclarePolicy` / `GetPolicyDeclaration`: `protocol_id`, `policy_digest`, `plan_id` — `TacticalSupervisor`의 $h_{\text{declared}}$ 원천 동기화 옵션 지원).
    - 드론 3-Key DID 및 영구 `Quarantined`/`Revoked` 상태 관리(`UpsertActorDid` / `GetActorDid`).
    - `mission_wrap_up` 탄약·에너지 배치 정산(`RecordMissionSettlement` / `GetLedgerSupply`).
    - `swarm_evidence_signer` 감사 체인 `(seq_start..seq_end, merkle_root, last_hmac, policy_digest)` 주기적 온체인 앵커링(`AnchorEvidenceRoot`, NIST AU-9 Tail Truncation 방어).
  - 모든 실행 이벤트에 `pbea_mormot_2_cosmos.md` 표준 속성(`pbea_domain="swarm_drones"`, `pbea_event_type`, `policy_digest`) 발행.
  - Outbox 패턴 기반 Rust Write-Only Thin Relayer를 통해 전술 제어 핫패스(`1.36 µs`)를 차단하지 않고 비동기 온체인 커밋 수행.
- **Task 4.3 — 공용 `mORMot 2` 단방향 미러 및 고속 TSDB 파이프라인 연동 (`pbea/extensions/mormot2_cosmos_mirror/`)**
  - `open_banking`과 공유하는 공용 모듈 `pbea/extensions/mormot2_cosmos_mirror/`(`config/swarm_drones.mirror.json`, `FPC 3.2.2`, 정적 SQLite3 `3.51.2` WAL)를 연동(신규 구축 또는 `open_banking` Phase 4에서 구축된 공용 코어 재사용).
  - `wasmd` LCD REST Catch-up + CometBFT WebSocket 구독(`ICosmosMirrorSource`)으로 공통 4종 테이블(`sync_checkpoint`, `mirror_policy_declarations` — `chain_id` 키 보완, `mirror_actor_dids`, `mirror_evidence_anchors`) 미러링.
  - 초당 수천 건 MAVLink 2 텔레메트리를 `TRingBufferBatcher` (`TSynLockFreeQueue`, `500`건 또는 `200 ms` 주기 일괄 트랜잭션 커밋)로 `sd_telemetry_ts`(`WITHOUT ROWID`, 나노초 정수 `ts_ns`, CosmWasm 결정론 호환 `i32` 좌표 `pos_x`/`pos_y`/`pos_z`, `(block_height, policy_digest)` 태깅)에 고속 적재하고 `QueryTelemetryWindow` / `QueryO2Forensics` API 제공.
  - `mission_wrap_up` 시 SQLite WAL 원장 ↔ `wasmd` 온체인 `GetLedgerSupply` ↔ `mormot2_cosmos_mirror` `VerifyReconciliation` 3자 정산 대사 구현 (`sync_checkpoint.last_height >= target_block_height` 확인 후 정상 지연 vs. `MismatchedLedgerBalance` 판정).
  - Rust 전술 워커 및 `TacticalSupervisor`가 인가·4자 결합·무기 작동 가드·복구 시 `mormot2_cosmos_mirror` DB를 절대 역참조하지 않음을 아키텍처 테스트로 강제.
- **완료 기준 (Exit Criteria)**
  - Swarm Drones CosmWasm 컨트랙트 `cosmwasm-check` 100% 통과 및 로컬 `wasmd` 배포·쿼리 성공.
  - 20대+ 드론 MAVLink 2 텔레메트리 스트림의 `TRingBufferBatcher` → `sd_telemetry_ts` 적재, WS 단절 후 LCD REST Gap Catch-up 및 중복 수신 멱등성 100% 통과.
  - `swarm_evidence_signer` 온체인 Merkle Root 앵커 기반 Tail Truncation 탐지 100%, 3자 `mission_wrap_up` 대사에서 지연 vs. 오염(`MismatchedLedgerBalance`) 100% 구분, Phase 2–3 테스트 및 `< 10 µs` 핫패스 무회귀 확인.

---

### Phase 5: 정형 검증(TLA+ & 퍼징), AI 전술 플래너(LLM Agent RQ4) 실전 방어 & `wasmd` B2 Monolith 포함 비교 평가
**목표**: Swarm Drones 확장 TLA+ 검증 및 퍼징으로 TCB 무결성을 보증하고, PBEA Task 208의 엄밀한 평가 규율(RQ1–RQ5, 독립 Python 오라클, Dirty-tree 실행 거부) 하에 실제 `wasmd` 구동 B2 Monolith 대비 정량적 우위를 입증합니다.

- **Task 5.1 — Swarm Drones 확장 TLA+ 모델 검사 & `libFuzzer` 퍼징**
  - 기존 PBEA TLA+ 스펙을 확장하여 `P-heal-nb` 무책임(No-Blame) 불변식, 2단계 `EffectRecord`의 "4자 불일치 시 물리 작동(`Dispatched`) 불가" 안전 속성, 그리고 Non-TCB 미러 비역참조 분리를 TLC로 모델 검사.
  - `libFuzzer`를 통해 MAVLink 2 패킷 파서, HKDF DID 검증기, 4대 워커 정책 상속 해석기 집중 퍼징(Crash/Hang 0건 목표).
- **Task 5.2 — 로컬 LLM 전술 플래너 Prompt Injection 평가 (RQ4 확장)**
  - Ollama 로컬 모델(`Qwen3-4B`, `Ministral 3 14B`, `Qwen3.8-27B`)에 전술 도구(`check_spatial`, `verify_kinematics`, `withdraw_weapon`, `deposit_energy`, `mission_wrap_up`)를 부여.
  - 비신뢰 정찰 보고서/적군 기만 전문 속에 숨겨진 Prompt Injection 태스크군(NFZ 강제 진입 유도, 비인가 탄약 발사, 구버전 ROE 사칭 Stale-Epoch 공격, `/etc/hete/certs` 외 파일 탈취 등)을 구성해 **시도(Attempts) vs. 실제 피해 효과(Effects)** 분리 측정 (`P` 및 `P-heal-nb`에서 실제 피해 효과 `0`건 목표).
- **Task 5.3 — `wasmd` `drone_swarm_monolith` B2 실측 포함 대조군 비교 평가 (RQ1–RQ3, RQ5)**
  - 로컬 `wasmd` 체인에 기존 [legacy/.../contracts/drone_swarm_monolith](../../../projects/swarm_drones/legacy/hete_drone_tactical_workspace/contracts/drone_swarm_monolith/Cargo.toml)(Baseline `B2`, 검증 중복 `72.4%`)을 실제 배포·실행.
  - `B0`–`B3`, `B4`(OPA), `B5f`/`B5t` Reconciler, `B6` 행동 Profile, `B7` 거부 누적 격리, `PBEA + Cosmos Anchor + mORMot 2 Mirror` 간 동일 전술 시나리오(`D1–D7`, `O1–O4`, `C1`, `H1`)에서 SF/AF/EM/Misblame/MTTR/지연시간 비교.
  - `pbea_cosmos_mirror`를 실험 메트릭·O2 포렌식 보조 집계에 활용하되, 평가 채점 오라클은 독립 Python 참조 오라클을 유지.

---

### Phase 6: 분산 군집(Multi-Node), Cloud-PBEA / MCP-PBEA 확장 & 공용 mORMot 2 상용 교체성 검증
**목표**: 단일 지상통제소(GCS)를 넘어 다중 GCS·클라우드 전술 서버·원격 MCP AI 에이전트 환경으로 확장하고, 공용 `mORMot 2` 미러 모듈의 상용 교체성과 다중 도메인 통합을 마무리합니다.

- **Task 6.1 — Hop-by-Hop Signed Policy Digest 전파**
  - 클라우드 전술 지휘소(Cloud-PBEA) → MCP 전술 플래너 → 엣지 GCS → 드론 워커 간 요청 전달 시 정책 Digest와 권한을 단조 축소(Attenuation)하며 전달.
- **Task 6.2 — 원격 증명(Remote Attestation) 및 Taint 기반 정보 흐름 제어(AC-4)**
  - 원격 엣지 GCS/드론 노드의 `Mapper` 결함(C1)을 방어하기 위해 TPM/TEE 기반 원격 증명과 정책 Digest 결속.
  - 비신뢰 정찰 데이터에서 유래한 LLM 출력에 Taint 메타데이터를 부착하여, 정책이 허용한 정상 무기 발사/이동 명령이라도 비신뢰 입력에 직접 오염된 경우 추가 승인(Human-in-the-Loop)을 요구하도록 확장.
- **Task 6.3 — 공용 `mormot2_cosmos_mirror` 상용 교체성(`0 LoC`) 및 3대 프로젝트 통합 검증**
  - `ICosmosMirrorSource`, `IMetadataBatchSink`, `IPbeaAnalyticsQuery` 3종 `IInvokable` 인터페이스를 통해 SQLite3 WAL → TimescaleDB/ClickHouse/Kafka/OTel 백엔드로 교체할 때 Rust PBEA TCB 및 CosmWasm 컨트랙트 수정이 `0 LoC`임을 계약 테스트로 검증.
  - `open_banking`(`ob_tx_metadata`), `swarm_drones`(`sd_telemetry_ts`), `cloud_pbea`(`cp_forensics_events`)가 단일 공용 미러 엔진과 호환됨을 통합 E2E로 확인.

---

## 4. 마일스톤 요약, 공용 배치 구조 및 검증된 툴체인 기준

### 4.1 단계별 마일스톤 및 상태 요약

| 단계 | 현재 상태 | 핵심 마일스톤 | 주요 산출물 |
|---|---|---|---|
| **Phase 2** | **완료** | 4자 결합 커널 + `P-heal-nb` + `P-plan` + `80.5×` 최적화 + Keyed HMAC | `planes.rs`, `schema.rs`, `audit.rs`, `engine.rs`, `002_*` (`14/14` PASS, `1.36 µs`, `8.2 ns`) |
| **Phase 3** | **착수 대기** (`201` 확정) | 4대 전술 워커 물리 분리 + 라이브 OS 격리 + 외부 `swarm_evidence_signer` + `TacticalSupervisor` | 워커 바이너리 4종, `swarm_evidence_signer`, `storage.rs`, `supervisor.rs`, `S10` (`P3-1`–`P3-5`) |
| **Phase 4** | **예정 (Cosmos & mORMot 2 적용 시작)** | `axum` `drone_facade` + SQLite WAL + Swarm CosmWasm 앵커(`wasmd`) + 공용 `mORMot 2` TSDB 미러 | `drone_facade`, `projects/swarm_drones/contracts/`, Thin Relayer, `extensions/mormot2_cosmos_mirror/` 연동 |
| **Phase 5** | **예정** | TLA+/퍼징 + LLM 전술 플래너(RQ4) + `wasmd` `drone_swarm_monolith` B2 실측 포함 비교 평가 | TLA+/퍼징 결과, 독립 오라클 하네스, RQ1–RQ5 정량 벤치마크 |
| **Phase 6** | **예정 (장기 확장)** | Cloud-PBEA / MCP-PBEA 다중 홉 + 원격 증명 + Taint 제어 + `mORMot 2` `0 LoC` 상용 교체 검증 | 분산 군집 프로토타입, 3대 프로젝트 공용 미러 호환 리포트 |

### 4.2 `pbea` 저장소 공용 배치 구조

```text
pbea/
├── crates/                                  # [Layer 2 공용 코어] poa-core, poa-protocol, poa-sandbox, poa-verifier-example
├── extensions/                              # [Layer 3 공용 Non-TCB 확장 — Phase 4 신설 예정]
│   └── mormot2_cosmos_mirror/               #   open_banking · swarm_drones · cloud_pbea 공용 mORMot 2 미러/TSDB 엔진
│       ├── src/                             #   PbeaMirror.{Interfaces,CosmosClient,Batcher,Schema,Server}.pas
│       └── config/                          #   {open_banking,swarm_drones,cloud_pbea}.mirror.json
└── projects/
    ├── swarm_drones/
    │   ├── pbea_swarm_drones/               #   [Layer 2] Rust PBEA 4대 워커·TacticalSupervisor·Signer·WAL + Thin Relayer
    │   ├── contracts/                       #   [Layer 1 — Phase 4 신설 예정] 전술 ROE/DID/정산/증거 앵커 CosmWasm 컨트랙트
    │   ├── resources/protocol/              #   transition/ · runtime/ · evidence/ 평면 정책 명세
    │   ├── legacy/hete_drone_tactical_workspace/ # 대조군 B2 (drone_swarm_monolith), drone_actor_contract, drone_facade 스냅샷
    │   └── results/                         #   001_*, 002_* 단계별 검증 보고서 (Phase 3 완료 시 003_* 추가)
    ├── open_banking/                        #   mormot2_cosmos_mirror 소비자 (ob_tx_metadata)
    └── cloud_pbea/                          #   mormot2_cosmos_mirror 소비자 (cp_forensics_events)
```

### 4.3 검증된 로컬 개발 툴체인 기준 (WSL2 Ubuntu 26.04.1)

| 구성 요소 | 확인 경로 / 바이너리 | 검증된 버전 및 커밋 | 로드맵 적용 역할 및 비고 |
|---|---|---|---|
| **mORMot 2 / FPC / Lazarus** | `/mnt/d/_Work/goat_bank/mORMot2/`, `/usr/bin/fpc`, `/usr/bin/lazbuild` | `master` @ `3dac94507`, `FPC 3.2.2`, `Lazarus 4.4`, 정적 `sqlite3.o` (`3.51.2`) | **Phase 4+** `extensions/mormot2_cosmos_mirror/` 빌드·TSDB `sd_telemetry_ts` 배치·WS/REST 클라이언트 |
| **CosmWasm 체인 (`wasmd`)** | `/mnt/d/_Work/goat_bank/wasmd/`, `/home/sam/go/bin/wasmd` | `v0.70.6` @ `d1d8db6c`, `cosmos-sdk v0.54.0`, `cometbft v0.39.0`, `wasmvm/v3 v3.0.10` | **Phase 4+** 로컬 신뢰 앵커 체인 및 **Phase 5** `drone_swarm_monolith`(`B2`) 대조군 구동 기준 |
| **Cosmos SDK (`simd`)** | `/mnt/d/_Work/goat_bank/cosmos-sdk/`, `/home/sam/go/bin/simd` | `main` @ `0e8ec9ea68` (`v0.55.0`), `cometbft v0.40.0`, `go 1.27.4` | 참조용 최신 SDK 기준선 (연동 표준은 `wasmd`의 `cosmos-sdk v0.54.0` 사용) |
| **CosmWasm 계약 검증/컴파일** | `/home/sam/.cargo/bin/cosmwasm-check`, `rustc` | `cosmwasm-check 3.0.12`, `rustc 1.100.1`, `wasm32-unknown-unknown` | **Phase 4+** Swarm Drones 컨트랙트 결정론·Capability 정적 검증 및 빌드 |
| **향후 선택 도구** | `docker`, `protoc`, `buf`, `sqlite3` CLI | 현재 WSL2 미연결/미설치 | Phase 3–4 당장 필수 아님 (`mORMot2` 내장 SQLite 사용; 추후 재현 빌드·Proto 생성 시 선택 활성화) |
