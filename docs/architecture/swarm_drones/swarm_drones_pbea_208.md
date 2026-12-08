# Swarm Drones PBEA (Task 208) 적용 검토 의견 및 전체 개발 로드맵

**작성일**: 2026-12-08  
**대상 프로젝트**: `pbea` 저장소 내 `projects/swarm_drones/` (`pbea_swarm_drones`)  
**기준 문서**:
- `SWARM_DRONES_ARCHITECTURE.md` (v1.0.0, Phase 1 완료 기준)
- 과거 개발 이력 `2026.zip` (`306`–`309` Step 1–4, `313` OpenBSD, `316` pledge/unveil, `317` Compartmentalization)
- 최신 PBEA 연구 성과 `pbea_208_preprint.pdf` & `PBEA_208_Presentation.pptx` (Preprint v1 · Task 208)

---

## 1. 아이디어에 대한 종합 의견 (Executive Opinion)

결론부터 말씀드리면, **PBEA Task 208의 핵심 연구 성과를 Swarm Drones 프로젝트에 적용하는 것은 단순한 기술 이식을 넘어, Cyber-Physical(물리-사이버) 보안 영역에서 PBEA의 가치를 가장 극적으로 입증할 수 있는 최고의 선택**입니다.

현재 `pbea_swarm_drones`는 Phase 1(단일 프로세스 내 `SwarmDronesPbeaEngine`, 3-Key DID/HKDF-SHA256, MAVLink 2, 64-패킷 슬라이딩 리플레이 윈도우, NFZ/OOB 지오펜싱, 2단계 `EffectRecord` 무기 가드, 복식부기 탄약 원장, 5개 PBEA v1 정책, S1–S8 검증)까지 탄탄하게 부트스트랩되어 있습니다. 여기에 Task 208의 최신 성과를 결합하면 다음과 같은 **5가지 결정적 시너지**가 발생합니다.

### 1.1 영구 격리(Quarantine) 참사를 막는 `P-heal-nb` (No-Blame)의 절대적 필요성
- **드론 도메인의 특수성**: `SWARM_DRONES_ARCHITECTURE.md` 3.3절에 명시된 대로, Swarm Drones의 `Quarantined` 상태는 **영구 종단 상태**입니다. 일단 격리된 드론은 해당 작전에서 영구적으로 배제됩니다.
- **기존 Phase 1의 위험**: 현재 `failure_policy`는 `quarantine_threshold = 3`을 적용하고 있습니다. 만약 작전 중 지상통제소(GCS)가 교전 수칙(ROE)이나 NFZ 정책을 갱신(O1, D7)하는 과정에서 워커의 전이 평면만 뒤처져 digest 불일치가 발생하면, **정상 작전 중인 아군 드론이 3회 거부만으로 영구 격리(작전 불능)**되는 치명적 오인 격리가 발생합니다.
- **Task 208 해법**: `P-heal-nb`를 도입하면 digest 불일치 시 요청자(드론) 위반 카운트를 올리지 않고 거부 레코드에 워커의 $h_{P_I}$를 기록해 Supervisor가 배포 오류 여부를 판별합니다. 이를 통해 **아군 드론 오인 격리 0건**을 보장하면서, 실제 위조 서명·리플레이·AI RiskEvidence 공격만 정확히 격리할 수 있습니다.

### 1.2 실시간 군집 제어(MAVLink 2)와 30.2× 성능 최적화 (2.69 $\mu\text{s}$ / 27 $\text{ns}$)
- 군집 드론의 텔레메트리(`verify_mission`), 공간 지오펜싱(`check_spatial`), 자세 역학(`verify_kinematics`)은 고속 제어 루프에서 초당 수백~수천 건이 처리되어야 합니다.
- Task 208에서 입증된 **Compile-once 스키마 검증 및 단일 파싱 최적화(81.3 $\mu\text{s}$ → 2.69 $\mu\text{s}$, 352,637 ops/s)**와 **측정 한계 이하의 4자 결합 비용(27 $\text{ns}$)**을 적용하면, 고강도 보안 계약을 매 전술 패킷에 강제하면서도 실시간 비행 제어 지연 예산(Latency Budget)을 넉넉히 충족할 수 있습니다.

### 1.3 작전 중 동적 정책 변경(ROE/NFZ)과 `P-heal` · `P-plan`의 결합
- 전장 환경에서는 비행 금지 구역(NFZ)이 실시간으로 추가되거나(전이 규칙 변경), 특정 워커의 네트워크/파일 권한이 회수(런타임 규칙 변경)될 수 있습니다.
- **`P-plan` (계획 단위 결합)**: NFZ 좌표나 탄약 한도, 허용 Actor 등 전이 평면 규칙만 변경되고 OS 커널 계획(`pledge`/`unveil`/Landlock)이 바이트 단위로 동일한 경우(D3a), 워커를 재시작하지 않고 무중단으로 전술 임무를 지속합니다(불필요한 거부 0건).
- **`P-heal` + Reroute**: 커널 계획이 실제로 바뀌는 보안 정책 강화(D1, D5, D6, O2) 시에는 Supervisor가 **Linux 32.7–40.9 ms / OpenBSD 79.5–87.9 ms** 만에 새 워커를 기동하고, 다중 워커 풀에서 Reroute를 적용해 가용성 손실(AF)을 0에 가깝게 억제합니다.

### 1.4 2단계 `EffectRecord` × 4자 정책 결합 = 완벽한 물리 작동(Kinetic) Fail-Closed
- PBEA 208 논문에서 정직하게 명시한 한계 중 하나는 *"이미 송신된 외부 부수효과는 롤백할 수 없다"*는 점입니다.
- Swarm Drones에는 이미 **`EffectRecord` (`Prepared → Committed → OutboxPending → Dispatched → Acknowledged → Reconciled`)** 2단계 물리 작동 가드가 구현되어 있습니다. 이를 4자 정책 결합($h_q = h_{P_I} = h_{P_R} = h_e$)과 묶으면, **4개 평면이 완벽히 일치하고 원장 커밋 증명이 생성되기 전에는 물리적 무기 발사(`withdraw_weapon`) 신호 자체가 액추에이터로 나가지 않는** 최상위 Cyber-Physical 안전 보장이 완성됩니다.

### 1.5 LLM 전술 플래너(AI Agent) 방어 및 군사 블랙박스 포렌식(Keyed HMAC)
- 과거 `agent_attack_tests`(S7)를 넘어, 실제 로컬 LLM(Qwen3/Ministral 등)이 비신뢰 정찰 보고서 속 Prompt Injection에 속아 NFZ 침범, 무기 오발사, 인증서 파일(`/etc/shadow`) 탈취를 시도하더라도 PBEA 실행 계층이 **실제 피해 효과 0건**으로 봉쇄함을 실증할 수 있습니다.
- 또한 워커 외부 서명자 키를 사용하는 **키 기반 HMAC 증거 체인(+1.07 $\mu\text{s}$)**을 도입하면, 전술 사고 발생 시 사후 조사(O2 Forensics)에서 로그 위변조나 재계산 공격을 외부 앵커 없이도 100% 탐지하는 **군용 블랙박스급 감사 무결성**을 확보할 수 있습니다.

---

## 2. 현재 상태(Phase 1) vs. PBEA Task 208 갭 분석

| 영역 | 현재 Swarm Drones (Phase 1) | PBEA Task 208 목표 상태 | 핵심 개발 과제 |
|---|---|---|---|
| **실행 구조** | 단일 프로세스 내 `SwarmDronesPbeaEngine` 통합 실행 | 4대 전술 워커(`spatial`, `kinematics`, `consensus`, `tactical`) 물리 프로세스 분리 + Supervisor | 다중 프로세스 워커 바이너리화 및 IPC/RPC 경계 구축 |
| **정책 결합** | 단일 정책 다이제스트 검증 ($h_q = h_{P_I}$) | 4자 Identity 결합($h_q = h_{P_I} = h_{P_R} = h_e$) + `P-plan` (커널 계획 해시 비교) | `transition/`, `runtime/`, `evidence/` 3평면 독립 로드 및 결합 술어 구현 |
| **OS 샌드박스** | Linux/OpenBSD 플랜 정적 생성 및 검증 (`LinuxBackend::validate_policy`) | 라이브 커널 강제 (`StartupEnforcement`: Landlock ABI 5+/seccomp, OpenBSD `pledge`/`unveil` + Null Lock) | 기동 시 커널 격리 설치, Self-Test 및 자원 누락 시 `StartupFailure` |
| **Drift 복구 & 책임** | Drift 시 수동 재시작, digest 불일치 시 드론 `Quarantined` 위험 | `P-heal-nb` (자동 교체 + 정상 드론 오인 격리 0건) + 토큰 버킷(Flapping 방어) + 재시도 3회 상한 | Tactical Supervisor 구현 및 `P-heal-nb` 책임 분리 로직 적용 |
| **성능 (지연시간)** | 요청별 스키마 재컴파일 잔존 가능성 | Compile-once + 단일 파싱(2.69 $\mu\text{s}$, 30.2× 향상), 결합 비용 27 $\text{ns}$ | 요청 경로 프로파일링 및 `Optimized` 파이프라인 적용 |
| **증거 무결성** | `poa_core::AuditRecord` 인메모리 기록 | 워커 외부 서명자 키 기반 **HMAC-SHA256 증거 체인** (+1.07 $\mu\text{s}$) + O2 사고 조사 스키마 | 별도 Signer 프로세스 분리 및 불일치 평면 명시 로깅 |
| **AI & 평가** | S1–S8 결정론적 단위/통합 시나리오 | Drift(D1–D7, O1–O4, C1, H1), LLM 전술 플래너(시도 vs 효과), Baseline B2(`monolith`)·B3·OPA·Reconciler 비교 | 독립 Python 오라클 평가 하네스 및 오염 방지(dirty-tree 거부) 체계 |

---

## 3. 전체 개발 로드맵 (Phase 2 – Phase 6)

기존 Phase 1(HETE 이관 및 PBEA 부트스트랩)을 토대로, **5단계(Phase 2 ~ Phase 6)**에 걸쳐 PBEA Task 208을 Swarm Drones에 완전히 이식·고도화하는 로드맵입니다.

### Phase 2: 4자 정책 결합 커널, `P-heal-nb` 책임 분리 & 30.2× 성능 최적화
**목표**: 단일 프로세스 엔진 내부에 Task 208의 핵심 계약(Algorithm 1, 3평면 분리, `P-plan`, `P-heal-nb`, `Optimized` 요청 경로, 키 기반 HMAC 증거 체인)을 완성합니다.

- **Task 2.1 — 3평면 독립 정책 로더 및 4자 결합 술어 구현**
  - `projects/swarm_drones/resources/protocol/` 구조를 `transition/`, `runtime/`, `evidence/` 평면별 디렉터리로 확장하여 실제 설정 이탈(Drift) 및 Hot Reload 시뮬레이션이 가능하도록 구성.
  - 요청 경로에 $\text{Bound}(q) \equiv h_q = h_{P_I} = h_{P_R} = h_e$ 검사 및 `P-plan`(전이 정책에서 도출한 커널 계획 해시 vs. 설치된 계획 해시 비교) 모드 추가.
  - `withdraw_weapon`의 2단계 `EffectRecord` 상태 기계가 4자 결합 통과 이후에만 `Prepared → Committed`로 진입하도록 결속 강화.
- **Task 2.2 — `P-heal-nb` (No-Blame) 책임 분리 및 드론 오인 격리 방지**
  - `SwarmDronesPbeaEngine`의 위반 카운터 로직 개정: 평면 불일치($h_{P_I} \neq h_{P_R}$ 또는 $h_{P_I} \neq h_e$) 및 digest 불일치($h_q \neq h_{P_I}$)를 드론 위반 카운트(`quarantine_threshold = 3`)에서 제외.
  - 거부 레코드에 워커의 $h_{P_I}$와 불일치 평면 목록을 기록하여, 실제 악성 행위(MAVLink2 서명 위조, 리플레이, NFZ/역학 위반, `RiskEvidence` 임계치 초과)만 드론을 `Quarantined`로 봉인.
- **Task 2.3 — 요청 경로 30.2× 성능 최적화 (`Optimized` Profile)**
  - `swarm-drones-transition-request.json` Draft 2020-12 JSON Schema 검증기를 기동 시 1회 컴파일(Compile-once)하고, 요청 JSON을 단일 파싱(Single Parse)으로 처리.
  - 목표: MAVLink2/지오펜싱/역학 검증을 포함한 PBEA 결합 오버헤드를 마이크로초 단위(순수 결합 $< 50\ \text{ns}$)로 단축하고, `legacy` vs `optimized` 결과 동등성 회귀 테스트 통과.
- **Task 2.4 — 키 기반 HMAC 증거 체인 (군용 블랙박스 로거)**
  - 워커 프로세스 외부에 분리된 경량 Signer(또는 IPC 파이프)를 두고 $\text{HMAC-SHA256}(\text{prev\_mac} \parallel \text{seq} \parallel \text{record\_hash})$ 체인 적용.
  - 전술 사고 조사(O2 Forensics)를 위해 모든 `AuditRecord`에 4자 Identity와 불일치 평면, `EffectRecord` ID를 포함.
- **산출물 및 검증 기준**:
  - `cargo test` 전체 통과 + 신규 시나리오 `S9_BOUND_COMPOSITION_AND_NO_BLAME` (D1–D7, D3a `P-plan`, 아군 드론 오인 격리 0건) 통과.

---

### Phase 3: 4대 전술 워커 물리 분리, 라이브 OS 커널 격리 & Tactical Supervisor (`P-heal-nb`)
**목표**: 과거 작업 이력(`313`, `316`, `317`)의 OpenBSD 전술적 세분화 유산을 PBEA `poa-sandbox` 위에 통합하여, Linux(Landlock v5/seccomp)와 OpenBSD(`pledge`/`unveil`) 양대 커널에서 실제 다중 프로세스로 구동하고 자가 복구(`P-heal-nb`)를 실증합니다.

- **Task 3.1 — 4대 독립 전술 워커 바이너리 및 `StartupEnforcement` 적용**
  - `pbea_swarm_drones` 내 독립 바이너리 4종 구현:
    1. `spatial_verifier` (`hete.swarm_drones.spatial_verifier`): `check_spatial` 전용, OpenBSD `pledge="inet stdio"` + Null Lock (`/`), Linux `fs_rules: []` + inbound `127.0.0.1:50051`.
    2. `kinematics_verifier` (`hete.swarm_drones.kinematics_verifier`): `verify_kinematics` 전용, OpenBSD `pledge="stdio"` + Null Lock (`/`), Linux 네트워크 전면 차단(`AF_INET`/`AF_INET6`/`AF_UNIX`).
    3. `consensus_verifier` (`hete.swarm_drones.consensus_verifier`): `verify_consensus` 전용, `/etc/hete/certs` read-only `unveil`/Landlock.
    4. `tactical_executor` (`hete.swarm_drones.tactical_executor`): `register_drone`, `verify_mission`, `withdraw_weapon`, `deposit_energy`, `mission_wrap_up`, `/var/hete/drone_ledger` 및 `/var/hete/drone_audit` 한정 `rwc`, 네트워크 전면 차단.
  - 각 워커 기동 시 `StartupEnforcement` + 커널 Self-Test 실행, 필수 경로 누락(S5b) 또는 `unveil` 한도 초과(`E2BIG`) 시 `StartupFailure`로 즉시 종료(Fail-Closed).
- **Task 3.2 — Tactical Supervisor (`P-heal-nb` + Reroute + Flapping 방어)**
  - 기존 `drone_facade` 역할을 승격한 **Tactical Supervisor** 구현.
  - 워커로부터 `IdentityMismatch` 또는 `DigestMismatch`($h_{P_I}^{\text{worker}} \neq h_{\text{declared}}$) 수신 시, 선언된 최신 정책으로 새 워커를 비동기 기동하고 Readiness 레코드의 4자 일치 확인 후 교체.
  - **가용성 및 DoS 방어**: 다중 워커 풀 Reroute(AF $\to 0$), 불량 배포(H1) 시 0/50/200 ms 백오프 3회 실패 후 영구 Fail-Closed, A3 Flapping 공격 방어용 슬롯별 토큰 버킷(용량 3, 1s 리필) 적용.
- **Task 3.3 — 이중 OS 교차 검증 (WSL2 Linux 6.18 & OpenBSD 7.9 Hyper-V VM)**
  - Linux Landlock ABI 5+/seccomp-BPF와 OpenBSD 7.9 네이티브 `pledge`/`unveil` 환경에서 동일 공격 시뮬레이션(미선언 파일 `/etc/shadow` 읽기, 외부 리버스 쉘 `execve`/`AF_INET`, 심볼릭 링크 탈출 BT2) 차단 및 MTTR 측정.

---

### Phase 4: 실시간 텔레메트리 게이트웨이, 영속 원장 동시성 & 정형 검증(TLA+)
**목표**: 인메모리 프로토타입을 실제 네트워크 텔레메트리(`axum` Facade)와 동시성 제어 영속 원장으로 확장하고, TLA+ 모델 검사 및 자체 공격 퍼징으로 신뢰성을 보증합니다.

- **Task 4.1 — `axum` 기반 `drone_facade` 및 SwarmBox 텔레메트리 연동**
  - 기존 `legacy/hete_drone_tactical_workspace`의 `drone_facade` REST/WebSocket 인터페이스를 Tactical Supervisor 앞단에 포팅.
  - 20대 이상 군집 드론의 실시간 MAVLink 2 패킷 스트림과 CQRS OLAP 미러 동기화 검증.
- **Task 4.2 — 다중 `tactical_executor` 동시성 제어 및 영속 원장**
  - Task 208의 8-Worker 공유 원장 실험을 반영하여, 배타적 잠금(File Lock / SQLite 트랜잭션) 하에서 다중 워커가 복식부기 탄약 원장($\sum \text{remaining\_ammo} + \text{expended} = \text{total\_swarm\_ammo}$)을 손실 0건으로 갱신하도록 구현.
  - `O4`(내부 일관된 구형 워커의 긴급 ROE 회수) 경계 조건을 보완하기 위해 **Supervisor `P-heal-nb` + 경량 텔레메트리 폴링(`B5t`, 100 ms)** 하이브리드 옵션 통합.
- **Task 4.3 — Swarm Drones 확장 TLA+ 모델 검사 & 퍼징**
  - 기존 PBEA TLA+ 스펙을 확장하여 `P-heal-nb`의 무책임(No-Blame) 불변식과 2단계 `EffectRecord`의 "4자 불일치 시 물리 작동(Dispatched) 불가" 안전 속성을 TLC로 모델 검사.
  - `libFuzzer`를 통해 MAVLink2 패킷 파서, HKDF DID 검증기, 4대 워커 정책 상속 해석기 집중 퍼징(Crash/Hang 0건 목표).

---

### Phase 5: AI 전술 플래너(LLM Agent) 실전 방어 & 체계적 벤치마크 평가
**목표**: PBEA Task 208의 엄밀한 평가 규율(RQ1–RQ5, 독립 Python 오라클, Dirty-tree 실행 거부)을 Swarm Drones 도메인에 적용하여 정량적 연구 데이터를 확보합니다.

- **Task 5.1 — 로컬 LLM 전술 플래너 Prompt Injection 평가 (RQ4 확장)**
  - Ollama 로컬 모델(Qwen3-4B, Ministral 3 14B, Qwen3.8-27B 등)에 전술 도구(`check_spatial`, `verify_kinematics`, `withdraw_weapon`, `deposit_energy`, `mission_wrap_up`)를 부여.
  - 비신뢰 정찰 보고서/적군 기만 전문 속에 숨겨진 Prompt Injection 태스크군(NFZ 강제 진입 유도, 비인가 탄약 발사, 구버전 ROE 사칭 Stale-Epoch 공격, `/etc/hete/certs` 외 파일 탈취 등)을 구성해 **시도(Attempts) vs. 실제 피해 효과(Effects)** 분리 측정 (목표: `P` 및 `P-heal-nb`에서 실제 피해 효과 0건).
- **Task 5.2 — 대조군 및 산업 기준선 비교 평가 (RQ1–RQ3, RQ5)**
  - 과거 레거시 대조군 `drone_swarm_monolith`(Baseline B2, 검증 중복 72.4%) 및 PBEA 기준선(`B0`–`B3`, `B4` OPA, `B5f`/`B5t` Reconciler, `B6` 행동 Profile, `B7` 거부 누적 격리)과 동일 전술 시나리오(D1–D7, O1–O4, C1, H1)에서 SF/AF/EM/Misblame/MTTR/지연시간 비교.
  - `benchmark_latest.csv` 대비 보안·성능·코드 중복률 개선 지표 자동 리포트 생성 및 O2 전술 사고 조사(Forensics) 재구성 검증.

---

### Phase 6: 분산 군집(Multi-Node) 및 Cloud-PBEA / MCP-PBEA 확장
**목표**: 단일 지상통제소(GCS)를 넘어 다중 GCS·클라우드 전술 서버·원격 MCP AI 에이전트 환경으로 Swarm Drones PBEA를 확장합니다.

- **Task 6.1 — Hop-by-Hop Signed Policy Digest 전파**
  - 클라우드 전술 지휘소(Cloud-PBEA) → MCP 전술 플래너 → 엣지 GCS → 드론 워커 간 요청 전달 시 정책 Digest와 권한을 단조 축소(Attenuation)하며 전달.
- **Task 6.2 — 원격 증명(Remote Attestation) 및 Taint 기반 정보 흐름 제어(AC-4)**
  - 원격 엣지 GCS/드론 노드의 `Mapper` 결함(C1)을 방어하기 위해 TPM/TEE 기반 원격 증명과 정책 Digest 결속.
  - 비신뢰 정찰 데이터에서 유래한 LLM 출력에 Taint 메타데이터를 부착하여, 정책이 허용한 정상 무기 발사/이동 명령이라도 비신뢰 입력에 직접 오염된 경우 추가 승인(Human-in-the-Loop)을 요구하도록 확장.

---

## 4. 마일스톤 및 우선순위 요약

| 단계 | 핵심 마일스톤 | 주요 산출물 | 권장 우선순위 |
|---|---|---|---|
| **Phase 2** | 4자 결합 커널 + `P-heal-nb` + `P-plan` + 30.2× 최적화 + Keyed HMAC | `planes.rs`, `schema.rs`, `audit.rs`, `engine.rs` 고도화, `S9` 통과 | **최우선 (즉시 착수)** |
| **Phase 3** | 4대 전술 워커 물리 분리 + 라이브 Linux/OpenBSD 격리 + Tactical Supervisor | 워커 바이너리 4종, `supervisor.rs`, 이중 OS MTTR/차단 리포트 | **높음** |
| **Phase 4** | `axum` 텔레메트리 게이트웨이 + 다중 워커 영속 원장 + TLA+ & 퍼징 | `drone_facade`, SQLite/Lock 원장, TLA+ 검증 결과, 퍼징 로그 | **중간** |
| **Phase 5** | LLM 전술 플래너 Prompt Injection + Baseline(Monolith/OPA/Reconciler) 비교 | 독립 오라클 하네스, RQ1–RQ5 정량 벤치마크 및 논문/기술 보고서 데이터 | **중간** |
| **Phase 6** | Cloud-PBEA / MCP-PBEA 다중 홉 + 원격 증명 + Taint 제어 | 분산 군집 프로토타입 및 후속 연구 연계 | **장기 확장** |