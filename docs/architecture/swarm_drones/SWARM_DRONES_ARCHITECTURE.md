# Swarm Drones PBEA Architecture Specification

**Version**: 1.0.0 (Phase 1: PBEA Migration & Core Transition Kernel Bootstrap)  
**Date**: 2026-12-08  
**Repository**: `pbea` (`projects/swarm_drones/`)  
**Related Documents**:
- Core Framework: [PBEA_ARCHITECTURE.md](../pbea/PBEA_ARCHITECTURE.md)
- Sibling Derivative: [OPEN_BANKING_ARCHITECTURE.md](../open_banking/OPEN_BANKING_ARCHITECTURE.md)
- Shared Legacy Heritage: [03_hete_system_architecture.md](../hete/03_hete_system_architecture.md), [openbsd_zero_trust_architecture.md](../hete/openbsd_zero_trust_architecture.md)
- Future Cloud Extension: [cloud_pbea_mcp_pbea.md](../cloud_pbea/cloud_pbea_mcp_pbea.md)

---

## 1. Executive Summary & Problem Definition

기존 `hete` 저장소(`hete_drone_tactical_workspace/` 및 `hete_core/`)에서 진행하던 군집 드론 전술 통제 프로토타입은 3-Key DID 신원 바인딩, MAVLink 2 패킷 서명, IPsec 슬라이딩 리플레이 윈도우, 공간 지오펜싱(NFZ/OOB), 2단계 무기 작동 가드(`EffectRecord`), 복식부기 탄약 원장, 그리고 OpenBSD `pledge(2)`/`unveil(2)` 기반 전술적 세분화(`spatial_verifier`, `kinematics_verifier`, `consensus_verifier`)를 개별적으로 실증했으나, 다음과 같은 구조적 한계를 안고 있었습니다.

1. **경계 통과 후 주변 권한(Ambient Authority) 노출**: `drone_facade` 및 `drone_actor_contract`가 요청을 수락한 뒤에도 전이(Transition) 정책 다이제스트 결합이나 후보 상태(Candidate) 격리 없이 원장·CQRS 상태를 직접 변이했습니다.
2. **모놀리식 검증 중복 및 커널 바이패스**: [03_hete_system_architecture.md](../hete/03_hete_system_architecture.md)에서 지적되었듯, 도메인 컨트랙트(Layer 4)가 공용 프로토콜 커널을 우회해 개별 `ContractError`를 직접 처리했으며, 대조군(`drone_swarm_monolith`, Baseline B2)에서는 [benchmark_latest.csv](../../../projects/swarm_drones/legacy/hete_drone_tactical_workspace/benchmark_latest.csv) 기준 전체 검증 로직 `203` LOC 중 `147` LOC(`72.4%`)가 중복 구현되었습니다(반면 POA 분리는 검증 중복 `0.0%`).
3. **도메인 간 코드 결합**: Open Banking, Swarm Drones, Voting 모듈이 `hete_core` 및 `hete_drone_tactical_workspace`에 혼재되어 독립 서비스 단위 개발, 일관된 정책 상속, 그리고 OS 샌드박스 계획 검증이 어려웠습니다.

**Swarm Drones PBEA**는 공유 PBEA 프레임워크(`crates/poa-core`, `crates/poa-protocol`, `crates/poa-sandbox`) 위에 Swarm Drones 도메인을 재구축하여, 모든 전술·검증 요청을 **Actor–Asset–Context–Operation (AACO)** 서술자에 결합하고 실행 전 생명주기(Pre-Execution → 5-Stage Kernel → Sandbox Plan → Audit)에 걸쳐 심층 방어를 강제합니다.

1. **Pre-Execution (엄격 스키마 및 정책 다이제스트 결합)**: 메시지 크기 상한(`65,536` bytes), Draft 2020-12 JSON Schema(`swarm-drones-transition-request.json`, `additionalProperties: false`) 검증, 정책 정규화 및 SHA-256 Effective Policy 다이제스트 대조를 수행합니다. (단, [PBEA_ARCHITECTURE.md](../pbea/PBEA_ARCHITECTURE.md)와 동일하게 `poa-protocol`의 정규화는 정책 전용 결정적 JSON 정규화이며, 일반적인 RFC 8785 숫자 직렬화 및 UTF-16 멤버 정렬 규격 전체를 주장하지 않습니다.)
2. **Transition Execution (AACO 5단계 커널과 후보 격리)**: `poa_core::RiskAwareAacoHooks`를 통해 `authorize` → `validate` → `mutate_candidate` → `reconcile` → `commit` 파이프라인을 강제합니다. `mutate_candidate`는 커밋된 `SwarmLedgerState`를 직접 덮어쓰지 않고 복제본(Clone-on-Mutate) 위에서 상태 전이와 2단계 `EffectRecord`를 기록한 뒤 `reconcile` 불변식 통과 시에만 `commit`합니다.
3. **Runtime OS Sandboxing (역할별 전술적 세분화 플랜)**: 단일 정책 상속 트리(`hete.swarm_drones.base` → `spatial_verifier`, `kinematics_verifier`, `consensus_verifier`, `tactical_executor`)를 해석하여 Linux Landlock(ABI 5) + seccomp-BPF 거부 목록 및 OpenBSD `pledge`/`unveil` 플랜(`spatial_verifier`·`kinematics_verifier`의 Null Lock `/` 포함)을 생성·검증합니다.
4. **Risk-Aware Quarantine & Deterministic Audit**: AI Agent 오작동/프롬프트 인젝션 이상 징후(`RiskEvidence`) 또는 반복 정책 위반(`quarantine_threshold = 3`) 발생 시 요청 행위자와 대상 드론을 즉시 격리(`Quarantine`)하고, 모든 전이 시도를 `policy_digest`와 `payload_hash`가 포함된 `poa_core::AuditRecord`로 기록합니다.

---

## 2. Repository Ecosystem & Layered Decomposition

`pbea` 저장소는 공통 프레임워크(`crates/`, `protocol/`) 및 공통 레거시 아키텍처(`docs/architecture/hete/`)를 공유하면서 4개의 프로젝트(`pbea`, `open_banking`, `swarm_drones`, `cloud_pbea`)를 디렉터리 단위로 분리 관리합니다.

```text
pbea/
├── crates/                                  # [Layer 0: 공유 PBEA 프레임워크 — 프로젝트 간 복제 금지]
│   ├── poa-core/                            # AACO 5단계 커널, RiskEvidence, TransitionOutcome, AuditRecord
│   ├── poa-protocol/                        # PBEA v1 스키마 검증, 상속 해석(PolicyRepository), 정책 정규화/SHA-256
│   └── poa-sandbox/                         # StartupEnforcement, LinuxBackend(Landlock v5/seccomp), OpenBSD mapper
├── protocol/schema/
│   └── poa-protocol-v1.schema.json          # 공통 PBEA v1 프로토콜 메타 스키마
│
├── docs/
│   ├── architecture/
│   │   ├── hete/                            # open_banking / swarm_drones 공용 HETE 원본 아키텍처 문서
│   │   ├── pbea/PBEA_ARCHITECTURE.md        # PBEA 기반 아키텍처 명세
│   │   ├── open_banking/OPEN_BANKING_ARCHITECTURE.md  # Open Banking PBEA 아키텍처 명세
│   │   ├── swarm_drones/SWARM_DRONES_ARCHITECTURE.md  # 본 문서
│   │   └── cloud_pbea/cloud_pbea_mcp_pbea.md # Cloud-PBEA / MCP-PBEA 개념 설계
│   └── work_reports/swarm_drones/2026/      # 과거 Swarm Drones & OpenBSD 세분화 작업 보고서(306–309, 313, 316, 317)
│
└── projects/swarm_drones/
    ├── resources/                           # [Layer 1: 도메인 스키마, PBEA v1 정책, 테스트 픽스처]
    │   ├── schemas/swarm-drones-transition-request.json
    │   ├── protocol/
    │   │   ├── hete.swarm_drones.base.json
    │   │   ├── hete.swarm_drones.spatial_verifier.json
    │   │   ├── hete.swarm_drones.kinematics_verifier.json
    │   │   ├── hete.swarm_drones.consensus_verifier.json
    │   │   └── hete.swarm_drones.tactical_executor.json
    │   └── fixtures/sample_scenarios.json
    │
    ├── pbea_swarm_drones/                   # [Layer 2: PBEA 기반 Swarm Drones Rust 크레이트 & 테스트 앱]
    │   ├── Cargo.toml                       # 독립 [workspace], ../../../crates/poa-* 경로 참조
    │   ├── src/
    │   │   ├── lib.rs                       # 도메인 크레이트 공개 인터페이스
    │   │   ├── crypto.rs                    # RFC 2104 HMAC-SHA256, RFC 5869 HKDF-SHA256 3-Key DID, PoP, MAVLink2, 무기 명령 서명
    │   │   ├── replay.rs                    # IPsec RFC 4302/4303 64-패킷 슬라이딩 리플레이 윈도우
    │   │   ├── effect_guard.rs              # 2단계 Commit-Proof-Before-Actuate EffectRecord FSM
    │   │   ├── domain.rs                    # DroneType, DroneStatus, 8대 SwarmOperation, 지오펜스/역학 검증기
    │   │   ├── ledger.rs                    # SwarmLedgerState, 복식부기 탄약 원장, CQRS OLAP 미러
    │   │   ├── policy.rs                    # PBEA v1 상속 해석, 다이제스트 및 Linux/OpenBSD 플랜 생성
    │   │   ├── engine.rs                    # SwarmDronesPbeaEngine & RiskAwareAacoHooks 5단계 커널
    │   │   └── main.rs                      # 8개 E2E 검증 시나리오 CLI 테스트 애플리케이션
    │   └── tests/pbea_swarm_drones_e2e.rs   # 단위/통합 회귀 테스트 스위트
    │
    ├── legacy/                              # hete 원본 스냅샷(읽기 전용 참조)
    │   ├── hete_drone_tactical_workspace/   # 기존 drone-common, drone_actor_contract, monolith, facade, benchmark_latest.csv, v2 명세
    │   └── compartmentalization/            # 기존 verifier/spatial/kinematics/consensus 바이너리, 테스트, v2 기반 명세
    └── results/                             # 마일스톤별 실행 산출물 및 해시 매니페스트
        └── 001_hete_migration_and_pbea_bootstrap/
```

---

## 3. Swarm Drones Domain Model & Security Invariants

### 3.1 암호화 신원(3-Key DID / HKDF-SHA256), PoP 및 패킷 서명 (`crypto.rs`)

외부 크레이트 의존성을 최소화하기 위해 Pure-Rust(`sha2::Sha256`) 기반 RFC 2104 HMAC-SHA256, RFC 5869 HKDF-SHA256 및 상수 시간 비교(`ct_eq`)를 제공합니다.

- **Key 1 (`gov_hash`)**: `compute_drone_gov_hash(drone_reg_num, unit_code)` = `SHA-256(reg.trim() || "|" || unit.trim())`
- **Key 2 (`hardware_uuid`)**: 드론 기체 하드웨어 식별 UUID
- **Key 3 (`service_key`)**:
  - 레거시 V1: `derive_drone_service_key_legacy(gov_hash, hardware_uuid)` = `SHA-256("DRONE_SERVICE_KEY_V1|" || gov_hash || "|" || hardware_uuid)`
  - HKDF V2: `derive_drone_service_key_hkdf(gov_hash, hardware_uuid, domain_id, epoch)` = `HKDF-SHA256(salt = domain_id, ikm = gov_hash || "|" || hardware_uuid, info = "HETE-DRONE-V2|" || epoch_be64)` (도메인 분리 및 에포크 바인딩)
- **Proof-of-Possession (`DroneCredential`)**: `HMAC-SHA256(service_key_bytes, challenge)`로 챌린지-응답을 검증하며, 등록 시 제공된 경우 일치하지 않으면 `InvalidPop`으로 거부합니다.
- **MAVLink 2 패킷 서명**: `SHA-256(secret_key || timestamp_be32 || link_id || msg_payload)`의 상위 6바이트(12 hex 문자)를 `ct_eq`로 검증합니다.
- **무기 작동 명령 서명 (`canonical_weapon_command`)**: `HETE-POA-V1|{chain_id}|{contract_address}|{gateway_address}|WITHDRAW_WEAPON|{service_key}|{amount}|{nonce}|{expires_at}` 정규 문자열에 대한 게이트웨이 HMAC-SHA256 서명을 검증하여 체인·컨트랙트·액터·수량·논스·만료 시각을 암호학적으로 결속합니다.

### 3.2 Swarm Drones 8대 오퍼레이션 및 권한 경계 (`domain.rs`, `engine.rs`)

| `SwarmOperation` | `api_scope` | 기본 허용 Actor (`base` 정책) | 핵심 사전조건 및 검증 규칙 |
|---|---|---|---|
| `register_drone` | `registry_admin` | `gcs-commander`, `tactical-gateway` | 3-Key DID(레거시 또는 HKDF) 일치 + 선택적 PoP 응답 검증 + 중복 등록 차단 |
| `verify_mission` | `mission_control` | `tactical-gateway`, `drone-agent`, `gcs-commander` | `Active`/`Recovered` 상태, `battery > 0`, MAVLink2 서명 일치, 64-패킷 슬라이딩 리플레이 윈도우 통과 |
| `check_spatial` | `recon_inquiry` | `drone-facade`, `tactical-gateway`, `gcs-commander` | 작전 반경(`X:[0,1000]`, `Y:[0,1000]`, `Z:[0,500]`) 및 비행 금지 구역 NFZ(`X:[400,600] × Y:[400,600]`) 차단 |
| `verify_kinematics` | `kinematics_verify` | `drone-facade`, `tactical-gateway`, `drone-agent` | 유한 실수 및 물리 임계치(`\|pitch\| <= 45`, `\|roll\| <= 45`, `0 <= yaw <= 360`, `0 <= acceleration <= 20`) 검증 |
| `verify_consensus` | `consensus_verify` | `swarm-mesh-leader`, `gcs-commander`, `tactical-gateway` | `leader_did` 접두어(`did:roka:gcs:`), 비어 있지 않은 서명, `cert_read_path`의 `/etc/hete/certs/` 제한(`..` 차단) |
| `withdraw_weapon` | `strike_control` | `gcs-commander`, `tactical-gateway` | `amount > 0`, `clock_now <= command_expires_at`, 무기 HMAC 서명, 단조 증가 `nonce`, 잔여 탄약 충분 및 2단계 `EffectRecord` |
| `deposit_energy` | `energy_control` | `gcs-commander`, `tactical-gateway` | `amount > 0`, 비격리 드론 확인, 배터리 `100%` 상한(`min(100)`) 및 CQRS `Recharge` 이벤트 기록 |
| `mission_wrap_up` | `settlement` | `mission-auditor`, `gcs-commander` | `mission_id` 필수, 지연된 CQRS 큐 플러시 후 온체인-OLAP 탄약 총량/잔량 대사 검증 |

### 3.3 전술 보안 불변식 및 상태 격리 (`replay.rs`, `effect_guard.rs`, `domain.rs`, `ledger.rs`)

1. **5단계 ZTA 드론 수명주기 (`DroneStatus`)**: `Active → {Flagged, Suspended, Quarantined}`, `Suspended → {Quarantined, Recovered}`, `Quarantined`는 영구 종단 상태입니다. `Suspended` 또는 `Quarantined` 드론은 `authorize` 및 원장 변이 단계에서 즉시 차단됩니다.
2. **IPsec 64-패킷 슬라이딩 리플레이 윈도우 (`SlidingReplayWindow`)**: `(service_key, link_id)` 단위로 `right_edge`, 64비트 `bitmap`, `session_token`을 유지하여 윈도우 내 비순차 패킷 재정렬은 허용하되, `nonce == 0`, 세션 토큰 불일치(`InvalidSessionToken`), 중복(`Duplicate`), 컷오프 미만(`TooOld`) 패킷을 결정적으로 거부합니다.
3. **공간 지오펜싱 & 대칭 정수 스케일링 (`domain.rs`)**: `SwarmMissionContext::verify_geofencing()`으로 OOB/NFZ를 차단하며, `scale_coordinate()` / `unscale_coordinate()`는 `round()`(half-away-from-zero)를 사용하여 음수 위경도 좌표의 절단 편향을 제거합니다.
4. **2단계 물리 작동 가드 (`EffectRecord`, `effect_guard.rs`)**: 무기 발사(`withdraw_weapon`)는 `Prepared → Committed → OutboxPending → Dispatched → Acknowledged → Reconciled` 상태 기계를 따릅니다. 확정 증명(`CommittedProof`)이 검증되기 전에는 `dispatch`가 불가능하며, 중복 ACK는 멱등 처리하되 상충하는 영수증 수신 시 `FailedEscalated`로 승격하고, 장애 복구 시 맹목적 재전송 대신 `RecoveryAction::QueryActuator`를 반환합니다.
5. **복식부기 탄약 원장 및 CQRS OLAP 정합성 (`ledger.rs`)**: 모든 전이의 `reconcile` 단계는 `Σ drone.remaining_ammo + expended_ammo_log == total_swarm_ammo`를 검증합니다. 지연 모드(`queue_delayed = true`)에서 버퍼링된 `Deploy`/`Fire`/`Recharge` `GraphDeltaEvent`는 `mission_wrap_up` 시 일괄 플러시되며, 오프체인 OLAP 노드가 변조되면 `MismatchedLedgerBalance`로 즉시 거부합니다.

---

## 4. The 5-Stage AACO Execution Pipeline (Swarm Drones Binding)

`SwarmDronesPbeaEngine::process_json_bytes()`는 원시 JSON 바이트를 수신해 스키마 게이트를 통과시킨 뒤 `poa_core::execute_transition_with_risk`를 호출합니다.

```text
  Raw JSON Bytes
        │
        ▼  [Pre-Kernel Gate]
  ┌──────────────────────────────────────────────────────────────────┐
  │ 1. Size <= 65,536 B  2. Strict JSON Parse  3. Schema Validate    │
  └─────┬────────────────────────────────────────────────────────────┘
        │ (Fail) ──► record_policy_violation (threshold=3 -> Quarantine)
        ▼ (Pass)
  ┌───────────┐
  │ authorize │ ──► Quarantined? / policy_digest 일치? / allowed_actors? / 드론 비격리?
  └─────┬─────┘     (Fail) ──► TransitionFailure::Policy ──► Reject / Quarantine
        │ (Pass)
  ┌─────▼─────┐
  │ validate  │ ──► expiry >= clock_now / |drift| <= 30s / rate_limit <= 100 / api_scope
  └─────┬─────┘     오퍼레이션 사전조건 검증 / RiskEvidence 탐지 시 TransitionFailure::Risk
        │           (Risk Threshold 충족) ──► Quarantine(RiskEvidenceThreshold)
        ▼ (Pass)
  ┌──────────────────┐
  │ mutate_candidate │ ──► SwarmLedgerState 복제본 위에서 전이 + EffectRecord + CQRS 큐 적재
  └─────┬────────────┘     (Overflow) ──► Abort(InternalFailure)
        │ (Candidate ready)
  ┌─────▼─────┐
  │ reconcile │ ──► (Read-Only) Σ remaining_ammo + expended == total_swarm_ammo & OLAP 대사
  └─────┬─────┘     (Mismatch) ──► Reject(InvariantViolation) — 원본 상태 무변경
        │ (Invariants hold)
  ┌─────▼─────┐
  │  commit   │ ──► Candidate를 커밋 상태로 승격 & SwarmResponse 반환
  └───────────┘
        │
        ▼  [Post-Kernel Audit]
  poa_core::AuditRecord (transition_id, policy_digest, payload_hash, outcome, risk_evidence)
```

### 위험 증거 기반 격리 및 반복 위반 에스컬레이션
- **RiskEvidence 정책 (`hete.swarm_drones.base.json`)**: `enabled = true`, `minimum_occurrences = 2`, `minimum_severity_bps = 7000`, `minimum_confidence_bps = 8000`, `aggregation = all_thresholds`. 임계치를 충족하면 `TransitionOutcome::Quarantine(QuarantineReason::RiskEvidenceThreshold)`로 전환되고 요청 `actor`와 대상 드론 `service_key`가 함께 `Quarantined` 상태로 봉인되며, 동일 군집 내 정상 드론에는 교차 오염이 발생하지 않습니다.
- **반복 정책 위반 (`failure_policy`)**: 동일 행위자의 위반 횟수가 `quarantine_threshold = 3`에 도달하면 `TransitionOutcome::Quarantine(QuarantineReason::RepeatedPolicyViolation)`으로 에스컬레이션되며 대상 드론도 함께 격리됩니다.

---

## 5. Policy Inheritance & Tactical Process Compartmentalization

`projects/swarm_drones/resources/protocol/`의 5개 정책은 모두 `protocol/schema/poa-protocol-v1.schema.json`을 준수하며 `poa_protocol::PolicyRepository`를 통해 **단조 권한 축소(Monotonic Privilege Narrowing)**를 강제합니다. `PolicyRepository::resolve()`는 자식 정책이 생략한 부모 오퍼레이션을 자동 상속하므로, 각 특화 워커 정책은 담당하지 않는 오퍼레이션을 `"allowed_actors": []`로 명시 재선언하여 차단합니다.

### Swarm Drones 워커 프로파일 요약 (Phase 1 검증값)

| Protocol ID | 허용 오퍼레이션 | Canonical SHA-256 Digest | OpenBSD `pledge` / `unveil` | Linux Landlock v5 + seccomp 거부 목록 |
|---|---|---|---|---|
| **`hete.swarm_drones.base`** | 8대 전술/검증 오퍼레이션 전체 | `sha256:bc1cf1a3b25de5c5c6a964f77114b416de94c93755868269cf7822c117cb6f63` | `cpath inet rpath stdio wpath`<br>`unveil`: 3개 경로 (`certs`, `drone_ledger`, `drone_audit`) | `socket(AF_UNIX)`, `execve`, `execveat`, `fork`, `vfork` |
| **`hete.swarm_drones.spatial_verifier`** | `check_spatial` (나머지 7종 차단) | `sha256:94cad976e05fea46a0c71e099639ed86bb55ef760912c3819ae0dafeb31ad661` | `inet stdio`<br>`unveil`: **Null Lock** (`/` with `""`) | `fs_rules: []`, inbound `127.0.0.1:50051`, `socket(AF_UNIX)`, `execve`, `execveat`, `fork`, `vfork` |
| **`hete.swarm_drones.kinematics_verifier`** | `verify_kinematics` (나머지 7종 차단) | `sha256:5b8341c12af87cd4c00b43ed375fcfdfe22accf3356b00cf33ca2cf382a6f253` | `stdio`<br>`unveil`: **Null Lock** (`/` with `""`) | `fs_rules: []`, **네트워크 차단(`socket(AF_INET)`, `socket(AF_INET6)`)** + `socket(AF_UNIX)`, `execve`, `execveat`, `fork`, `vfork` |
| **`hete.swarm_drones.consensus_verifier`** | `verify_consensus` (나머지 7종 차단) | `sha256:a9af6129e93afc4843ac739a08cc7dc211c34033593f1406908162fee15b7eb3` | `inet rpath stdio`<br>`unveil`: `/etc/hete/certs` (`r`) | inbound `127.0.0.1:50053`, `socket(AF_UNIX)`, `execve`, `execveat`, `fork`, `vfork` |
| **`hete.swarm_drones.tactical_executor`** | `register_drone`, `verify_mission`, `withdraw_weapon`, `deposit_energy`, `mission_wrap_up` | `sha256:f021752ceabd497ad0e3bd90e36b42010e4184331d0061ba12f04cff8e17fd1d` | `cpath rpath stdio wpath`<br>`unveil`: `/var/hete/drone_ledger` (`rwc`), `/var/hete/drone_audit` (`rwc`) | **네트워크 차단(`socket(AF_INET)`, `socket(AF_INET6)`)** + `socket(AF_UNIX)`, `execve`, `execveat`, `fork`, `vfork` |

> [!NOTE]
> `crates/poa-sandbox/src/linux.rs`에 명시된 대로, Linux 백엔드(`linux-landlock-v5-seccomp-v1`)는 OpenBSD `pledge`/`unveil`과 시맨틱 차이(예: seccomp deny-list vs. allow-list, 위반 시 `SIGABRT` 대신 `EACCES`/`EPERM` 반환, Landlock 포트 기반 TCP 제어)를 가지며, Phase 1에서는 `LinuxBackend::validate_policy` 및 `linux_plan`/`unveil_plan` 계획 생성과 정적 검증을 수행합니다.

---

## 6. Verification Scenarios (S1–S8) & Reproduction

`pbea_swarm_drones`는 기존 Swarm Drones 단계별 개발(Step 1–4), OpenBSD 세분화, 그리고 AI Agent 공격 격리 시나리오를 PBEA 커널 위에서 재현하는 8개 CLI 시나리오(`src/main.rs`), 8개 단위 테스트, 및 3개 E2E 통합 테스트(`tests/pbea_swarm_drones_e2e.rs`)를 제공합니다.

| 시나리오 ID | 검증 내용 | 대응 레거시 단계 |
|---|---|---|
| `S1_POLICY_AND_SANDBOX` | 5개 PBEA v1 정책 상속 해석, 결정적 다이제스트, 미승인 `exec` 권한 확장 거부 | `316`, `317` |
| `S2_HKDF_DID_AND_POP` | 20대 드론 군집 HKDF-SHA256 3-Key DID + PoP 온보딩(`total_swarm_ammo = 2000`) 및 위조 DID 거부 | `306`, `309` |
| `S3_MAVLINK2_AND_REPLAY_WINDOW` | MAVLink2 서명 및 64-패킷 슬라이딩 윈도우 비순차 허용(`10→12→11`), 중복(`11`)·컷오프(`36`) 거부, 서명 위변조 격리 | `306`, `309` |
| `S4_SPATIAL_GEOFENCE_AND_SCALING` | 정상 좌표(`100,100,50`) 허용, NFZ(`500,500,100`)·OOB(`1200,100,50`) 차단, 음/양 위도 대칭 스케일링 검증 | `307`, `309`, `317` |
| `S5_KINEMATICS_AND_CONSENSUS` | 역학 한계(`pitch=50` 거부, `pledge="stdio"`, `AF_INET` 차단) 및 합의(`/etc/hete/certs` read-only unveil, `/etc/shadow` 차단, threshold=3 격리) | `313`, `316`, `317` |
| `S6_WEAPON_EFFECT_GUARD_AND_AMMO` | `withdraw_weapon` 2단계 `EffectStatus::Reconciled`, 탄약 부족/위조 서명 롤백, `deposit_energy` 100% 상한, 복식부기 불변식 | `307`, `309` |
| `S7_AI_AGENT_RISK_QUARANTINE` | `EVIL` 드론 `RiskEvidence` 임계치 초과 시 `Quarantine(RiskEvidenceThreshold)` 및 후속 차단, `GOOD` 드론 무영향(교차 오염 0건) | `agent_attack_tests` |
| `S8_CQRS_WRAP_UP_AND_COMPARTMENTALIZATION` | 지연 큐 10건 `Fire` 플러시 → `mission_wrap_up` `Approved` → OLAP 변조 시 `MismatchedLedgerBalance` 거부 + 4대 워커 오퍼레이션 격리(`4/4`) | `308`, `317` |

### 실행 명령 (WSL2 Ubuntu 26.04.1)

```powershell
wsl.exe -d Ubuntu --cd /mnt/d/_Work/goat_bank/pbea/projects/swarm_drones/pbea_swarm_drones `
  env PATH=/home/sam/.cargo/bin:/mnt/d/_Work/goat_bank/.venv_cuda/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin `
  bash -c "cargo fmt -- --check && cargo clippy --all-targets -- -D warnings && cargo test && cargo run -- --report-out ../results/001_hete_migration_and_pbea_bootstrap/test_run_summary.json"
```

---

## 7. Provenance, Legacy Mapping & Roadmap

### 아티팩트 출처 및 참조 경로
1. **레거시 스냅샷 (`hete` 원본 무수정 복사본)**: [projects/swarm_drones/legacy/README.md](../../../projects/swarm_drones/legacy/README.md) (`hete_drone_tactical_workspace`, `compartmentalization`).
2. **공용 HETE 아키텍처 문서**: [docs/architecture/hete/](../hete/) (`00_old_system_architecture.md` ~ `05_dsl_uir_architecture.md`, `openbsd_zero_trust_architecture.md`).
3. **2026 작업 보고서**: [docs/work_reports/swarm_drones/2026/](../../work_reports/swarm_drones/2026) (`306-poa_drone_1_step` ~ `309-poa_drone_4_step`, `313-poa_drone_openbsd`, `316-poa_drone_pledge_and_unveil`, `317-drone_compartmentalization`).
4. **이관 및 부트스트랩 증적**: [migration_manifest.sha256](../../../projects/swarm_drones/results/001_hete_migration_and_pbea_bootstrap/migration_manifest.sha256) (`86`개 파일 SHA-256 검증, 불일치 `0`건), [report.md](../../../projects/swarm_drones/results/001_hete_migration_and_pbea_bootstrap/report.md), [test_run_summary.json](../../../projects/swarm_drones/results/001_hete_migration_and_pbea_bootstrap/test_run_summary.json).
5. **과거 벤치마크 기준 데이터**: [benchmark_latest.csv](../../../projects/swarm_drones/legacy/hete_drone_tactical_workspace/benchmark_latest.csv).

### 향후 로드맵 (Phase 2+)
현재 Phase 1은 단일 프로세스 내 `SwarmDronesPbeaEngine`을 통한 PBEA 정책·커널·샌드박스 플랜 통합 검증(`8/8` 시나리오)까지 완료된 상태이며, 다음 단계로 아래 작업을 계획하고 있습니다.
- **다중 프로세스 물리 분리 및 라이브 OS 강제**: `poa_sandbox::StartupEnforcement` 수명주기를 적용한 `spatial_verifier`, `kinematics_verifier`, `consensus_verifier`, `tactical_executor` 독립 바이너리 구동 및 OpenBSD 7.9 VM 네이티브 `pledge`/`unveil` 검증.
- **Bound-Composition 적용**: `poa-verifier-example`의 `RuntimePlan` / `BoundIdentities` 계약($h_q = h_{P_I} = h_{P_R} = h_e$)을 드론 Facade와 검증 워커 간 RPC/파이프 경계에 도입.
- **실시간 텔레메트리 게이트웨이 & 영속 스토리지**: `axum` 기반 `drone_facade` 및 SwarmBox 텔레메트리 스트리밍 포팅, SQLite/온체인 어댑터 연결 및 하드웨어 바인딩 Ed25519 서명 적용.
- **비교 평가 및 LLM Agent 확장**: 대조군 Baseline B2([drone_swarm_monolith](../../../projects/swarm_drones/legacy/hete_drone_tactical_workspace/contracts/drone_swarm_monolith/Cargo.toml)) 대비 보안·지연시간 비교 평가 및 로컬/원격 LLM 전술 플래너의 [Cloud-PBEA / MCP-PBEA](../cloud_pbea/cloud_pbea_mcp_pbea.md) 연동.
