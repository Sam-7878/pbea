# hete 소스 분석 보고서

작성일: 2026-07-21  
분석 대상: Open Banking / Voting / Drone Swarm / 전자영장청구 프로젝트  
목적: hete_sandbox 포팅 및 공통 모듈 추출을 위한 도메인별 소스 현황 파악

---

## 1. 전체 소스 트리 구조

```
hete/
├── hete_core/                        # 공통 core 라이브러리
│   ├── rust_core/src/
│   │   ├── lib.rs                    # 공통 trait, NullifierState, Identity (383줄)
│   │   ├── protocol.rs               # DomainProtocol, ProtocolKernel, RiskEvidence (317줄)
│   │   ├── sandbox.rs                # OpenBSD pledge/unveil 동적 집행 (431줄)
│   │   └── cross_check_engine.rs     # 도메인 간 해시 체인 감사 (14KB)
│   └── protocol/components/
│       └── hete.core.verifier.json   # POA 프로토콜 명세 JSON
│
├── hete_open_banking_api/            # Open Banking 도메인
│   └── actor_contract/src/
│       ├── contract.rs               # CosmWasm Entry Points (778줄)
│       ├── state.rs                  # ActorInfo, AccountDetail
│       ├── msg.rs                    # Execute/Query 메시지 타입
│       └── error.rs                  # ContractError
│
├── hete_drone_tactical_workspace/    # Drone Swarm 도메인
│   ├── contracts/drone_actor_contract/src/
│   │   ├── contract.rs               # CosmWasm Entry Points (802줄)
│   │   ├── state.rs                  # Drone 상태, REPLAY_WINDOW
│   │   ├── msg.rs                    # ExecuteMsg, QueryMsg
│   │   └── error.rs                  # ContractError
│   └── packages/drone-common/src/
│       ├── types.rs                  # DroneActorProfile, SwarmMissionContext (193줄)
│       ├── crypto.rs                 # HKDF-SHA256 3-Key DID, Ed25519 PoP (281줄)
│       ├── replay_window.rs          # IPsec 슬라이딩 리플레이 윈도우 (182줄)
│       └── effect_guard.rs           # PreparedEffect, EffectRecord, PCA 상태 기계 (362줄)
│
└── voting_contracts/                 # Voting + 전자영장청구 도메인
    ├── contracts/
    │   ├── hete-voter-manager/       # 장부 A (Nullifier 원장)
    │   ├── hete-tally-accumulator/   # 장부 B (집계 장부)
    │   ├── hete-reward-escrow/       # 리워드 에스크로
    │   ├── hete-crypto-verifier/     # ZKP/TEE 검증기
    │   ├── hete-judicial-verifier/   # 사법 검증 (전자영장)
    │   └── hete-warrant-handler/     # 전자영장 핸들러 (988줄)
    └── packages/voting-common/src/
        ├── types.rs                  # NullifierRecord, VoteSession, WarrantRecord (312줄)
        ├── crypto.rs                 # 투표 암호화 유틸 (11KB)
        └── lib.rs                    # TransactionProtocol, StateProof
```

---

## 2. Open Banking 도메인 소스 분석

### 2.1 아키텍처 개요

Open Banking은 한국 KFTC(금융결제원) API 표준을 기반으로 한 **CosmWasm 온체인 Actor + Account 이중 장부** 구조다.

```
[사용자/기관 Actor] ──3-Key DID 검증──→ [actor_contract.rs]
                                              │
                           RegisterActor      │ ACTORS Map
                           SuspendActor       │ ACCOUNTS Map
                           RegisterAccount    │ TOTAL_SUPPLY Item
                           WithdrawTransfer   │
                           DepositTransfer    │
                           BurnStablecoin     ↓
                                         [온체인 원장 = 이중 장부]
```

### 2.2 핵심 타입

```rust
// state.rs
struct ActorInfo {
    gov_hash: String,    // Key 1: SHA256(주민번호|주소)
    wallet_uuid: String, // Key 2: Burde UUID
    service_key: String, // Key 3: SHA256(Key1|Key2)
    actor_type: String,  // "User" | "Institution"
    status: String,      // "Active" | "Suspended"  ← 비정형 String (취약점)
}

struct AccountDetail {
    owner_did: String,
    owner_name: String,
    balance: u128,
    lock_until: Option<u64>,  // 시간 잠금
}
```

### 2.3 실행 로직 분석

#### 핵심 로직: `execute_transfer()`

```
1. ZTA 검증: requester_did가 ACTORS에서 Active 상태인지 확인
2. 권한 검증:
   - Withdraw: requester가 소유자이거나 Institution이어야 함
   - Deposit: requester가 소유자이면서 Institution이어야 함
3. 시간 잠금 검증: lock_until이 현재 블록 시간 이후면 거부
4. Checked 산술: checked_sub/checked_add로 오버플로우 방지
5. 이중 장부 업데이트: sender↓, recipient↑ 원자적으로
6. TOTAL_SUPPLY 불변식 기록 (별도 verified는 아님)
7. CosmWasm 이벤트 emit (CQRS 동기화용)
```

#### 3-Key DID 검증 (on-chain)

```rust
// RegisterActor 시 서비스키 바인딩 검증
let mut hasher = Sha256::new();
hasher.update(gov_hash.trim().as_bytes());
hasher.update(wallet_uuid.trim().as_bytes());
let expected_service_key = hex::encode(hasher.finalize());
if service_key != expected_service_key {
    return Err(ContractError::InvalidDerivation {});
}
```

### 2.4 포팅 관련 문제점

| 문제 | 위치 | 심각도 |
|---|---|---|
| `status: String` — "Active"/"Suspended" 비정형 | `state.rs` | 중간 (enum 교체 필요) |
| `ProtocolKernel` 미경유 — ContractError 직접 반환 | `contract.rs` | 높음 |
| `TOTAL_SUPPLY` 불변식 검증 누락 (기록만 하고 검증 안 함) | `contract.rs:226` | 높음 |
| `hete_core::IdentityCredential`이 banking-specific | `hete_core/lib.rs` | 중간 |
| `derive_service_key()`가 HKDF 미적용 (단순 SHA256) | `hete_core/lib.rs:109` | 낮음 |

---

## 3. Drone Swarm 도메인 소스 분석

### 3.1 아키텍처 개요

드론 군집 전술 시스템. Ed25519 서명 기반 명령 인증, 지오펜싱, IPsec 슬라이딩 리플레이 윈도우, HKDF-SHA256 DID 파이프라인을 갖춘 가장 복잡한 도메인이다.

```
[GCS/리드드론] ──Ed25519 서명──→ [drone_actor_contract.rs]
                                        │
              RegisterDrone             │ DRONE_ACTORS Map
              VerifyMission             │ REPLAY_WINDOW Map
              TacticalWithdraw          │ PENDING_EFFECTS Map
              BatchReconcile            │ DRONE_STATE_HISTORY Map
                                        ↓
                                  [NullifierState 5단계]
                         Active → Flagged → Suspended → Quarantined → Recovered
```

### 3.2 핵심 타입

```rust
// drone-common/src/types.rs
struct DroneActorProfile {
    service_key: String,
    drone_type: DroneType,        // Recon | Strike | Gcs
    status: NullifierState,       // hete_core의 5단계 상태
    current_battery: u8,
    remaining_ammo: u32,
}

struct SwarmMissionContext {
    packet_timestamp: u32,
    position_x: i32, position_y: i32, position_z: i32,
    api_scope: String,            // "recon_inquiry" | "strike_control"
    requester_did: String,
}
```

### 3.3 핵심 보안 컴포넌트

#### SlidingReplayWindow (drone-common/src/replay_window.rs)
- RFC 4302/4303 IPsec 슬라이딩 윈도우 구현
- WINDOW_SIZE = 64비트 비트맵
- session_token으로 디바이스 재부팅 공격 방어
- 비순서 패킷(reordering) 허용하면서 진짜 리플레이만 차단

#### HKDF-SHA256 3-Key DID (drone-common/src/crypto.rs)
```rust
// IKM = GovHash || HardwareUuid
// Salt = DomainID
// Info = "HETE-DRONE-V2|" || Epoch.to_be_bytes()
// OKM = 32 bytes hex encoded DID
pub fn derive_drone_service_key_hkdf(gov_hash, hardware_uuid, domain_id, epoch) -> Result<String>
```
- RFC 5869 표준 HKDF-SHA256
- DomainID를 Salt로, 전술 시차(Epoch)를 Info에 포함 → 도메인/시간 분리
- 기존 `derive_drone_service_key_legacy()`와 호환을 위해 wrapper 유지

#### Ed25519 서명 검증 (contract.rs)
```
- gateway 등록 시 Ed25519 공개키 저장 (GATEWAY_PUBLIC_KEYS Map)
- VerifyMission 시 chain_id || contract_address || operation || nonce || expiry를
  "HETE-POA-V1" 도메인으로 canonical encoding 후 서명 검증
- 미등록 key, 잘못된 key 길이, 만료 command, 잘못된 signature → fail-closed
```

#### PreparedEffect/EffectRecord (drone-common/src/effect_guard.rs)
```rust
// Effect-Safe PCA 상태 기계
enum EffectStatus {
    Prepared → Committed → OutboxPending → Dispatched → Acknowledged → Reconciled
                                         ↘ Cancelled
                                         ↘ Expired
                                         ↘ FailedEscalated
}
struct EffectRecord<T> {
    prepared: PreparedEffect<T>,
    status: EffectStatus,
    proof: Option<CommittedProof>,  // 온체인 finality 증거
    retry_count: u32,
    // ...
}
```
- CommittedProof 없이는 dispatch 불가 (물리적 드론 명령 송출 차단)

### 3.4 포팅 관련 문제점

| 문제 | 위치 | 심각도 |
|---|---|---|
| `ProtocolKernel` 미경유 | `contract.rs` | 높음 |
| CosmWasm 의존성 전면 | `types.rs`, `replay_window.rs` | 높음 (hete_sandbox는 pure Rust) |
| `hete_core::NullifierState` import | `types.rs:2` | 중간 (core 오염 연쇄) |
| legacy vs HKDF 두 key derivation 공존 | `crypto.rs:26-38` | 낮음 |
| PENDING_EFFECTS/DRONE_STATE_HISTORY가 contract 내부 | `state.rs` | 중간 |

---

## 4. Voting 도메인 소스 분석

### 4.1 아키텍처 개요

5개 CosmWasm 컨트랙트가 협력하는 분산 투표 시스템. Nullifier 기반 익명성, 동형암호화 시뮬레이션(데모), TEE 하드웨어 인증, 이중 장부 복식 정산.

```
[유권자] ──AnonCreds ZKP──→ [hete-crypto-verifier]
                                    │ VerifyCredential
                                    ↓
                          [hete-voter-manager]
                          ├── RegisterVoter (Nullifier 발급)
                          ├── CastVote (Nullifier 소비 + 집계 장부 B 동기화)
                          └── SuspendVoter (GNN 부정 탐지 시)
                                    │
                          [hete-tally-accumulator] ─ 집계 장부 B
                          [hete-reward-escrow]     ─ 리워드 에스크로
```

### 4.2 핵심 타입 (voting-common/src/types.rs)

```rust
// Voting 도메인 전용 Nullifier 상태 (hete_core의 NullifierState와 별개)
enum NullifierState {   // voting_common::types::NullifierState
    Active,
    Suspended,
    Voided,
    PermanentBlacklist,  // 전자영장 발부 확정
}

struct NullifierRecord {
    nullifier: String,         // SHA256(key2_public | vote_session_id)
    status: NullifierState,
    vote_session_id: String,
    created_at_height: u64,
    updated_at_height: u64,
}

struct VoteSession {
    session_id: String,
    title: String,
    start_height: u64, end_height: u64,
    candidates: Vec<String>,
    is_active: bool,
}
```

### 4.3 hete_core::NullifierState vs voting_common::NullifierState 차이

| 기준 | hete_core::NullifierState | voting_common::NullifierState |
|---|---|---|
| 용도 | ZTA 범용 신뢰 상태 (Drone 등) | 투표 Nullifier 전용 |
| 단계 수 | 5단계 (Active→Flagged→Suspended→Quarantined→Recovered) | 4단계 |
| 특이 상태 | Flagged, Quarantined | PermanentBlacklist (전자영장) |
| 의존 방향 | 독립 | hete_core에 의존 없음 (올바른 분리) |

### 4.4 이중 장부 복식 정산

```
장부 A (hete-voter-manager):
  Nullifier_Status: Active → Voided (투표 완료)
  TOTAL_NULLIFIERS_ISSUED
  SESSION_VOTED_COUNT

장부 B (hete-tally-accumulator):
  TallyBucket[candidate_index].encrypted_count++

불변식: Σ(Active) + Σ(Voided) + Σ(Suspended) = TOTAL_NULLIFIERS_ISSUED
```

### 4.5 포팅 관련 문제점

| 문제 | 위치 | 심각도 |
|---|---|---|
| 5개 컨트랙트 간 결합도 높음 (SubMsg/Reply 패턴) | `warrant-handler/contract.rs` | 높음 |
| 동형암호가 데모용 u128 시뮬레이션 | `types.rs:62-68` | 중간 (논문 한계로 명시) |
| VDS(Voting Detection System) 권한 구조 불명확 | `voter-manager/state.rs` | 중간 |
| CosmWasm SubMsg Reply 패턴 | `warrant-handler/contract.rs` | 높음 |

---

## 5. 전자영장청구 도메인 소스 분석

### 5.1 아키텍처 개요

전자영장은 voting 도메인에 통합된 사법 처리 시스템이다. 투표 사기가 의심되는 유권자에 대해 법원이 영장을 발부하면 온체인에서 `PermanentBlacklist` 전이가 일어나고 리워드가 국고로 몰수된다.

```
[법원 Gateway] ──WarrantIssuedVP──→ [hete-warrant-handler]
                                           │
                          SubmitWarrantResult ── SubMsg ──→ [hete-judicial-verifier]
                                                                 │ Reply
                                                                 ↓
                                           [NullifierState::PermanentBlacklist]
                                           [hete-reward-escrow::Forfeited]
                                           [국고 귀속 처리]
```

### 5.2 핵심 타입 (voting-common/src/types.rs 일부)

```rust
struct WarrantRecord {
    warrant_id: String,
    nullifier: String,
    status: WarrantStatus,
    submitted_by: String,    // Gateway 주소
    submitted_at: u64,
    judicial_result: Option<JudicialVerificationResult>,
}

enum WarrantStatus {
    Pending,
    Approved,   // 영장 발부 확정 → PermanentBlacklist 전이
    Rejected,   // 영장 기각
    RolledBack, // 취소
}

struct WarrantIssuedVP {
    warrant_id: String,
    nullifier_merkle_root: String,
    issuing_court: String,
    judge_signature: Vec<u8>,
    suspect_nullifier: String,
    issue_timestamp: u64,
}
```

### 5.3 영장 처리 흐름 (`hete-warrant-handler/contract.rs`)

```
1. execute_submit_warrant()
   - Gateway authority 검증 (GATEWAY_AUTHORITIES Map)
   - WarrantIssuedVP를 PENDING_WARRANT_VP에 저장
   - SubMsg::reply_on_success로 hete-judicial-verifier에 검증 위임

2. reply() — JudicialVerifier 응답 수신
   - 검증 성공 시:
     → voter-manager에게 SuspendVoter 실행 (SubMsg)
     → reward-escrow에게 ForFeit 실행 (SubMsg)
     → WarrantRecord.status = Approved
   - 검증 실패 시:
     → WarrantRecord.status = Rejected
     → TOTAL_REJECTED++

3. execute_rollback_suspended()
   - 영장 취소 시 Suspended → Active 복구
   - TOTAL_ROLLBACKS++
```

### 5.4 hete_sandbox 포팅 우선순위

전자영장이 다른 도메인과 달리 POA 프레임워크 검증에 특화된 이유:
- **Process Trust의 완전한 예시**: 법원(외부 authority) → 영장(정책 명세) → 온체인 집행(AACO) → 감사(audit)
- **fail-closed 요건**: 영장 검증 실패 시 리워드 귀속/상태 전이가 발생하면 안 됨
- **현행 문제**: SubMsg Reply 패턴이 CosmWasm 의존적 → pure Rust TCP verifier로 대체 가능

---

## 6. hete_core 공통 모듈 분석

### 6.1 lib.rs — 핵심 공통 타입 및 Trait

| 요소 | 종류 | 도메인 독립성 |
|---|---|---|
| `NullifierState` (5단계) | enum | ✅ 독립 (단 Drone만 사용 중) |
| `NullifierLifecycle` trait | trait | ✅ 독립 |
| `derive_nullifier_hash()` | 함수 | ✅ 독립 |
| `TransactionProtocol` trait | trait | ✅ 독립 |
| `ReconciliationEngine` trait | trait | ✅ 독립 |
| `FraudWriteOffProtocol` trait | trait | ✅ 독립 |
| `ContextValidator` trait | trait | ✅ 독립 |
| `IdentityCredential` | struct | ❌ Banking 도메인 전용 |
| `compute_gov_hash()` | 함수 | ❌ Banking/한국 ID 전용 |
| `derive_service_key()` | 함수 | ⚠️ Drone에도 유사 함수 중복 |
| `QueryContext` | struct | ⚠️ Generic이지만 banking 개념 반영 |

### 6.2 protocol.rs — ProtocolKernel 및 RiskEvidence

완전히 도메인 독립적. 별도 보고서(01_risk_evidence_analysis.md) 참조.

### 6.3 sandbox.rs — OpenBSD pledge/unveil

hete_sandbox의 `poa-sandbox/src/openbsd.rs`가 더 구조화된 버전. 현행 hete의 sandbox.rs는:
- 하드코딩된 경로 포함
- fail-open 위험 (파싱 실패 시 Default 반환)
- `panic!()` 사용
- hete_sandbox의 `ProcessConstraintBackend` trait과 상응하는 구조 없음

### 6.4 cross_check_engine.rs — 도메인 간 감사

hete 고유 기능으로 hete_sandbox에 없음:
- `AuditTrailEntry`: 타임스탬프, 도메인, 오퍼레이션, 페이로드 해시, 이전 해시 연결
- `compute_entry_hash()`: Canonical JSON + SHA-256 결정론적 해시
- `verify_hash_chain()`: 단일 도메인 해시 체인 O(n) 검증
- `cross_check_domains()`: 3대 도메인 교차 검증

---

## 7. 도메인별 포팅 복잡도 평가

| 도메인 | CosmWasm 의존도 | 공통 trait 준수 | 포팅 복잡도 | 우선순위 |
|---|---|---|---|---|
| 전자영장청구 | 높음 (SubMsg) | 낮음 | 높음 | 1순위 (논문 최적 사례) |
| Open Banking | 중간 | 낮음 | 중간 | 2순위 |
| Voting | 매우 높음 (5계약) | 낮음 | 매우 높음 | 3순위 |
| Drone Swarm | 높음 | 중간 | 높음 | 4순위 |

> **포팅 권장 순서:** 전자영장청구 → Open Banking → Drone Swarm → Voting  
> 근거: 전자영장은 POA 핵심 논지(Process Trust의 외부 authority → 정책 집행 체계)를 가장 단순하게 표현하며, CosmWasm 의존성을 TCP verifier로 대체하기 용이하다.

