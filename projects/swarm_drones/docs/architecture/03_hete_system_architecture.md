# hete 시스템 아키텍처 보고서

작성일: 2026-07-21  
분석 대상: Open Banking / Voting / Drone Swarm / 전자영장청구  
목적: hete_sandbox와의 공통 spec 도출 및 Codex 기반 리팩토링 계획 수립

---

## 1. 전체 시스템 아키텍처 개요

hete는 **HETE(Heterogeneous Entity Trust Engine)**의 약자로, CosmWasm 블록체인 위에서 동작하는 POA(Protocol-Oriented Architecture) 기반 멀티-도메인 신뢰 집행 엔진이다.

```
┌─────────────────────────────────────────────────────────────────┐
│                     HETE System Architecture                    │
│                                                                 │
│  ┌─────────────┐  ┌─────────────┐  ┌──────────────────────┐   │
│  │ Open Banking│  │ Drone Swarm │  │ Voting + e-Warrant   │   │
│  │  Domain     │  │  Domain     │  │  Domain              │   │
│  └──────┬──────┘  └──────┬──────┘  └──────────┬───────────┘   │
│         │                │                     │               │
│         └────────────────┴─────────────────────┘               │
│                          │                                      │
│              ┌───────────▼──────────┐                          │
│              │  hete_core (Common)  │                          │
│              │  - protocol.rs       │                          │
│              │  - lib.rs            │                          │
│              │  - sandbox.rs        │                          │
│              │  - cross_check_engine│                          │
│              └───────────┬──────────┘                          │
│                          │                                      │
│              ┌───────────▼──────────┐                          │
│              │  OpenBSD Kernel      │                          │
│              │  pledge(2) / unveil(2)│                         │
│              └──────────────────────┘                          │
└─────────────────────────────────────────────────────────────────┘
```

---

## 2. 계층 아키텍처 (Layered Architecture)

```
Layer 4: Application (Domain)
    ├── Open Banking: actor_contract (CosmWasm)
    ├── Drone Swarm:  drone_actor_contract (CosmWasm)
    ├── Voting:       5개 컨트랙트 (CosmWasm)
    └── e-Warrant:    warrant_handler (CosmWasm)

Layer 3: Protocol (hete_core/rust_core/src/protocol.rs)
    ├── DomainProtocol trait       ← 도메인 구현 계약
    ├── ProtocolKernel<P>          ← domain-blind 오케스트레이터
    ├── RiskEvidence               ← Quarantine 판단 증거
    ├── OutcomePolicy              ← Quarantine 임계치
    └── classify_failure()         ← Risk→Quarantine/Reject 라우팅

Layer 2: Core Abstractions (hete_core/rust_core/src/lib.rs)
    ├── NullifierState             ← 5단계 ZTA 상태 머신
    ├── NullifierLifecycle trait
    ├── TransactionProtocol trait  ← pre_validate→execute→post_reconcile
    ├── ReconciliationEngine trait ← 이중 장부 검증
    ├── FraudWriteOffProtocol trait
    └── ContextValidator trait

Layer 1: OS Sandbox (hete_core/rust_core/src/sandbox.rs)
    ├── OpenBSD pledge(2)          ← 최소 syscall 권한
    ├── OpenBSD unveil(2)          ← 파일시스템 마이크로 세그멘테이션
    └── POA Protocol JSON 로더
```

**현행 문제:** Layer 4 → Layer 2를 바이패스하고 CosmWasm ContractError를 직접 반환. Layer 3(ProtocolKernel)를 경유하는 도메인이 없음.

---

## 3. 도메인별 아키텍처

### 3.1 Open Banking 아키텍처

```
┌─────────────────────────────────────────────────────────┐
│                  Open Banking Domain                    │
│                                                         │
│  External        KFTC API Facade         On-Chain       │
│  ─────────       ─────────────          ─────────       │
│  User/           [openapi_facade]   →   [actor_contract]│
│  Institution                            │               │
│                                         ├── ACTORS Map  │
│                                         │   (3-Key DID) │
│                                         │               │
│                                         ├── ACCOUNTS Map│
│                                         │   (이중 장부) │
│                                         │               │
│                                         └── TOTAL_SUPPLY│
│                                             (불변식 추적)│
│                                                         │
│  보안 불변식:                                           │
│  - SHA256(Key1 | Key2) == Key3 (DID 바인딩)            │
│  - Σ(account.balance) == TOTAL_SUPPLY                   │
│  - Actor.status == "Active" → 모든 트랜잭션 선결조건    │
└─────────────────────────────────────────────────────────┘
```

**핵심 실행 흐름:**
```
RegisterActor  → 3-Key 검증 → ACTORS 저장
RegisterAccount → ACCOUNTS 저장 → TOTAL_SUPPLY+=balance
WithdrawTransfer → ZTA 검증 → 권한 검증 → 잠금 검증 → checked 산술 → 이중 장부 원자적 업데이트
BurnStablecoin → 소각 → TOTAL_SUPPLY 감소
```

---

### 3.2 Drone Swarm 아키텍처

```
┌──────────────────────────────────────────────────────────────┐
│                   Drone Swarm Domain                         │
│                                                              │
│  GCS / Lead Drone              On-Chain                      │
│  ──────────────                ─────────                     │
│  [Ed25519 서명]  →  [drone_actor_contract]                   │
│                       │                                      │
│                       ├── DRONE_ACTORS Map                   │
│                       │   (DroneActorProfile)                │
│                       │   - NullifierState (5단계)            │
│                       │                                      │
│                       ├── REPLAY_WINDOW Map                  │
│                       │   (SlidingReplayWindow per drone)    │
│                       │   - 64비트 비트맵                    │
│                       │   - session_token (재부팅 방어)      │
│                       │                                      │
│                       ├── GATEWAY_PUBLIC_KEYS Map            │
│                       │   (Ed25519 pubkey per gateway)       │
│                       │                                      │
│                       ├── PENDING_EFFECTS Map                │
│                       │   (EffectRecord<DroneCommand>)       │
│                       │   - CommittedProof 없이 dispatch 불가│
│                       │                                      │
│                       └── DRONE_STATE_HISTORY Map            │
│                           (감사 추적)                        │
│                                                              │
│  Off-Chain Modules (drone-common):                           │
│  - HKDF-SHA256 3-Key DID 파이프라인                          │
│  - IPsec 슬라이딩 리플레이 윈도우                            │
│  - Ed25519 PoP (Proof of Possession)                         │
│  - PreparedEffect / EffectRecord 상태 기계                   │
│                                                              │
│  NullifierState 5단계:                                        │
│  Active → Flagged → Suspended → Quarantined → Recovered      │
│           ↑                                                  │
│           └─ 재인증 성공 (Recovered → Active)                 │
└──────────────────────────────────────────────────────────────┘
```

---

### 3.3 Voting 시스템 아키텍처

```
┌──────────────────────────────────────────────────────────────┐
│                   Voting System Domain                       │
│                                                              │
│  5개 CosmWasm 컨트랙트 + 1개 패키지                         │
│                                                              │
│  [유권자]                                                    │
│     │ AnonCreds ZKP                                          │
│     ↓                                                        │
│  [hete-crypto-verifier]  ← ZKP/TEE 하드웨어 검증            │
│     │ 검증 성공                                              │
│     ↓                                                        │
│  [hete-voter-manager]  ─────── 장부 A ──────────────────    │
│  │ RegisterVoter (Nullifier 발급)     NULLIFIER_STATUS Map  │
│  │ CastVote (Nullifier 소비)          VOTER_SESSION_MAP     │
│  │ SuspendVoter (GNN 신호)            SESSION_VOTED_COUNT   │
│  │     │ SubMsg                                              │
│  │     ↓                                                     │
│  │ [hete-tally-accumulator] ──── 장부 B ──────────────────  │
│  │   TallyBucket[candidate_index]++                          │
│  │     │ SubMsg                                              │
│  │     ↓                                                     │
│  └─ [hete-reward-escrow] ──── 리워드 에스크로 ─────────────  │
│       RewardRecord (Locked → Released | Clawedback)          │
│                                                              │
│  이중 장부 불변식:                                           │
│  Σ(Active) + Σ(Voided) + Σ(Suspended) = TOTAL_NULLIFIERS_ISSUED│
└──────────────────────────────────────────────────────────────┘
```

---

### 3.4 전자영장청구 아키텍처

```
┌──────────────────────────────────────────────────────────────┐
│              Electronic Warrant (e-Warrant) Domain           │
│                                                              │
│  사법 기관         온체인 처리              결과             │
│  ──────────        ─────────────           ──────            │
│  [법원]            [hete-warrant-handler]                    │
│     │ WarrantIssuedVP    │                                   │
│     └────────────→ PENDING_WARRANT_VP 저장                   │
│                          │ SubMsg (reply_on_success)          │
│                          ↓                                   │
│                   [hete-judicial-verifier]                   │
│                          │ judge_signature 검증              │
│                          │ nullifier_merkle_root 검증        │
│                          │ Reply(성공 | 실패)                │
│                          ↓                                   │
│                   [warrant-handler.reply()]                  │
│                     ├── 성공 → SubMsg → [voter-manager]      │
│                     │         NullifierState::PermanentBlacklist│
│                     │         → SubMsg → [reward-escrow]     │
│                     │         RewardStatus::Forfeited         │
│                     │         (국고 귀속)                    │
│                     └── 실패 → WarrantRecord::Rejected       │
│                                                              │
│  영장 상태 기계:                                             │
│  Pending → Approved → (NullifierState::PermanentBlacklist)  │
│          → Rejected                                          │
│          → RolledBack (취소)                                 │
│                                                              │
│  POA 논지: "외부 authority(법원)의 정책 명세가              │
│            온체인 프로세스를 통제한다"                       │
└──────────────────────────────────────────────────────────────┘
```

---

## 4. 공통 보안 컴포넌트 아키텍처

### 4.1 3-Key DID 파이프라인 (도메인 공통)

```
Banking:
  Key 1 = SHA256(주민번호 | 주소)
  Key 2 = Burde UUID
  Key 3 = SHA256(Key1 | Key2)   ← 단순 SHA256

Drone:
  Key 1 = SHA256(드론등록번호 | 부대코드)
  Key 2 = HardwareUUID
  Key 3 = HKDF-SHA256(IKM=Key1|Key2, Salt=DomainID, Info="HETE-DRONE-V2|Epoch")
        ← HKDF 적용 (더 강력한 도메인 분리)

불변식 (공통):
  SHA256(Key1 | Key2) == Key3 (구버전) 또는
  HKDF(Key1|Key2, DomainID, Epoch) == Key3 (신버전)
```

### 4.2 OpenBSD 프로세스 격리 아키텍처

```
[POA Protocol JSON 명세]
    │
    ↓ (load_process_spec)
[process_segmentation 파싱]
    │
    ├── pledge_promises → pledge(2) syscall
    └── unveil_restrictions → unveil(2) syscall
                                │
                                ↓ enforce_strict_lock=true
                            unveil(NULL, NULL) ← 파일 테이블 영구 잠금

실행 순서:
  1. POA JSON 로드 및 파싱
  2. unveil 규칙 적용 (허용된 경로만 접근 가능)
  3. enforce_strict_lock → 파일 테이블 잠금
  4. pledge 서약 → 이후 서약 위반 syscall 시 SIGABRT

현행 hete.core.verifier.json:
  pledge_promises: ["stdio", "inet"]   ← TCP 소켓 + 출력만 허용
  unveil_restrictions: []              ← 파일시스템 완전 차단
  enforce_strict_lock: true
```

### 4.3 Cross-Domain 감사 체인 아키텍처

```
[Banking Audit Trail]  [Drone Audit Trail]  [Voting Audit Trail]
         │                    │                     │
         └────────────────────┴─────────────────────┘
                              │
                    [cross_check_engine.rs]
                    cross_check_domains()
                              │
                    ┌─────────▼──────────┐
                    │  AuditTrailEntry   │
                    │  - timestamp       │
                    │  - domain          │
                    │  - operation       │
                    │  - payload_hash    │
                    │  - prev_hash       │  ← 해시 체인 연결
                    └─────────┬──────────┘
                              │ compute_entry_hash()
                              │ verify_hash_chain()
                              ↓
                    [cross_check_auditor 바이너리]
                    pledge: ["stdio", "rpath"]  ← 감사자는 쓰기 불가
```

---

## 5. AACO 실행 모델 아키텍처

### 5.1 현행 hete (DomainProtocol trait 기반)

```
Request
  │
  ↓ ProtocolKernel<P>.execute()
  ├─→ P::authorize()     → ProtocolFailure::Policy | Risk | Internal
  ├─→ P::validate()      → ProtocolFailure::Policy | Risk | Internal
  ├─→ P::mutate_candidate() → Ok(candidate_state) | ProtocolFailure
  ├─→ P::reconcile()     → ProtocolFailure
  └─→ P::commit()        → Ok(receipt) | ProtocolFailure
                                │
                          classify_failure()
                                │
               ┌────────────────┼────────────────┐
               ↓                ↓                ↓
           Commit            Reject          Quarantine
        (receipt 포함)   (OutcomeReason)  (+ RiskEvidence)
               ↓
           Abort
        (OutcomeReason)
```

### 5.2 hete_sandbox (AacoHooks trait 기반)

```
Request
  │
  ↓ execute_transition<H>()
  ├─→ H::authorize()     → Ok | Err(RejectReason)
  ├─→ H::validate()      → Ok | Err(RejectReason)
  ├─→ H::mutate_candidate() → Ok(candidate) | Err(AbortReason)
  └─→ H::reconcile()     → Ok | Err(AbortReason)
                                │
               ┌────────────────┼────────────────┐
               ↓                ↓                ↓
           Commit            Reject          Abort
                                         (Quarantine은
                                          도메인 직접 반환)
```

### 5.3 두 모델의 차이 및 통합 방향

| 기준 | hete DomainProtocol | hete_sandbox AacoHooks |
|---|---|---|
| commit 단계 | 있음 (`commit()`) | 없음 (reconcile 후 자동 commit) |
| Receipt 타입 | 있음 (`type Receipt`) | 없음 |
| RiskEvidence | 있음 (`ProtocolFailure::Risk`) | 없음 |
| Quarantine 분기 | `classify_failure()`로 자동 | domain이 직접 반환 |
| State 관리 | 도메인이 `current: &P::State` 제공 | hooks 내부에서 관리 |

**통합 제안:** hete_sandbox의 `AacoHooks`에 `Optional<QuarantinePolicy>`를 추가하고, `execute_transition`에 `classify_risk_evidence()`를 추가하여 두 모델을 수렴시킨다.

---

## 6. hete_sandbox와의 공통 Spec 매핑

### 6.1 두 저장소가 공유해야 할 POA Normative Specification

| Spec 항목 | hete 구현 위치 | hete_sandbox 구현 위치 | 공유 여부 |
|---|---|---|---|
| AACO transition semantics | `protocol.rs` | `kernel.rs` | ✅ 개념 공유 |
| TransitionOutcome 4종 | `protocol.rs` | `outcome.rs` | ✅ 공유 (RiskEvidence 제외) |
| Policy Schema | `hete.core.verifier.json` | `protocol/` JSON 파일들 | ⚠️ 포맷 다름 |
| Canonicalization rule | `cross_check_engine.rs` | `canonical.rs` | ⚠️ 구현 다름 |
| Policy digest rule | 없음 | `digest.rs` | ❌ sandbox만 있음 |
| Inheritance semantics | 없음 | `inheritance.rs` | ❌ sandbox만 있음 |
| RiskEvidence semantics | `protocol.rs` | 없음 | ❌ hete만 있음 |
| fail-closed rule | 약함 (fail-open 있음) | 강함 | ⚠️ 수렴 필요 |
| audit event schema | `cross_check_engine.rs` | `audit.rs` | ⚠️ 구조 다름 |

### 6.2 공통 Spec 문서화 우선순위

1. `spec/poa-transition-outcomes.md` — TransitionOutcome 4종 정의 (즉시 가능)
2. `spec/poa-risk-evidence.md` — RiskEvidence 의미론 (hete → sandbox 이식 후)
3. `spec/poa-canonicalization.md` — 두 구현 중 sandbox 버전 채택
4. `spec/poa-policy-schema.json` — sandbox의 JSON Schema 채택 (Draft 2020-12)
5. `spec/poa-conformance-tests.md` — 공통 compliance test vector

---

## 7. 리팩토링 로드맵

### 7.1 Phase 1: hete_sandbox RiskEvidence 이식 (현재 단계)

```
hete/hete_core/rust_core/src/protocol.rs
  → RiskEvidence, OutcomePolicy, classify_failure() 추출
  → hete_sandbox/crates/poa-core/src/risk_evidence.rs 생성
  → poa-core/src/outcome.rs 수정 (Quarantine에 evidence 추가)
  → poa-core/src/kernel.rs 수정 (AacoHooks에 quarantine_policy() 추가)
```

### 7.2 Phase 2: 전자영장청구 hete_sandbox 포팅

```
hete/voting_contracts/contracts/hete-warrant-handler/
  → CosmWasm SubMsg → pure Rust TCP message 대체
  → WarrantRecord, WarrantStatus → poa-verifier-example 도메인 타입
  → hete-judicial-verifier → poa-sandbox OpensSD verifier 통합
  → AACO 흐름: authorize(gateway) → validate(signature) → mutate_candidate → reconcile → commit
```

### 7.3 Phase 3: hete 전체 Codex 구조로 리팩토링

```
8단계 순서 (background.txt 권고):
1. policy model     (hete_core/protocol.rs 정리 + sandbox poa-protocol 채택)
2. canonicalization (cross_check_engine → poa-protocol/canonical.rs 방식)
3. digest           (poa-protocol/digest.rs 이식)
4. inheritance      (poa-protocol/inheritance.rs 이식)
5. risk evidence    (Phase 1 결과 역이식)
6. transition outcome (protocol.rs TransitionOutcome 정리)
7. sandbox backend  (sandbox.rs → ProcessConstraintBackend trait 방식)
8. domain adapter   (각 도메인 ProtocolKernel 경유로 전환)
```

### 7.4 Migration 위험 요소

| 위험 | 영향 범위 | 대응 |
|---|---|---|
| CosmWasm 의존성 제거 | 모든 도메인 contract | pure Rust + TCP verifier로 단계적 대체 |
| `TOTAL_SUPPLY` 불변식 미검증 | Banking | 검증 로직 추가 후 regression 테스트 |
| 두 `NullifierState` enum 충돌 | Core vs Voting | voting_common 것을 도메인 전용으로 확정 |
| `panic!()` → 구조화된 에러 | sandbox.rs | `EnforcementError` enum 도입 |
| 하드코딩 경로 제거 | sandbox.rs | 환경변수/config 파일 기반으로 전환 |
| status String → enum | banking state.rs | `ActorStatus { Active, Suspended }` 교체 |

---

## 8. 아키텍처 스멜(Smell) 인벤토리

| # | 스멜 | 위치 | 영향 | 해결 방안 |
|---|---|---|---|---|
| 1 | 도메인 타입이 core에 혼재 | `lib.rs`: `IdentityCredential`, `compute_gov_hash` | core 오염, 의존성 역전 | banking 전용 crate 분리 |
| 2 | fail-open JSON 파싱 | `sandbox.rs:29-35` | 명세 오류에도 실행 계속 | `Result<_, Error>` 반환으로 교체 |
| 3 | `panic!()` 사용 | `sandbox.rs:114,124,136` | 구조화 불가능한 종료 | `EnforcementError` + early return |
| 4 | 하드코딩 VM 경로 | `sandbox.rs:174-178` | 이식성/재현성 파괴 | 환경변수 `HETE_PROTOCOL_PATH` |
| 5 | ProtocolKernel 미경유 | 전 도메인 contract | RiskEvidence 무력화 | 도메인 어댑터 구현 |
| 6 | `status: String` | `banking/state.rs` | 컴파일 타임 안전성 없음 | `ActorStatus` enum |
| 7 | `NullifierState` 중복 | `core/lib.rs` vs `voting-common/types.rs` | 의미 혼란 | core 것을 ZTA 전용, voting 것을 ballot 전용으로 명시 |
| 8 | TOTAL_SUPPLY 불변식 미검증 | `banking/contract.rs:226` | 원장 불일치 감지 불가 | `ReconciliationEngine` 구현 |
| 9 | legacy DID derivation 병존 | `drone-common/crypto.rs:36-38` | 일관성 부재 | HKDF 버전으로 통일 |
| 10 | SubMsg Reply 강결합 | `warrant-handler/contract.rs` | 포팅 난이도 증가 | 이벤트 기반 메시지 패턴으로 교체 |

