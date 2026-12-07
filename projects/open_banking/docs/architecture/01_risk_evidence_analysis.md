# RiskEvidence 소스 분석 및 작동 방식 보고서

작성일: 2026-07-21  
기준 소스: `hete/hete_core/rust_core/src/protocol.rs`  
목적: hete_sandbox(Codex)에 RiskEvidence 이식을 위한 현행 구조 명세

---

## 1. 개요

RiskEvidence는 hete의 AACO(Actor-Asset-Context-Operation) 커널에서 **Quarantine outcome을 Reject outcome과 구분하기 위한** 증거 구조체다. 단순 정책 위반(`Reject`)과 반복·지능형 위협 행위(`Quarantine`)를 코드 레벨에서 분리하는 것이 핵심 역할이다.

### 논문 관점에서의 의의

- **true quarantine rate** 측정 가능
- **false quarantine rate** (정상 요청이 격리되는 비율) 분석 가능
- **evidence threshold sensitivity** 실험 (`quarantine_threshold_bps` 변화에 따른 성능 변화)
- SCI 논문의 ablation analysis 기반 역할

---

## 2. 현행 구현 소스

### 2.1 RiskEvidence 구조체

```rust
/// Evidence used to decide whether an actor should be quarantined.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RiskEvidence {
    pub category: String,
    pub occurrences: u32,
    /// Confidence in basis points (0..=10_000).
    pub confidence_bps: u16,
}
```

| 필드 | 타입 | 의미 |
|---|---|---|
| `category` | `String` | 위험 카테고리 (e.g. `"confirmed_replay"`, `"geofence_violation"`) |
| `occurrences` | `u32` | 동일 카테고리 발생 횟수 |
| `confidence_bps` | `u16` | 위험 판단 신뢰도 (basis points: 0=0%, 10_000=100%) |

**현행 한계:**
- `category`가 비정형 `String` → enum으로 교체 필요
- 타임스탬프, 상관관계 ID, 증거 출처(source) 없음
- 단일 스냅샷 구조 — 시계열 집계(aggregation) 불가

---

### 2.2 QuarantinePolicy (현행명: OutcomePolicy)

```rust
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct OutcomePolicy {
    pub minimum_risk_occurrences: u32,
    pub quarantine_threshold_bps: u16,
}

impl Default for OutcomePolicy {
    fn default() -> Self {
        Self {
            minimum_risk_occurrences: 2,
            quarantine_threshold_bps: 8_000,  // 80%
        }
    }
}
```

**의미:** `occurrences >= 2` AND `confidence_bps >= 8,000(80%)`이어야 Quarantine.  
**현행 한계:** severity 차원 없음. 발생 횟수와 신뢰도만으로 판단.

---

### 2.3 RiskEvidence.is_sufficient() — 핵심 판단 메서드

```rust
impl RiskEvidence {
    pub fn is_sufficient(&self, policy: &OutcomePolicy) -> bool {
        self.occurrences >= policy.minimum_risk_occurrences
            && self.confidence_bps >= policy.quarantine_threshold_bps
    }
}
```

**작동 논리:**
- 두 조건 모두 충족 → `true` (Quarantine 적격)
- 둘 중 하나라도 미달 → `false` (Reject로 강등)

---

### 2.4 ProtocolFailure 분류 enum

```rust
pub enum ProtocolFailure {
    Policy(OutcomeReason),           // 정책 위반 → 항상 Reject
    Risk {
        reason: OutcomeReason,
        evidence: RiskEvidence,      // 증거 포함 → is_sufficient 판단 후 분기
    },
    Internal(OutcomeReason),         // 내부 오류 → 항상 Abort
}
```

도메인 코드는 실패 원인을 3가지 중 하나로 분류하여 반환한다.

---

### 2.5 TransitionOutcome 정의

```rust
pub enum TransitionOutcome<R> {
    Commit   { receipt: R },
    Reject   { reason: OutcomeReason },
    Quarantine { reason: OutcomeReason, evidence: RiskEvidence },  // 증거 포함
    Abort    { reason: OutcomeReason },
}
```

`Quarantine` variant가 `evidence`를 포함하여 감사 기록에서 격리 근거 추적 가능.

---

### 2.6 classify_failure() — 핵심 라우팅 함수

```rust
fn classify_failure<R>(failure: ProtocolFailure, policy: &OutcomePolicy) -> TransitionOutcome<R> {
    match failure {
        ProtocolFailure::Policy(reason)   => TransitionOutcome::Reject { reason },
        ProtocolFailure::Internal(reason) => TransitionOutcome::Abort { reason },
        ProtocolFailure::Risk { reason, evidence } if evidence.is_sufficient(policy) => {
            TransitionOutcome::Quarantine { reason, evidence }
        }
        ProtocolFailure::Risk { reason, .. } => TransitionOutcome::Reject { reason },
    }
}
```

동일한 `Risk` 실패도:
- `is_sufficient(policy) == true` → Quarantine (신뢰도·횟수 충족)
- `is_sufficient(policy) == false` → Reject (가용성 보존: 증거 부족 시 격리 방지)

---

### 2.7 ProtocolKernel — domain-blind 오케스트레이터

```rust
pub struct ProtocolKernel<P> {
    protocol: P,
    outcome_policy: OutcomePolicy,  // quarantine 임계치 보유
}

impl<P: DomainProtocol> ProtocolKernel<P> {
    pub fn execute(&mut self, current: &P::State, request: &TransitionDescriptor<...>)
        -> TransitionOutcome<P::Receipt>
    {
        // authorize → validate → mutate_candidate → reconcile → commit
        // 각 단계 실패 시 classify_failure(failure, &self.outcome_policy) 호출
    }
}
```

`ProtocolKernel`은 도메인을 모른다. `OutcomePolicy`를 보유하고 `classify_failure`로 RiskEvidence를 평가한다.

---

### 2.8 DomainProtocol trait — 도메인 구현 계약

```rust
pub trait DomainProtocol {
    type Actor; type Asset; type Context; type Operation;
    type State: Clone;
    type Receipt;

    fn authorize(...)         -> Result<(), ProtocolFailure>;
    fn validate(...)          -> Result<(), ProtocolFailure>;
    fn mutate_candidate(...)  -> Result<Self::State, ProtocolFailure>;
    fn reconcile(...)         -> Result<(), ProtocolFailure>;
    fn commit(...)            -> Result<Self::Receipt, ProtocolFailure>;
}
```

도메인은 어느 단계에서든 `ProtocolFailure::Risk { evidence }` 를 반환할 수 있다.

---

### 2.9 실제 사용 예 (protocol.rs 테스트 코드)

```rust
// 리플레이 공격 탐지 시 domain이 Risk 증거 반환
fn validate(&self, ...) -> Result<(), ProtocolFailure> {
    if request.operation == Operation::TriggerReplay {
        return Err(ProtocolFailure::Risk {
            reason: OutcomeReason::new("replay", "signed command was replayed"),
            evidence: RiskEvidence {
                category: "confirmed_replay".into(),
                occurrences: 2,
                confidence_bps: 10_000,  // 100%
            },
        });
    }
    Ok(())
}
// 결과: occurrences=2 >= 2 AND confidence_bps=10_000 >= 8_000
// → TransitionOutcome::Quarantine
```

---

## 3. 도메인별 RiskEvidence 적용 현황

| 도메인 | 위험 카테고리 | 현행 처리 방식 | ProtocolKernel 경유 |
|---|---|---|---|
| Drone | Replay Attack (SlidingReplayWindow) | `ContractError` 직접 반환 | ❌ |
| Drone | Geofencing 위반 | `ValidationError` | ❌ |
| Drone | 만료 mission command | `ContractError` | ❌ |
| Banking | 잔액 부족 | `ContractError::InsufficientBalance` | ❌ |
| Banking | Actor Suspended | `ContractError::ActorSuspended` | ❌ |
| Voting | Nullifier 재사용 | `ContractError::NullifierAlreadyUsed` | ❌ |
| Voting | GNN 부정 신호 | `ContractError::FraudDetected` | ❌ |

**결론:** 모든 도메인이 아직 `ProtocolKernel.execute()`를 경유하지 않고 CosmWasm `ContractError`를 직접 반환한다. RiskEvidence 구조체는 `protocol.rs`에만 존재하며 실제 도메인에서 미이식 상태다.

---

## 4. hete vs hete_sandbox(Codex) RiskEvidence 비교

| 기준 | hete (AntiGravity) | hete_sandbox (Codex) |
|---|---|---|
| RiskEvidence 구조체 | 있음 | 없음 |
| QuarantinePolicy | `OutcomePolicy` | 없음 |
| 임계치 판단 메서드 | `is_sufficient()` | 없음 |
| Quarantine variant에 증거 포함 | `Quarantine { reason, evidence }` | `TransitionOutcome::Abort(AbortReason)` |
| classify_failure() | 있음 | 없음 (kernel.rs 39줄 단순 구조) |
| domain 실제 이식 | 미이식 | 미이식 |

---

## 5. hete_sandbox 이식 설계 제안

background.txt 논의 기반 목표 구조 (Codex 구현용 참고):

```rust
// poa-core/src/risk_evidence.rs (신규 파일)

pub enum RiskCategory {
    ReplayAttack,
    GeofenceViolation,
    AuthenticationFailure,
    PolicyEscalation,
    FraudSignal,
    AnomalyScore,
}

pub enum EvidenceSource {
    ReplayWindow, GeofenceEngine, PatternDetector, ExternalOracle,
}

pub struct RiskEvidence {
    pub category: RiskCategory,
    pub severity_bps: u16,       // 추가: 심각도
    pub confidence_bps: u16,
    pub occurrences: u32,
    pub source: EvidenceSource,  // 추가: 출처
    pub observed_at: u64,        // 추가: 관측 시각 (ms)
    pub correlation_id: String,  // 추가: 상관관계 ID
}

pub struct QuarantinePolicy {
    pub minimum_occurrences: u32,
    pub minimum_severity_bps: u16,   // 추가
    pub minimum_confidence_bps: u16,
    pub aggregation: EvidenceAggregation,
}

pub enum EvidenceAggregation { All, Any }

pub enum EvidenceDecision {
    Insufficient { reason: String },
    Reject       { reason: String },
    Quarantine   { score_bps: u16, matched_rules: Vec<String> },
}
```

---

## 6. POA Normative Specification에서의 위치

`spec/poa-risk-evidence.md`에 명세할 내용:

- `RiskEvidence`는 POA core의 **optional policy extension** (필수 아님)
- `Quarantine` outcome은 `RiskEvidence` 없이도 반환 가능 (domain 직접 판단 허용)
- `RiskEvidence` + `QuarantinePolicy` 조합 시 **threshold-based 자동 판단** 가능
- 두 저장소가 공유해야 할 불변 계약:
  - Quarantine은 non-commit domain state를 전파하지 않아야 함
  - evidence는 audit record에 반드시 포함되어야 함
  - `is_sufficient` 판단은 결정론적이어야 함 (동일 입력 → 동일 결과)

