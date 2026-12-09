# Open Banking PBEA Architecture Specification

**Version**: 1.0.0 (Phase 1: PBEA Migration & Core Transition Kernel Bootstrap)  
**Date**: 2026-12-08  
**Repository**: `pbea` (`projects/open_banking/`)  
**Related Documents**:
- Core Framework: [PBEA_ARCHITECTURE.md](../pbea/PBEA_ARCHITECTURE.md)
- Shared Legacy Heritage: [03_hete_system_architecture.md](../hete/03_hete_system_architecture.md), [openbsd_zero_trust_architecture.md](../hete/openbsd_zero_trust_architecture.md)
- Future Cloud Extension: [cloud_pbea_mcp_pbea.md](../cloud_pbea/cloud_pbea_mcp_pbea.md)

---

## 1. Executive Summary & Problem Definition

기존 `hete` 저장소(`hete_open_banking_api`)에서 진행하던 한국금융결제원(KFTC) Open Banking API 프로토타입은 OAuth 2.0/JWT 토큰 검증, 3-Key DID 신원 바인딩, 복식부기 원장, CQRS OLAP 동기화, 그리고 OpenBSD `pledge(2)`/`unveil(2)` 기반 전술적 세분화(Compartmentalization)를 개별적으로 실증했으나, 다음과 같은 구조적 한계를 안고 있었습니다.

1. **경계 통과 후 주변 권한(Ambient Authority) 노출**: `openapi_facade`가 JWT와 OpenBSD `verifier` 검증을 통과한 뒤에도 비즈니스 핸들러가 전이(Transition) 정책 다이제스트나 후보 상태 격리 없이 직접 상태를 변경했습니다.
2. **모놀리식 검증 중복 및 커널 바이패스**: [03_hete_system_architecture.md](../hete/03_hete_system_architecture.md)에서 지적되었듯, 도메인 컨트랙트(Layer 4)가 공용 프로토콜 커널(Layer 3)을 우회하여 개별 `ContractError`를 직접 반환했으며, 대조군(`open_banking_monolith`, Baseline B2)에서는 7개 핸들러 전반에 사전조건 검증 코드가 중복(전체 검증 라인 187줄 중 134줄)되는 문제가 나타났습니다.
3. **도메인 간 코드 결합**: Open Banking, Drone Swarm, Voting 모듈이 `hete_core`에 혼재되어 독립 서비스 단위 개발과 일관된 정책 상속·검증이 어려웠습니다.

**Open Banking PBEA**는 공유 PBEA 프레임워크(`crates/poa-core`, `crates/poa-protocol`, `crates/poa-sandbox`) 위에 KFTC Open Banking 도메인을 재구축하여, 모든 뱅킹 요청을 **Actor–Asset–Context–Operation (AACO)** 서술자에 결합하고 실행 전 생명주기(Pre-Execution → 5-Stage Kernel → Sandbox Plan → Audit)에 걸쳐 심층 방어를 강제합니다.

1. **Pre-Execution (엄격 스키마 및 정책 다이제스트 결합)**: 메시지 크기 상한(`65,536` bytes), Draft 2020-12 JSON Schema(`open-banking-transition-request.json`, `additionalProperties: false`) 검증, 정책 정규화 및 SHA-256 Effective Policy 다이제스트 대조를 수행합니다. (단, [PBEA_ARCHITECTURE.md](../pbea/PBEA_ARCHITECTURE.md)와 동일하게 `poa-protocol`의 정규화는 정책 전용 결정적 JSON 정규화이며, 일반적인 RFC 8785 숫자 직렬화 및 UTF-16 멤버 정렬 규격 전체를 주장하지 않습니다.)
2. **Transition Execution (AACO 5단계 커널과 후보 격리)**: `poa_core::RiskAwareAacoHooks`를 통해 `authorize` → `validate` → `mutate_candidate` → `reconcile` → `commit` 파이프라인을 강제하고, `mutate_candidate`는 커밋된 `BankingLedgerState`를 직접 덮어쓰지 않고 복제본(Clone-on-Mutate) 위에서 실행한 뒤 `reconcile` 통과 시에만 `commit`합니다.
3. **Runtime OS Sandboxing (역할별 전술적 세분화 플랜)**: 단일 정책 상속 트리(`hete.open_banking.base` → `query_worker`, `transfer_executor`, `kftc_gateway_relay`)를 해석하여 Linux Landlock(ABI 5) + seccomp-BPF 거부 목록 및 OpenBSD `pledge`/`unveil` 플랜(대외 릴레이용 Null Lock `/` 포함)을 생성·검증합니다.
4. **Risk-Aware Quarantine & Deterministic Audit**: 이상 징후(`RiskEvidence`) 또는 반복 정책 위반(`quarantine_threshold = 3`) 발생 시 행위자를 격리(`Quarantine`)하고, 모든 전이 시도를 `policy_digest`와 `payload_hash`가 포함된 `poa_core::AuditRecord`로 남깁니다.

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
│   │   ├── open_banking/OPEN_BANKING_ARCHITECTURE.md  # 본 문서
│   │   ├── swarm_drones/                    # Swarm Drones 아키텍처 영역
│   │   └── cloud_pbea/cloud_pbea_mcp_pbea.md # Cloud-PBEA / MCP-PBEA 개념 설계
│   └── work_reports/open_banking/2026/      # 과거 KFTC Phase 1–5 & OpenBSD 세분화 작업 보고서(300–318)
│
└── projects/open_banking/
    ├── resources/                           # [Layer 1: 도메인 스키마, PBEA v1 정책, 테스트 픽스처]
    │   ├── schemas/open-banking-transition-request.json
    │   ├── protocol/
    │   │   ├── hete.open_banking.base.json
    │   │   ├── hete.open_banking.query_worker.json
    │   │   ├── hete.open_banking.transfer_executor.json
    │   │   └── hete.open_banking.kftc_gateway_relay.json
    │   └── fixtures/sample_scenarios.json
    │
    ├── pbea_open_banking/                   # [Layer 2: PBEA 기반 Open Banking Rust 크레이트 & 테스트 앱]
    │   ├── Cargo.toml                       # 독립 [workspace], ../../../crates/poa-* 경로 참조
    │   ├── src/
    │   │   ├── lib.rs                       # 도메인 크레이트 공개 인터페이스
    │   │   ├── identity.rs                  # 3-Key DID 파생 및 무결성 검증
    │   │   ├── kftc.rs                      # BankingOperation(7종), RequestContext, KftcResponse
    │   │   ├── ledger.rs                    # BankingLedgerState, 복식부기 원장, CQRS OLAP 미러
    │   │   ├── policy.rs                    # PBEA v1 상속 해석, 다이제스트 및 Linux/OpenBSD 플랜 생성
    │   │   ├── engine.rs                    # OpenBankingPbeaEngine & RiskAwareAacoHooks 5단계 커널
    │   │   └── main.rs                      # 7개 E2E 검증 시나리오 CLI 테스트 애플리케이션
    │   └── tests/pbea_open_banking_e2e.rs   # 단위/통합 회귀 테스트 스위트
    │
    ├── legacy/                              # hete 원본 스냅샷(읽기 전용 참조)
    │   ├── hete_open_banking_api/           # 기존 actor_contract, crypto_utils, openapi_facade, v2 명세
    │   ├── compartmentalization/            # 기존 orchestrator/worker 바이너리, 공격 시뮬레이션 테스트
    │   └── open_banking_monolith/           # Baseline B2 모놀리식 비교 대조군 컨트랙트
    └── results/                             # 마일스톤별 실행 산출물 및 해시 매니페스트
        └── 001_hete_migration_and_pbea_bootstrap/
```

---

## 3. KFTC Open Banking Domain Model & Security Invariants

### 3.1 3-Key Zero-Trust DID 신원 모델 (`identity.rs`)

모든 원장 주체(`ActorType::User` 또는 `ActorType::Institution`)는 주민등록번호/기관식별자와 주소, 지갑 UUID를 결합한 3-Key 암호화 바인딩으로 식별됩니다.

- **Key 1 (`gov_hash`)**: `compute_gov_hash(rrn, origin_address)` = `SHA-256(rrn.trim() || origin_address.trim())`
- **Key 2 (`wallet_uuid`)**: 클라이언트 지갑/기관 식별 UUID
- **Key 3 (`service_key`)**: `derive_service_key(gov_hash, wallet_uuid)` = `SHA-256(gov_hash.trim() || wallet_uuid.trim())`
- **불변식**: `IdentityCredential::verify_integrity()`는 `gov_hash`·`wallet_uuid` 공백 여부와 Key 3 파생 일치를 검증하며, `BankingLedgerState::register_actor()` 및 `authorize` 단계에서 `status == ActorStatus::Active`와 함께 강제됩니다.

### 3.2 KFTC 7대 오퍼레이션 및 권한 경계 (`kftc.rs`, `engine.rs`)

| `BankingOperation` | `api_scope` | 기본 허용 Gateway Actor (`base` 정책) | 추가 DID/계좌 소유권 규칙 (`authorize_requester_did`) |
|---|---|---|---|
| `real_name_inquiry` | `inquiry` | `kftc-openapi-facade`, `kftc-institution-gw`, `kftc-user-agent` | 선택적 DID 검증(제공 시 `Active` + 무결성 필수) |
| `balance_inquiry` | `inquiry` | `kftc-openapi-facade`, `kftc-institution-gw`, `kftc-user-agent` | `requester_did` 필수; 계좌 소유자 또는 `Active` `Institution`만 허용 |
| `withdraw_transfer` | `transfer` | `kftc-institution-gw`, `kftc-user-agent` | `requester_did` 필수; 계좌 소유자 또는 `Active` `Institution`만 허용 |
| `deposit_transfer` | `transfer` | `kftc-institution-gw` | `requester_did` 필수; 송금 계좌 소유자이자 `Active` `Institution`만 허용 |
| `burn_stablecoin` | `transfer` | `kftc-institution-gw`, `kftc-user-agent` | 선택적 DID 검증 + `amount > 0` 및 `lock_until` 만료 검증 |
| `settlement_reconcile` | `settlement` | `kftc-settlement-auditor`, `kftc-institution-gw` | CQRS 큐 플러시 후 OLTP-OLAP 합계 일치 검증 |
| `kftc_relay` | `relay` | `kftc-openapi-facade`, `kftc-institution-gw` | 비어 있지 않은 `kftc_payload` 검증 후 Null Lock 격리 릴레이 |

### 3.3 원장 및 CQRS 불변식 (`ledger.rs`)

1. **복식부기 총공급량 보존 (`DoubleEntrySupplyMismatch`)**: 계좌 등록 시 `total_supply`가 증가하고, 이체(`WithdrawTransfer`/`DepositTransfer`)는 송금자 차감(`checked_sub`)과 수취자 증액(`checked_add`)을 원자적으로 수행해 합계를 보존하며, `BurnStablecoin`만 `total_supply`를 차감합니다. 모든 전이의 `reconcile` 단계는 `Σ account.balance == total_supply`를 검증합니다.
2. **정기예금 시간 잠금 (`AssetLocked`)**: 계좌에 `lock_until: Option<u64>`가 설정된 경우 `clock_now < lock_until`이면 `validate` 및 `ledger::transfer`/`burn` 단계에서 `AssetLocked`로 거부합니다.
3. **CQRS OLAP 미러 및 지연 버퍼링 (`MismatchedLedgerBalance`)**: 모든 `Transfer`/`Burn` 변이는 `GraphDeltaEvent`로 `cqrs_queue`에 적재되며, 네트워크 지연(`queue_delay_active = true`) 동안 큐에 누적되었다가 지연 해제 시 `olap_nodes`/`olap_edges`에 반영됩니다. `settlement_reconcile` 시점에 온체인 총합과 OLAP 미러 총합이 어긋나면 `MismatchedLedgerBalance`로 커밋을 차단합니다.

---

## 4. The 5-Stage AACO Execution Pipeline (Open Banking Binding)

`OpenBankingPbeaEngine::process_json_bytes()`는 원시 요청 바이트를 수신해 스키마 게이트를 통과시킨 뒤 `poa_core::execute_transition_with_risk`를 호출합니다.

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
  │ authorize │ ──► Quarantined? / policy_digest 일치? / allowed_actors? / 3-Key DID?
  └─────┬─────┘     (Fail) ──► TransitionFailure::Policy ──► Reject / Quarantine
        │ (Pass)
  ┌─────▼─────┐
  │ validate  │ ──► expiry >= clock_now / |drift| <= 5s / rate_limit <= 30 / api_scope
  └─────┬─────┘     lock_until 검증 / RiskEvidence 탐지 시 TransitionFailure::Risk
        │           (Risk Threshold 충족) ──► Quarantine(RiskEvidenceThreshold)
        ▼ (Pass)
  ┌──────────────────┐
  │ mutate_candidate │ ──► BankingLedgerState 복제본 위에서 이체/소각/정산/릴레이 실행
  └─────┬────────────┘     (Overflow) ──► Abort(InternalFailure)
        │ (Candidate ready)
  ┌─────▼─────┐
  │ reconcile │ ──► (Read-Only) Σ balance == total_supply & OLAP 대사 검증
  └─────┬─────┘     (Mismatch) ──► Reject(InvariantViolation) — 원본 상태 무변경
        │ (Invariants hold)
  ┌─────▼─────┐
  │  commit   │ ──► Candidate를 커밋 상태로 승격 & KftcResponse 반환
  └───────────┘
        │
        ▼  [Post-Kernel Audit]
  poa_core::AuditRecord (transition_id, policy_digest, payload_hash, outcome, risk_evidence)
```

### 위험 증거 기반 격리 및 반복 위반 에스컬레이션
- **RiskEvidence 정책 (`hete.open_banking.base.json`)**: `enabled = true`, `minimum_occurrences = 2`, `minimum_severity_bps = 7000`, `minimum_confidence_bps = 8000`, `aggregation = all_thresholds`. 조건을 충족하면 `TransitionOutcome::Quarantine(QuarantineReason::RiskEvidenceThreshold)`로 전환되고 해당 `actor`와 `requester_did`가 즉시 격리됩니다.
- **반복 정책 위반 (`failure_policy`)**: 동일 행위자의 위반 횟수가 `quarantine_threshold = 3`에 도달하거나 이미 `quarantined_actors`에 포함된 행위자가 재요청하면 `TransitionOutcome::Quarantine(QuarantineReason::RepeatedPolicyViolation)`으로 에스컬레이션됩니다.

---

## 5. Policy Inheritance & Process Compartmentalization

`projects/open_banking/resources/protocol/`의 4개 정책은 모두 `protocol/schema/poa-protocol-v1.schema.json`을 준수하며 `poa_protocol::PolicyRepository`를 통해 **단조 권한 축소(Monotonic Privilege Narrowing)**를 강제합니다. `PolicyRepository::resolve()`는 자식 정책이 생략한 부모 오퍼레이션을 자동 상속하므로, 각 특화 워커 정책은 담당하지 않는 오퍼레이션을 `"allowed_actors": []`로 명시 재선언하여 차단합니다.

### Open Banking 워커 프로파일 요약 (Phase 1 검증값)

| Protocol ID | 상속/허용 오퍼레이션 | Canonical SHA-256 Digest | OpenBSD `pledge` / `unveil` | Linux Landlock v5 + seccomp 거부 목록 |
|---|---|---|---|---|
| **`hete.open_banking.base`** | 7개 KFTC 오퍼레이션 전체 | `sha256:f18f912795ea560224cdbe81db89e93ba5e0a7b02c4a4ad93803e15ca2ac801e` | `cpath inet rpath stdio wpath`<br>`unveil`: 3개 경로 (`readonly`, `ledger`, `audit`) | `AF_UNIX`, `execve`, `execveat`, `fork`, `vfork` |
| **`hete.open_banking.query_worker`** | `real_name_inquiry`, `balance_inquiry` (이체/릴레이 차단) | `sha256:dcee15235ae20b65b55e8e93a4333551ee7ebb0cc20dc666438ba90aea58133f` | `rpath stdio`<br>`unveil`: `/var/hete/db/readonly` (`r`) | **네트워크 차단(`AF_INET`, `AF_INET6`)** + `AF_UNIX`, `execve`, `execveat`, `fork`, `vfork` |
| **`hete.open_banking.transfer_executor`** | `withdraw_transfer`, `deposit_transfer`, `burn_stablecoin`, `settlement_reconcile` | `sha256:19bcbc664337e0f8b3d5c4f80429c3d9b9b3fdd1941a439d165398983cb273b2` | `cpath rpath stdio wpath`<br>`unveil`: `/var/hete/ledger` (`rwc`), `/var/hete/audit` (`rwc`) | **네트워크 차단(`AF_INET`, `AF_INET6`)** + `AF_UNIX`, `execve`, `execveat`, `fork`, `vfork` |
| **`hete.open_banking.kftc_gateway_relay`** | `kftc_relay` (원장/조회 차단) | `sha256:335b01b91e5cdcacec4009acab6d29565a0beb4d04da825bda93ac3fc544354c` | `inet rpath stdio`<br>`unveil`: **Null Lock** (`/` with `""`) | `fs_rules: []`, inbound `127.0.0.1:8080`, outbound `127.0.0.1:50051`, `AF_UNIX`, `execve`, `execveat`, `fork`, `vfork` |

> [!NOTE]
> `crates/poa-sandbox/src/linux.rs`에 명시된 대로, Linux 백엔드(`linux-landlock-v5-seccomp-v1`)는 OpenBSD `pledge`/`unveil`과 시맨틱 차이(예: seccomp deny-list vs. allow-list, 위반 시 `SIGABRT` 대신 `EACCES`/`EPERM` 반환, Landlock 포트 기반 TCP 제어)를 가지며, Phase 1에서는 `LinuxBackend::validate_policy` 및 `linux_plan`/`unveil_plan` 계획 생성과 정적 검증을 수행합니다.

---

## 6. Verification Scenarios (S1–S7) & Reproduction

`pbea_open_banking`은 기존 KFTC Phase 1–5 및 OpenBSD 세분화 시나리오를 PBEA 커널 위에서 재현하는 7개 CLI 시나리오(`src/main.rs`)와 E2E 통합 테스트(`tests/pbea_open_banking_e2e.rs`)를 제공합니다.

| 시나리오 ID | 검증 내용 | 대응 레거시 단계 |
|---|---|---|
| `S1_POLICY_AND_SANDBOX` | 4개 PBEA v1 정책 상속 해석, 결정적 다이제스트, 미승인 `exec` 권한 확장 거부 | `314`, `318` |
| `S2_ZTA_DID_AND_CONTEXT` | 3-Key DID 변조 등록 차단, 정상 잔액 조회 커밋, 다이제스트 불일치 및 Rate Limit(`> 30`) 거부 | `300`, `301`, `311` |
| `S3_GCOIN_CIRCULATION` | 지역화폐(G-Coin) `10,000` 발행 → 배분 → 결제 → `500` 소각 후 `TOTAL_SUPPLY = 9,500` 불변식 검증 | `304` (Scenario A) |
| `S4_SAVINGS_LOCKUP` | 만기 전 출금 시도 `AssetLocked` 거부(잔고 무변경) → 만기 후 출금 `Commit` | `304` (Scenario B) |
| `S5_LOAN_RISK_QUARANTINE` | 여신 실행 후 `RiskEvidence` 임계치 초과 시 `Quarantine(RiskEvidenceThreshold)` 및 후속 요청 차단 | `304` (Scenario C) |
| `S6_CQRS_RECONCILIATION` | 지연 상태의 105건 이체 큐 버퍼링 → 일괄 반영(`9,730` / `50,270`) → 정산 `Approved` → OLAP 변조 시 `MismatchedLedgerBalance` 거부 | `303` |
| `S7_COMPARTMENTALIZATION` | `query_worker` 이체 차단, `transfer_executor` 릴레이 및 `AF_INET` 차단, `kftc_gateway_relay` Null Lock 및 원장 이체 차단 | `318` |

### 실행 명령 (WSL2 Ubuntu 26.04.1)

```powershell
wsl.exe -d Ubuntu --cd /mnt/d/_Work/goat_bank/pbea/projects/open_banking/pbea_open_banking `
  env PATH=/home/sam/.cargo/bin:/mnt/d/_Work/goat_bank/.venv_cuda/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin `
  bash -c "cargo fmt -- --check && cargo clippy --all-targets -- -D warnings && cargo test -- --test-threads=1 && cargo build --release --bins && cargo run --release --bin pbea-open-banking -- --report-out ../results/003_phase3_multiprocess_and_confinement/test_run_summary.json && cargo bench --no-fail-fast"
```

---

## 7. Provenance, Legacy Mapping & Roadmap

### 아티팩트 출처 및 참조 경로
1. **레거시 스냅샷 (`hete` 원본 무수정 복사본)**: [projects/open_banking/legacy/](../../../projects/open_banking/legacy/README.md) (`hete_open_banking_api`, `compartmentalization`, `open_banking_monolith`).
2. **공용 HETE 아키텍처 문서**: [docs/architecture/hete/](../hete/) (`00_old_system_architecture.md` ~ `05_dsl_uir_architecture.md`, `openbsd_zero_trust_architecture.md`).
3. **2026 작업 보고서**: `docs/work_reports/open_banking/2026/` (`300-open_api_1_step` ~ `304-open_api_5_step`, `311-open_api_1_to_5_openbsd`, `314-poa_oepn_api_pledge_and_unveil`, `318-banking_compartmentalization`).
4. **Phase 1–3 검증 증적**:
   - Phase 1 (이관 및 부트스트랩): [migration_manifest.sha256](../../../projects/open_banking/results/001_hete_migration_and_pbea_bootstrap/migration_manifest.sha256), [report.md](../../../projects/open_banking/results/001_hete_migration_and_pbea_bootstrap/report.md).
   - Phase 2 (Bound-Composition 및 Fast-Path 최적화): [report.md](../../../projects/open_banking/results/002_phase2_binding_and_fastpath/report.md).
   - Phase 3 (다중 프로세스 물리 분리, Live OS 강제 및 REST Facade): [report.md](../../../projects/open_banking/results/003_phase3_multiprocess_and_confinement/report.md), [test_run_summary.json](../../../projects/open_banking/results/003_phase3_multiprocess_and_confinement/test_run_summary.json).

### 구현 현황 및 향후 로드맵
- **완료 (Linux/WSL2, `linux-landlock-v5-seccomp-v1`, Landlock ABI 7)**:
  - **Phase 1**: `hete` 오픈뱅킹 레거시 스냅샷 이관 및 단일 프로세스 `OpenBankingPbeaEngine` 부트스트랩.
  - **Phase 2**: `RuntimePlan` / `BoundIdentities` 기반 Bound-Composition($h_q = h_{P_I} = h_{P_R} = h_e$) 및 Fast-Path 컴파일·검증 최적화(`fast_path_bench`).
  - **Phase 3**: SQLite WAL 공유 원장(`storage.rs`), 단일 스레드 `StartupEnforcement` 워커 3종(`ob-query-worker`, `ob-transfer-executor`, `ob-kftc-gateway-relay`), OAuth 2.0/REST `axum` Facade(`ob-api-facade`) 구축 및 17종 시나리오(`S1–S7`, `P2-1–P2-5`, `P3-1–P3-5`) 검증.
- **예정 (OpenBSD 7.9 네이티브 검증 및 Phase 4–6)**:
  - **OpenBSD 7.9 네이티브 VM 검증**: `pledge` / `unveil` 기반 실환경 격리 검증 (별도 사용자 승인 후 수행).
  - **Phase 4–5**: `P-heal-nb` Supervisor, 키 서명 기반 `ob-audit-signer`, LLM 에이전트(RQ4) 및 대조군 Baseline B2([open_banking_monolith](../../../projects/open_banking/legacy/open_banking_monolith/Cargo.toml)) 대비 보안·성능 비교 평가.
  - **Phase 6 (클라이언트 통합)**: `burde` 저장소(`yongin_pay_frontend`, `local_currency_dex` 등)의 Open Banking 클라이언트 포트 이관 및 연동.
