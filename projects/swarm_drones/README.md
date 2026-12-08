# Swarm Drones Derivative Project (PBEA)

Swarm Drones tactical control service refactored onto the repository's shared **Policy-Bound Execution Architecture (PBEA)** framework (`poa-core`, `poa-protocol`, `poa-sandbox`).

Originally started across `hete_drone_tactical_workspace/` and `hete_core/` inside `D:\_Work\goat_bank\hete`, the Swarm Drones source code, legacy v2 protocols, benchmark CSVs, architecture documents, and 2026 work reports have been migrated into the `pbea` repository following the [shared repository layout](../README.md). See [SWARM_DRONES_ARCHITECTURE.md](../../docs/architecture/swarm_drones/SWARM_DRONES_ARCHITECTURE.md) for the full architecture specification.

---

## 1. Directory Structure

```text
pbea/
├── docs/
│   ├── architecture/
│   │   ├── hete/                      # Shared legacy HETE & OpenBSD Zero-Trust architecture docs
│   │   └── swarm_drones/
│   │       └── SWARM_DRONES_ARCHITECTURE.md  # Swarm Drones PBEA architecture specification
│   └── work_reports/swarm_drones/2026/       # Historical 2026 reports (306–309, 313, 316, 317)
└── projects/swarm_drones/
    ├── README.md                      # This guide
    ├── legacy/                        # Read-only verbatim snapshots from hete (provenance)
    │   ├── hete_drone_tactical_workspace/ # Original drone-common, actor_contract, monolith, facade, benchmark_latest.csv, v2 protocols
    │   └── compartmentalization/      # Original spatial/kinematics/consensus verifiers, tests, v2 protocol base
    ├── resources/
    │   ├── schemas/                   # JSON Schema (swarm-drones-transition-request.json)
    │   ├── protocol/                  # PBEA v1 policy inheritance tree (base + 4 workers)
    │   └── fixtures/                  # Deterministic synthetic Swarm Drones test vectors
    ├── pbea_swarm_drones/             # Active PBEA-refactored Swarm Drones Rust crate & test app
    │   ├── Cargo.toml
    │   ├── src/
    │   │   ├── crypto.rs              # Pure-Rust RFC 2104 HMAC-SHA256, RFC 5869 HKDF-SHA256 3-Key DID, PoP, MAVLink2 & weapon sigs
    │   │   ├── replay.rs              # IPsec RFC 4302/4303 64-packet sliding replay window
    │   │   ├── effect_guard.rs        # Two-phase Commit-Proof-Before-Actuate EffectRecord FSM
    │   │   ├── domain.rs              # Drone types, ZTA lifecycle, spatial/NFZ & kinematics validators
    │   │   ├── ledger.rs              # Double-entry ammo ledger + CQRS OLAP mirror
    │   │   ├── policy.rs              # PBEA v1 inheritance resolver & Linux/OpenBSD sandbox plans
    │   │   ├── engine.rs              # RiskAwareAacoHooks 5-stage kernel & quarantine escalation
    │   │   └── main.rs                # 8-scenario CLI verification application
    │   └── tests/
    │       └── pbea_swarm_drones_e2e.rs   # E2E integration tests
    └── results/
        └── 001_hete_migration_and_pbea_bootstrap/  # SHA-256 manifest, test JSON & migration report
```

---

## 2. PBEA Architecture Mapping

| Legacy `hete` Component | PBEA Replacement (`pbea_swarm_drones`) |
|---|---|
| `hete-core` ad-hoc traits (`TransactionProtocol`, `AtomicStateEngine`, `OlapEventStreamer`) | `poa_core::RiskAwareAacoHooks` 5-stage kernel (`authorize` → `validate` → `mutate_candidate` → `reconcile` → `commit`) |
| `hete-protocol.schema.json` v2 specs | `poa-protocol` v1 (`hete.swarm_drones.base` → `spatial_verifier`, `kinematics_verifier`, `consensus_verifier`, `tactical_executor`) with RFC 8785 JCS + SHA-256 digest binding |
| `hete_core::sandbox` stub | `poa_sandbox::LinuxBackend` (Landlock v5 + seccomp) and `poa_sandbox::mapper` (OpenBSD `pledge`/`unveil` plan, including Null Lock `/`) |
| `drone-common` (`crypto`, `SlidingReplayWindow`, `EffectRecord`) & `drone_actor_contract` | Pure-Rust `crypto`, `replay`, `effect_guard`, and `SwarmLedgerState` double-entry ammo & CQRS OLAP verification |

---

## 3. Building and Testing (WSL2 Ubuntu 26.04.1)

Per `D:\_Work\goat_bank\dev_env.md`, run Cargo commands in Ubuntu WSL2 with `/home/sam/.cargo/bin` on `PATH`:

```powershell
wsl.exe -d Ubuntu --cd /mnt/d/_Work/goat_bank/pbea/projects/swarm_drones/pbea_swarm_drones `
  env PATH=/home/sam/.cargo/bin:/mnt/d/_Work/goat_bank/.venv_cuda/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin `
  bash -c "cargo fmt -- --check && cargo clippy --all-targets -- -D warnings && cargo test && cargo run -- --report-out ../results/001_hete_migration_and_pbea_bootstrap/test_run_summary.json"
```

Keep shared framework verification intact from repository root:

```powershell
wsl.exe -d Ubuntu --cd /mnt/d/_Work/goat_bank/pbea `
  env PATH=/home/sam/.cargo/bin:/mnt/d/_Work/goat_bank/.venv_cuda/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin `
  cargo test --workspace --locked
```
