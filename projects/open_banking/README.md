# Open Banking Derivative Project (PBEA)

KFTC Open Banking API service refactored onto the repository's shared **Policy-Bound Execution Architecture (PBEA)** framework (`poa-core`, `poa-protocol`, `poa-sandbox`).

Originally started as `hete_open_banking_api` inside `D:\_Work\goat_bank\hete`, the Open Banking source, protocol specs, architecture documents, and 2026 work reports have been migrated into the `pbea` repository following the [shared repository layout](../README.md). See [OPEN_BANKING_ARCHITECTURE.md](../../docs/architecture/open_banking/OPEN_BANKING_ARCHITECTURE.md) for the full architecture specification.

---

## 1. Directory Structure

```text
pbea/
├── docs/
│   ├── architecture/
│   │   ├── hete/                      # Shared legacy HETE & OpenBSD Zero-Trust architecture docs
│   │   └── open_banking/
│   │       └── OPEN_BANKING_ARCHITECTURE.md  # Open Banking PBEA architecture specification
│   └── work_reports/open_banking/2026/       # Historical 2026 reports (300–304, 311, 314, 318)
└── projects/open_banking/
    ├── README.md                      # This guide
    ├── legacy/                        # Read-only verbatim snapshots from hete (provenance)
    │   ├── hete_open_banking_api/     # Original actor_contract, crypto_utils, openapi_facade, v2 protocols
    │   ├── compartmentalization/      # Original worker bins, attack tests, v2 protocol base
    │   └── open_banking_monolith/     # Baseline B2 monolithic contract
    ├── resources/
    │   ├── schemas/                   # JSON Schema (open-banking-transition-request.json)
    │   ├── protocol/                  # PBEA v1 policy tree + transition/runtime/evidence planes + variants
    │   └── fixtures/                  # Deterministic synthetic KFTC test vectors
    ├── pbea_open_banking/             # Active PBEA-refactored Open Banking Rust crate & test app
    │   ├── Cargo.toml
    │   ├── src/
    │   │   ├── identity.rs            # 3-Key DID derivation (gov_hash + wallet_uuid -> service_key)
    │   │   ├── kftc.rs                # KFTC AACO operations, context & response types
    │   │   ├── ledger.rs              # Double-entry ledger + CQRS OLAP mirror
    │   │   ├── storage.rs             # SQLite WAL shared ledger (ReadOnly vs ReadWriteWal)
    │   │   ├── policy.rs              # PBEA v1 inheritance resolver, plan_id & Linux/OpenBSD plans
    │   │   ├── planes.rs              # 3-plane state, Hot Reload, BindingMode/BlameMode & verify_binding
    │   │   ├── schema.rs              # Compile-once JSON Schema validator & single-parse decoder
    │   │   ├── audit.rs               # 4-way identities & No-Blame extended audit record
    │   │   ├── engine.rs              # Algorithm 1 bound gate + RiskAwareAacoHooks 5-stage kernel
    │   │   ├── runtime.rs             # Single-threaded worker runtime (StartupEnforcement + JSONL IPC)
    │   │   ├── facade.rs              # axum KFTC HTTP/REST Facade, HMAC OAuth & worker IPC router
    │   │   ├── main.rs                # 17-scenario CLI verification application (S1–S7, P2-1–P2-5, P3-1–P3-5)
    │   │   └── bin/
    │   │       ├── ob_query_worker.rs       # Read-only inquiry worker binary
    │   │       ├── ob_transfer_executor.rs  # Ledger transfer & reconcile worker binary
    │   │       ├── ob_kftc_gateway_relay.rs # Null-Lock KFTC relay worker binary
    │   │       └── ob_api_facade.rs         # KFTC HTTP/REST Facade binary
    │   ├── benches/
    │   │   └── fast_path_bench.rs     # Legacy vs Optimized & verify_binding_fast microbenchmark
    │   └── tests/
    │       ├── pbea_open_banking_e2e.rs     # Phase 1 E2E integration tests
    │       ├── pbea_phase2_binding.rs       # Phase 2 binding, P-plan, P-heal-nb & equivalence tests
    │       └── pbea_phase3_multiprocess.rs  # Phase 3 live Landlock/seccomp, 8-worker WAL & Facade tests
    └── results/
        ├── 001_hete_migration_and_pbea_bootstrap/   # SHA-256 manifest, test JSON & migration report
        ├── 002_phase2_binding_and_fastpath/         # Phase 2 test summary & benchmark report
        └── 003_phase3_multiprocess_and_confinement/ # Phase 3 multiprocess & live sandbox report
```

---

## 2. PBEA Architecture Mapping

| Legacy `hete` Component | PBEA Replacement (`pbea_open_banking`) |
|---|---|
| `hete-core` ad-hoc traits (`AtomicStateEngine`, `OlapEventStreamer`) | `poa_core::RiskAwareAacoHooks` 5-stage kernel (`authorize` → `validate` → `mutate_candidate` → `reconcile` → `commit`) |
| `hete-protocol.schema.json` v2 specs | `poa-protocol` v1 (`hete.open_banking.base` → `query_worker`, `transfer_executor`, `kftc_gateway_relay`) with RFC 8785 JCS + SHA-256 digest binding |
| `hete_core::sandbox` stub | `poa_sandbox::LinuxBackend` (Landlock v5 + seccomp) and `poa_sandbox::mapper` (OpenBSD `pledge`/`unveil` plan, including Null Lock `/`) |
| `actor_contract` double-entry ledger & CQRS mock | `BankingLedgerState` candidate clone-on-mutate + `reconcile` supply & OLAP verification |

---

## 3. Building and Testing (WSL2 Ubuntu 26.04.1)

Per `D:\_Work\goat_bank\dev_env.md`, run Cargo commands in Ubuntu WSL2 with `/home/sam/.cargo/bin` on `PATH`:

```powershell
wsl.exe -d Ubuntu --cd /mnt/d/_Work/goat_bank/pbea/projects/open_banking/pbea_open_banking `
  env PATH=/home/sam/.cargo/bin:/mnt/d/_Work/goat_bank/.venv_cuda/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin `
  bash -c "cargo fmt -- --check && cargo clippy --all-targets -- -D warnings && cargo test -- --test-threads=1 && cargo build --release --bins && cargo run --release --bin pbea-open-banking -- --report-out ../results/003_phase3_multiprocess_and_confinement/test_run_summary.json && cargo bench --no-fail-fast"
```

Keep shared framework verification intact from repository root:

```powershell
wsl.exe -d Ubuntu --cd /mnt/d/_Work/goat_bank/pbea `
  env PATH=/home/sam/.cargo/bin:/mnt/d/_Work/goat_bank/.venv_cuda/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin `
  bash -c "cargo test --workspace --locked && /mnt/d/_Work/goat_bank/.venv_cuda/bin/python -m unittest projects/pbea/evaluation/mdpi_revision/test_layout.py"
```
