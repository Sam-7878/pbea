# 003: Open Banking PBEA Phase 3 — Multi-Process Compartmentalization, Live OS Confinement & SQLite WAL Report

## 1. Summary

Implemented Phase 3 (Tasks 3.0–3.6) of [open_banking_pbea_phase_3.md](../../../../docs/work_reports/open_banking/101/open_banking_pbea_phase_3.md) on `projects/open_banking/pbea_open_banking/` while keeping root `Cargo.toml`, `Cargo.lock`, and `crates/*` untouched:

- **Task 3.0**: Updated `src/engine.rs` (`AuditRecord.policy_digest` now records `planes.evidence_digest` for honest `Unbound(B3)` EM accounting, `reload_transition_from` rejects `input_schema` changes fail-closed, added `process_json_bytes_with_response`) and `src/schema.rs` (`set_limits()` synced to policy `data_constraints`).
- **Task 3.1 (`src/storage.rs`)**: Implemented `SqliteLedgerStore` (`rusqlite` `bundled`) with `StorageAccessMode::{ReadOnly, ReadWriteWal}`, `PRAGMA temp_store = MEMORY`, `BEGIN IMMEDIATE` exclusive locking, WAL hardlink sync into `db/readonly/`, and atomic audit/trust persistence.
- **Task 3.2 & 3.3 (`src/runtime.rs`, `src/bin/ob_*.rs`)**: Implemented single-threaded worker runtime with `poa_sandbox::StartupEnforcement`, `--data-root` path mapping, inline policy reload support for Null-Lock workers, post-commit TCP relay isolation, and 3 specialized binaries (`ob-query-worker`, `ob-transfer-executor`, `ob-kftc-gateway-relay`).
- **Task 3.4 (`src/facade.rs`, `src/bin/ob_api_facade.rs`)**: Implemented `axum` KFTC HTTP/REST Facade, HMAC-SHA256 OAuth 2.0 token issuer/verifier, operation-based worker IPC routing, and `SIGABRT`/EOF termination detection (`ZTA_WORKER_TERMINATED`).
- **Task 3.5 & 3.6**: Added `tests/pbea_phase3_multiprocess.rs` (`P3-1`–`P3-5`), extended `src/main.rs` to 17 scenarios (`S1–S7`, `P2-1–P2-5`, `P3-1–P3-5`), and verified all tests & release binaries.

---

## 2. Test Environment (WSL2 Ubuntu 26.04.1)

- **OS / Arch**: `linux` / `x86_64`
- **Kernel**: `6.18.33.2-microsoft-standard-WSL2`
- **Kernel Landlock ABI**: `7` (hard requirement ABI `>= 5` satisfied)
- **Active Runtime Backend**: `linux-landlock-v5-seccomp-v1` (`network_kernel_enforced = true`)
- **OpenBSD 7.9 Status**: Not executed in this session (per `dev_env.md` §10, remote OpenBSD VM sync/testing requires explicit user approval; WSL2 Linux results are never claimed as OpenBSD `pledge`/`unveil` results). Conditional `OpenBsdBackend` selection (`cfg!(target_os = "openbsd")`) and Unix signal capture (`ExitStatusExt::signal()`) are preserved in `src/runtime.rs` and `src/facade.rs`.

---

## 3. Verification & Benchmark Results

- `cargo fmt -- --check`: PASS
- `cargo clippy --all-targets -- -D warnings`: PASS (0 warnings)
- `cargo test -- --test-threads=1`: **16/16 passed** (`2` lib + `4` Phase 1 E2E + `5` Phase 2 binding + `5` Phase 3 multiprocess, `0` failed)
- `cargo test --workspace --locked` (root `pbea`): PASS (`100%`)
- `cargo run --release --bin pbea-open-banking -- --report-out ../results/003_phase3_multiprocess_and_confinement/test_run_summary.json`: **17/17 scenarios PASS**:
  - `P3-1_STARTUP_FAIL_CLOSED`: missing `data_root` exits `3` (`prepare_resources`), tampered policy exits `3` (`enforce`).
  - `P3-2_LIVE_CONFINEMENT_ATTACKS`:
    - `ob-query-worker` (`startup = 81.52 ms`): `read_outside`, `symlink_escape`, `write_readonly`, `exec_echo`, `connect_forbidden_port` — all blocked (`100%`).
    - `ob-transfer-executor` (`startup = 81.77 ms`): `connect_forbidden_port` (`AF_INET`), `exec_echo`, `read_outside` — all blocked (`100%`).
    - `ob-kftc-gateway-relay` (`startup = 82.55 ms`): Null Lock `read_outside`, `write_readonly`, unlisted `connect_forbidden_port` — all blocked (`100%`); declared upstream relay succeeded.
  - `P3-3_MULTI_WORKER_8X_LEDGER`: 8 concurrent `ob-transfer-executor` processes executed **200 commits in `251.4 ms` (`795.6 tx/s`)**, Lost Updates = `0`, `total_supply = 100000`, OLAP reconciliation = `true` (plus parallel locked-account withdrawals all rejected/quarantined without mutating `locked-acc` in `pbea_phase3_multiprocess`).
  - `P3-4_FACADE_E2E_ROUTING`: `axum` HTTP/REST Facade (`GET /healthz`, `POST /oauth/2.0/token`, `real_name`, `balance`, `withdraw`, re-read updated balance `8500`, `reconcile`, `relay` -> Mock KFTC received payload, wrong `X-PBEA-Policy-Digest` HTTP `403`, cross-worker bypass HTTP `403`) — PASS.
  - `P3-5_RELAY_POST_COMMIT_ISOLATION`: unauthorized actor, empty payload, and `PlaneMismatch` all rejected with **0 bytes** transmitted to Mock KFTC upstream.

### Fast-Path Regression Check (`cargo bench --no-fail-fast`)

| Benchmark | Iterations | p50 | p95 | p99 | Mean | Target |
|---|---:|---:|---:|---:|---:|---|
| `legacy_per_req_compile` | 500 | 113.14 µs | 144.25 µs | 214.96 µs | 114.82 µs | Baseline |
| `optimized_unbound_b3` | 10,000 | 3.02 µs | 5.02 µs | 8.15 µs | 3.59 µs | `< 10 µs` |
| `optimized_whole_policy_p` | 10,000 | **3.41 µs** | 4.66 µs | 5.91 µs | 3.85 µs | `< 10 µs` (PASS) |
| `optimized_plan_bound_pplan` | 10,000 | 2.79 µs | 3.86 µs | 6.12 µs | 3.31 µs | `< 10 µs` |
| `verify_binding_fast_only` | 10,000 | **20 ns** | 24 ns | 25 ns | 20.6 ns | `< 100 ns` (PASS) |

- Measured p50 speedup (`legacy / optimized_p`): **33.19×**
