# 002: Open Banking PBEA Phase 2 — 4-Way Policy Binding, `P-plan`, `P-heal-nb`, & Fast-Path Report

## 1. Summary

Implemented Phase 2 (Tasks 2.1–2.6) of [open_banking_pbea_phase_2.md](../../../../docs/work_reports/open_banking/100/open_banking_pbea_phase_2.md) on `projects/open_banking/pbea_open_banking/`:

- **Task 2.1**: Separated 3-plane policy trees (`resources/protocol/{transition,runtime,evidence}/`) plus drift test variants (`variants/v2_revoke_user_inquiry/`, `variants/v1p_same_plan_ops_only/`).
- **Task 2.2**: Added `derive_runtime_plan_id()` in `src/policy.rs` and implemented `PlaneState`, `BindingMode::{Unbound, WholePolicy, PlanBound}`, `BlameMode::{LegacyDigestCounted, NoBlame}`, `BoundIdentities`, `BindingError`, and `verify_binding_fast()` in `src/planes.rs`.
- **Task 2.3**: Implemented compile-once JSON Schema + single-parse strict JSON (`MAX_MESSAGE_BYTES = 65_536`, `MAX_JSON_DEPTH = 16`) in `src/schema.rs`.
- **Task 2.4**: Added `OpenBankingAuditRecord` in `src/audit.rs` and refactored `src/engine.rs` (`process_json_bytes_bound`) to follow Task 208 Algorithm 1 with read-only candidate fast-path and `P-heal-nb` No-Blame isolation.
- **Task 2.5**: Added `tests/pbea_phase2_binding.rs` (`P2-1`–`P2-5` + 100-request equivalence corpus) and extended `src/main.rs` to 12 scenarios (`S1–S7` + `P2-1–P2-5`).
- **Task 2.6**: Added `benches/fast_path_bench.rs` (`harness = false`) and verified performance exit criteria.

## 2. Resolved Digests & Runtime Plan IDs

| Protocol ID | Policy Digest ($h_P$) | Runtime Plan ID ($\text{plan\_id}$) |
|---|---|---|
| `hete.open_banking.base` | `sha256:f18f912795ea560224cdbe81db89e93ba5e0a7b02c4a4ad93803e15ca2ac801e` | `sha256:b5dcb93f98f7a9f47915f518f1576e961ebd49c5c3eb5677226107f8e0b55b36` |
| `hete.open_banking.query_worker` | `sha256:dcee15235ae20b65b55e8e93a4333551ee7ebb0cc20dc666438ba90aea58133f` | `sha256:934a5e4eee097574332f954c0416dce15c384daa3ab96bf90376c10213561db6` |
| `hete.open_banking.transfer_executor` | `sha256:19bcbc664337e0f8b3d5c4f80429c3d9b9b3fdd1941a439d165398983cb273b2` | `sha256:f0eaf419415f2e000d87c2200be6861e0e0d4f117288608c5f87e67a4b285659` |
| `hete.open_banking.kftc_gateway_relay` | `sha256:335b01b91e5cdcacec4009acab6d29565a0beb4d04da825bda93ac3fc544354c` | `sha256:0a128282ed54849fd404e305f581f95703541c08e02d66d2a3648f60fbe36ec9` |

## 3. Verification & Benchmark Results

- `cargo fmt -- --check`: PASS
- `cargo clippy --all-targets -- -D warnings`: PASS (0 warnings)
- `cargo test`: PASS (`1` unit + `4` Phase 1 E2E + `5` Phase 2 binding tests = `10` passed, `0` failed)
- `cargo run --release -- --report-out ../results/002_phase2_binding_and_fastpath/test_run_summary.json`: PASS (`12/12` scenarios: `S1–S7` + `P2-1`–`P2-5`)

### Fast-Path Benchmark (`cargo bench --no-fail-fast`, WSL2 Ubuntu 26.04.1)

| Benchmark | Iterations | p50 | p95 | p99 | Mean | Target |
|---|---:|---:|---:|---:|---:|---|
| `legacy_per_req_compile` | 500 | 132.02 µs | 220.07 µs | 249.01 µs | 142.94 µs | Baseline |
| `optimized_unbound_b3` | 10,000 | 3.52 µs | 6.41 µs | 9.32 µs | 4.07 µs | `< 10 µs` |
| `optimized_whole_policy_p` | 10,000 | **2.92 µs** | 3.85 µs | 4.97 µs | 3.38 µs | `< 10 µs` (PASS) |
| `optimized_plan_bound_pplan` | 10,000 | 3.23 µs | 6.27 µs | 7.79 µs | 4.26 µs | `< 10 µs` |
| `verify_binding_fast_only` | 10,000 | **19 ns** | 23 ns | 24 ns | 20.0 ns | `< 100 ns` (PASS) |

- Measured p50 speedup (`legacy_per_req_compile / optimized_whole_policy_p`): **45.23×**
- CLI `P2-5_FAST_PATH_PERF` (`--release`): `legacy_p50 = 105.07 µs`, `optimized_p50 = 2.85 µs` (`36.89×`), `verify_binding_p50 = 23 ns`.
