# 001: `hete` Open Banking Migration & PBEA Bootstrap Report

## 1. Summary

- **Source repository**: `D:\_Work\goat_bank\hete` (read-only; untouched, verified via `git status --short`)
- **Target project directory**: `D:\_Work\goat_bank\pbea\projects\open_banking\`
- **Migrated files**: **72 files** copied verbatim (`0` SHA-256 mismatches in `migration_manifest.sha256`)
- **Root PBEA framework**: `Cargo.toml`, `Cargo.lock`, and `crates/*` left unmodified.

## 2. Copied Assets Breakdown (`72` files)

| Destination | Source in `hete` | Contents |
|---|---|---|
| `legacy/hete_open_banking_api/` | `hete_open_banking_api/` | `actor_contract`, `crypto_utils`, `openapi_facade`, `Cargo.toml`, `Cargo.lock`, v2 protocol JSONs |
| `legacy/compartmentalization/` | `hete_core/rust_core/src/bin/`, `tests/`, `hete_core/protocol/` | `open_banking_orchestrator.rs`, `query_worker.rs`, `transfer_executor.rs`, `kftc_gateway_relay.rs`, `open_banking_attack_simulation_test.rs`, v2 protocol schema & base specs |
| `legacy/open_banking_monolith/` | `hete_drone_tactical_workspace/contracts/open_banking_monolith/` | Monolithic Baseline B2 contract & tests |
| `docs/architecture/` | `docs/architecture/` | `00`–`03`, `05`, `openbsd_zero_trust_architecture.md`, `HETE_&_burde_system_architecture.png` |
| `docs/work_reports_hete_2026/` | `docs/work_reports/_2026/` | `300-open_api_1_step` through `304-open_api_5_step`, `311-open_api_1_to_5_openbsd`, `314-poa_oepn_api_pledge_and_unveil`, `318-banking_compartmentalization` |

No files from `hete/local_security/` were copied.

## 3. PBEA v1 Protocol Digests & Sandbox Plans

Resolved by `pbea-open-banking` via `poa_protocol::PolicyRepository` and `poa_sandbox`:

| Protocol ID | Canonical SHA-256 Digest | OpenBSD `pledge` | `unveil` Paths | Linux `seccomp_denied` |
|---|---|---|---|---|
| `hete.open_banking.base` | `sha256:f18f912795ea560224cdbe81db89e93ba5e0a7b02c4a4ad93803e15ca2ac801e` | `cpath inet rpath stdio wpath` | 3 | `socket(AF_UNIX)`, `execve`, `execveat`, `fork`, `vfork` |
| `hete.open_banking.query_worker` | `sha256:dcee15235ae20b65b55e8e93a4333551ee7ebb0cc20dc666438ba90aea58133f` | `rpath stdio` | 1 | `socket(AF_INET)`, `socket(AF_INET6)`, `socket(AF_UNIX)`, `execve`, `execveat`, `fork`, `vfork` |
| `hete.open_banking.transfer_executor` | `sha256:19bcbc664337e0f8b3d5c4f80429c3d9b9b3fdd1941a439d165398983cb273b2` | `cpath rpath stdio wpath` | 2 | `socket(AF_INET)`, `socket(AF_INET6)`, `socket(AF_UNIX)`, `execve`, `execveat`, `fork`, `vfork` |
| `hete.open_banking.kftc_gateway_relay` | `sha256:335b01b91e5cdcacec4009acab6d29565a0beb4d04da825bda93ac3fc544354c` | `inet rpath stdio` | 0 (Null Lock `/`) | `socket(AF_UNIX)`, `execve`, `execveat`, `fork`, `vfork` |

## 4. Test Application & Suite Verification

- `cargo fmt -- --check`: PASS
- `cargo clippy --all-targets -- -D warnings`: PASS (0 warnings)
- `cargo test`: PASS (1 unit test + 4 E2E integration tests)
- `cargo run -- --report-out ../results/001_hete_migration_and_pbea_bootstrap/test_run_summary.json`: PASS (`7/7` scenarios):
  - `S1_POLICY_AND_SANDBOX`: PASS
  - `S2_ZTA_DID_AND_CONTEXT`: PASS
  - `S3_GCOIN_CIRCULATION`: PASS (`TOTAL_SUPPLY = 9500`)
  - `S4_SAVINGS_LOCKUP`: PASS (`AssetLocked` premature rejection -> mature commit)
  - `S5_LOAN_RISK_QUARANTINE`: PASS (`RiskEvidenceThreshold` quarantine + follow-up lockout)
  - `S6_CQRS_RECONCILIATION`: PASS (105 delayed transfers flushed, `Approved` recon, `MismatchedLedgerBalance` tamper detection)
  - `S7_COMPARTMENTALIZATION`: PASS (operation isolation + Null Lock + seccomp `inet` denial)
