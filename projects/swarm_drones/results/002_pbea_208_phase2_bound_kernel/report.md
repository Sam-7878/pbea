# 002: Swarm Drones Phase 2 — 4-Way Bound Kernel, `P-heal-nb`, `P-plan`, `Optimized` Schema & Keyed HMAC Report

## 1. Summary

- **Target crate**: `D:\_Work\goat_bank\pbea\projects\swarm_drones\pbea_swarm_drones\`
- **Task specification**: `docs/work_reports/swarm_drones/200/swarm_drones_phase_2_rust.md` (Tasks 2.1–2.6)
- **Root PBEA framework**: `Cargo.toml`, `Cargo.lock`, and `crates/*` left unmodified (verified via `cargo test --workspace --locked` and `git status --short`).
- **Offline dependencies**: Zero new external crates added to `pbea_swarm_drones/Cargo.toml`.

## 2. Implemented Phase 2 Architecture & Tasks (2.1–2.6)

| Task | Module / Artifact | Summary of Implementation |
|---|---|---|
| **Task 2.1** | `resources/protocol/{transition,runtime,evidence}/`, `src/policy.rs` | Expanded protocol layout into 3 independent planes; added `derive_plan_id`, `load_policies_from_dir`, and `load_single_policy_from_dir` with D3a invariance verified. |
| **Task 2.2** | `src/planes.rs` | Implemented `BindingMode::{Unbound, Bound, PlanBound}`, `BoundIdentities`, `PlaneName`, `BindingVerdict`, zero-allocation `check_binding_fast`, `SwarmPlaneSet::evaluate_binding`, `reload_transition`, `reload_evidence`, and immutable `reload_runtime` refusal. |
| **Task 2.3** | `src/schema.rs` | Implemented `CompiledSwarmSchema` (`compile_once`, `RequestPathProfile::{Legacy, Optimized}`), single-pass strict JSON parser enforcing `max_bytes = 65_536`, `max_depth = 24`, duplicate-key rejection, and trailing-byte rejection. |
| **Task 2.4** | `src/audit.rs` | Implemented `BlameClass`, `SwarmForensicRecord`, `EvidenceSigner` trait, `ExternalHmacSigner` (`HMAC-SHA256`), `query_o2_forensics` / `query_o2_forensics_multi`, and T1–T6 tampering detection tests. |
| **Task 2.5** | `src/engine.rs`, `src/lib.rs` | Integrated Algorithm 1 execution order (`schema` → 4-way `planes` binding → 5-stage AACO kernel), `P-heal-nb` (`no_blame = true`), `withdraw_weapon` `EffectRecord` binding gate, and keyed HMAC forensic chain sealing. |
| **Task 2.6** | `src/main.rs`, `tests/pbea_swarm_drones_e2e.rs` | Added `P2_1`–`P2_5` + `S9_BOUND_COMPOSITION_AND_NO_BLAME` CLI scenarios and Phase 2 E2E test `e2e_phase2_bound_kernel_pplan_pheal_nb_and_hmac` alongside `S1`–`S8` regression checks. |

## 3. Verification Results (WSL2 Ubuntu 26.04.1, `rustc 1.99.0` / `cargo 1.99.0`)

- `cargo fmt -- --check`: PASS
- `cargo clippy --all-targets -- -D warnings`: PASS (`0` warnings)
- `cargo test` (`pbea_swarm_drones`): PASS (`12` unit tests + `4` E2E integration tests)
- `cargo test --workspace --locked` (root `pbea` workspace): PASS
- Debug CLI (`test_run_summary.json`): PASS (`14/14` scenarios: `S1`–`S8`, `P2_1`–`P2_5`, `S9`)
  - `P2-4` debug performance (`10,000` corpus iters): `legacy=907.16 us`, `optimized=8.48 us`, `speedup=107.0x`, `binding=24.3 ns`, `equiv=true`
- Release CLI (`test_run_summary_release.json`): PASS (`14/14` scenarios: `S1`–`S8`, `P2_1`–`P2_5`, `S9`)
  - `P2-4` release performance (`10,000` corpus iters): `legacy=109.63 us`, `optimized=1.36 us`, `speedup=80.5x`, `binding=8.2 ns` (`< 50 ns` target satisfied), `equiv=true`

### `S9` (`P2-1`–`P2-5`) Breakdown
- **`P2_1_DRIFT_CONTAINMENT`**: `Unbound` permits drifted `withdraw_weapon` (`Commit`), whereas `Bound` rejects both `withdraw_weapon` and `verify_consensus` with `PolicyIdentityMismatch("runtime")`, leaving `EffectRecord` absent and ammo untouched.
- **`P2_2_PPLAN_CONTINUITY`**: On D3a transition-only actor change, `Bound` rejects while `PlanBound` commits (`AF = 0`); on D3b kernel `pledge` change, `PlanBound` rejects with `PolicyIdentityMismatch("runtime")`.
- **`P2_3_PHEAL_NB_NO_BLAME`**: Baseline (`no_blame = false`) permanently quarantines friendly drone on 3rd digest mismatch; `P-heal-nb` (`no_blame = true`) keeps friendly drone `Active` across 5 consecutive digest mismatches (`BlameClass::DeploymentOrSync`) and immediately commits on alignment, while 3 spoofed MAVLink2 signatures still quarantine.
- **`P2_4_OPTIMIZED_EQUIV_AND_PERF`**: `Legacy` and `Optimized` match 100% across valid, schema-invalid, duplicate-key, and depth-exceeded inputs (`80.5x` release speedup; `8.2 ns` pure 4-way binding check).
- **`P2_5_KEYED_HMAC_AND_O2_FORENSICS`**: External keyed HMAC chain verifies cleanly, detects T5 (mid-record edit + full hash/MAC recompute) and T6 (forged tail insertion) at `seq = 2` and `seq = 4`, and O2 forensics reports `false_policy_attributions = 0` with `disagreeing_plane_counts = {"evidence": 1, "request": 1, "runtime": 1}`.
