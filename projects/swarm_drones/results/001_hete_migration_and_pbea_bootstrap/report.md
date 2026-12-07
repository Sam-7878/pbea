# 001: `hete` Swarm Drones Migration & PBEA Bootstrap Report

## 1. Summary

- **Source repository**: `D:\_Work\goat_bank\hete` (read-only; untouched, verified via `git status --short`)
- **Target project directory**: `D:\_Work\goat_bank\pbea\projects\swarm_drones\`
- **Migrated files**: **86 files** copied verbatim (`0` SHA-256 mismatches in `migration_manifest.sha256`)
- **Root PBEA framework**: `Cargo.toml`, `Cargo.lock`, and `crates/*` left unmodified.
- **Excluded paths**: Zero files copied from `hete/local_security/`, `target/`, `__pycache__/`, or `contracts/open_banking_monolith/`.

## 2. Copied Assets Breakdown (`86` files)

| Destination | Source in `hete` | Contents |
|---|---|---|
| `docs/architecture/` | `docs/architecture/` | `00`–`03`, `05`, `openbsd_zero_trust_architecture.md`, `HETE_&_burde_system_architecture.png` |
| `docs/work_reports_hete_2026/` | `docs/work_reports/_2026/` | `306-poa_drone_1_step` through `309-poa_drone_4_step`, `313-poa_drone_openbsd`, `316-poa_drone_pledge_and_unveil`, `317-drone_compartmentalization` |
| `legacy/hete_drone_tactical_workspace/` | `hete_drone_tactical_workspace/` | `Cargo.toml`, `Cargo.lock`, `benchmark_latest.csv`, `packages/drone-common`, `contracts/drone_actor_contract`, `contracts/drone_swarm_monolith`, `bin/drone_facade`, `bin/stats_benchmark`, and 5 `protocol/hete.drone.*.json` specs |
| `legacy/compartmentalization/` | `hete_core/rust_core/src/bin/`, `tests/`, `hete_core/protocol/` | `verifier.rs`, `spatial_verifier.rs`, `kinematics_verifier.rs`, `consensus_verifier.rs`, `swarm_drone_compartmentalization_test.rs`, and legacy v2 protocol schema & base/component specs |

## 3. PBEA v1 Protocol Digests & Sandbox Plans

Resolved by `pbea-swarm-drones` via `poa_protocol::PolicyRepository` and `poa_sandbox`:

| Protocol ID | Canonical SHA-256 Digest | OpenBSD `pledge` | `unveil` Paths | Linux `seccomp_denied` |
|---|---|---|---|---|
| `hete.swarm_drones.base` | `sha256:bc1cf1a3b25de5c5c6a964f77114b416de94c93755868269cf7822c117cb6f63` | `cpath inet rpath stdio wpath` | 3 | `socket(AF_UNIX)`, `execve`, `execveat`, `fork`, `vfork` |
| `hete.swarm_drones.spatial_verifier` | `sha256:94cad976e05fea46a0c71e099639ed86bb55ef760912c3819ae0dafeb31ad661` | `inet stdio` | 0 (Null Lock `/`) | `socket(AF_UNIX)`, `execve`, `execveat`, `fork`, `vfork` |
| `hete.swarm_drones.kinematics_verifier` | `sha256:5b8341c12af87cd4c00b43ed375fcfdfe22accf3356b00cf33ca2cf382a6f253` | `stdio` | 0 (Null Lock `/`) | `socket(AF_INET)`, `socket(AF_INET6)`, `socket(AF_UNIX)`, `execve`, `execveat`, `fork`, `vfork` |
| `hete.swarm_drones.consensus_verifier` | `sha256:a9af6129e93afc4843ac739a08cc7dc211c34033593f1406908162fee15b7eb3` | `inet rpath stdio` | 1 (`/etc/hete/certs`) | `socket(AF_UNIX)`, `execve`, `execveat`, `fork`, `vfork` |
| `hete.swarm_drones.tactical_executor` | `sha256:f021752ceabd497ad0e3bd90e36b42010e4184331d0061ba12f04cff8e17fd1d` | `cpath rpath stdio wpath` | 2 | `socket(AF_INET)`, `socket(AF_INET6)`, `socket(AF_UNIX)`, `execve`, `execveat`, `fork`, `vfork` |

## 4. Test Application & Suite Verification

Executed in WSL2 Ubuntu 26.04.1 (`rustc 1.99.0`, `cargo 1.99.0`):

- `cargo fmt -- --check`: PASS
- `cargo clippy --all-targets -- -D warnings`: PASS (`0` warnings)
- `cargo test` (`pbea_swarm_drones`): PASS (`8` unit tests + `3` E2E integration tests)
- `cargo test --workspace --locked` (root PBEA workspace): PASS (`poa-core`, `poa-protocol`, `poa-sandbox`, `poa-verifier-example` all passed)
- `cargo run -- --report-out ../results/001_hete_migration_and_pbea_bootstrap/test_run_summary.json`: PASS (`8/8` scenarios):
  - `S1_POLICY_AND_SANDBOX`: PASS (`loaded=5 policies, unapproved_exec_escalation_rejected=true`)
  - `S2_HKDF_DID_AND_POP`: PASS (`drones=20, total_swarm_ammo=2000, bad_did_outcome=Reject(DisallowedActor)`)
  - `S3_MAVLINK2_AND_REPLAY_WINDOW`: PASS (`reorder=Commit`, duplicate/too-old rejected, bad MAVLink2 sig escalated to `Quarantine(RepeatedPolicyViolation)`)
  - `S4_SPATIAL_GEOFENCE_AND_SCALING`: PASS (normal `Commit`, NFZ/OOB rejected, symmetric scaling `(-37566500, 37566500)`)
  - `S5_KINEMATICS_AND_CONSENSUS`: PASS (kinematics limits + network isolation `stdio`, consensus `/etc/hete/certs` unveil enforcement & leader quarantine)
  - `S6_WEAPON_EFFECT_GUARD_AND_AMMO`: PASS (two-phase `EffectStatus::Reconciled`, `remaining=7`, `expended=3`, double-entry invariant verified)
  - `S7_AI_AGENT_RISK_QUARANTINE`: PASS (`RiskEvidenceThreshold` quarantine on `EVIL`, zero cross-contamination on `GOOD`)
  - `S8_CQRS_WRAP_UP_AND_COMPARTMENTALIZATION`: PASS (`queued=10`, `Approved` wrap-up, `MismatchedLedgerBalance` tamper detection, `4/4` worker isolation)
