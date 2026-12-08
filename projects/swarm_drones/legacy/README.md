# Legacy Swarm Drones Reference Snapshots (from `hete`)

This directory contains verbatim, read-only reference copies of the earlier Swarm Drones work originally developed inside `D:\_Work\goat_bank\hete`. They are preserved here for provenance, design comparison, and migration verification; `D:\_Work\goat_bank\hete` itself was not modified.

Active PBEA-based development lives in `../pbea_swarm_drones/` and `../resources/`.

## Inventory and Provenance

| Target Path | Source Path in `hete` | Role |
|---|---|---|
| `hete_drone_tactical_workspace/` | `hete/hete_drone_tactical_workspace/` | Original Rust workspace (`drone-common`, `drone_actor_contract`, `drone_swarm_monolith`, `drone_facade`, `stats_benchmark`, `benchmark_latest.csv`, v2 drone protocols; excluding `target/` and `open_banking_monolith/`) |
| `compartmentalization/bin/` | `hete/hete_core/rust_core/src/bin/` | OpenBSD compartmentalized worker binaries (`verifier.rs`, `spatial_verifier.rs`, `kinematics_verifier.rs`, `consensus_verifier.rs`) |
| `compartmentalization/tests/` | `hete/hete_core/rust_core/tests/` | Compartmentalization tests (`swarm_drone_compartmentalization_test.rs`) |
| `compartmentalization/protocol/` | `hete/hete_core/protocol/` | Legacy v2 protocol schema and base/component specs |

Related shared HETE architecture notes and 2026 Swarm Drones work reports (`306`–`309`, `313`, `316`, `317`) are located in `../../../docs/architecture/hete/` and `../../../docs/work_reports/swarm_drones/2026/`.

Byte-for-byte integrity hashes are recorded in `../results/001_hete_migration_and_pbea_bootstrap/migration_manifest.sha256`.
