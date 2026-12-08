# Legacy Open Banking Reference Snapshots (from `hete`)

This directory contains verbatim, read-only reference copies of the earlier Open Banking work originally developed inside `D:\_Work\goat_bank\hete`. They are preserved here for provenance, design comparison, and migration verification; `D:\_Work\goat_bank\hete` itself was not modified.

Active PBEA-based development lives in `../pbea_open_banking/` and `../resources/`.

## Inventory and Provenance

| Target Path | Source Path in `hete` | Role |
|---|---|---|
| `hete_open_banking_api/` | `hete/hete_open_banking_api/` | Original Rust workspace (`actor_contract`, `crypto_utils`, `openapi_facade`, v2 protocol JSONs) implementing KFTC OpenAPI phases 1–5 |
| `compartmentalization/bin/` | `hete/hete_core/rust_core/src/bin/` | OpenBSD compartmentalized worker binaries (`open_banking_orchestrator.rs`, `query_worker.rs`, `transfer_executor.rs`, `kftc_gateway_relay.rs`) |
| `compartmentalization/tests/` | `hete/hete_core/rust_core/tests/` | Attack simulation tests (`open_banking_attack_simulation_test.rs`) |
| `compartmentalization/protocol/` | `hete/hete_core/protocol/` | Legacy v2 protocol schema and base/component specs |
| `open_banking_monolith/` | `hete/hete_drone_tactical_workspace/contracts/open_banking_monolith/` | Monolithic CosmWasm baseline contract (Baseline B2) |

Related shared HETE architecture notes and 2026 Open Banking work reports (`300`–`304`, `311`, `314`, `318`) are located in `../../../docs/architecture/hete/` and `../../../docs/work_reports/open_banking/2026/`.

Byte-for-byte integrity hashes are recorded in `../results/001_hete_migration_and_pbea_bootstrap/migration_manifest.sha256`.
