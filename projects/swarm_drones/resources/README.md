# Swarm Drones PBEA Resources

Reusable project-level protocol specifications, JSON schemas, and deterministic scenario fixtures for `pbea-swarm-drones`.

- `schemas/swarm-drones-transition-request.json`: JSON Schema (Draft 2020-12) validating every incoming AACO Swarm Drones transition request.
- `protocol/`: PBEA v1 protocol inheritance hierarchy conforming to `../../../protocol/schema/poa-protocol-v1.schema.json`:
  - `hete.swarm_drones.base.json`: Base Swarm Drones policy defining all 8 tactical/verification operations, sandbox bounds, failure escalation, and `risk_evidence` thresholds.
  - `hete.swarm_drones.spatial_verifier.json`: Spatial geofence/NFZ worker (`check_spatial`), `pledge: ["stdio", "inet"]`, Null Lock (`unveil: []`), inbound `127.0.0.1:50051`.
  - `hete.swarm_drones.kinematics_verifier.json`: Flight kinematics worker (`verify_kinematics`), `pledge: ["stdio"]` (no `inet`), Null Lock (`unveil: []`), zero network endpoints.
  - `hete.swarm_drones.consensus_verifier.json`: Mesh leader consensus worker (`verify_consensus`), `pledge: ["stdio", "inet", "rpath"]`, `unveil: ["/etc/hete/certs" (r)]`, inbound `127.0.0.1:50053`.
  - `hete.swarm_drones.tactical_executor.json`: Tactical state/ledger executor (`register_drone`, `verify_mission`, `withdraw_weapon`, `deposit_energy`, `mission_wrap_up`), `pledge: ["stdio", "rpath", "wpath", "cpath"]`, `unveil: ["/var/hete/drone_ledger" (rwc), "/var/hete/drone_audit" (rwc)]`, zero network endpoints.
  - `transition/`: Independent Transition Plane (`P_I`) policy files supporting operator Hot Reload (Phase 2).
  - `runtime/`: Independent Runtime Plane (`P_R`) policy files fixed for worker lifetime (Phase 2).
  - `evidence/active_identity.json`: Independent Evidence Plane (`h_e`) active policy identity bindings (Phase 2).
- `fixtures/sample_scenarios.json`: Deterministic synthetic test vectors for all Swarm Drones scenarios (no real military or customer data).
