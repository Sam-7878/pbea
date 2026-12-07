# Open Banking PBEA Resources

Reusable project-level protocol specifications, JSON schemas, and deterministic scenario fixtures for `pbea-open-banking`.

- `schemas/open-banking-transition-request.json`: JSON Schema (Draft 2020-12) validating every incoming AACO Open Banking transition request.
- `protocol/`: PBEA v1 protocol inheritance hierarchy conforming to `../../../protocol/schema/poa-protocol-v1.schema.json`:
  - `hete.open_banking.base.json`: Base Open Banking policy defining all 7 KFTC operations, sandbox bounds, failure escalation, and `risk_evidence` thresholds.
  - `hete.open_banking.query_worker.json`: Read-only inquiry worker (`real_name_inquiry`, `balance_inquiry`), `pledge: ["stdio", "rpath"]`, `unveil: ["/var/hete/db/readonly" (r)]`, zero network endpoints.
  - `hete.open_banking.transfer_executor.json`: Ledger transfer & reconciliation worker (`withdraw_transfer`, `deposit_transfer`, `burn_stablecoin`, `settlement_reconcile`), `pledge: ["stdio", "rpath", "wpath", "cpath"]`, `unveil: ["/var/hete/ledger" (rwc), "/var/hete/audit" (rwc)]`, zero network endpoints.
  - `hete.open_banking.kftc_gateway_relay.json`: External KFTC relay worker (`kftc_relay`), `pledge: ["stdio", "inet", "rpath"]`, Null Lock (`unveil: []`), bounded loopback endpoints.
- `fixtures/sample_scenarios.json`: Deterministic synthetic test vectors for Scenarios A/B/C and CQRS bulk buffering (no real customer data).
