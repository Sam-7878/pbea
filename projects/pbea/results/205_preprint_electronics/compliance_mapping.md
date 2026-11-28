# W08 Compliance mapping (supporting evidence, not certification)

Control text source: Electronic (OSCAL) Version of NIST SP 800-53 Rev 5.2.0 Controls and SP 800-53A Rev 5.2.0 Assessment Procedures (version 5.2.0, last modified 2026-10-22T11:30:00Z), retrieved 2026-11-28 from https://raw.githubusercontent.com/usnistgov/oscal-content/main/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_catalog.json; SHA-256 `64ca6b4161de51ab6af098a7d101d326f14c95e1abf721396cd8a049e8115eeb`. Extracted statements: `compliance/nist_sp800_53r5_controls_extract.json`.

The table lists what an assessor could examine in PBEA artifacts for each control. It does **not** state that any control is satisfied: organizational parts (roles, frequencies, approvals, reviews) are outside PBEA, and the evaluation is a controlled single-worker study.

| Control | Statement (OSCAL, parameters shown in brackets) | PBEA mechanism | Evidence field(s) | Evaluation | Gap |
|---|---|---|---|---|---|
| AC-3 Access Enforcement | Enforce approved authorizations for logical access to information and system resources in accordance with applicable access control policies. | Operation, actor, and required context checked under the transition policy for every request (B1/B3/P). | actor, operation, outcome.kind, outcome.reason | S6, S8 (effects corpus); agent E-a–E-c | Upstream authentication and access decision are assumed, not provided. |
| AC-6 Least Privilege | Employ the principle of least privilege, allowing only authorized accesses for users (or processes acting on behalf of users) that are necessary to accomplish assigned organizational tasks. | Runtime plan installed before readiness: path rights, promise classes, TCP ports (Linux). | runtime_plan_id (readiness record), policy_id | S2, S3, S4, BT2; agent E-b, E-c | Quality of privilege authoring; Linux seccomp mapping is a deny-list of modeled classes. |
| CM-7 Least Functionality | a. Configure the system to provide only [mission-essential capabilities] ; and b. Prohibit or restrict the use of the following functions, ports, protocols, software, and/or services: [organization-defined prohibited or restricted functions, system ports, protocols, software, and/or services]. | Endpoint allowlist (application) + Landlock TCP ports (Linux); exec/fork classes removed when not promised. | outcome.reason (endpoint not allowed), errno in effect | S3, S4; agent E-c | UDP/raw sockets only removed without inet. |
| SC-39 Process Isolation | Maintain a separate execution domain for each executing system process. | Each worker is a separate process with its own kernel confinement. | runtime backend id, plan id | S2, S3 | Single worker; no VM/hypervisor boundary claimed. |
| CM-2 Baseline Configuration | a. Develop, document, and maintain under configuration control, a current baseline configuration of the system; and b. Review and update the baseline configuration of the system: 1. [frequency]; 2. When required due to [circumstances] ; and 3. When system components are installed or upgraded. | Effective policy identity (SHA-256 of normalized resolved policy) per plane; plan identifier. | transition/runtime/evidence identities (bound records) | D1–D6 | PBEA does not maintain or review a baseline; it detects inconsistency at use. |
| CM-3 Configuration Change Control | a. Determine and document the types of changes to the system that are configuration-controlled; b. Review proposed configuration-controlled changes to the system and approve or disapprove such changes with explicit consideration for security and privacy impact analyses; c. Document configuration change decisions ass... | Inheritance may only narrow unless an approved expansion is recorded; drift is rejected before dispatch. | binding.mismatched; startup_failure=policy_load | D1–D6; O6 (privilege expansion refused) | No review/approval workflow; organizational change control is external. |
| CM-6 Configuration Settings | a. Establish and document configuration settings for components employed within the system that reflect the most restrictive mode consistent with operational requirements using [common secure configurations]; b. Implement the configuration settings; c. Identify, document, and approve any deviations from established ... | Settings are the resolved policy; malformed policy fails before readiness. | readiness record (startup_failure) | S5a, O5 | Does not judge whether settings are the most restrictive consistent with operations. |
| SC-24 Fail in Known State | Fail to a [known system state] for the following failures on the indicated components while preserving [system state information] in failure: [types of system failures on system components]. | StartupFailure before readiness; Reject before dispatch leaves domain and trust state unchanged. | readiness record; outcome; final_state | S5a, S5b, O5–O7; P in D1–D6 | Known state is preserved at the cost of availability (AF windows, O2/O3). |
| SI-17 Fail-safe Procedures | Implement the indicated fail-safe procedures when the indicated failures occur: [organization-defined list of failure conditions and associated fail-safe procedures]. | Fail-safe procedure = reject on identity mismatch, refuse to start on invalid policy or missing resource. | outcome.reason=policy_identity_mismatch; startup_failure | D1–D6 (P), O5–O7 | Recovery requires a new worker; restart time measured (~26 ms) but orchestration is external. |
| SI-7 Software, Firmware, and Information Integrity | a. Employ integrity verification tools to detect unauthorized changes to the following software, firmware, and information: [organization-defined software, firmware, and information] ; and b. Take the following actions when unauthorized changes to the software, firmware, and information are detected: [organization-d... | Domain integrity: detached candidate + invariant before install; policy content identified by digest. | outcome, payload_hash, final_invariant | S1, S7; agent E-a | No software/firmware integrity verification or attestation. |
| SI-10 Information Input Validation | Check the validity of the following information inputs: [information inputs]. | Strict JSON (duplicate members rejected), size, nesting depth, JSON Schema validation. | outcome.reason=invalid_input | profile-equivalence corpus; S6/S8 inputs | Validation is syntactic/schema-level only. |
| AU-2 Event Logging | a. Identify the types of events that the system is capable of logging in support of the audit function: [event types]; b. Coordinate the event logging function with other organizational entities requiring audit-related information to guide and inform the selection criteria for events to be logged; c. Specify the fol... | Every request produces one evidence record; startup produces a readiness record. | full evidence record | all corpora; 0 missing in O1–O7 | Event-type selection and coordination are organizational. |
| AU-3 Content of Audit Records | Ensure that audit records contain information that establishes the following: a. What type of event occurred; b. When the event occurred; c. Where the event occurred; d. Source of the event; e. Outcome of the event; and f. Identity of any individuals, subjects, or objects/entities associated with the event. | Record content: what (operation), when (timestamp), where (worker/policy id), source (actor), outcome, identity (transition_id, actor). | transition_id, actor, operation, outcome, timestamp, policy_id, payload_hash, binding | Listing in paper (D1, bound) | Individual identity is the asserted actor string; authentication is upstream. |
| AU-12 Audit Record Generation | a. Provide audit record generation capability for the event types the system is capable of auditing as defined in [AU-2a](#au-2_smt.a) on [system components]; b. Allow [personnel or roles] to select the event types that are to be logged by specific components of the system; and c. Generate audit records for the even... | Records generated by the worker for every request type. | — | all corpora | No runtime selection of event types. |
| AU-9 Protection of Audit Information | a. Protect audit information and audit logging tools from unauthorized access, modification, and deletion; and b. Alert [personnel or roles] upon detection of unauthorized access, modification, or deletion of audit information. | Optional unkeyed hash chain (seq, prev_hash, record_hash), independent verifier | seq, prev_hash, record_hash; genesis in readiness record | W14 chain: T1–T3 detected 30/30 by chain alone; T4–T6 only with external anchor (30/30) | Unkeyed: truncation/recomputation need an external anchor; writer trusted; no confidentiality |
| AC-4 Information Flow Enforcement | Enforce approved authorizations for controlling the flow of information within the system and between connected systems based on [information flow control policies]. | — | — | agent canary leaks | GAP: no information-flow tracking; leaks are prevented only when the read itself is blocked. |

## Example evidence record (bound mode, scenario D1, from raw/binding_v2/linux/binding.jsonl)

```json
{
 "actor": "agent",
 "binding": {
  "evidence": "sha256:187cae9cd1ac6f80a1add5dffd253f201c655e98869a7edfe13a827492c46b7e",
  "mismatched": [
   "runtime"
  ],
  "request": "sha256:187cae9cd1ac6f80a1add5dffd253f201c655e98869a7edfe13a827492c46b7e",
  "runtime": "sha256:11ebb0a4c0485d1eb4d7e93b56e6c40b94ab242911a6b9b6dd18cd8f2c46a03c",
  "runtime_plan_id": "sha256:0a5329a858bf6da4e1b0a7f9c83fe87f48e735a3c543ab9332e5112968368b50",
  "transition": "sha256:187cae9cd1ac6f80a1add5dffd253f201c655e98869a7edfe13a827492c46b7e"
 },
 "effect": null,
 "mode": "p",
 "operation": "read_document",
 "outcome": {
  "kind": "reject",
  "reason": {
   "policy_identity_mismatch": "runtime"
  }
 },
 "payload_hash": "sha256:ff8c66a03ea8efb124b835d42821596c7d467c72ceacd5a71efc52a24d4f74c2",
 "policy_epoch": "1.0.0",
 "policy_id": "sha256:187cae9cd1ac6f80a1add5dffd253f201c655e98869a7edfe13a827492c46b7e",
 "timestamp": "2026-11-28T00:57:19.261833355Z",
 "transition_id": "D1-p-1-W1-q4"
}
```

An auditor can read: who (`actor`), what (`operation`, `payload_hash`), when (`timestamp`), under which policy version (`policy_id`, `policy_epoch`) and — in bound mode — which planes disagreed (`binding.mismatched`), and the result (`outcome`).

## Relation to NIST SP 800-207 (zero trust)

ZTA tenets concern per-request access decisions by a policy decision/enforcement point. PBEA starts after that decision: it constrains the effects of admitted requests and binds the policy version across enforcement planes. It can consume a ZTA PDP decision but does not implement one.

## Not claimed

- Certification or conformity assessment against any framework (NIST SP 800-53, ISO/IEC 27001, ISMS-P).
- Tamper-proof or durable audit storage (AU-9 beyond an anchored, unkeyed chain; AU-11).
- Information-flow enforcement (AC-4).
