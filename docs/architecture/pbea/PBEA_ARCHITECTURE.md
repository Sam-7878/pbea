# Policy-Bound Execution Architecture (PBEA) Architecture Specification

**Version**: 1.1.0 (Task 205: request-path binding, Linux backend)  
**Date**: 2026-08-29, updated 2026-11-28  
**Repository**: `pbea`  
**Origins**: Extracted from `hete_sandbox` (referenced in `architecture.2026.08.24.md`)

---

## 1. Executive Summary & Problem Definition

Traditional authorization models (e.g. RBAC, ABAC, standard Zero-Trust Access) govern request admission at the boundary. Once an actor is authenticated and permitted access, execution proceeds under full ambient authority of the receiving process. If the application logic contains vulnerabilities, domain invariant checks fail, or post-authorization logic misbehaves, existing controls fail to prevent unauthorized state alteration, file system exfiltration, or rogue network egress.

**PBEA (Policy-Bound Execution Architecture)** solves this problem by binding each admitted transaction/transition to an explicit **Actor–Asset–Context–Operation (AACO)** descriptor. It enforces defense-in-depth across the entire execution lifecycle:
1. **Pre-Execution**: Strict schema validation (duplicate JSON members rejected), policy-specific normalization (object members and explicitly set-like arrays sorted; ordered arrays preserved), and SHA-256 Effective Policy digest verification. This normalization is *not* a general RFC 8785 (JCS) implementation: JCS number serialization and UTF-16 member ordering are not claimed (Task 204 conclusion).
2. **Transition Execution**: AACO 5-stage kernel with candidate isolation, invariant reconciliation, and explicit terminal outcomes (`Commit`, `Reject`, `Quarantine`, `Abort`).
3. **Runtime OS Sandboxing**: OS-level restriction with fail-closed startup — OpenBSD `pledge(2)`/`unveil(2)`, or Linux Landlock (ABI 5 hard requirement: pathname rights and TCP connect/bind ports) plus a seccomp-BPF deny-list for absent promise classes. The runtime plan is fixed for the worker lifetime.
4. **Policy-bound execution contract (Task 205)**: transition, runtime, and evidence planes each load and resolve their own policy files. In bound mode (P) the worker dispatches a request only if `h_request = h_transition = h_runtime = h_evidence`; a mismatch is rejected before dispatch, names the disagreeing planes in the evidence record, and is not counted against the requesting actor. Identity equality is not attestation: the mapper and kernel remain trusted.

---

## 2. Architecture & Layered Decomposition

```text
pbea/
├── crates/
│   │  ── [Layer 0: AACO 5-Stage Kernel] ──
│   ├── poa-core/
│   │   ├── kernel.rs       # AacoHooks trait, 5-stage execute_transition pipeline
│   │   ├── risk.rs         # RiskEvidence, QuarantinePolicy, basis points evaluation
│   │   ├── outcome.rs      # TransitionOutcome { Commit, Reject, Quarantine, Abort }
│   │   ├── audit.rs        # Deterministic AuditRecord generator
│   │   └── descriptor.rs   # TransitionDescriptor (AACO metadata wrapper)
│   │
│   │  ── [Layer 0: Protocol Specification Engine] ──
│   ├── poa-protocol/
│   │   ├── model.rs        # ProtocolSpec, ProcessConstraints, DataConstraints
│   │   ├── canonical.rs    # Policy-specific JSON normalization (not general RFC 8785/JCS)
│   │   ├── digest.rs       # SHA-256 Effective Policy digest computation
│   │   ├── inheritance.rs  # Declarative protocol inheritance & merge
│   │   └── validator.rs    # JSON Schema validation
│   │
│   │  ── [Layer 0: OS Sandboxing & Process Isolation] ──
│   ├── poa-sandbox/
│   │   ├── backend.rs      # ProcessConstraintBackend trait & StartupEnforcement state machine
│   │   ├── openbsd.rs      # OpenBSD pledge(2) + unveil(2) C FFI enforcement
│   │   ├── linux.rs        # Linux backend: Landlock (paths, TCP ports) + seccomp deny-list; see semantic gaps in file header
│   │   ├── noop.rs         # No-op backend (for non-sandboxed dev/testing)
│   │   └── mapper.rs       # String permission to pledge/unveil mapper
│   │
│   │  ── [Layer 1: Verifier Service & Comparative Harness] ──
│   └── poa-verifier-example/
│       ├── main.rs         # Fail-closed TCP Verifier service daemon
│       ├── lib.rs          # Verifier core engine (implementation profiles, stage timing, request-path binding)
│       ├── p205.rs         # Layered-deployment worker (transition/runtime/evidence planes, operator reload)
│       ├── binding.rs      # RuntimePlan per backend; identity contract helpers
│       ├── mode.rs         # VerifierMode: AccessOnly, TransitionOnly, FullPbea
│       ├── adversarial.rs  # S0-S8 controlled adversarial scenario fixtures
│       ├── fault_injection.rs # Controlled fault injection at reconciliation
│       └── bin/
│           ├── adversarial_probe.rs      # S0-S8 probe binary
│           ├── controlled_helper.rs      # Child helper for S3 execution testing
│           ├── openbsd_startup_probe.rs  # OpenBSD fail-closed startup lifecycle probe
│           ├── sandbox_probe.rs          # Sandbox path violation probe
│           ├── pbea205_worker.rs         # Task 205 worker (stdio/TCP)
│           └── p205_bench.rs             # Task 205 benchmark blocks
```

---

## 3. The 5-Stage AACO Pipeline

Every admitted operation is executed strictly through the 5-stage transition pipeline:

```text
       ┌───────────┐
       │ authorize │ ── (Failure) ──► Reject
       └─────┬─────┘
             │ (Pass)
       ┌─────▼─────┐
       │ validate  │ ── (Failure) ──► Reject
       └─────┬─────┘
             │ (Pass)
       ┌─────▼───────────────┐
       │ mutate_candidate    │ ── (Internal Error) ──► Abort
       └─────┬───────────────┘
             │ (Candidate ready)
       ┌─────▼─────┐
       │ reconcile │ ── (Risk Threshold Exceeded) ──► Quarantine
       └─────┬─────┘    (Reconciliation Failure)  ──► Abort
             │ (Invariants Hold)
       ┌─────▼─────┐
       │  commit   │ ──► Commit (State permanently installed, Audit logged)
       └───────────┘
```

---

## 4. Verifier Modes & Comparative Security Evaluation

To isolate which plane supplies which property, the evaluation uses closed modes (Task 205 adds B2 runtime-only and B3 unbound composition):

| Mode | Capability Profile | Transition Policy | Policy Digest Binding | OS Sandboxing (`pledge`/`unveil`) |
|---|---|---|---|---|
| **`access-only` (B0)** | Standard perimeter access control | Disabled (direct business handler) | Disabled (`null`) | Disabled |
| **`transition-only` (B1)** | Application-level invariant guards | Enabled (AACO 5-stage pipeline) | Enabled (SHA-256 digest) | Disabled |
| **`runtime-only` (B2)** | Kernel confinement without transition plane | Disabled | Disabled | Enabled |
| **`unbound` (B3)** | Both planes, independently managed configurations | Enabled | Request/transition digest only | Enabled |
| **`full-pbea` (P)** | Policy-bound execution | Enabled (AACO 5-stage pipeline) | Request = transition = runtime = evidence | Enabled (OpenBSD or Linux, locked) |

### Tested Scenarios (S0–S8)
- **S0**: Benign authorized transition (Baseline functionality).
- **S1**: Post-authorization domain invariant violation.
- **S2**: Controlled filesystem read outside unveiled path.
- **S3**: Controlled helper binary execution after pledge drop.
- **S4**: Controlled egress connection denied by application endpoint allowlist.
- **S5**: Invalid runtime policy startup (Fail-closed verification).
- **S6**: Repeated policy violation by legitimate actor (Quarantine trigger).
- **S7**: Injected fault after candidate preparation before commit (State rollback).
- **S8**: Mismatched deterministic policy digest.

---

## 5. Provenance & Artifact Heritage

1. **Protocol Schema**: `protocol/schemas/pbea-eval-transition-request.json` defines the canonical contract.
2. **Evaluated Evidence**: Historical corpora are preserved under `docs/work_reports/pbea/200_pbea/` … `projects/pbea/results/204_Astra_review/`. Task 205 corpora (Linux effects, binding drift, operational drift, perf, LLM agent) are in `projects/pbea/results/205_preprint_electronics/`.
3. **Relationship with `hete_sandbox`**: `hete_sandbox` retains the electronic warrant domain implementation, whereas `pbea` serves as the reusable, domain-neutral Policy-Bound Execution Architecture.
