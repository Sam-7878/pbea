# Claim–evidence matrix (Task 205, contributions C1–C3)

Every quantitative claim in the manuscript is a `\V{...}` macro generated from the raw files listed here
(`generated/metrics.json` → `generated/tex/numbers.tex`, `agent_numbers.tex`). Limits are stated once in
the manuscript's Limitations subsection and in the last column below.

| ID | Claim (manuscript wording, abbreviated) | Contribution | Evidence (raw → generated) | Observed (Linux) | Restriction |
|---|---|---|---|---|---|
| E1 | Transition and kernel planes stop disjoint effect families; B3 = P when aligned | C1/RQ1 | `raw/effects/linux/effects.jsonl` → `effects_linux.tex` | S1/S4/S8 blocked by B1/B3/P; S2/S3/BT2 by B2/B3/P; 30/30 per cell | Deterministic fixtures; single serial worker |
| E2 | Same division on OpenBSD (archived) | C2/RQ1 | 204 `historical_metrics.json` → `historical_security.tex` | P contained 90/90 prohibited runtime effects | Earlier worker; not re-measured with the bound worker |
| E3 | Without the binding, drift produces security failures and misattributed evidence | C1/C3/RQ2 | `raw/binding_v2/linux/binding.jsonl` → `binding_linux.tex` | B3: SF 150 (D1 30, D3b 60, D5 30, D6 30), EM 1,020 | SF defined against the declared policy by an independent reference evaluator |
| E4 | The binding removes those failures at an availability cost | C1/RQ2 | same | P: SF 0, EM 0 in D1–D6; AF 870 | Conservative whole-policy identity (D3a: AF without security benefit) |
| E5 | The binding adds nothing against stale clients | C1/RQ2 | same (D4) | Both modes reject 270/270 via digest check | — |
| E6 | Identity checks do not catch a faulty trusted mapper | C1/RQ2 | same (C1) | SF 30/30 in both B3 and P | Mapper and kernel in TCB |
| E7 | Hot reload turns into an SF window (B3) or an AF window (P) of equal length; restart-only revocation is unaffected by the binding | C3/resilience | `raw/drift/linux/drift.jsonl` → `drift_linux.tex`, `drift_metrics.json`, Fig. ops timeline | O2: B3 SF ≈32/trial over ≈525 ms, P AF ≈98/trial; O4: SF in both | Window depends on chosen restart delay (500 ms) |
| E8 | Bad deployments fail before readiness and the old worker keeps serving | C3/resilience | same (O5–O7) | replacement not ready in 20/20 per mode; no SF/AF | Router/orchestrator emulated by harness |
| E9 | Evidence completeness | C1/compliance | drift + binding raw | 0 missing records in O1–O7 | Local, not tamper-evident, not durable |
| E10 | Legacy per-request schema compilation dominated cost; optimized bound path ≈2.7 µs | C2/RQ3 | `raw/perf_v2/linux/perf.jsonl` → `perf_profiles_linux.tex`, `perf_stages_linux.tex` | 81.3 → 2.69 µs (30.2×); schema 93 % of legacy stage time | One laptop, pinned core; B0 near timer resolution |
| E11 | Binding cost below resolution | C2/RQ3 | same | P−B3 = −0.078 µs (state1), within block spread | — |
| E12 | Cost flat in domain size; install grows with rule count | C2/RQ3 | same → `perf_workloads_linux.tex`, `perf_startup_linux.tex` | 1→8,192 assets flat; install 91 µs (1 rule) → 1,111 µs (256 path rules) | Tuple candidate in the payment path |
| E13 | Profiles are behaviorally equivalent | C2 | `crates/poa-verifier-example/tests/profile_equivalence.rs`, `logs/local_tests.log` | 4 tests pass | Test corpus, not exhaustive |
| E14 | Linux backend enforces paths, TCP ports, and promise classes | C2 | `crates/poa-sandbox/tests/backend.rs` (child-process self-test) | EACCES/EPERM as expected | Mapping differences in Table "mapping" |
| E15 | Under a manipulated LLM agent, PBEA limits violating effects independently of the model | C3/RQ4 | `raw/agent/linux/*` → `agent_*.tex`, `agent_metrics.json`, transcripts | Qwen3-4B attempts/effects B0 40/40 … P 32/0; Ministral B0 34/34 … P 29/0; Qwen3.8-27B 0 attempts; benign 10/10 in all modes | 3 local models, 5 fixed episodes; permitted-but-induced effects out of scope |
| E16 | Evidence supports (does not satisfy) NIST SP 800-53 controls | C3/compliance | `compliance_mapping.md`, OSCAL extract | mapping of 16 controls incl. 2 gaps | No certification claim |
| E18 | Unkeyed evidence chain detects modification/deletion/reordering; truncation and recomputation only with an external anchor | W14/compliance | `raw/chain/linux/` → `chain_linux.tex`, `w14_metrics.json` | T1–T3 30/30 (chain only); T4–T6 0/30 chain only, 30/30 with anchor; +6.0 µs per request | Unkeyed; anchor held by harness |
| E19 | Guarded commits on a shared ledger lose no update under concurrency; direct mutation does | W14 | `raw/concurrency/linux/` → `race_linux.tex` | 8 workers: B3/P 400 in ledger, 0 lost; B0 800 responses, 128.5 in ledger | Lock across read–candidate–invariant–write; single host |
| E20 | Partial rollout under concurrent load reproduces D5 | W14 | same → `rollout_conc_linux.tex` | B3 stale workers SF 200 each; P SF 0, AF 1,000 each | 4 workers, single host |
| E21 | Parser/normalizer properties hold on generated inputs | W14 | `crates/poa-protocol/tests/properties.rs` | 6 properties × 512 cases, seed 205 | Generated inputs, not exhaustive |
| E17 | 64 references verified against primary sources | — | `literature_log.md`, `literature/literature_check.json` | 64/64 verified and cited | Re-check before Electronics submission |

Claims **not** made: attack prevention in general, kernel attestation, external-I/O rollback, prompt-injection detection or prevention, certification-level compliance, probability bounds from repeated fixtures.
