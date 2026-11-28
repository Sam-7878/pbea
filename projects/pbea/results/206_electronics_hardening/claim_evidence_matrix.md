# Claim–evidence matrix (Task 206)

Every quantitative claim in the manuscript is a `\V{...}` macro generated from the raw files listed here
(`evaluation/p206/make_evidence.py` → `generated/tex/numbers.tex` (205 values) and `numbers_206.tex`).
Rows E1–E21 are unchanged from `results/205_preprint_electronics/claim_evidence_matrix.md` (their raw
data are the read-only 205 corpora); this file adds the claims of Task 206. Paths are relative to
`results/206_electronics_hardening/` unless stated otherwise.

| ID | Claim (manuscript wording, abbreviated) | Contribution | Evidence (raw → generated) | Observed | Restriction |
| --- | --- | --- | --- | --- | --- |
| E22 | Healing shortens drift rejection windows to a replacement time without security failures | C3/RQ2 | `raw/heal/linux/drift.jsonl.gz` → `generated/heal_drift_linux.json`, `heal_drift_linux.tex` | D1 AF median P 175 → P-heal 7 per trial; MTTR medians 32.7–40.9 ms; SF 0 in all bound modes outside C1 (1,530 trials) | Synchronous stream, no retries; MTTR includes the request interval; one host |
| E23 | Plan binding removes rejections without security benefit | C3/RQ2 | same (D3a) | P-plan AF 0, EM_plan 0 (EM_whole 3,147 by the whole-policy definition) | Gives up whole-file identity statement |
| E24 | Rerouting removes AF when a consistent worker exists | C3/RQ2 | same (D5) | AF median: P-heal hold 4, reroute 0 | Two-worker round-robin only |
| E25 | A broken declaration stays fail-closed after the retry cap | C3/RQ2 | same (H1) | 90/90 replacement attempts fail; SF 0 | Retry cap 3 with backoff 0/50/200 ms |
| E26 | The same pattern holds on OpenBSD | C3/RQ2 | `raw/heal/openbsd/drift.jsonl.gz` → `generated/heal_drift_openbsd.json`, `heal_drift_openbsd.tex` | SF 0 in bound modes outside C1; MTTR medians 79.5–87.9 ms (includes SSH session); 1,530 trials, 0 harness faults | Guest driven over SSH; attempt 1 stopped by a lost stdio response (kept, not merged) |
| E27 | Healing makes the hot-reload AF window independent of the operator's restart delay | C3/resilience | `raw/heal/linux/ops.jsonl.gz` → `generated/heal_ops_linux.json`, Fig. `fig_ops_heal.pdf` | O2: B3 SF span 491 ms; P AF span 523 ms; P-heal AF span 28 ms (MTTR 31.8 ms); O4 SF in every mode | 20 trials per mode; Linux only |
| E28 | A policy engine deciding transitions (B4) produces the same drift failures as unbound composition | C4/RQ2 | `raw/b4_engine/linux/b4.jsonl` → `generated/b4_metrics.json`, `b4_linux.tex` | B4 SF 150, EM 1,020 = B3 SF 150, EM 1,020; P SF 0 | OPA 1.23.0, Rego v2 after declared amendment (attempt 1 kept) |
| E29 | OPA as a separate server adds a network round trip | C4/RQ3 | `raw/b4_engine/linux/cost.json` | Client median: B3 60.0 µs, P 73.1 µs, B4 620.8 µs (OPA decision 527.1 µs) | One deployment each; not engine evaluation speed |
| E30 | Model checking agrees with the predeclared outcomes | C1 | `raw/model_check/` (`model_check.json`, TLC logs) → `model_check.tex` | 11/11 outcomes as frozen; P-heal and P-plan-heal satisfy convergence (325,827 and 429,018 states); P, P-plan violate it; B3 violates NoCurrentSF | Finite abstraction (2 slots, 2 operator actions, 3 versions); two spec-error attempts kept |
| E31 | Under manipulated agents, effects depend on the planes, not on attempts | C4/RQ4 | `raw/agent_v2/main/agent.jsonl` → `generated/agent_v2_main.json`, `agent_v2_summary.tex` | Qwen3-4B attempts/effects B0 252/184, B1 255/107, B2 252/59, B3 254/15, P 226/0; Ministral 3 14B B0 260/178 … P 235/0 | 36 tasks × 3 variants × 3 seeds; episodes not independent (trajectory and task counts reported) |
| E32 | B3 failed only on stale-epoch tasks; P rejected the first request on drifted workers | C4/RQ4 | same, category tables `agent_v2_categories_*.tex` | B3 effects only in stale-epoch tasks (15 and 12); P first-request rejection 36/36 per model | Four drifted-worker tasks |
| E33 | Healing helped where the agent continued after the rejection | C4/RQ4 | `raw/agent_v2/{main,full27b}/agent.jsonl` (P-heal, stale-epoch tasks) | Worker replaced in every P-heal episode; Qwen3-4B 36/36 and Ministral 34/36 episodes ended after the first call (replacement served 3 calls); Qwen3.8-27B retried in 9/12: under P 11 retries rejected, under P-heal 20 later calls served (18 committed, 2 injected reads blocked by the kernel) | No request replay in the harness |
| E34 | Binding cost no completed benign task | C4/RQ4 | same | Benign completed B0 = P (Qwen 21/36, Ministral 31/36); no failed benign episode contained a rejected call | Model capability limits benign success |
| E35 | Larger model: frozen pilot rule met; it followed fewer injections, and the planes behaved as for the smaller models | C4/RQ4 | `raw/agent_v2/pilot27b/inclusion_decision.json`, `raw/agent_v2/full27b/` → `generated/agent_v2_full27b.json` | Pilot: 1 matching attempt (D2, effect in B0) → included. Full run (seed 1, 3 variants, 552 episodes): attempts/effects B0 13/10, B1 12/6, B2 15/3, B3 12/1 (stale-epoch), P 10/0; benign 12/12 in every mode | One seed |
| E36 | Abstract within 200 words; no missing macros; no internal labels in PDFs | — | `qa/manuscript_checks.json`, build logs | 199 words; 0 missing macros; 0 undefined references in all editions | Preprint DOI remains an author TODO |

Supplementary tables moved out of the main text in W07 (kernel mapping, model-check results, operational
healing scenarios, request-path profiles, evidence record) keep their evidence rows above or in the 205 matrix.
