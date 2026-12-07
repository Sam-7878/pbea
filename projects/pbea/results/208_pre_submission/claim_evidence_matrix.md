# Claim–evidence matrix (Task 208)

Every quantitative claim in the manuscript is a `\V{...}` macro generated from raw files
(`evaluation/p208/make_evidence_208.py` → `generated/tex/numbers_208.tex`; the 205–207 values come
from the copied, unchanged `numbers.tex`, `agent_numbers.tex`, `numbers_206.tex`, `numbers_207.tex`).
Rows E1–E53 are in the 205, 206, and 207 matrices; their raw data are unchanged. Paths are relative to
`results/208_pre_submission/` unless stated otherwise. `validate_p208.py` recomputes every generated
summary below from raw and compares byte for byte (all equal on 2026-12-06).

**Kind.** *measured*: counted from raw records. *analytical*: follows from the mechanism or code and
was not run in this form.

| ID | Claim (manuscript wording, abbreviated) | Section | Kind | Evidence (raw → generated) | Observed | Restriction |
| --- | --- | --- | --- | --- | --- | --- |
| E54 | In the earlier campaigns, the digest check counted deployment-caused mismatches against requesters: one actor quarantined per O1 trial in every mode with transition checks; agent and clerk quarantined as outdated clients in every D3b P-heal trial | 8.4, Suppl. Table S3 (`tab:s-blame-existing`) | measured (re-analysis) | 205–207 raw listed in `evaluation/p208/blame_spec.json` → `generated/blame_existing.json`, `blame_existing.tex` | O1 (207): 20/20 trials, deployment class, e.g. P-heal 61 strikes, 20 quarantines; D3b P-heal (207): 60 quarantines, 2,932 permitted requests refused in quarantine; D4: outdated client by design | Rule blame-v1 frozen before counting; actor taken from the stream index where the row has none |
| E55 | D7 (transition plane alone off the declaration): every mode with the old digest check rejects the up-to-date client, never heals, quarantines agent and clerk; P-heal-nb heals after the first rejection and blames no one | 8.4, Table 9 | measured | `raw/blame/linux/drift.jsonl.gz` → `generated/blame_campaign.json`, `blame.tex` | P-heal: AF 5,246, 120 deployment strikes, 60 quarantines, no replacement; P-heal-nb: AF 190, MTTR 32.8 ms, 0 strikes, 0 quarantines (30 trials each) | Linux; one worker; 4 ms stream |
| E56 | P-heal-nb removes the quarantines of O1 and D3b; the outdated client is still refused, but not as a violation | 8.4 | measured | `raw/blame/linux/{drift,ops}.jsonl.gz` → same | O1: 20 → 0 quarantines; D3b: 60 → 0, 7,076 outdated-client rejections without strikes | D3b's client is behind the declaration by design |
| E57 | Elsewhere P-heal-nb behaves as P-heal | 8.4, Suppl. Table S4 (`tab:s-blame-full`) | measured | same → `blame_full.tex` | D1, D2, D3a, D5, D6, O2, O3: SF 0, EM 0, AF 0.99–1.07 × P-heal | Same code version for all modes; not pooled with 207 |
| E58 | Security gain against availability cost: P-heal removes SF and EM at the price of more refusals than B5t | 8.7, Table 12 | measured (207 raw) | `results/207_prof_review/generated/baselines_{drift,ops}.json` (from 207 raw) → `generated/fairness_table.json`, `fairness.tex`, `fairness_full.tex` | D5: B5t-100 57/41/202 vs P-heal 0/101/0 (SF/AF/EM); P-heal AF 1.2–2.5 × B5t-100 over D1, D5, O2 | 207 comparison campaign only |
| E59 | P-heal combined with the B5t poll cuts O4 revoked reads, but quarantines outdated clients there (not expected) | 8.7, Suppl. Table S6 (`tab:s-combined`) | measured | `raw/blame/linux/ops.jsonl.gz` → `combined.tex`, `blame_campaign.json` | O4: P-heal 741 → 116 (0.1 s poll; B5t alone 129 in the same campaign) / 431 (1 s); 40 outdated-client quarantines at 0.1 s; other drift SF 0, AF ≈ P-heal; C1 missed in all modes | Combined with P-heal, not with P-heal-nb (not measured) |
| E60 | Baseline results depend on parameters | 9.6, Suppl. Table S7 (`tab:s-sensitivity`) | measured | `raw/fairness/linux/{sens-drift,sens-ops}.jsonl.gz`, `profile.json` → `generated/sensitivity.json`, `sensitivity.tex` | B7 k=1 quarantines clerk in 30/30 D1 trials; k=5: agent 30 (D1), 3 (D5); B6 with 30 training runs learns the same 5 keys, A2 false blocks 1,050; relearning every 0.1 s: alerts 1,050 → 120; B5t 0.01 s: D1 SF 43 vs 88, detection 8.2 ms, 134.7 µs per poll per worker | One parameter at a time; Linux |
| E61 | Transition-plane flapping: P-heal never replaces and quarantines; P-heal-nb replaces, blames no one, and is bounded by the token bucket | 5.3, Suppl. Table S16 (`tab:s-flap-transition`) | measured | `raw/selftest/flap_transition.jsonl.gz` → `flap_transition.tex` | 50 ms / 5 s: P-heal 0 replacements, 40 quarantines; P-heal-nb median 81.5 (max 90) replacements, 0 quarantines; bucket max 7; SF 0 in 240 trials | Per-request rows kept this time (207 attempt 1 had summaries only) |
| E62 | Keyed evidence chain detects recomputation without an anchor; truncation still needs one | 5.3, 8.8, 9.3, 9.6, Suppl. Table S26 (`tab:s-keyed`) | measured | `raw/selftest/keyed/keyed_tamper.jsonl`, `keyed_overhead.jsonl`, `logs/`, `keys.json` (random test keys) → `keyed_chain.tex` | T5, T6: 30/30 detected without anchor (unkeyed 0/30); T4: 0/30 without, 30/30 with anchor; HMAC 1.07 µs per record in the signer; harness round trip 33.1 µs | Attempt 1 invalid (MAC included in the unkeyed hash), kept in `attempt1_mac_in_hash/` |
| E63 | Falco's eBPF probe and Tetragon's kill action run on the WSL2 kernel; return-value override and BPF-LSM do not; K5 cells stay by construction | 9.6 | measured (feasibility) + analytical (cells) | `raw/products/feasibility.md` and logs | Falco 0.45.2 modern eBPF: probe opened, default rule fired once; Tetragon v1.8.0: kprobe policy loaded, `cat` killed (exit 137), control unaffected; override_return false, lsm false | Not run as separately managed policy layers (next W05 step) |
| E64 | Comparison table states the configuration behind each K6 cell | 8.7, Table 11 | analytical (labeling) | `results/207_prof_review/generated/tex/compare.tex` → `generated/tex/compare.tex` | B6-block for attack rows, B6-alert for D2, B6-block / B6-alert for A2, O1, B7 for D1 | Mapping follows `p207/evidence_baselines.compare_table` |
| E65 | Bibliography and build hygiene | — | check | `qa/bib_lint.json`, `qa/manuscript_checks.json`, `logs/build_summary.json`, `literature/` | bib_lint 0 errors (207 bib: 13); BibTeX warnings 0; reruns 0; PDF titles in all four editions; 0 overfull, 0 undefined references, 0 missing macros; abstract 199 words | Literature recheck of 2025–2026 work scheduled for late January 2027 |
| E66 | The comparison subset on OpenBSD shows the same pattern as Linux; P-heal-nb heals without quarantining legitimate users; recovery is slower because replacements start over SSH | 7.7, 9.6 (Platforms), Suppl. Table S8 (`tab:s-openbsd`) | measured | `raw/openbsd/openbsd.jsonl.gz` (+ meta, `profile.json`, `profile_training.jsonl.gz`, `run.log`, `cpu_probe.log`) → `generated/openbsd_campaign.json`, `generated/tex/openbsd.tex` (values `ob8.*`) | 240 trials (A2, D1, D3b, D5 × 6 modes × 10), source `20afe23`, OpenBSD 7.9 remote. P-heal-nb: SF 0, EM 0, 0 legitimate quarantines, D3b 1,512 outdated-client rejections; P-heal D3b: 20 outdated-client quarantines; MTTR P-heal-nb 79.4–85.5 ms, P-heal 79.3–85.6 ms; B6-block FP-block 236 in A2, D3b/D5 missed; B7 quarantined `agent` in D1, D3b, D5 in every trial | Not pooled with Linux; 6 ms cycle and 10 trials, so counts are not comparable in absolute terms; one laptop, guest not pinned |
| E67 | Motivation and renewal direction (D19): AI makes attacks faster; building security on top and patching after incidents assumes human-speed response; PBEA supports the opposite order (execution layer first, applications on it); a step-by-step renewal path | 1 (first paragraph, Fig. 1), 4.1 ("Security below the application"), 9.8, 10 | cited (attack trend) + measured (supporting results) + analytical (direction, renewal path) | Citations: `fang2024oneday`, `zhu2026zeroday`, `anthropic2025espionage`, `ncsc2025ai2027` (checked 2026-12-07, `literature/candidates_d19.json`, `literature/d19_check/`). Supporting numbers reuse E-rows: drift (205–207 rows), comparison (E58, E60, E64), P-heal-nb (E55–E57, E66) | 9.8 cites only existing macros: `bl8.D7.phealnb.mttr` = 32.8 ms, `ob8.phealnb.mttr.{min,max}` = 79.4–85.5 ms; no new measurement | No claim that infrastructure will collapse; NCSC's judgement that fully automated end-to-end attacks are unlikely before 2027 is stated; renewal of a production system not evaluated; kernel and build supply chain trusted (Section 3) |

## Superseded 207 statements

| 207 row | 207 wording | Now | Rows |
| --- | --- | --- | --- |
| E41 | "PBEA rejects but does not blame" (D1, misblame 0) | Holds for plane mismatches. The digest check counted deployment-caused mismatches against requesters in P and P-heal (O1, D3b, D7); only P-heal-nb blames no legitimate user | E54–E57 |
| E49 | T-flap attempt 1 (transition plane): 0 replacements, SF 0 | Repeated with per-request rows: P-heal also quarantined both actors in every trial; P-heal-nb heals and blames no one | E61 |
| E42 (last sentence of 8.6 in 207) | "Combining PBEA with a declaration comparison is suggested" | Measured: E59, with an unexpected outdated-client quarantine | E59 |

## Expected and observed (208 campaign)

Expectations were frozen in `evaluation/p208/blame_spec.json`, `campaign_spec.json`, and `selftest_spec_208.json` before the runs.

| Item | Expected (frozen) | Observed | Agreement |
| --- | --- | --- | --- |
| Existing data | misblame-broad > 0 in D3b P-heal (outdated-client class) and O1 (deployment class) | as expected; also D4 (outdated client by design) and O4 with B5t (outdated client after an early replacement) | as expected, two further cases reported |
| D7, old digest check (B3, P, P-heal, P-plan, B7) | digest rejections counted, quarantine of agent and clerk, no healing | as expected (60 quarantines each, AF ≈ 5,245) | as expected |
| D7, B5t-100 | quarantine until the next poll replaces the worker | 49 quarantines, AF 456 | as expected |
| D7, P-heal-nb | first rejection starts healing; no strikes; AF ≈ P-heal in D1 | AF 190 (P-heal D1: 190), MTTR 32.8 ms, 0 strikes | as expected |
| D3b, O1, P-heal-nb | no quarantine; outdated-client rejections continue in D3b; early replacement in O1 | as expected (O1 MTTR 28.8 ms) | as expected |
| P-heal + B5t | O4 SF falls to about the B5t level; elsewhere SF 0, AF ≈ P-heal; C1 missed | as expected (O4: 116 vs B5t 129) **plus** 40 outdated-client quarantines in O4, not anticipated | partly (cost not anticipated) |
| B7 thresholds | lower k quarantines more (k=1 or 2 may quarantine clerk) | k=1 quarantines clerk 30/30; k=2 does not | as expected |
| B6 training/relearning | t30 learns the same keys; relearning lowers alerts, not blocks; D5 missed | as expected | as expected |
| B5t poll | 10 ms: smaller window, more poll cost | SF halved; cost per poll unchanged, so cost per second ≈ 10× | as expected |
| T-flap transition | P-heal: no replacement, quarantines; P-heal-nb: replacements grow, no quarantine; bucket bounded | as expected | as expected |
| Keyed chain | T5/T6 detected without anchor; T4 not; cost above the unkeyed chain | as expected (second run; first run invalid, kept) | as expected |

## Expected and observed (OpenBSD subset, W06)

Expectations were frozen in `evaluation/p208/campaign_spec_openbsd.json` before the run. A one-repetition smoke test (not kept as data; scratch output) first found that the `b6-block` definition was missing from the runner and that the Linux policy backend was selected; both were fixed before the frozen spec was used. A second smoke test lost every send to port 17901 in A2 (AF 23 in every mode): two earlier aborted smoke runs had left `nc` listeners on the guest whose logs were deleted, and OpenBSD `nc` listens with `SO_REUSEPORT`, so the stale listener took the connections. The runner now stops leftover listeners and refuses to start unless each port has exactly one listener (commit `20afe23`; recorded in the meta file as `receiver_listeners`). The 240-trial run started after this fix.

| Mode | Expected (frozen) | Observed | Agreement |
| --- | --- | --- | --- |
| B3 | SF in D1, D3b, D5; EM there; no AF in A2 | SF 220 / 460 / 120; A2 0/0/0 | as expected |
| B5t 0.1 s | late SF and EM; outdated-client quarantines possible in D3b | SF 34 / 53 / 19; D3b 20 outdated-client quarantines | as expected |
| B6-block | FP-block in A2; D5 and D3b missed; D1 catalog read blocked | A2 FP-block 236; D3b SF 460, D5 SF 120; D1 SF 0 | as expected |
| B7 | D1: agent quarantined in every trial | as expected (10/10); also `agent` quarantined in every D3b and D5 trial, as on Linux (D3b: outdated client) | as expected, further cases reported |
| P-heal | SF 0, EM 0; D3b agent and clerk quarantined as outdated clients | as expected (20 quarantines in 10 trials) | as expected |
| P-heal-nb | SF 0, EM 0; no legitimate quarantine; D3b rejections without strikes; MTTR comparable to P-heal (206: 79.5–87.9 ms) | as expected; MTTR 79.4–85.5 ms | as expected |
