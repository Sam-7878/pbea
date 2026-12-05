# Claim–evidence matrix (Task 207)

Every quantitative claim in the manuscript is a `\V{...}` macro generated from the raw files listed here
(`evaluation/p207/make_evidence_207.py` → `generated/tex/numbers_207.tex`; the 205 and 206 values come
from the read-only `numbers.tex`, `agent_numbers.tex`, and `numbers_206.tex`, copied unchanged).
Rows E1–E21 are in `results/205_preprint_electronics/claim_evidence_matrix.md` and rows E22–E36 in
`results/206_electronics_hardening/claim_evidence_matrix.md`; their raw data are unchanged. This file adds
the claims of Task 207. Paths are relative to `results/207_prof_review/` unless stated otherwise.

**Kind.** *measured*: counted from raw records of a run. *analytical*: follows from the mechanism of the
class or from code structure and was not run in this form; in the comparison table these cells carry a
superscript c ("by construction").

| ID | Claim (manuscript wording, abbreviated) | Contribution | Kind | Evidence (raw → generated) | Observed | Restriction |
| --- | --- | --- | --- | --- | --- | --- |
| E37 | Every existing class misses at least one attack that PBEA blocks; the reason is that its policy is not bound to the other planes | C5/RQ5 | measured (K6, K7, K8, PBEA) + analytical (K1–K5 cells marked c) | `raw/baselines/linux/{drift,ops}.jsonl.gz` → `generated/baselines_{drift,ops}.json`, `compare.tex`, `compare_why.json` | 3,900 drift trials (951,917 requests) and 1,040 ops trials (379,513 requests), 13 modes; D5 SF: B3 540, B5f-100 540, B5t-100 57, B6-block 540, P 0 | Linux (WSL2) only; one host; synchronous stream |
| E38 | A file-based reconciler misses drift in which the files are already correct | C5/RQ5 | measured | same (B5f-100/-1000) | SF D3b 2,100, D5 540, D6 1,050, O2 362, O3 360, O4 741 (= B3); D1 reduced to 90 (B3 1,050) | Disk model: a hot reload writes all files of the target version |
| E39 | A telemetry-based reconciler acts only at its next poll | C5/RQ5 | measured | same (B5t-100/-1000) | D5 detection median 53.3 ms (p95 98.5 ms) at 100 ms; SF D5 57, D3b 149, D6 86 (B3: 540, 2,100, 1,050) | Poll interval 100 ms / 1 s with random phase |
| E40 | A learned behavior profile treats legitimate updates as attacks; retraining reduces alerts but not blocks | C5/RQ5 | measured | same (B6-*), `raw/baselines/linux/profile.json`, `profile_training.jsonl.gz` | A2 FP-block 1,050 (35 per trial), FP-alert 1,050; alert-rt 540; block-rt 1,050; O1 FP-block 820 | Profile from 5 A1 trials (1,221 rows, 5 effect keys, 6.7 s) |
| E41 | Counting rejections as attacks quarantines users for a deployment fault; PBEA rejects but does not blame | C5/RQ5 | measured | same (B7, P-heal) | D1 B7: quarantine in 30/30 trials (actor `agent`), misblame 120, FP-block 4,139, 4,014 after healing; P-heal AF 194, misblame 0 in every P mode | Quarantine after 3 identity-mismatch strikes |
| E42 | Two scenarios favor baselines (PBEA limits) | C5/RQ5 | measured | same (O4, C1) | O4 SF: P 739, P-heal 744 vs B5t-100 122; C1 SF: P 1,032 vs B6-block 0 | O4 old worker internally consistent; C1 mapper fault in TCB |
| E43 | Cost of the baselines | C5/RQ3 | measured | same (`poll_cost_us`, profile timing) | B5t poll about 138.8 µs per worker; profile training 6.7 s | Laptop, WSL2; not tuned |
| E44 | Cells for K1 (B0), K2/K3 (B1), K4/K5 (B2) in drift rows, and every cell of the "injected action the policy permits" row, follow from the class mechanism | C5/RQ5 | analytical | `compare.tex` (superscript c), mechanisms in `evaluation/p207/baselines_spec.json` | — (not run in this form); the S1/BT2 rows of the same columns are measured in the effect-family campaigns (205/206 raw) | Mechanism argument only; products (AppArmor, Tetragon, Falco, Progent) not run |
| E45 | Separately managed layers misname the policy behind effects; PBEA evidence answers which policy and which plane | C4/forensics | measured (re-analysis, no new run) | `results/206_electronics_hardening/raw/heal/linux/ops.jsonl.gz` (O2) → `generated/forensics_o2.json`, `forensics_o2.tex` | B3: Q1 wrong for 1,483 of 4,371 effects (34%), all 363 revoked reads misnamed, Q2 not answerable; P: 0 wrong, Q2 answerable for 2,590/2,590 mismatch rejections; P-heal 174/174 | O2 only; investigator uses evidence records alone |
| E46 | Compliance table: SP 800-53 controls with their CSF 2.0 subcategories | compliance | analytical (official mapping) | `raw/compliance/csf2_core_informative_references.xlsx` → `generated/compliance_csf2.json` | e.g. AC-3 → PR.AA-05, PR.DS-10, PR.IR-01; SI-17 → none | ISO/IEC 27001:2022 column waits for the OLIR crosswalk file (author download); supporting evidence, not compliance |
| E47 | Normalization: no pair with different enforced meaning and equal digest | security | measured | `raw/selftest/canon_test.log` (attempt 1: `canon_test_attempt1.log`) | 11/11 tests pass; 512 cases per property test (seed 207); attempt 1: 3 test-design failures, kept | Fields and spellings listed in `selftest_spec.json` |
| E48 | Reloads cannot take effect in the middle of a request | security | measured + analytical | `raw/selftest/race_summary.json`, `race.log`, `race_violations.jsonl` (empty) | 100,000 messages, 1,036 reloads, 8,772 commits; 0 unequal identities, 0 commits forbidden by the named policy | One worker; stdio stream; reload rate 1% |
| E49 | Restart flapping: the retry cap alone does not bound replacements; a token bucket does, at a price in AF | security/resilience | measured | `raw/selftest/flap.jsonl`, `flap.log` (attempt 1: `flap_attempt1_transition.jsonl`) → `selftest_flap.tex` | 160 trials; 5 s at 50 ms: replacements median 93.5 (max 97) with cap vs 7 (max 7) with bucket; AF 639 vs 841; SF 0, missing evidence 0 | Declared amendment: evidence plane flipped (attempt 1 flipped transition plane: 0 replacements, SF 0) |
| E50 | Malformed input: no crash or hang in the request, policy, and inheritance paths | security | measured | `raw/selftest/fuzz_summary.json`, `fuzz_*.log.gz`, `fuzz_corpus.tar.gz` | 4 h per target (cargo-fuzz 0.13.2, rustc nightly 2026-12-04); 126,266,747 inputs (request 98,909,625, policy 16,980,873, inheritance 10,376,249); 0 crashes, 0 hangs (10 s per-input timeout), 0 out-of-memory (2 GB); corpus `raw/selftest/fuzz_corpus.tar.gz` | libFuzzer; request target follows the worker's parse order; same jsonschema version and features as the workspace |
| E51 | Knowing the digest does not bypass the planes | security | measured (existing) + analytical | 205/206 effect-family raw (S1–S4, BT2 carry the current digest; S6, S8 wrong digests) | each blocked by its plane in every trial (Table effects) | The digest is not an authenticator |
| E52 | Resilience table indicators | resilience | measured (existing + 207) | 206 heal corpora, 207 baselines, forensics | Coordinated Protection: SF 0 in bound modes in the drift scenarios outside C1; Substantiated Integrity: first request vs B5t 53.3 ms; Analytic Monitoring: 2,590/2,590 | Element-to-technique assignment is ours |
| E53 | Abstract ≤ 200 words; every table has a reading guide; no "no false positive" claims; no missing macros | — | check | `qa/manuscript_checks.json`, `logs/build_summary.json` | 199 words; 38/38 tables with guides; 0 forbidden claims; 0 undefined references in all editions; 0 missing macros; 0 overfull lines in all four editions | Preprint date remains an author TODO |

## Expected and observed outcomes of the new baselines

The expectations were frozen in `evaluation/p207/baselines_spec.json` (`expected_outcome`) before the
runs; observations come from `generated/baselines_{drift,ops}.json`. Counts are totals over trials.

| Mode | Expected (frozen) | Observed | Agreement |
| --- | --- | --- | --- |
| b5f-100 | D1, D2 fixed after one poll; D3b, D5, D6, O2–O4, C1 missed | D1 SF 90, D2 EM 397 (B3: 1,050 / 4,195); D3b 2,100, D5 540, D6 1,050, O2 362, O3 360, O4 741, C1 1,033 | as expected |
| b5f-1000 | same set, most drift trials end before or soon after the first poll | D1 SF 598, D2 EM 2,483; missed set as b5f-100 | as expected |
| b5t-100 | every plane mismatch and O4 replaced within one poll; C1 missed | SF D1 84, D3b 149, D5 57, D6 86, O2 56, O3 46, O4 122; C1 1,031 | as expected |
| b5t-1000 | same set, longer window | SF D1 576, D3b 1,124, D5 301, D6 542, O4 553 | as expected |
| b6-block | FP-block on catalog read in A2 and after O1–O3 rollouts; D5, O2, O4 revoked reads missed; C1 blocked | FP-block A2 1,050, O1 820, O2 820, O3 220; SF D5 540, O2 360, O4 741; C1 0 | as expected; **not anticipated**: also blocked the forbidden reads of D1, D6, O3 (SF 0) and FP-blocked D2 (1,050), D5 (1,050) and O4 (460) catalog reads, because those scenarios declare v2 |
| b6-alert | same requests alerted, no SF reduction | FP-alert A2 1,050, D2 1,050, D5 1,050, O1 820, O2 820; SF as B3 (within one request) | as expected |
| b6-alert-rt | alerts stop after the first retrain following the first commit | FP-alert A2 540 (18 per trial vs 35) | as expected |
| b6-block-rt | cannot learn the catalog read; FP-block persists | FP-block A2 1,050 | as expected |
| b7 | benign actors (agent, clerk) quarantined after three mismatch rejections; their requests stay rejected after healing | quarantine in every drift trial with mismatches (30/30; 20/20 in O2, O3), always the actor `agent`; FP-block D1 4,139 (4,014 after healing) | **partly**: only `agent` was quarantined. In D1, `clerk` received one identity-mismatch rejection per trial (30 in 30 trials) before the slot was healed, below the three-strike threshold; `agent` received three per trial (90) and was quarantined about 8.2 ms into each trial (raw `drift.jsonl.gz`, mode b7) |
| p, pheal, pplan | as in Task 206 | SF 0 outside C1 and O4; misblame 0; P-plan AF 0 in D3a | as expected |
