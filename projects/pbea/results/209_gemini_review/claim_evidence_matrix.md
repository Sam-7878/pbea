# Claim–evidence matrix (Task 209)

Every quantitative claim in the manuscript is a `\V{...}` macro generated from raw files
(`evaluation/p209/make_evidence_209.py` → `generated/tex/numbers_209.tex`; the 205–208 values come from the
copied, unchanged `numbers*.tex`). Rows E1–E67 are in the 205–208 matrices; their raw data are unchanged.
Paths are relative to `results/209_gemini_review/` unless stated otherwise. `evaluation/p209/validate_p209.py`
recomputes `combined_nb.json`, `model_check_209.json` and the mapper size from raw/source and compares them
(all equal on 2026-12-11).

**Kind.** *measured*: counted from raw records. *model-checked*: TLC on the finite model. *analytical*: follows
from the code or the mechanism and was not run in this form. *not evaluated*: stated as future work.

| ID | Claim (manuscript wording, abbreviated) | Section | Kind | Evidence (raw → generated) | Observed | Restriction |
| --- | --- | --- | --- | --- | --- | --- |
| E68 | Five research questions (not four) | 1 | check | `qa/manuscript_checks.json` (`rq_count`, EN and KO) | declared 5 = listed 5 in both editions | — |
| E69 | Algorithm 1: P-heal-nb does not count a digest mismatch; file, network and helper operations run without a candidate under the kernel plan, and a kernel denial ends in Abort | 4.2, Alg. 1 | analytical (code) | `crates/poa-verifier-example/src/p205.rs` (`effect()`: `read_document`, `send_report`, `write_report`, `run_helper` direct; `reserve`/`cancel` via `domain_with_ledger`), mode `pnb` | as written | — |
| E70 | A send that happened is not undone when a later step aborts | 2, 9.6 | measured (archived corpus) | `results/204_Astra_review/generated/metrics.json`, case `BOUND-send-before-abort` (probe `src/bin/mdpi_probe.rs`) | full-pbea and unbound: 30/30 sends received, outcome abort 30/30, domain changed 0/30 | Earlier worker (204); outbox/saga not evaluated |
| E71 | The mapper is small (\V{map9.loc.translation} lines translate, \V{map9.loc.install} with installation); the self-test uses a fixed test policy and does not check deployed plans | 3.2, 6, 9.6 | measured (line count) + analytical | `generated/mapper_loc.json` (`evaluation/p209/mapper_loc.py`, rule stated in the file); `crates/poa-sandbox/src/bin/linux_sandbox_selftest.rs` | 158 / 560 lines (non-blank, non-comment, without tests) | tokei/cloc not available on this host; independent re-derivation of the plan is future work |
| E72 | Flood of wrong digests: load is one evidence record per rejection and one comparison in the supervisor; per-actor rate limit not evaluated | 9.5 | analytical + not evaluated | `evaluation/p208/supervisor_nb.py` (`observe`), worker evidence per request | — | W05 not run (D21) |
| E73 | Linux seccomp filter is a class-based deny-list; combining with a binary-analysis allowlist (sysfilter) not evaluated | 6 | analytical + not evaluated | `crates/poa-sandbox/src/linux.rs` (`apply_seccomp`) | — | — |
| E74 | Table 9 does not count B7's own quarantines; B7 quarantined `agent` in every D1, D3b, D5 trial | 8.4, Table 9 caption | measured | `results/208_pre_submission/raw/blame/linux/drift.jsonl.gz` (summary `quarantined`, mode b7) | D1, D2, D3a, D3b, D5, D6: `agent` 30/30 | 208 corpus |
| E75 | Model checking with P-heal-nb: all \V{mc9.runs.total} outcomes as frozen; P and P-heal blame a current client; P-heal does not converge on a drifted transition plane; P-heal-nb keeps safety, no blame, no needless replacement and converges | 5.4, Suppl. model section and table | model-checked | `raw/model/` (`model_check.json`, 18 `.cfg`/`.log`, traces) → `generated/model_check_209.json`, `generated/tex/model_check_209.tex` (values `mc9.*`) | 18/18 as expected; regression 11/11 unchanged; counterexamples: NoBlameCurrentClient 2 states (client and declaration v2, worker v1), ConvergeNB 4 states (transition plane of one slot reloaded to v1p) | Finite abstraction (2 slots, 3 versions, ≤ 2 operator actions); not a proof of the Rust code |
| E76 | P-heal-nb with the B5t poll: O4 revoked reads fall to about the B5t level and nobody is quarantined; other drift SF 0, EM 0, AF close to P-heal-nb; 1 s poll helps less | 8.7, Suppl. Table (`tab:s-combined-nb`) | measured | `raw/combined_nb/{drift,ops}.jsonl.gz` (+ meta, logs, `cpu_probe.log`) → `generated/combined_nb.json`, `generated/tex/combined_nb.tex` (values `cn9.*`) | O4: P-heal-nb 741 → with 0.1 s poll 117 (B5t 122, P-heal+B5t 105); quarantines 0 (P-heal+B5t: 40 outdated in O4, 43 deployment in D7); outdated-client rejections 2,181 in O4 without strikes; D7 AF 193 (P-heal-nb 200); 1 s poll: O4 SF 579 | Separate campaign, not pooled with 208; drift 900 trials from `9e63078`, ops 300 trials from `9d3c938` (only an analysis script differs) |
| E77 | Tetragon not run as a separately managed layer; blocking would kill the worker on this kernel; future work | 9.6 | not evaluated (feasibility measured in 208) | `results/208_pre_submission/raw/products/feasibility.md` | Sigkill works, Override and BPF-LSM unavailable | W04 not run (D21) |

## Superseded statements

| Earlier row | Earlier wording | Now | Rows |
| --- | --- | --- | --- |
| 208 E59 (last sentences of 8.7) | "P-heal-nb's handling of digest mismatches would avoid this quarantine, but we did not measure the two together" | Measured | E76 |
| 206 E30 (5.4 model checking) | Eleven checks; convergence with the exception "client # w[s].t" | Same eleven checks rerun on the extended model (unchanged), plus seven checks for blame and for convergence without the D7 exception | E75 |
| 208 text (Section 2 and 9.6) | "a permitted network send made before a later abort stays visible, as our earlier evaluation observed" | Stated with the case it refers to | E70 |
| 208 text (3.2) | "The mapper is small and is checked against the running kernel by a self-test" | Size given; self-test scope stated | E71 |

## Expected and observed (209)

Expectations were frozen in `evaluation/p209/run_model_209.py` (W02) and `evaluation/p209/campaign_spec_209.json` (W03) and committed before the runs (`3701d34`, `045685f`).

| Item | Expected (frozen) | Observed | Agreement |
| --- | --- | --- | --- |
| Model regression (11 checks of 206) | outcomes as in 206 | as in 206 | as expected |
| Model: P, P-heal NoBlameCurrentClient | violated | violated (2-state counterexample) | as expected |
| Model: P-heal-nb safety + NoBlameCurrentClient + NoNeedlessHeal | holds | holds | as expected |
| Model: P-heal NoNeedlessHeal | holds | holds | as expected |
| Model: P-heal ConvergeNB | violated | violated (D7-like reload) | as expected |
| Model: P-heal-nb ConvergeNB, Converges | holds | holds | as expected |
| P-heal-nb+B5t 0.1 s, O4 | SF about the B5t level (208: 116–129); no legitimate quarantine; outdated-client rejections without strikes | SF 117 (B5t 122); 0 quarantines; 2,181 rejections, 0 strikes | as expected |
| P-heal-nb+B5t 0.1 s, other scenarios | O1, O2, D1, D3b, D5, D7: SF 0, EM 0, no quarantine, AF comparable to P-heal-nb; C1 missed; A2 no failures | as expected (D7 AF 193 vs 200) | as expected |
| P-heal-nb+B5t 1 s, O4 | SF falls only to about the P-heal+B5t-1000 level (208: 431); no legitimate quarantine | SF 579; 0 quarantines | **partly**: quarantine-free as expected, but the revoked reads fell less than the 208 P-heal+B5t-1000 level (different campaigns; P-heal+B5t-1000 was not rerun here) |
| P-heal-nb, P-heal+B5t 0.1 s, B5t 0.1 s | as in 208 | O4 SF 741 / 105 / 122; quarantines in O1, O4, D3b, D7 for the two strike modes | as expected |
