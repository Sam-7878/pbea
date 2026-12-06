# Task 208 results — blame scope, fairness of the comparison, keyed evidence, pre-submission fixes

Work order: `docs/work_reports/pbea/208/PBEA_208_Pre_Submission_Work_Order.md` (review: `207_review_and_208_assessment.md`).
Status and open author items: [completion_report.md](completion_report.md). Claims: [claim_evidence_matrix.md](claim_evidence_matrix.md) (E54–E65).

## Index
| Path | Content |
|---|---|
| `logs/start_state.txt` | HEAD, push state, papers/submission HEADs, toolchain, Landlock ABI, BTF, GPUs, OpenBSD SSH result at start |
| `logs/` | build logs, `build_summary.json` (pages, reruns, BibTeX warnings, PDF titles) |
| `raw/blame/linux/` | blame and combined-mode campaign: drift A2, D1–D7, C1 × 9 modes × 30; O1–O4 × 9 × 20 (`drift.jsonl.gz`, `ops.jsonl.gz`, meta, logs) |
| `raw/fairness/linux/` | parameter sensitivity: A2, D1, D5 × 14 variants × 30; O1, O4 × 14 × 20; B6 profiles t5/t30 from one 30-run training (`profile.json`, `profile_training.jsonl.gz`) |
| `raw/selftest/` | T-flap on the transition plane (`flap_transition.jsonl.gz`, request rows kept); keyed evidence chain (`keyed/`, with random test keys; `keyed/attempt1_mac_in_hash/` = invalid first run, kept) |
| `raw/openbsd/` | W06 comparison subset on OpenBSD 7.9 (remote mode): A2, D1, D3b, D5 × 6 modes × 10 (`openbsd.jsonl.gz`, meta with the receiver check, B6 `profile.json` from 5 training runs, `run.log`, `cpu_probe.log`) |
| `raw/products/` | Falco and Tetragon feasibility on WSL2 (commands, image digests, logs, policy) |
| `raw/cpu_probe.log`, `raw/run_all.log` | load average during the campaigns; order and end times |
| `generated/` | `blame_existing.json` (205–207 raw), `blame_campaign.json`, `openbsd_campaign.json`, `fairness_table.json` (207 raw), `sensitivity.json`, `tex/` (208 tables and `numbers_208.tex`; 205–207 tables copied unchanged) |
| `literature/` | bibliography corrections and the URL check behind the access dates |
| `qa/` | `manuscript_checks.json` (all checks passed), `bib_lint.json` |
| `packages/`, `manifests/` | reproduction package report and SHA-256 manifest |
| `projects/pbea/papers/build/208_pre_submission/output/` | `pbea_208_{preprint,electronics,korean,supplement}.pdf` (local only, not committed) |

## Before Task 208 (notes on earlier records; the earlier folders are not changed)
- Push state: at the start of 208 (2026-12-06 12:23 KST) `origin/main` equalled local `main` (`e3054b4`); the work order, written earlier that morning, saw the remote three commits behind. The 207 completion report's "not pushed" was true when it was written.
- The 207 README does not list the ISO crosswalk file in `raw/compliance/`: `sp800-53r5-to-iso-27001-mapping-2022-OLIR-2023-10-12-UPDATED.xlsx`, SHA-256 `e631de234a1fac057991773f015c221226940540f5602e1b70a3768eaff5cbd9` (documented in `results/207_prof_review/raw/compliance/README.md`).
- The 207 reproduction package was built from `ce51fca`, before the final title and the PDF naming rule; the 208 package replaces it for release.

## Code versions of the 208 campaigns
Each corpus records one clean source commit (validator-checked): drift `844fb8c`, ops and sens-drift `7443e53`, sens-ops `c81e9e9`, T-flap `b6b5c7e`, keyed chain `f60320b` (attempt 1: `b6b5c7e`), OpenBSD subset `20afe23` (harness change only: stale receiver cleanup and check; the worker source is unchanged and was built on the guest). Between `844fb8c` and `b6b5c7e` the only change to files the campaigns use is the new `evidence_signer` binary; the worker binary hash is identical in every meta file.

## Regenerate from raw (no special hardware)
```sh
R=projects/pbea/results/208_pre_submission
python3 projects/pbea/evaluation/p208/blame_analysis.py projects/pbea/results
python3 projects/pbea/evaluation/p208/make_evidence_208.py
python3 projects/pbea/evaluation/p208/validate_p208.py $R
python3 -m unittest projects/pbea/evaluation/p208/test_validate_p208.py projects/pbea/evaluation/p208/test_supervisor_nb.py
python3 projects/pbea/evaluation/p208/bib_lint.py projects/pbea/papers/references_208.bib --cited-from projects/pbea/papers/shared projects/pbea/papers/korean projects/pbea/papers/preprints projects/pbea/papers/mdpi_electronics projects/pbea/papers/supplement --json $R/qa/bib_lint.json
PBEA_TASK=208_pre_submission python3 projects/pbea/evaluation/p205/build_papers.py   # add --final once author items are resolved
PBEA_TASK=208_pre_submission python3 projects/pbea/evaluation/p205/check_manuscript.py
python3 projects/pbea/evaluation/p208/package_p208.py
```

## Re-run the campaigns (Linux, Landlock ABI ≥ 5; runners refuse a dirty tree; nothing else should run meanwhile)
```sh
cargo test --workspace --locked && cargo build --release --locked -p poa-verifier-example --bins
bash projects/pbea/evaluation/p208/run_all_208.sh       # writes into $R/raw (about 2.5 h)
python3 projects/pbea/evaluation/p208/run_keyed_chain.py OUT/keyed
# OpenBSD subset (remote mode; worker source on the guest, SSH key in an agent)
PBEA_REMOTE=user@guest PBEA_REMOTE_SRC=/path/on/guest python3 projects/pbea/evaluation/p208/run_p208.py OUT/openbsd.jsonl --family openbsd   # about 7 min
```
