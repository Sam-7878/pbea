# Task 209 results — external review (Gemini), closing the gaps the manuscript left open, posting preparation

Work order: `docs/work_reports/pbea/209_gemini_review/PBEA_209_Gemini_Review_Work_Order.md` (review of 208 and of the Gemini review: `208_review_and_gemini_assessment.md`; plan: `209_execution_plan.md`).
Author decisions: `projects/pbea/submission/author_records/209/decisions_209.md`.

## Index (grows as items finish)
| Path | Content |
|---|---|
| `logs/start_state.txt` | HEAD, push state by repository, derivative-project commits, bundle backups, toolchain, Landlock ABI, BTF, Docker, TLC tools, OpenBSD SSH, 208 validator rerun |
| `generated/mapper_loc.json` | W01.3: size of the mapper (rule and boundaries inside the file; `evaluation/p209/mapper_loc.py`) |
| `generated/tex/` | 208 TeX copied unchanged + `numbers_209.tex` (`evaluation/p209/make_evidence_209.py`) |
| `qa/text_changes.md` | W01: every manuscript sentence changed, before and after |
| `qa/number_word_scan.md` | W01.1: number words checked against the source |
| `raw/model/` | W02: TLC on the extended model (`model_check.json`, one `.cfg` and `.log` per check, counterexample traces in the logs) → `generated/model_check_209.json`, `generated/tex/model_check_209.tex` |
| `raw/combined_nb/` | W03: P-heal-nb + B5t campaign (`drift.jsonl.gz` 900 trials, `ops.jsonl.gz` 300 trials, meta, logs, `cpu_probe.log`, `run_all.log`; `ops_attempt1_refused_dirty_tree.log` = first ops start refused because an analysis script was created during the drift family) → `generated/combined_nb.json`, `generated/tex/combined_nb.tex` |
| `claim_evidence_matrix.md` | E68–E77, superseded statements, expected vs observed |
| `qa/manuscript_checks.json`, `qa/bib_lint.json`, `logs/build_*` | checker (now also compares the declared number of research questions with RQ1–RQn, EN and KO), bibliography lint, build logs |

## Before Task 209 (notes on earlier records; the 204–208 folders are not changed)
- **Push state differs by repository.** The 208 completion report says "not pushed" in its header and "main, push 안 함" in its commit list. For the PBEA repository this was true when written but not at the start of 209: all 208 commits (`20afe23`, `aa1915c`, `c08cfca`, `f5e41f2`, `7b78c80`) are in `origin/main`, and at the start of 209 `HEAD` = `origin/main` = `a445703`. What is not pushed are the two local repositories that have no remote: `papers` (`41c6413` W06, `5465eb7` D19) and `submission` (`091e0f6`). They are backed up as git bundles (`goat_bank/backups/pbea_manuscript`, latest heads in `logs/start_state.txt`). A private remote for `submission` is decision D2.
- The 208 README header lists claims "E54–E65"; the 208 matrix also has E66 (OpenBSD subset) and E67 (D19 renewal direction).
- Seven derivative-project commits (open_banking, swarm_drones, cloud_pbea documents) follow `7b78c80` on `main`. They change no PBEA path (`crates`, `projects/pbea`, `Cargo.*`, `docs/work_reports/pbea`). Decision D20: the author works on `main` without other projects until the paper is frozen; the release/Zenodo snapshot then contains the source and the needed data, and a copy of the archive goes to `projects/pbea/submission/` (not committed to git because of its size).
- The 208 validator was rerun in WSL at the start of 209 and passed (the `EOFError` in the review environment came from a remote mount).

## Code versions of the 209 runs
- Model checks: spec and expectations frozen in `3701d34`; run from that commit (TLC 2.19, same `tla2tools.jar` as Task 206).
- Combined-nb campaign: spec and runner frozen in `045685f`. Drift family from `9e63078` (20:29–20:49 KST, 2026-12-09); ops family from `9d3c938` (20:49–20:59). The only change between the two is `evaluation/p209/evidence_combined_nb.py` (analysis, not used by the runner). The raw files were committed by the author in `7deed50` (identical to the files written by the runs).
- The worker was rebuilt with rustc 1.100.1 (Task 208: 1.99.0) after `cargo test --workspace --locked` passed; the binary hash is in each meta file. Results are compared only within the 209 campaign.

## Not run in 209 (decision D21, 2026-12-11)
- W04 (Tetragon as a separately managed policy layer) and W05 (load of a wrong-digest flood) are left to follow-up work. The manuscript states both as not evaluated (9.5, 9.6).

## Regenerate and check (no special hardware)
```sh
R=projects/pbea/results/209_gemini_review
python3 projects/pbea/evaluation/p209/make_evidence_209.py
python3 projects/pbea/evaluation/p209/validate_p209.py $R
python3 -m unittest projects/pbea/evaluation/p209/test_validate_p209.py
PBEA_TASK=209_gemini_review python3 projects/pbea/evaluation/p205/build_papers.py
PBEA_TASK=209_gemini_review python3 projects/pbea/evaluation/p205/check_manuscript.py
```

## Re-run (Linux, Landlock ABI >= 5; TLC tools outside the repository)
```sh
PBEA_JAVA=... PBEA_TLA2TOOLS=... python3 projects/pbea/evaluation/p209/run_model_209.py $R/raw/model      # about 5 min
python3 projects/pbea/evaluation/p209/run_p209.py OUT/drift.jsonl --family combined-nb-drift              # about 20 min
python3 projects/pbea/evaluation/p209/run_p209.py OUT/ops.jsonl --family combined-nb-ops                  # about 10 min
```
