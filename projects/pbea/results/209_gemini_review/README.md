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
| `qa/manuscript_checks.json`, `qa/bib_lint.json`, `logs/build_*` | checker (now also compares the declared number of research questions with RQ1–RQn, EN and KO), bibliography lint, build logs |

## Before Task 209 (notes on earlier records; the 204–208 folders are not changed)
- **Push state differs by repository.** The 208 completion report says "not pushed" in its header and "main, push 안 함" in its commit list. For the PBEA repository this was true when written but not at the start of 209: all 208 commits (`20afe23`, `aa1915c`, `c08cfca`, `f5e41f2`, `7b78c80`) are in `origin/main`, and at the start of 209 `HEAD` = `origin/main` = `a445703`. What is not pushed are the two local repositories that have no remote: `papers` (`41c6413` W06, `5465eb7` D19) and `submission` (`091e0f6`). They are backed up as git bundles (`goat_bank/backups/pbea_manuscript`, latest heads in `logs/start_state.txt`). A private remote for `submission` is decision D2.
- The 208 README header lists claims "E54–E65"; the 208 matrix also has E66 (OpenBSD subset) and E67 (D19 renewal direction).
- Seven derivative-project commits (open_banking, swarm_drones, cloud_pbea documents) follow `7b78c80` on `main`. They change no PBEA path (`crates`, `projects/pbea`, `Cargo.*`, `docs/work_reports/pbea`). Decision D20: the author works on `main` without other projects until the paper is frozen; the release/Zenodo snapshot then contains the source and the needed data, and a copy of the archive goes to `projects/pbea/submission/` (not committed to git because of its size).
- The 208 validator was rerun in WSL at the start of 209 and passed (the `EOFError` in the review environment came from a remote mount).
