# Task 207 results — comparison with existing defenses, attacks on PBEA itself, review edition

Work order: `docs/work_reports/pbea/207_prof_review/PBEA_207_Prof_Review_Work_Order.md`.
Status of W00–W09 and open author items: [completion_report.md](completion_report.md).
Claims and their evidence: [claim_evidence_matrix.md](claim_evidence_matrix.md) (E37–E53; E1–E36 in the 205 and 206 folders).

## Index
| Path | Content |
|---|---|
| `logs/start_state.txt` | HEAD, toolchain, platform at start |
| `logs/` | build logs and `build_summary.json` |
| `raw/baselines/linux/` | B3, B5f, B5t, B6, B7, P, P-heal, P-plan: drift scenarios A1, A2, D1–D6, C1 × 13 modes × 30 and O1–O4 × 13 × 20 (`drift.jsonl.gz`, `ops.jsonl.gz`, meta, logs); B6 profile and its training rows |
| `raw/selftest/` | T-canon logs (attempt 1 kept), T-race summary and log, T-flap (`flap.jsonl`; attempt 1 with the transition plane kept), T-fuzz logs (`fuzz_*.log.gz`), corpus (`fuzz_corpus.tar.gz`), and `fuzz_summary.json` |
| `raw/compliance/` | public NIST sources: CSF 2.0 informative references, CSF 1.1 → 800-53 mapping, SP 800-160 Vol. 2 Rev. 1 |
| `literature/` | verified bibliography and check records for the new related work |
| `generated/` | `baselines_{drift,ops}.json`, `forensics_o2.json`, `compliance_csf2.json`, `tex/` (tables and `numbers_207.tex`; the 206 tables are copied unchanged) |
| `qa/manuscript_checks.json` | abstract length, missing macros, internal terms, table reading guides, forbidden claims |
| `packages/`, `manifests/` | reproduction package report and SHA-256 manifest |
| `projects/pbea/papers/build/207_prof_review/output/` | built PDFs `pbea_207_{preprint,electronics,korean,supplement}.pdf` (local only, not committed) |

The 204–206 results folders and their raw data are read-only; Task 207 reads the 206 ops corpus for the
forensics re-analysis and copies the 206 generated tables.

## Regenerate from raw (no special hardware)
```sh
R=projects/pbea/results/207_prof_review
python3 projects/pbea/evaluation/p207/validate_p207.py $R
python3 -m unittest projects/pbea/evaluation/p207/test_validate_p207.py
python3 projects/pbea/evaluation/p207/make_evidence_207.py
PBEA_TASK=207_prof_review python3 projects/pbea/evaluation/p205/build_papers.py   # add --final once author items are resolved
PBEA_TASK=207_prof_review python3 projects/pbea/evaluation/p205/check_manuscript.py
python3 projects/pbea/evaluation/p207/package_p207.py
```

## Re-run the campaigns (Linux, Landlock ABI ≥ 5; runners refuse a dirty tree)
```sh
O=OUT/baselines/linux   # a new folder; the drift run trains the B6 profile and writes profile.json next to drift.jsonl
python3 projects/pbea/evaluation/p207/run_baselines.py $O/drift.jsonl --family drift
python3 projects/pbea/evaluation/p207/run_baselines.py $O/ops.jsonl --family ops --profile $O/profile.json
cargo test -p poa-protocol --test canon_207
python3 projects/pbea/evaluation/p207/selftest_race.py OUT/selftest
python3 projects/pbea/evaluation/p207/selftest_flap.py OUT/selftest/flap.jsonl
python3 projects/pbea/evaluation/p207/run_fuzz.py OUT/selftest          # needs cargo-fuzz and a nightly toolchain; 4 h per target
```
