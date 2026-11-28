# Task 205 results — Preprints.org edition and Electronics preparation

Work order: `docs/work_reports/pbea/205/PBEA_205_Preprint_Electronics_Work_Order.md`.
Completion status of W00–W14 and open author gates: [completion_report.md](completion_report.md).

## Index
| Path | Content |
|---|---|
| `logs/start_state.txt` | HEAD, toolchain, GPU, Landlock ABI, OpenBSD reachability at start |
| `logs/` | build, test, clippy, campaign logs |
| `raw/effects/linux/` | W05 effect families S0–S8, BT1, BT2 × 5 modes × 30 (1,800 trials) |
| `raw/binding_v2/linux/` | W03 drift scenarios A1–C1 × {B3, P} × 30 (5,940 request rows, full evidence); `linux_run1/` = earlier identical run without full evidence records |
| `raw/drift/linux/` | W06 time-based policy-lifecycle scenarios O1–O7 × {B3, P} × 20 |
| `raw/perf_v2/linux/` | W04 benchmark blocks (20 per cell, raw ns samples and empty timers) |
| `raw/agent/linux/` | W07 agent case study: per-call rows, per-episode rows, verbatim transcripts, model digests; `linux_attempt1/` = first run (Ministral textual tool calls not parsed) retained |
| `generated/` | `metrics.json`, `drift_metrics.json`, `agent_metrics.json`, `tex/*.tex` (tables, `numbers.tex` macros, evidence example) |
| `qa/` | `manuscript_checks.json`, `source_split_diff.txt` (page images: `projects/pbea/papers/build/205_preprint_electronics/qa_*`, not in git) |
| `projects/pbea/papers/build/205_preprint_electronics/output/` | built PDFs (local only; paper images and PDFs are not committed) |
| `packages/` | `preprints_v1.zip`, `pbea-205-reproduction.tar.gz`, `package_report.json` |
| `manifests/` | SHA-256 manifest of this folder (excluding packages and page images) |
| `literature/`, `literature_log.md` | W09 verification records and generated bibliography |
| `compliance/`, `compliance_mapping.md` | W08 NIST SP 800-53 Rev. 5 control extract (OSCAL 5.2.0) and mapping |
| `claim_evidence_matrix.md` | claims → raw evidence → restriction |
| `submission/` | preprint checklist, cover-letter draft, Special Issue pre-inquiry draft (authors send) |

## Regenerate everything from raw (no special hardware)
```sh
R=projects/pbea/results/205_preprint_electronics
python3 projects/pbea/evaluation/p205/validate_p205.py $R
python3 projects/pbea/evaluation/p205/analyze_drift.py $R
python3 projects/pbea/evaluation/agent_case/analyze_agent.py $R
python3 projects/pbea/evaluation/p205/analyze_p205.py $R
python3 projects/pbea/evaluation/p205/make_numbers.py $R
/mnt/d/_Work/goat_bank/.venv_cuda/bin/python projects/pbea/evaluation/p205/make_figures.py $R projects/pbea/papers/shared/figures
python3 projects/pbea/evaluation/p205/build_papers.py          # add --final once author gates are resolved
python3 projects/pbea/evaluation/p205/check_manuscript.py
python3 projects/pbea/evaluation/p205/render_qa.py          # page images -> projects/pbea/papers/build (git-ignored)
python3 projects/pbea/evaluation/p205/package_p205.py
```

## Re-run campaigns
Commit first (runners refuse a dirty source tree), then `cargo build --release -p poa-verifier-example --bins`, then
`run_scenarios.py`, `run_binding.py`, `run_drift.py`, `run_perf.py` (Linux with Landlock ABI ≥ 5), and
`agent_case/run_agent.py` (private Ollama on 127.0.0.1:11437 with the model store under `~/.local/share/uir_qwen/models/m20`;
the harness sets `OLLAMA_NOPRUNE=1` and never modifies the store). The same runners work on OpenBSD 7.9 once the VM is reachable
(policies are generated with `os_backend=openbsd`).

## Environment notes
- The MDPI class needs `soul.sty`; the build script adds an extracted official Ubuntu `texlive-plain-generic` tree under
  `/tmp/pbea-tex-tree` (deb SHA-256 `3ee37da1…e619`) to `TEXINPUTS`. System TeX is unchanged.
- GPU: RTX 4070 Laptop (8 GB); the RTX 3090 was not connected during this task, so Ministral 3 14B and Qwen3.8-27B ran with partial CPU offload.
