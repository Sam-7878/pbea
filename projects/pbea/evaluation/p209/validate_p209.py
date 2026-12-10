#!/usr/bin/env python3
"""Task 209 validator.

Checks
  campaign/combined-nb-{drift,ops}: the Task 208 checks (completeness against the
      family, one clean committed source per corpus, request rows per trial,
      field shape, no effect without evidence, 208 spec and blame spec hashes)
      plus the 209 spec hash recorded by run_p209;
  model: TLC results of the extended model (spec and runner hashes equal to the
      committed files, one run per frozen check, every outcome as expected, a log per run);
  mapper: the mapper size recomputed from the current source equals the stored one;
  recompute: combined_nb.json and model_check_209.json regenerated from raw in a
      temporary copy are byte-identical to the stored files.

usage: validate_p209.py RESULTS_DIR
"""
from __future__ import annotations

import hashlib
import json
import pathlib
import subprocess
import sys
import tempfile

HERE = pathlib.Path(__file__).resolve().parent
for d in ("p205", "p206", "p207", "p208"):
    sys.path.insert(0, str(HERE.parent / d))
sys.path.insert(0, str(HERE))
import validate_p208 as v8  # noqa: E402
from rawio import exists, lines, meta_path  # noqa: E402

SPEC209_PATH = HERE / "campaign_spec_209.json"
SPEC209 = json.loads(SPEC209_PATH.read_text())
v8.SPEC["families"].update(SPEC209["families"])
MODEL_SPEC = HERE.parent / "p206/model/PBEABinding.tla"
MODEL_RUNNER = HERE / "run_model_209.py"


def sha(p):
    return hashlib.sha256(pathlib.Path(p).read_bytes()).hexdigest()


def validate_combined(rows, meta, fam):
    e = v8.validate_campaign(rows, meta, fam)
    if meta.get("spec209_sha256") != sha(SPEC209_PATH):
        e.append(f"campaign/{fam}: 209 spec hash differs from the committed campaign_spec_209.json")
    if meta.get("modes") != SPEC209["families"][fam]["modes"]:
        e.append(f"campaign/{fam}: modes in meta differ from the spec")
    return e


def expected_checks():
    ns = {"__file__": str(MODEL_RUNNER), "__name__": "run_model_209_ref"}
    src = MODEL_RUNNER.read_text().split("\ndef main():")[0]
    exec(compile(src, str(MODEL_RUNNER), "exec"), ns)
    return ns["EXPECTED"]


def validate_model(m, log_dir):
    e = []
    if m.get("spec_sha256") != sha(MODEL_SPEC):
        e.append("model: spec hash differs from the committed PBEABinding.tla")
    if m.get("runner_sha256") != sha(MODEL_RUNNER):
        e.append("model: runner hash differs from the committed run_model_209.py")
    if not v8.clean_commit(m.get("source_commit")):
        e.append(f"model: source commit not a clean full hash: {m.get('source_commit')}")
    exp = [(p, mo, ch) for p, mo, ch, *_ in expected_checks()]
    got = [(r["part"], r["mode"], r["check"]) for r in m.get("runs", [])]
    if got != exp:
        e.append(f"model: runs differ from the frozen list: missing={sorted(set(exp) - set(got))} extra={sorted(set(got) - set(exp))}")
    for r in m.get("runs", []):
        if r.get("outcome") != r.get("expected") or not r.get("matches_expected"):
            e.append(f"model: {r['mode']}/{r['check']} outcome {r.get('outcome')} != expected {r.get('expected')}")
        if log_dir is not None and not (log_dir / f"{r['mode']}_{r['check']}.log").exists():
            e.append(f"model: log missing for {r['mode']}/{r['check']}")
    return e


def validate_mapper(res):
    p = res / "generated/mapper_loc.json"
    if not p.exists():
        return []
    stored = json.loads(p.read_text())
    with tempfile.TemporaryDirectory() as td:
        out = pathlib.Path(td) / "m.json"
        subprocess.run([sys.executable, str(HERE / "mapper_loc.py"), str(out)], check=True, capture_output=True)
        fresh = json.loads(out.read_text())
    e = []
    for k in ("boundaries", "files_sha256", "per_file_non_test"):
        if fresh[k] != stored[k]:
            e.append(f"mapper: {k} differs from a fresh count of the current source")
    return e


def recompute(res):
    e = []
    for part, fname in (("evidence_combined_nb", "combined_nb.json"), ("evidence_model", "model_check_209.json")):
        stored = res / "generated" / fname
        if not stored.exists():
            continue
        with tempfile.TemporaryDirectory() as td:
            tdp = pathlib.Path(td)
            (tdp / "generated/tex").mkdir(parents=True)
            (tdp / "raw").symlink_to(res / "raw")
            ns = {"__file__": str(HERE / f"{part}.py"), "__name__": part}
            exec(compile((HERE / f"{part}.py").read_text(), str(HERE / f"{part}.py"), "exec"), ns)
            ns["build"]({}, tdp, tdp / "generated/tex")
            if (tdp / "generated" / fname).read_text() != stored.read_text():
                e.append(f"recompute: {fname} differs from a fresh computation from raw")
    return e


def main():
    res = pathlib.Path(sys.argv[1]).resolve()
    report = {}
    for fam, f in (("combined-nb-drift", "drift"), ("combined-nb-ops", "ops")):
        p = res / "raw/combined_nb" / f"{f}.jsonl"
        if exists(p):
            report[f"campaign/{fam}"] = validate_combined(lines(p), json.loads(meta_path(p).read_text()), fam)
    mc = res / "raw/model/model_check.json"
    if mc.exists():
        report["model"] = validate_model(json.loads(mc.read_text()), mc.parent)
    report["mapper"] = validate_mapper(res)
    report["recompute"] = recompute(res)
    print(json.dumps(report, indent=1))
    sys.exit(1 if any(report.values()) else 0)


if __name__ == "__main__":
    main()
