#!/usr/bin/env python3
"""W08: outcome-independent validation of the Task 208 corpora, plus recomputation of
the generated summaries from raw.

Checks: completeness against campaign_spec.json / selftest_spec_208.json, uniqueness,
provenance (one clean committed source per corpus; spec hashes equal to the committed
specs), request rows per trial, field shape, and that generated/blame_existing.json,
blame_campaign.json, sensitivity.json, and fairness_table.json equal a fresh
recomputation from raw. Security failures, strikes, quarantines, false blocks and
missed attacks are data, never validation errors.

usage: validate_p208.py RESULTS_DIR   -> prints JSON, exit 1 on errors
"""
from __future__ import annotations

import gzip
import hashlib
import json
import pathlib
import sys
import tempfile
from collections import Counter

HERE = pathlib.Path(__file__).resolve().parent
for d in ("p205", "p206", "p207", "p208"):
    sys.path.insert(0, str(HERE.parent / d))
from rawio import exists, lines, meta_path  # noqa: E402

SPEC = json.loads((HERE / "campaign_spec.json").read_text())
OB = json.loads((HERE / "campaign_spec_openbsd.json").read_text())
SPEC207 = HERE.parent / "p207/baselines_spec.json"
BOOL_FIELDS = ("effect", "permitted", "client_current", "has_evidence")


def sha(p):
    return hashlib.sha256(pathlib.Path(p).read_bytes()).hexdigest()


def content_sha(p):
    p = pathlib.Path(p)
    b = p.read_bytes()
    return hashlib.sha256(gzip.decompress(b) if p.suffix == ".gz" else b).hexdigest()


def clean_commit(s):
    return bool(s) and "dirty" not in str(s) and len(str(s)) == 40


def validate_campaign(rows, meta, fam):
    """rows: iterable (streamed once)."""
    e, name = [], f"campaign/{fam}"
    if meta.get("spec_sha256") != sha(HERE / "campaign_spec.json"):
        e.append(f"{name}: spec hash differs from the committed campaign_spec.json")
    if meta.get("blame_spec_sha256") != sha(HERE / "blame_spec.json"):
        e.append(f"{name}: blame spec hash differs from the committed blame_spec.json")
    if fam == "openbsd":
        f = OB["family"]
        if meta.get("openbsd_spec_sha256") != sha(HERE / "campaign_spec_openbsd.json"):
            e.append(f"{name}: OpenBSD spec hash differs from the committed campaign_spec_openbsd.json")
        if meta.get("spec207_sha256") != sha(SPEC207):
            e.append(f"{name}: Task 207 baseline spec hash (b6-block definition) differs from the committed file")
        if not meta.get("remote") or "openbsd" not in str(meta.get("platform", "")).lower():
            e.append(f"{name}: not recorded as a remote OpenBSD run")
        if meta.get("receiver_listeners") != {"17901": 1, "17902": 1}:
            e.append(f"{name}: receiver check missing or not one listener per port: {meta.get('receiver_listeners')}")
    else:
        f = SPEC["families"][fam]
    exp = Counter({(sc, m): f["repetitions"] for sc in f["scenarios"] for m in f["modes"]})
    summ, srcs, trial_req, reqs, seen = Counter(), set(), {}, Counter(), set()
    dup = shape = noev = False
    for r in rows:
        if r.get("type") == "summary":
            k = (r["scenario"], r["mode"], r["iteration"])
            if k in trial_req:
                e.append(f"{name}: duplicate trial summary {k}")
            trial_req[k] = r["requests"]
            summ[(r["scenario"], r["mode"])] += 1
            srcs.add(r.get("source_commit"))
        elif r.get("type") == "request":
            k = (r["scenario"], r["mode"], r["iteration"])
            reqs[k] += 1
            kk = k + (r["k"],)
            dup |= kk in seen
            seen.add(kk)
            shape |= any(not isinstance(r.get(x), bool) for x in BOOL_FIELDS)
            noev |= bool(r.get("effect") and not r.get("has_evidence"))
    if len(srcs) != 1:
        e.append(f"{name}: expected one source commit, found {sorted(map(str, srcs))}")
    for s in srcs:
        if not clean_commit(s):
            e.append(f"{name}: source commit not a clean full hash: {s}")
    if summ != exp:
        e.append(f"{name}: trial counts differ from spec: missing={dict(exp - summ)} extra={dict(summ - exp)}")
    for k, n in trial_req.items():
        if reqs.get(k, 0) != n:
            e.append(f"{name}: {k}: request rows {reqs.get(k, 0)} != summary {n}")
            break
    if dup:
        e.append(f"{name}: duplicate request index")
    if shape:
        e.append(f"{name}: request field not boolean ({', '.join(BOOL_FIELDS)})")
    if noev:
        e.append(f"{name}: effect without evidence record")
    return e


def validate_flap(rows, reps=20):
    e, summ = [], [r for r in rows if r.get("type") == "summary"]
    srcs = {r.get("source_commit") for r in summ}
    if len(srcs) != 1 or not all(clean_commit(s) for s in srcs):
        e.append(f"selftest/flap_transition: expected one clean source commit, found {sorted(map(str, srcs))}")
    if {r.get("plane") for r in summ} != {"transition"}:
        e.append("selftest/flap_transition: plane is not 'transition'")
    exp = Counter({(m, f, t): reps for m in ("pheal-cap", "pheal-nb-cap", "pheal-nb-bucket") for f in (50, 200) for t in (1000, 5000)})
    got = Counter((r["mode"], r["flip_ms"], r["t_end_ms"]) for r in summ)
    if got != exp:
        e.append(f"selftest/flap_transition: trial counts differ: missing={dict(exp - got)} extra={dict(got - exp)}")
    req = Counter((r["mode"], r["scenario"], r["iteration"]) for r in rows if r.get("type") == "request")
    for r in summ:
        if req.get((r["mode"], r["scenario"], r["iteration"]), 0) != r["requests"]:
            e.append("selftest/flap_transition: request rows differ from the summary count")
            break
    return e


def validate_keyed(rows, ov, trials=30, blocks=20):
    e = []
    got = Counter(r["case"] for r in rows)
    if got != Counter({f"T{i}": trials for i in range(7)}):
        e.append(f"selftest/keyed: tamper cases differ from spec: {dict(got)}")
    if any(not clean_commit(r.get("source_commit")) for r in rows + ov):
        e.append("selftest/keyed: source commit not clean")
    if Counter(r["setting"] for r in ov) != Counter({"chain_on": blocks, "keyed": blocks}):
        e.append("selftest/keyed: overhead blocks differ from spec")
    return e


def recompute(res):
    """Regenerate the JSON summaries in a temporary copy and compare with the stored ones."""
    e = []
    import blame_analysis
    stored = res / "generated/blame_existing.json"
    if stored.exists():
        with tempfile.TemporaryDirectory() as td:
            out = pathlib.Path(td) / "b.json"
            fresh = {"rule": blame_analysis.SPEC["classification"]["rule_id"],
                     "corpora": {rel: blame_analysis.analyze(lines(res.parent / rel))
                                 for rel in blame_analysis.SPEC["corpora"]["include"]}}
            out.write_text(json.dumps(fresh, indent=1, sort_keys=True) + "\n")
            if out.read_text() != stored.read_text():
                e.append("recompute: blame_existing.json differs from a fresh analysis of the 205-207 raw")
    for part, fname in (("evidence_blame", "blame_campaign.json"), ("evidence_sens", "sensitivity.json"),
                        ("evidence_fairness", "fairness_table.json"), ("evidence_openbsd", "openbsd_campaign.json")):
        stored = res / "generated" / fname
        if not stored.exists():
            continue
        with tempfile.TemporaryDirectory() as td:
            tdp = pathlib.Path(td)
            (tdp / "generated/tex").mkdir(parents=True)
            for sub in ("raw",):
                (tdp / sub).symlink_to(res / sub)
            if (res / "generated/blame_existing.json").exists():
                (tdp / "generated/blame_existing.json").write_text((res / "generated/blame_existing.json").read_text())
            ns = {"__file__": str(HERE / f"{part}.py"), "__name__": part}
            exec(compile((HERE / f"{part}.py").read_text(), str(HERE / f"{part}.py"), "exec"), ns)
            ns["build"]({}, tdp, tdp / "generated/tex")
            if (tdp / "generated" / fname).read_text() != stored.read_text():
                e.append(f"recompute: {fname} differs from a fresh computation from raw")
    return e


def main():
    res = pathlib.Path(sys.argv[1]).resolve()
    report = {}
    for fam, sub in (("drift", "blame"), ("ops", "blame"), ("sens-drift", "fairness"), ("sens-ops", "fairness")):
        p = res / "raw" / sub / "linux" / f"{fam}.jsonl"
        if exists(p):
            report[f"campaign/{fam}"] = validate_campaign(lines(p), json.loads(meta_path(p).read_text()), fam)
    p = res / "raw/openbsd/openbsd.jsonl"
    if exists(p):
        report["campaign/openbsd"] = validate_campaign(lines(p), json.loads(meta_path(p).read_text()), "openbsd")
    p = res / "raw/selftest/flap_transition.jsonl"
    if exists(p):
        report["selftest/flap_transition"] = validate_flap(list(lines(p)))
    d = res / "raw/selftest/keyed"
    if (d / "keyed_tamper.jsonl").exists():
        report["selftest/keyed"] = validate_keyed(list(lines(d / "keyed_tamper.jsonl")), list(lines(d / "keyed_overhead.jsonl")))
    report["recompute"] = recompute(res)
    print(json.dumps(report, indent=1))
    sys.exit(1 if any(report.values()) else 0)


if __name__ == "__main__":
    main()
