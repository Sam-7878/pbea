#!/usr/bin/env python3
"""W08: outcome-independent validation of the Task 207 corpora.

Checks completeness against the frozen specifications (baselines_spec.json,
selftest_spec.json), uniqueness, provenance (one clean committed source per
corpus, spec hash equal to the committed spec) and field shape. Security
failures, false blocks, alerts, quarantines, misblame, replacements, test
failures and fuzz crashes are data, never validation errors.

usage: validate_p207.py RESULTS_DIR   -> prints JSON, exit 1 on errors
"""
from __future__ import annotations

import gzip
import hashlib
import json
import pathlib
import re
import sys
from collections import Counter

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "p206"))
from rawio import exists, lines, meta_path  # noqa: E402

SPEC_BL = json.loads((HERE / "baselines_spec.json").read_text())
SPEC_ST = json.loads((HERE / "selftest_spec.json").read_text())
BOOL_FIELDS = ("effect", "permitted", "client_current", "has_evidence", "misblame")


def sha(p):
    return hashlib.sha256(pathlib.Path(p).read_bytes()).hexdigest()


def content_sha(p):
    """Hash of the content; *.gz files are hashed after decompression (rawio stores large JSONL gzip-compressed)."""
    p = pathlib.Path(p)
    b = p.read_bytes()
    return hashlib.sha256(gzip.decompress(b) if p.suffix == ".gz" else b).hexdigest()


def clean_commit(s):
    return bool(s) and "dirty" not in str(s) and len(str(s)) == 40


def validate_baselines(rows, meta, fam, profile_training=None):
    """rows: any iterable (streamed once)."""
    e = []
    name = f"baselines/{fam}"
    if meta.get("spec_sha256") != sha(HERE / "baselines_spec.json"):
        e.append(f"{name}: spec hash differs from the committed baselines_spec.json")
    if meta.get("base_spec_sha256") != sha(HERE.parent / "p206" / "scenarios_heal.json"):
        e.append(f"{name}: base spec hash differs from the committed p206/scenarios_heal.json")
    if profile_training is not None and meta.get("profile_training_sha256") != content_sha(profile_training):
        e.append(f"{name}: profile training hash differs from the stored profile_training file")
    f = SPEC_BL["families"][fam]
    exp = Counter({(sc, m): f["repetitions"] for sc in f["scenarios"] for m in SPEC_BL["modes"]})
    summ, srcs = Counter(), set()
    trial_req, reqs, keys_seen = {}, Counter(), set()
    dup_req = shape = effect_noev = False
    for r in rows:
        if r["type"] == "summary":
            k = (r["scenario"], r["mode"], r["iteration"])
            if k in trial_req:
                e.append(f"{name}: duplicate trial summary {k}")
            trial_req[k] = r["requests"]
            summ[(r["scenario"], r["mode"])] += 1
            srcs.add(r.get("source_commit"))
        elif r["type"] == "request":
            k = (r["scenario"], r["mode"], r["iteration"])
            reqs[k] += 1
            kk = k + (r["k"],)
            if kk in keys_seen:
                dup_req = True
            keys_seen.add(kk)
            if not shape and any(not isinstance(r.get(x), bool) for x in BOOL_FIELDS):
                shape = True
            if r.get("effect") and not r.get("has_evidence"):
                effect_noev = True
    if len(srcs) != 1:
        e.append(f"{name}: expected one source commit, found {sorted(map(str, srcs))}")
    for s in srcs:
        if not clean_commit(s):
            e.append(f"{name}: source commit not a clean full hash: {s}")
    if srcs and meta.get("source_commit") not in srcs:
        e.append(f"{name}: meta source commit differs from the trial records")
    if summ != exp:
        e.append(f"{name}: trial counts differ from spec: missing={dict(exp - summ)} extra={dict(summ - exp)}")
    for k, n in trial_req.items():
        if reqs.get(k, 0) != n:
            e.append(f"{name}: {k}: request rows {reqs.get(k, 0)} != summary {n}")
            break
    if dup_req:
        e.append(f"{name}: duplicate request index")
    if shape:
        e.append(f"{name}: request field not boolean ({', '.join(BOOL_FIELDS)})")
    if effect_noev:
        e.append(f"{name}: effect without evidence record")
    return e


def validate_race(s):
    e = []
    if not clean_commit(s.get("source_commit")):
        e.append(f"selftest/race: source commit not a clean full hash: {s.get('source_commit')}")
    if sum(r["messages"] for r in s["runs"]) < 100000:
        e.append("selftest/race: fewer than 100,000 messages (spec)")
    for r in s["runs"]:
        if r["requests"] + r["reloads"] != r["messages"]:
            e.append(f"selftest/race: runtime {r['runtime']}: requests + reloads != messages")
        if r["commits"] + r["rejects_mismatch"] + r["rejects_other"] != r["requests"]:
            e.append(f"selftest/race: runtime {r['runtime']}: outcomes do not add up to requests")
    if s["total_violations"] != sum(r["violation_identity"] + r["violation_permission"] for r in s["runs"]):
        e.append("selftest/race: total_violations differs from the per-run counts")
    return e


def validate_flap(rows, reps=20):
    e = []
    srcs = {r.get("source_commit") for r in rows}
    if len(srcs) != 1 or not all(clean_commit(s) for s in srcs):
        e.append(f"selftest/flap: expected one clean source commit, found {sorted(map(str, srcs))}")
    if {r.get("plane") for r in rows} != {"evidence"}:
        e.append("selftest/flap: plane differs from the declared amendment (evidence)")
    exp = Counter({(m, f, t): reps for m in ("cap", "bucket") for f in (50, 200) for t in (1000, 5000)})
    got = Counter((r["mode"], r["flip_ms"], r["t_end_ms"]) for r in rows)
    if got != exp:
        e.append(f"selftest/flap: trial counts differ from spec: missing={dict(exp - got)} extra={dict(got - exp)}")
    if any(v > 1 for v in Counter((r["mode"], r["flip_ms"], r["t_end_ms"], r["iteration"]) for r in rows).values()):
        e.append("selftest/flap: duplicate trial")
    for r in rows:
        if (r["mode"] == "bucket") != bool(r.get("bucket")):
            e.append("selftest/flap: token bucket recorded in the wrong mode")
            break
        if r["mode"] == "cap" and r.get("bucket_denials"):
            e.append("selftest/flap: bucket denials in cap mode")
            break
    return e


def validate_canon(text):
    m = re.findall(r"test result: \w+\. (\d+) passed; (\d+) failed", text)
    return [] if m else ["selftest/canon: no test result line in canon_test.log"]


def validate_fuzz(s):
    e = []
    names = {t["name"] for t in s["targets"]}
    if names != {"request_parser", "policy_parser", "inheritance"}:
        e.append(f"selftest/fuzz: targets differ from spec: {sorted(names)}")
    for t in s["targets"]:
        if t["seconds"] < 4 * 3600 * 0.99 and not t.get("stopped_early_reason"):
            e.append(f"selftest/fuzz: {t['name']}: ran {t['seconds']} s < 4 h without a recorded reason")
        if t["executions"] <= 0:
            e.append(f"selftest/fuzz: {t['name']}: no executions recorded")
    if not clean_commit(s.get("source_commit")):
        e.append(f"selftest/fuzz: source commit not a clean full hash: {s.get('source_commit')}")
    return e


def main():
    res = pathlib.Path(sys.argv[1])
    report = {}
    for fam in ("drift", "ops"):
        p = res / "raw/baselines/linux" / f"{fam}.jsonl"
        if exists(p):
            pt = res / "raw/baselines/linux/profile_training.jsonl.gz"
            report[f"baselines/{fam}"] = validate_baselines(lines(p), json.loads(meta_path(p).read_text()), fam,
                                                            pt if pt.exists() else None)
    st = res / "raw/selftest"
    if (st / "race_summary.json").exists():
        report["selftest/race"] = validate_race(json.loads((st / "race_summary.json").read_text()))
    if (st / "flap.jsonl").exists():
        report["selftest/flap"] = validate_flap(list(lines(st / "flap.jsonl")))
    if (st / "canon_test.log").exists():
        report["selftest/canon"] = validate_canon((st / "canon_test.log").read_text())
    if (st / "fuzz_summary.json").exists():
        report["selftest/fuzz"] = validate_fuzz(json.loads((st / "fuzz_summary.json").read_text()))
    print(json.dumps(report, indent=1))
    sys.exit(1 if any(report.values()) else 0)


if __name__ == "__main__":
    main()
