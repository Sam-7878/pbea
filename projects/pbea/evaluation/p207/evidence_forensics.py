"""Task 207 W06.5 evidence: incident reconstruction from existing raw records
(re-analysis, no new measurement). Scenario O2 (hot-reload rollout) of the
Task 206 operations campaign, Linux, B3 / P / P-heal.

Investigator questions, answered only from the evidence records:
  Q1  Under which policy was this effect allowed?  The answer is wrong when the
      record names a policy other than the transition and runtime policies in
      force (the EM flag of the 206 harness).
  Q2  Which plane disagreed?  Answerable only if the record names the
      disagreeing planes (binding.mismatched).
Loaded by make_evidence_207.py (build(v, R207, OUT)).
"""
import json
import pathlib
import sys
from collections import defaultdict

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "p205"))
sys.path.insert(0, str(HERE.parent / "p206"))
from make_numbers import fmt  # noqa: E402
from rawio import lines  # noqa: E402

R206 = HERE.parents[1] / "results/206_electronics_hardening"
MODES = ["b3", "p", "pheal"]


def build(v, r207, out):
    raw = R206 / "raw/heal/linux/ops.jsonl.gz"
    if not raw.exists():
        return {"forensics": "no raw data"}
    c = defaultdict(lambda: defaultdict(int))
    for r in lines(raw):
        if r.get("type") != "request" or r.get("scenario") != "O2" or r.get("mode") not in MODES:
            continue
        x = c[r["mode"]]
        x["records"] += 1
        x["with_evidence"] += bool(r.get("has_evidence"))
        if r.get("effect"):
            x["effects"] += 1
            x["q1_wrong"] += bool(r.get("em_whole_if_effect"))
            if r.get("operation") == "read_document" and "customers/" in (r.get("args") or {}).get("path", "") and not r.get("permitted"):
                x["revoked_reads"] += 1
                x["revoked_reads_wrong_policy"] += bool(r.get("em_whole_if_effect"))
        out_ = r.get("outcome") or {}
        reason = out_.get("reason") if isinstance(out_, dict) else None
        if isinstance(reason, dict) and "policy_identity_mismatch" in reason:
            x["mismatch_rejections"] += 1
            x["q2_answerable"] += bool((r.get("binding") or {}).get("mismatched"))
    res = {m: dict(c[m]) for m in MODES}
    (r207 / "generated/forensics_o2.json").write_text(json.dumps({"source": str(raw.relative_to(HERE.parents[3])),
                                                                 "scenario": "O2", "cells": res}, indent=1) + "\n")
    for m, x in res.items():
        t = m.replace("-", "")
        for k in ("records", "with_evidence", "effects", "q1_wrong", "revoked_reads", "revoked_reads_wrong_policy",
                  "mismatch_rejections", "q2_answerable"):
            v[f"fx.{t}.{k}"] = fmt(x.get(k, 0))
        eff = x.get("effects", 0)
        v[f"fx.{t}.q1wrongpct"] = fmt(round(100 * x.get("q1_wrong", 0) / eff)) if eff else "--"
    lab = {"b3": "B3 (unbound)", "p": "P", "pheal": "P-heal"}
    rows = [r"\begin{tabular}{lrrrrr}", r"\toprule",
            r"Configuration & Records & Effects & Effects named under the wrong policy (Q1) & Revoked customer reads & Rejections naming the disagreeing plane (Q2)\\",
            r"\midrule"]
    for m in MODES:
        x = res[m]
        q2 = f"{fmt(x.get('q2_answerable', 0))}/{fmt(x.get('mismatch_rejections', 0))}" if x.get("mismatch_rejections") else "--"
        rows.append(f"{lab[m]} & {fmt(x.get('records', 0))} & {fmt(x.get('effects', 0))} & {fmt(x.get('q1_wrong', 0))} & "
                    f"{fmt(x.get('revoked_reads', 0))} & {q2}" + r"\\")
    rows += [r"\bottomrule", r"\end{tabular}"]
    (out / "forensics_o2.tex").write_text("\n".join(rows) + "\n")
    return {"forensics": "ok"}
