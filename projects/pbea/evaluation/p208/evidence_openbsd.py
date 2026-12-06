"""Task 208 W06 evidence: the baseline subset on OpenBSD 7.9 (remote mode).

Input   raw/openbsd/openbsd.jsonl[.gz]  (campaign_spec_openbsd.json: A2, D1, D3b, D5 x 6 modes x 10)
Outputs generated/openbsd_campaign.json, generated/tex/openbsd.tex; values ob8.*
Reported next to the Linux results and never pooled with them.
Loaded by make_evidence_208.py (build(v, R208, OUT)).
"""
import json
import pathlib
import sys

HERE = pathlib.Path(__file__).resolve().parent
for d in ("p205", "p206", "p207", "p208"):
    sys.path.insert(0, str(HERE.parent / d))
from make_numbers import fmt  # noqa: E402
from rawio import exists, lines  # noqa: E402
from analyze_baselines import analyze as analyze_bl  # noqa: E402
from blame_analysis import analyze as analyze_blame  # noqa: E402

SPEC = json.loads((HERE / "campaign_spec_openbsd.json").read_text())
SCEN = SPEC["family"]["scenarios"]
MODES = SPEC["family"]["modes"]
LAB = {"b3": "B3", "b5t-100": "B5t 0.1\\,s", "b6-block": "B6-block", "b7": "B7", "pheal": "P-heal", "pheal-nb": "P-heal-nb"}
HEALING = ["pheal", "pheal-nb"]


def t(mode):
    return mode.replace("-", "")


def num(x, nd=None):
    if x is None:
        return "--"
    if isinstance(x, float) and x.is_integer() and nd is None:
        return fmt(int(x))
    return fmt(x, nd)


def build(v, r208, out):
    p = r208 / "raw/openbsd/openbsd.jsonl"
    if not exists(p):
        return {"openbsd": "no raw data"}
    cells = analyze_bl(p)["cells"]
    blame = analyze_blame(lines(p))
    res = {}
    for sc in SCEN:
        for m in MODES:
            x = cells[sc][m]
            b = blame.get(f"{sc}|{m}", {})
            q = b.get("quarantined_by_cause", {})
            vals = {"trials": x["trials"], "sf": x["SF_total"], "af": x["AF_total"], "em": x["EM_whole_total"],
                    "mttr": x["mttr_ms_median"], "fpblock": x["fp_block_total"], "qlegit": b.get("quarantined_legit") or 0,
                    "qdep": q.get("deployment", 0), "qold": q.get("outdated_client", 0),
                    "qreq": q.get("requester", 0), "oldrej": b.get("outdated_client_rejects") or 0,
                    "broad": b.get("misblame_broad") or 0}
            for k, val in vals.items():
                v[f"ob8.{sc}.{t(m)}.{k}"] = num(val, 1 if k == "mttr" else None)
            res.setdefault(sc, {})[m] = vals
    (r208 / "generated/openbsd_campaign.json").write_text(json.dumps(res, indent=1, sort_keys=True) + "\n")
    v["ob8.trials"] = fmt(sum(r["trials"] for s in res.values() for r in s.values()))
    v["ob8.reps"] = fmt(SPEC["family"]["repetitions"])
    for m in HEALING:
        ms = [res[sc][m]["mttr"] for sc in SCEN if res[sc][m]["mttr"] is not None]
        if ms:
            v[f"ob8.{t(m)}.mttr.min"], v[f"ob8.{t(m)}.mttr.max"] = fmt(min(ms), 1), fmt(max(ms), 1)
        v[f"ob8.{t(m)}.sf.total"] = fmt(sum(res[sc][m]["sf"] for sc in SCEN))
        v[f"ob8.{t(m)}.em.total"] = fmt(sum(res[sc][m]["em"] for sc in SCEN))
        v[f"ob8.{t(m)}.qlegit.total"] = fmt(sum(res[sc][m]["qlegit"] for sc in SCEN))
    rows = []
    for sc in SCEN:
        cs = []
        for m in MODES:
            r = res[sc][m]
            sup = [f"{k}{fmt(r[key])}" for k, key in (("f", "fpblock"), ("q", "qlegit"), ("o", "oldrej")) if r[key]]
            cs.append(f"{fmt(r['sf'])}/{fmt(r['af'])}/{fmt(r['em'])}" + (r"\,\textsuperscript{" + ",".join(sup) + "}" if sup else ""))
        rows.append(sc + " & " + " & ".join(cs) + r"\\")
    rows.append(r"\midrule")
    rows.append(r"MTTR (ms) & " + " & ".join(
        "/".join(num(res[sc][m]["mttr"], 1) for sc in ("D1", "D3b", "D5")) if m in HEALING else "--" for m in MODES) + r"\\")
    lines_ = [r"\begin{tabular}{l" + "r" * len(MODES) + "}", r"\toprule",
              "Scenario & " + " & ".join(LAB[m] for m in MODES) + r"\\", r"\midrule", *rows, r"\bottomrule", r"\end{tabular}"]
    (out / "openbsd.tex").write_text("\n".join(lines_) + "\n")
    return {"openbsd_cells": sum(len(s) for s in res.values())}
