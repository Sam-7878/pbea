"""Task 208 W03.1 evidence: security gain and availability cost side by side.
SF / AF / EM per scenario and mode from the Task 207 baseline campaign
(results/207_prof_review/generated/baselines_{drift,ops}.json, produced from the 207 raw
by p207/analyze_baselines.py; validate_p208.py recomputes them from raw).
The 208 campaign (P-heal-nb, combined mode) is reported separately and never pooled.
Loaded by make_evidence_208.py (build(v, R208, OUT)).
"""
import json
import pathlib
import sys

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "p205"))
from make_numbers import fmt  # noqa: E402

R207 = HERE.parents[1] / "results/207_prof_review"
SCEN = ["D1", "D3b", "D5", "D6", "O2", "O4", "A2"]
MODES = ["b3", "b5t-100", "b5t-1000", "b6-block", "b7", "p", "pheal", "pplan"]
LAB = {"b3": "B3", "b5t-100": "B5t 0.1\\,s", "b5t-1000": "B5t 1\\,s", "b6-block": "B6-block", "b7": "B7",
       "p": "P", "pheal": "P-heal", "pplan": "P-plan"}
MAIN_SCEN = ["D1", "D5", "O2", "O4"]
MAIN_MODES = ["b3", "b5t-100", "b6-block", "b7", "pheal"]


def cells():
    out = {}
    for fam in ("drift", "ops"):
        out.update(json.loads((R207 / f"generated/baselines_{fam}.json").read_text())["cells"])
    return out


def triple(x):
    return f"{fmt(x['SF_total'])}/{fmt(x['AF_total'])}/{fmt(x['EM_whole_total'])}"


def table(c, scen, modes, path):
    lines = [r"\begin{tabular}{l" + "r" * len(modes) + "}", r"\toprule",
             "Scenario & " + " & ".join(LAB[m] for m in modes) + r"\\", r"\midrule"]
    for sc in scen:
        lines.append(sc + " & " + " & ".join(triple(c[sc][m]) for m in modes) + r"\\")
    lines += [r"\bottomrule", r"\end{tabular}"]
    path.write_text("\n".join(lines) + "\n")


def build(v, r208, out):
    c = cells()
    res = {}
    for sc in SCEN:
        for m in MODES:
            x = c[sc][m]
            key = f"fr.{sc}.{m.replace('-', '')}"
            v[f"{key}.sf"], v[f"{key}.af"], v[f"{key}.em"] = fmt(x["SF_total"]), fmt(x["AF_total"]), fmt(x["EM_whole_total"])
            res.setdefault(sc, {})[m] = {"SF": x["SF_total"], "AF": x["AF_total"], "EM": x["EM_whole_total"],
                                        "trials": x["trials"]}
    # AF ratio P-heal / B5t-100 where both are positive (the trade-off sentence)
    ratios = [c[sc]["pheal"]["AF_total"] / c[sc]["b5t-100"]["AF_total"] for sc in ("D1", "D5", "O2")
              if c[sc]["b5t-100"]["AF_total"]]
    v["fr.afratio.min"], v["fr.afratio.max"] = fmt(min(ratios), 1), fmt(max(ratios), 1)
    (r208 / "generated").mkdir(parents=True, exist_ok=True)
    (r208 / "generated/fairness_table.json").write_text(json.dumps(
        {"source": "results/207_prof_review/generated/baselines_{drift,ops}.json (207 raw)", "cells": res,
         "pheal_over_b5t100_af_ratio": {"min": min(ratios), "max": max(ratios), "scenarios": ["D1", "D5", "O2"]}},
        indent=1) + "\n")
    table(c, SCEN, MODES, out / "fairness_full.tex")
    table(c, MAIN_SCEN, MAIN_MODES, out / "fairness.tex")
    return {"fairness": "ok", "cells": len(SCEN) * len(MODES)}
