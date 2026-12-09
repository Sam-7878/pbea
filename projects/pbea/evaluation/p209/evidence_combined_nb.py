"""Task 209 W03 evidence: P-heal-nb combined with the B5t poll.

Inputs   raw/combined_nb/{drift,ops}.jsonl[.gz]  (campaign_spec_209.json)
Outputs  generated/combined_nb.json, generated/tex/combined_nb.tex; values cn9.*
Same analysis as Task 208 (analyze_baselines + blame_analysis with blame-v1, unchanged).
Loaded by make_evidence_209.py (build(v, R209, OUT)).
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

SPEC = json.loads((HERE / "campaign_spec_209.json").read_text())
MODES = SPEC["families"]["combined-nb-drift"]["modes"]
ORDER = ["O4", "O1", "O2", "D1", "D3b", "D5", "D7", "C1", "A2"]
LAB = {"pheal-nb+b5t-100": "P-heal-nb+B5t 0.1\\,s", "pheal-nb+b5t-1000": "P-heal-nb+B5t 1\\,s", "pheal-nb": "P-heal-nb",
       "pheal+b5t-100": "P-heal+B5t 0.1\\,s", "b5t-100": "B5t 0.1\\,s"}


def t(mode):
    return mode.replace("-", "").replace("+", "x")


def num(x, nd=None):
    if x is None:
        return "--"
    if isinstance(x, float) and x.is_integer() and nd is None:
        return fmt(int(x))
    return fmt(x, nd)


def hdr(a, b):
    return r"\begin{tabular}[b]{@{}r@{}}" + a + r"\\" + b + r"\end{tabular}"


def build(v, r209, out):
    cells, blame = {}, {}
    for fam in ("drift", "ops"):
        p = r209 / "raw/combined_nb" / f"{fam}.jsonl"
        if not exists(p):
            continue
        cells.update(analyze_bl(p)["cells"])
        blame.update(analyze_blame(lines(p)))
    if not cells:
        return {"combined_nb": "no raw data"}
    res = {}
    for sc, modes in cells.items():
        for m, x in modes.items():
            b = blame.get(f"{sc}|{m}", {})
            q = b.get("quarantined_by_cause", {})
            vals = {"trials": x["trials"], "sf": x["SF_total"], "af": x["AF_total"], "em": x["EM_whole_total"],
                    "mttr": x["mttr_ms_median"], "pollus": x.get("poll_cost_us_median"),
                    "broad": b.get("misblame_broad") or 0, "oldrej": b.get("outdated_client_rejects") or 0,
                    "qdep": q.get("deployment", 0), "qold": q.get("outdated_client", 0), "qlegit": b.get("quarantined_legit") or 0}
            for k, val in vals.items():
                v[f"cn9.{sc}.{t(m)}.{k}"] = num(val, 1 if k in ("mttr", "pollus") else None)
            res.setdefault(sc, {})[m] = vals
    (r209 / "generated/combined_nb.json").write_text(json.dumps(res, indent=1, sort_keys=True) + "\n")
    for m in ("pheal-nb+b5t-100", "pheal-nb+b5t-1000"):
        v[f"cn9.{t(m)}.qlegit.total"] = fmt(sum(res[sc][m]["qlegit"] for sc in res if m in res[sc]))
        v[f"cn9.{t(m)}.broad.total"] = fmt(sum(res[sc][m]["broad"] for sc in res if m in res[sc]))
        other = [sc for sc in res if sc not in ("O4", "C1", "A2") and m in res[sc]]
        v[f"cn9.{t(m)}.other.sf"] = fmt(sum(res[sc][m]["sf"] for sc in other))
        v[f"cn9.{t(m)}.other.em"] = fmt(sum(res[sc][m]["em"] for sc in other))
    rows = []
    for sc in [s for s in ORDER if s in res]:
        cs = []
        for m in MODES:
            r = res[sc].get(m)
            if r is None:
                cs.append("--")
                continue
            sup = [f"{k}{fmt(r[key])}" for k, key in (("o", "oldrej"), ("q", "qlegit")) if r[key]]
            cs.append(f"{fmt(r['sf'])}/{fmt(r['af'])}/{fmt(r['em'])}" + (r"\,\textsuperscript{" + ",".join(sup) + "}" if sup else ""))
        rows.append(sc + " & " + " & ".join(cs) + r"\\")
    head = "Scenario & " + " & ".join(hdr(*(lambda a, b: (a + " +", b))(*LAB[m].rsplit("+", 1))) if "+" in LAB[m] else LAB[m] for m in MODES) + r"\\"
    lines_ = [r"\begin{tabular}{l" + "r" * len(MODES) + "}", r"\toprule", head, r"\midrule", *rows, r"\bottomrule", r"\end{tabular}"]
    (out / "combined_nb.tex").write_text("\n".join(lines_) + "\n")
    return {"combined_nb_cells": sum(len(s) for s in res.values())}
