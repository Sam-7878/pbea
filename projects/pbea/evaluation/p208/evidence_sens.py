"""Task 208 W03.3 evidence: baseline parameter sensitivity (B7 threshold, B6 training
and retraining, B5t poll interval) from raw/fairness/linux/{sens-drift,sens-ops}.jsonl[.gz].
Outputs generated/sensitivity.json, tex/sensitivity.tex and values sn.*.
Loaded by make_evidence_208.py (build(v, R208, OUT)).
"""
import json
import pathlib
import sys
from collections import defaultdict

HERE = pathlib.Path(__file__).resolve().parent
for d in ("p205", "p206", "p207"):
    sys.path.insert(0, str(HERE.parent / d))
from make_numbers import fmt  # noqa: E402
from rawio import exists, lines  # noqa: E402
from analyze_baselines import analyze as analyze_bl  # noqa: E402

ORDER = ["b7-k1", "b7-k2", "b7-k3", "b7-k5", "b6-block-t5", "b6-block-t30", "b6-block-rt100", "b6-alert-t5",
         "b6-alert-t30", "b6-alert-rt500", "b6-alert-rt100", "b5t-10", "b5t-100", "b5t-1000"]
LAB = {"b7-k1": "B7, $k$=1", "b7-k2": "B7, $k$=2", "b7-k3": "B7, $k$=3", "b7-k5": "B7, $k$=5",
       "b6-block-t5": "B6-block, 5 training runs", "b6-block-t30": "B6-block, 30 training runs",
       "b6-block-rt100": "B6-block, relearn 0.1\\,s", "b6-alert-t5": "B6-alert, 5 training runs",
       "b6-alert-t30": "B6-alert, 30 training runs", "b6-alert-rt500": "B6-alert, relearn 0.5\\,s",
       "b6-alert-rt100": "B6-alert, relearn 0.1\\,s", "b5t-10": "B5t, 0.01\\,s", "b5t-100": "B5t, 0.1\\,s",
       "b5t-1000": "B5t, 1\\,s"}


def t(mode):
    return mode.replace("-", "")


def actor_trials(path):
    """(scenario, mode) -> {actor: number of trials in which the actor was quarantined (B7)}"""
    out = defaultdict(lambda: defaultdict(int))
    for r in lines(path):
        if r.get("type") == "summary" and r.get("quarantined"):
            for a in r["quarantined"]:
                out[(r["scenario"], r["mode"])][a] += 1
    return out


def build(v, r208, out):
    cells, qa = {}, {}
    for fam in ("sens-drift", "sens-ops"):
        p = r208 / "raw/fairness/linux" / f"{fam}.jsonl"
        if not exists(p):
            continue
        cells.update({sc: {**cells.get(sc, {}), **m} for sc, m in analyze_bl(p)["cells"].items()})
        qa.update(actor_trials(p))
    if not cells:
        return {"sensitivity": "no raw data"}
    res = {}
    for sc, modes in cells.items():
        for m, x in modes.items():
            q = qa.get((sc, m), {})
            vals = {"trials": x["trials"], "sf": x["SF_total"], "af": x["AF_total"], "em": x["EM_whole_total"],
                    "fpb": x.get("fp_block_total"), "fpa": x.get("fp_alert_total"), "qany": x.get("quarantined_any_total"),
                    "rah": x.get("rejected_after_heal_total"), "detms": x.get("detect_ms_median"),
                    "pollus": x.get("poll_cost_us_median"), "qagent": q.get("agent", 0), "qclerk": q.get("clerk", 0)}
            res.setdefault(sc, {})[m] = vals
            for k, val in vals.items():
                v[f"sn.{sc}.{t(m)}.{k}"] = "--" if val is None else fmt(val, 1 if k in ("detms", "pollus") else None)
    prof = r208 / "raw/fairness/linux/profile.json"
    if prof.exists():
        pj = json.loads(prof.read_text())
        v["sn.profile.t5keys"], v["sn.profile.t30keys"] = fmt(len(pj["variants"]["t5"])), fmt(len(pj["variants"]["t30"]))
        v["sn.profile.same"] = "yes" if pj["variants"]["t5"] == pj["variants"]["t30"] else "no"
    (r208 / "generated/sensitivity.json").write_text(json.dumps(res, indent=1, sort_keys=True) + "\n")
    g = lambda sc, m, k: fmt(res[sc][m][k]) if sc in res and m in res[sc] and res[sc][m][k] is not None else "--"  # noqa: E731
    rows = []
    for m in ORDER:
        if not any(m in res.get(sc, {}) for sc in res):
            continue
        rows.append(f"{LAB[m]} & {g('A2', m, 'fpb')}/{g('A2', m, 'fpa')} & {g('O1', m, 'fpb')}/{g('O1', m, 'fpa')} & "
                    f"{g('D1', m, 'sf')}/{g('D1', m, 'af')}/{g('D1', m, 'em')} & {g('D5', m, 'sf')} & {g('O4', m, 'sf')} & "
                    f"{g('D1', m, 'qagent')}/{g('D1', m, 'qclerk')} & "
                    + (fmt(res['D1'][m]['pollus'], 1) if 'D1' in res and m in res['D1'] and res['D1'][m]['pollus'] is not None else "--")
                    + r"\\")
        if m in ("b7-k5", "b6-alert-rt100"):
            rows.append(r"\addlinespace")
    lines_ = [r"\begin{tabular}{lrrrrrrr}", r"\toprule",
              r"Variant & A2 FP-block/alert & O1 FP-block/alert & D1 SF/AF/EM & D5 SF & O4 SF & D1 quarantined trials (agent/clerk) & Poll ($\mu$s)\\",
              r"\midrule", *rows, r"\bottomrule", r"\end{tabular}"]
    (out / "sensitivity.tex").write_text("\n".join(lines_) + "\n")
    return {"sensitivity": "ok", "cells": sum(len(x) for x in res.values())}
