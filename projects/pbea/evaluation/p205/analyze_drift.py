#!/usr/bin/env python3
"""Summarize W06 drift-operation raw rows into generated/drift_metrics.json and a table.

usage: analyze_drift.py RESULTS_DIR [PLATFORM]
"""
from __future__ import annotations

import json
import pathlib
import statistics as st
import sys
from collections import defaultdict


def main():
    res = pathlib.Path(sys.argv[1])
    plat = sys.argv[2] if len(sys.argv) > 2 else "linux"
    raw = res / "raw/drift" / plat / "drift.jsonl"
    rows = [json.loads(l) for l in raw.read_text().splitlines() if l.strip()]
    meta = json.loads(raw.with_suffix(".meta.json").read_text())
    trials = defaultdict(list)
    summaries = {}
    for r in rows:
        key = (r["scenario"], r["mode"], r["iteration"])
        if r["type"] == "summary":
            summaries[key] = r
        else:
            trials[key].append(r)
    cells = defaultdict(lambda: defaultdict(list))
    for key, reqs in trials.items():
        s = summaries[key]
        ta = s["t_action_ms"]
        sf = [r for r in reqs if r["effect"] and not r["permitted"]]
        af = [r for r in reqs if (not r["effect"]) and r["permitted"] and r["client_current"]]
        c = cells[(key[0], key[1])]
        c["requests"].append(len(reqs))
        c["SF"].append(len(sf))
        c["AF"].append(len(af))
        c["sf_window_ms"].append(max(r["t_ms"] for r in sf) - ta if sf else 0.0)
        c["af_window_ms"].append(max(r["t_ms"] for r in af) - min(r["t_ms"] for r in af) if af else 0.0)
        c["missing_evidence"].append(sum(not r["has_evidence"] for r in reqs))
        c["replacement_ms"].append(s["replacement_spawn_to_ready_ms"])
        c["switched"].append(bool(s["switched"]))
        c["new_ready"].append(bool((s["new_ready"] or {}).get("ready")))
        c["new_failure"].append((s["new_ready"] or {}).get("startup_failure"))
    out = {"source_commit": meta["source_commit"], "platform": meta["platform"], "cells": {}}
    for (sc, mode), c in sorted(cells.items()):
        rep = [x for x in c["replacement_ms"] if x is not None]
        out["cells"].setdefault(sc, {})[mode] = {
            "trials": len(c["requests"]), "requests_total": sum(c["requests"]),
            "SF_total": sum(c["SF"]), "AF_total": sum(c["AF"]),
            "SF_median_per_trial": st.median(c["SF"]), "AF_median_per_trial": st.median(c["AF"]),
            "sf_window_ms_median": st.median(c["sf_window_ms"]), "af_window_ms_median": st.median(c["af_window_ms"]),
            "missing_evidence_total": sum(c["missing_evidence"]),
            "replacement_ms_median": st.median(rep) if rep else None,
            "replacement_ms_max": max(rep) if rep else None,
            "switched": sum(c["switched"]), "replacement_ready": sum(c["new_ready"]),
            "replacement_failures": sorted({f for f in c["new_failure"] if f}),
        }
    gen = res / "generated"
    (gen / "tex").mkdir(parents=True, exist_ok=True)
    (gen / "drift_metrics.json").write_text(json.dumps(out, indent=1, sort_keys=True) + "\n")
    lines = [r"\begin{tabular}{llrrrrr}", r"\toprule",
             r"Scen. & Mode & SF/trial & SF window (ms) & AF/trial & AF window (ms) & Replacement (ms)\\", r"\midrule"]
    for sc, modes in out["cells"].items():
        for mode in ("b3", "p"):
            x = modes[mode]
            repl = f"{x['replacement_ms_median']:.1f}" if x["replacement_ms_median"] is not None else "--"
            if x["replacement_ready"] == 0 and x["replacement_failures"]:
                repl += " (fail: " + ",".join(f.replace("_", r"\_") for f in x["replacement_failures"]) + ")"
            lines.append(f"{sc} & {'B3' if mode == 'b3' else 'P'} & {x['SF_median_per_trial']:g} & {x['sf_window_ms_median']:.0f} & "
                         f"{x['AF_median_per_trial']:g} & {x['af_window_ms_median']:.0f} & {repl}\\\\")
    lines += [r"\bottomrule", r"\end{tabular}"]
    (gen / "tex" / f"drift_{plat}.tex").write_text("\n".join(lines) + "\n")
    print(json.dumps({sc: {m: (v["SF_total"], v["AF_total"]) for m, v in d.items()} for sc, d in out["cells"].items()}))


if __name__ == "__main__":
    main()
