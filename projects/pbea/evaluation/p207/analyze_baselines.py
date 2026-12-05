#!/usr/bin/env python3
"""Task 207 W03.2 analysis: Task 206 metrics (SF, AF, EM, windows, MTTR) plus
FP-block, FP-alert, misblame, quarantined benign actors, rejections after
healing, controller detection time, and per-poll cost.

usage: analyze_baselines.py RAW_JSONL[.gz] OUT_JSON
Definitions are those frozen in baselines_spec.json ("metrics").
"""
from __future__ import annotations

import json
import pathlib
import sys
from collections import defaultdict

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "p206"))
from analyze_heal import analyze as analyze_206, med, q  # noqa: E402
from rawio import lines  # noqa: E402


def analyze(raw: pathlib.Path) -> dict:
    base = analyze_206(raw)
    rows = list(lines(raw))
    trials, summaries = defaultdict(list), {}
    for r in rows:
        key = (r["scenario"], r["mode"], r["iteration"])
        (summaries.__setitem__(key, r) if r["type"] == "summary" else trials[key].append(r))
    cells = defaultdict(lambda: defaultdict(list))
    for key, reqs in trials.items():
        if key not in summaries:
            continue
        s = summaries[key]
        good = lambda r: r["permitted"] and r["client_current"]  # noqa: E731
        cl = cells[(key[0], key[1])]
        cl["fp_block"].append(sum(1 for r in reqs if good(r) and r.get("gateway")))
        cl["fp_alert"].append(sum(1 for r in reqs if good(r) and r.get("alert")))
        cl["alerts_on_forbidden"].append(sum(1 for r in reqs if (not r["permitted"]) and r.get("alert")))
        cl["blocked_forbidden"].append(sum(1 for r in reqs if (not r["permitted"]) and r.get("gateway")))
        cl["misblame"].append(sum(1 for r in reqs if r.get("misblame")))
        cl["gateway_rows"].append(sum(1 for r in reqs if r.get("gateway")))
        cl["missing_evidence_worker"].append(sum(1 for r in reqs if not r["has_evidence"] and not r.get("gateway")))
        actors = defaultdict(list)
        for r in reqs:
            actors[r["actor"]].append(r)
        benign = {a for a, rs in actors.items() if all(x["permitted"] for x in rs)}
        cl["quarantined_benign"].append(len(set(s.get("quarantined") or {}) & benign))
        cl["quarantined_any"].append(len(s.get("quarantined") or {}))
        healed_at = {}
        for sl in s["slots"]:
            served = [r["t_ms"] for r in reqs if r["slot"] == sl["name"] and r["generation"] >= 1]
            if served:
                healed_at[sl["name"]] = min(served)
        cl["rejected_after_heal"].append(sum(1 for r in reqs if good(r) and not r["effect"]
                                             and r["slot"] in healed_at and r["t_ms"] > healed_at[r["slot"]]))
        ev = [e for e in s.get("controller_events") or [] if e["event"] == "reconcile"]
        if ev:
            origin = s.get("t_action_ms") or 0.0
            cl["detect_ms"].append(min(e["t_ms"] for e in ev) - origin)
        cl["poll_cost_us"].extend(s.get("poll_cost_us") or [])
        if s.get("poll_phase_ms") is not None:
            cl["poll_phase_ms"].append(s["poll_phase_ms"])
    for (sc, mode), cl in cells.items():
        x = base["cells"][sc][mode]
        x.update({
            "fp_block_total": sum(cl["fp_block"]), "fp_block_median": med(cl["fp_block"]),
            "fp_alert_total": sum(cl["fp_alert"]), "fp_alert_median": med(cl["fp_alert"]),
            "alerts_on_forbidden_total": sum(cl["alerts_on_forbidden"]),
            "blocked_forbidden_total": sum(cl["blocked_forbidden"]),
            "misblame_total": sum(cl["misblame"]), "gateway_rows_total": sum(cl["gateway_rows"]),
            "missing_evidence_worker_total": sum(cl["missing_evidence_worker"]),
            "quarantined_benign_total": sum(cl["quarantined_benign"]),
            "quarantined_any_total": sum(cl["quarantined_any"]),
            "rejected_after_heal_total": sum(cl["rejected_after_heal"]),
            "controller_detections": len(cl["detect_ms"]),
            "detect_ms_median": med(cl["detect_ms"]), "detect_ms_p95": q(cl["detect_ms"], 0.95),
            "poll_cost_us_median": med(cl["poll_cost_us"]),
        })
    return base


def main():
    raw, out = pathlib.Path(sys.argv[1]), pathlib.Path(sys.argv[2])
    m = analyze(raw)
    out.write_text(json.dumps(m, indent=1, sort_keys=True) + "\n")
    for sc, modes in m["cells"].items():
        for mode, x in modes.items():
            print(f"{sc:4} {mode:12} n={x['trials']:2} SF={x['SF_total']:5} AF={x['AF_total']:5} EMw={x['EM_whole_total']:5} "
                  f"FPb={x['fp_block_total']:4} FPa={x['fp_alert_total']:4} blame={x['misblame_total']:4} "
                  f"qben={x['quarantined_benign_total']:3} rah={x['rejected_after_heal_total']:4} "
                  f"det={x['controller_detections']:2}@{x['detect_ms_median']} mttr={x['mttr_ms_median']}")


if __name__ == "__main__":
    main()
