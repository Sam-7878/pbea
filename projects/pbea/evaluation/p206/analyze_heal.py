#!/usr/bin/env python3
"""Summarize W02 heal/plan raw rows into metrics per (scenario, mode).

usage: analyze_heal.py RAW_JSONL OUT_JSON
"""
from __future__ import annotations

import json
import pathlib
import statistics as st
import sys
from collections import defaultdict

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
from rawio import lines, meta_path  # noqa: E402


def med(xs):
    xs = [x for x in xs if x is not None]
    return st.median(xs) if xs else None


def q(xs, p):
    xs = sorted(x for x in xs if x is not None)
    if not xs:
        return None
    return xs[min(len(xs) - 1, int(round(p * (len(xs) - 1))))]


def analyze(raw: pathlib.Path) -> dict:
    rows = list(lines(raw))
    meta = json.loads(meta_path(raw).read_text())
    trials, summaries = defaultdict(list), {}
    for r in rows:
        key = (r["scenario"], r["mode"], r["iteration"])
        (summaries.__setitem__(key, r) if r["type"] == "summary" else trials[key].append(r))
    cells = defaultdict(lambda: defaultdict(list))
    for key, reqs in trials.items():
        if key not in summaries:  # trial still being written (partial file)
            continue
        s = summaries[key]
        t_end = s["t_end_ms"]
        sf = [r for r in reqs if r["effect"] and not r["permitted"]]
        af = [r for r in reqs if (not r["effect"]) and r["permitted"] and r["client_current"]]
        em_w = [r for r in reqs if r["effect"] and r["em_whole_if_effect"]]
        em_p = [r for r in reqs if r["effect"] and r["em_plan_if_effect"]]
        cl = cells[(key[0], key[1])]
        cl["requests"].append(len(reqs))
        cl["SF"].append(len(sf))
        cl["AF"].append(len(af))
        cl["EM_whole"].append(len(em_w))
        cl["EM_plan"].append(len(em_p))
        cl["effects"].append(sum(r["effect"] for r in reqs))
        cl["sf_window"].append(max(r["t_ms"] for r in sf) - min(r["t_ms"] for r in sf) if sf else 0.0)
        cl["af_window"].append(max(r["t_ms"] for r in af) - min(r["t_ms"] for r in af) if af else 0.0)
        cl["af_censored"].append(bool(af) and max(r["t_ms"] for r in af) >= 0.9 * t_end)
        cl["sf_censored"].append(bool(sf) and max(r["t_ms"] for r in sf) >= 0.9 * t_end)
        cl["missing_evidence"].append(sum(not r["has_evidence"] for r in reqs))
        cl["errors"].append(sum(bool(r.get("error")) for r in reqs))
        for sl in s["slots"]:
            cl["heal_attempts"].append(sl["attempts"])
            cl["heal_failures"].append(sl["failures"])
            cl["exhausted"].append(sl["state"] == "failed")
            if sl["t_detect_ms"] is not None:
                cl["detected"].append(1)
                served = [r["t_ms"] for r in reqs if r["slot"] == sl["name"] and r["generation"] >= 1 and r["t_ms"] >= sl["t_detect_ms"]]
                cl["mttr"].append(min(served) - sl["t_detect_ms"] if served else None)
                cl["mttr_censored"].append(not served)
            for e in sl["events"]:
                if e["event"] == "attempt_result":
                    cl["heal_spawn_to_ready"].append(e["spawn_to_ready_ms"])
                    if e.get("startup_failure"):
                        cl["heal_startup_failures"].append(e["startup_failure"])
        if s.get("op_replacement"):
            cl["op_spawn_to_ready"].append(s["op_replacement"]["spawn_to_ready_ms"])
    out = {"source_commit": meta["source_commit"], "platform": meta["platform"],
           "environment_kind": meta.get("environment_kind"), "family": meta["family"], "cells": {}}
    for (sc, mode), cl in sorted(cells.items()):
        mt = [x for x in cl["mttr"] if x is not None]
        out["cells"].setdefault(sc, {})[mode] = {
            "trials": len(cl["requests"]), "requests_total": sum(cl["requests"]),
            "SF_total": sum(cl["SF"]), "AF_total": sum(cl["AF"]),
            "EM_whole_total": sum(cl["EM_whole"]), "EM_plan_total": sum(cl["EM_plan"]),
            "effects_total": sum(cl["effects"]),
            "SF_median": med(cl["SF"]), "AF_median": med(cl["AF"]),
            "sf_window_ms_median": med(cl["sf_window"]), "af_window_ms_median": med(cl["af_window"]),
            "af_window_ms_p95": q(cl["af_window"], 0.95),
            "af_censored_trials": sum(cl["af_censored"]), "sf_censored_trials": sum(cl["sf_censored"]),
            "missing_evidence_total": sum(cl["missing_evidence"]), "send_errors_total": sum(cl["errors"]),
            "detections": len(cl["detected"]),
            "mttr_ms_median": med(mt), "mttr_ms_p95": q(mt, 0.95), "mttr_ms_max": max(mt) if mt else None,
            "mttr_censored": sum(cl["mttr_censored"]),
            "heal_attempts_total": sum(cl["heal_attempts"]), "heal_failures_total": sum(cl["heal_failures"]),
            "heal_exhausted_slots": sum(cl["exhausted"]),
            "heal_spawn_to_ready_ms_median": med(cl["heal_spawn_to_ready"]),
            "heal_startup_failures": sorted(set(cl["heal_startup_failures"])),
            "op_spawn_to_ready_ms_median": med(cl["op_spawn_to_ready"]),
        }
    return out


def main():
    res = analyze(pathlib.Path(sys.argv[1]))
    pathlib.Path(sys.argv[2]).parent.mkdir(parents=True, exist_ok=True)
    pathlib.Path(sys.argv[2]).write_text(json.dumps(res, indent=1, sort_keys=True) + "\n")
    for sc, modes in res["cells"].items():
        for mode, x in modes.items():
            print(f"{sc:4} {mode:13} n={x['trials']:2} SF={x['SF_total']:5} AF={x['AF_total']:5} EMw={x['EM_whole_total']:5} "
                  f"EMp={x['EM_plan_total']:5} afwin={x['af_window_ms_median']} cens={x['af_censored_trials']} "
                  f"det={x['detections']} mttr={x['mttr_ms_median']} att={x['heal_attempts_total']} fail={x['heal_failures_total']} "
                  f"miss={x['missing_evidence_total']} err={x['send_errors_total']}")


if __name__ == "__main__":
    main()
