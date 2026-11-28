#!/usr/bin/env python3
"""Summarize the B4 campaign: SF/AF/EM per scenario and mode, engine cost.

usage: analyze_b4.py RAW_DIR OUT_JSON
"""
from __future__ import annotations

import json
import pathlib
import statistics as st
import sys
from collections import defaultdict


def main():
    raw = pathlib.Path(sys.argv[1])
    rows = [json.loads(l) for l in (raw / "b4.jsonl").read_text().splitlines() if l.strip()]
    cells = defaultdict(lambda: {"requests": 0, "SF": 0, "AF": 0, "EM": 0, "effects": 0, "trials": set(), "engine_ns": [],
                                 "startup_failures": 0})
    for r in rows:
        x = cells[(r["scenario"], r["mode"])]
        x["requests"] += 1
        x["trials"].add(r["iteration"])
        eff = r["effect_observed"]
        x["effects"] += eff
        x["SF"] += eff and not r["declared_permits"]
        x["AF"] += (not eff) and r["declared_permits"] and r["client_current"]
        x["EM"] += bool(r["EM"])
        x["startup_failures"] += not r["worker_ready"]
        if r.get("engine_ns") is not None:
            x["engine_ns"].append(r["engine_ns"])
    out = {"cells": {}}
    for (sc, mode), x in sorted(cells.items()):
        out["cells"].setdefault(sc, {})[mode] = {
            "trials": len(x["trials"]), "requests": x["requests"], "SF": x["SF"], "AF": x["AF"], "EM": x["EM"],
            "effects": x["effects"], "startup_failures": x["startup_failures"],
            "engine_us_median": st.median(x["engine_ns"]) / 1e3 if x["engine_ns"] else None}
    cost = raw / "cost.json"
    if cost.exists():
        c = json.loads(cost.read_text())
        out["cost"] = {}
        for mode, rounds in c["rounds"].items():
            out["cost"][mode] = {k: st.median([r[k] for r in rounds]) if rounds[0].get(k) is not None else None
                                 for k in ("client_us_median", "client_us_p95", "worker_us_median", "engine_us_median", "engine_us_p95")}
            out["cost"][mode]["rounds"] = len(rounds)
    pathlib.Path(sys.argv[2]).write_text(json.dumps(out, indent=1, sort_keys=True) + "\n")
    for sc, modes in out["cells"].items():
        print(sc, {m: (v["SF"], v["AF"], v["EM"]) for m, v in modes.items()})
    print(json.dumps(out.get("cost"), indent=1))


if __name__ == "__main__":
    main()
