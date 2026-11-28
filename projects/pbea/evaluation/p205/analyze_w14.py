#!/usr/bin/env python3
"""Summarize W14 corpora (evidence chain, concurrency) into
generated/w14_metrics.json and generated/tex/{chain,race,rollout_conc}_linux.tex.

usage: analyze_w14.py RESULTS_DIR [PLATFORM]
"""
from __future__ import annotations

import json
import pathlib
import random
import statistics as st
import sys
from collections import defaultdict


def load(p):
    return [json.loads(l) for l in pathlib.Path(p).read_text().splitlines() if l.strip()]


def boot(bm, reps=2000, seed=205):
    rng = random.Random(seed)
    meds = sorted(st.median(rng.choice(bm) for _ in bm) for _ in range(reps))
    return [meds[int(0.025 * reps)], meds[int(0.975 * reps) - 1]]


def main():
    res = pathlib.Path(sys.argv[1])
    plat = sys.argv[2] if len(sys.argv) > 2 else "linux"
    out = {}
    tex = res / "generated/tex"
    tex.mkdir(parents=True, exist_ok=True)
    # ---------------- chain tamper
    rows = load(res / f"raw/chain/{plat}/chain_tamper.jsonl")
    spec = {c["id"]: c for c in json.loads((pathlib.Path(__file__).with_name("scenarios_chain.json")).read_text())["tamper_cases"]}
    cells = defaultdict(lambda: {"trials": 0, "chain_only_detected": 0, "anchor_detected": 0})
    for r in rows:
        c = cells[r["case"]]
        c["trials"] += 1
        c["chain_only_detected"] += not r["chain_only"]["ok"]
        c["anchor_detected"] += not r["with_anchor"]["ok"]
    out["chain_tamper"] = {k: dict(v, action=spec[k]["action"]) for k, v in sorted(cells.items())}
    lines = [r"\begin{tabular}{llrr}", r"\toprule", r"Case & Manipulation & Chain only & Chain + anchor\\", r"\midrule"]
    short = {"T0": "none (untampered)", "T1": "modify one record", "T2": "delete one record", "T3": "swap adjacent records",
             "T4": "truncate tail", "T5": "modify and recompute chain", "T6": "insert forged record, recompute"}
    for k, v in sorted(cells.items()):
        if k == "T0":
            lines.append(f"{k} & {short[k]} & {v['trials'] - v['chain_only_detected']}/{v['trials']} valid & {v['trials'] - v['anchor_detected']}/{v['trials']} valid\\\\")
        else:
            lines.append(f"{k} & {short[k]} & {v['chain_only_detected']}/{v['trials']} & {v['anchor_detected']}/{v['trials']}\\\\")
    lines += [r"\bottomrule", r"\end{tabular}"]
    (tex / f"chain_{plat}.tex").write_text("\n".join(lines) + "\n")
    # ---------------- chain overhead
    ov = load(res / f"raw/chain/{plat}/chain_overhead.jsonl")
    o = {}
    for s in ("chain_off", "chain_on"):
        bm = [r["median_ns"] / 1000 for r in ov if r["setting"] == s]
        o[s] = {"blocks": len(bm), "median_us": st.median(bm), "min_us": min(bm), "max_us": max(bm), "ci95_us": boot(bm)}
    o["delta_us"] = o["chain_on"]["median_us"] - o["chain_off"]["median_us"]
    out["chain_overhead"] = o
    # ---------------- concurrency
    cr = load(res / f"raw/concurrency/{plat}/concurrency.jsonl")
    race = defaultdict(list)
    roll = defaultdict(lambda: {"requests": 0, "SF": 0, "AF": 0, "EM": 0})
    for r in cr:
        if r["part"] == "race":
            race[(r["workers"], r["mode"])].append(r)
        else:
            c = roll[(r["mode"], r["worker"])]
            c["requests"] += 1
            c["SF"] += r["SF"]
            c["AF"] += r["AF"]
            c["EM"] += r["EM"]
    out["race"] = {}
    lines = [r"\begin{tabular}{rlrrrr}", r"\toprule",
             r"Workers & Mode & Commit responses & In ledger & Lost updates & Invariant held\\", r"\midrule"]
    for (k, mode), rs in sorted(race.items(), key=lambda x: (x[0][0], ["b0", "b3", "p"].index(x[0][1]))):
        d = {"reps": len(rs), "committed_median": st.median(r["committed_responses"] for r in rs),
             "ledger_median": st.median(r["reservations_in_ledger"] for r in rs),
             "lost_total": sum(r["lost_updates"] for r in rs), "lost_median": st.median(r["lost_updates"] for r in rs),
             "invariant_held": sum(r["invariant_holds"] for r in rs), "over_capacity": sum(r["over_capacity"] for r in rs),
             "capacity": rs[0]["capacity"], "requests": rs[0]["requests"]}
        out["race"][f"{k}|{mode}"] = d
        lines.append(f"{k} & {mode.upper()} & {d['committed_median']:g} & {d['ledger_median']:g} & {d['lost_median']:g} & {d['invariant_held']}/{d['reps']}\\\\")
    lines += [r"\bottomrule", r"\end{tabular}"]
    (tex / f"race_{plat}.tex").write_text("\n".join(lines) + "\n")
    out["rollout"] = {f"{m}|{w}": v for (m, w), v in sorted(roll.items())}
    lines = [r"\begin{tabular}{llrrrr}", r"\toprule", r"Mode & Worker & Requests & SF & AF & EM\\", r"\midrule"]
    for (m, w), v in sorted(roll.items()):
        lines.append(f"{m.upper()} & {w} & {v['requests']} & {v['SF']} & {v['AF']} & {v['EM']}\\\\")
    lines += [r"\bottomrule", r"\end{tabular}"]
    (tex / f"rollout_conc_{plat}.tex").write_text("\n".join(lines) + "\n")
    meta = {}
    for name in ("chain", "concurrency"):
        p = res / f"raw/{name}/{plat}/{name}.meta.json"
        if p.exists():
            meta[name] = json.loads(p.read_text())["source_commit"]
    out["source_commits"] = meta
    (res / "generated/w14_metrics.json").write_text(json.dumps(out, indent=1, sort_keys=True) + "\n")
    # number macros appended by make_numbers via w14 key
    print(json.dumps({"chain": {k: (v["chain_only_detected"], v["anchor_detected"], v["trials"]) for k, v in out["chain_tamper"].items()},
                      "overhead_us": round(o["delta_us"], 3),
                      "race": {k: (v["lost_total"], v["invariant_held"]) for k, v in out["race"].items()},
                      "rollout": out["rollout"]}, indent=0))


if __name__ == "__main__":
    main()
