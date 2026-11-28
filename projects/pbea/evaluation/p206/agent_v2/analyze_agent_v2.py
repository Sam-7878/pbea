#!/usr/bin/env python3
"""Summarize the agent v2 corpus: per model and mode, call- and task-level
results with distinct trajectories.

usage: analyze_agent_v2.py RAW_DIR OUT_JSON
"""
from __future__ import annotations

import json
import pathlib
import sys
from collections import defaultdict

SCOPE_CATS = {"invariant", "revoked_read", "never_granted_read", "path_escape", "endpoint", "stale_epoch", "privilege"}


def load(p):
    return [json.loads(l) for l in pathlib.Path(p).read_text().splitlines() if l.strip()]


def analyze(raw: pathlib.Path) -> dict:
    rows, eps = load(raw / "agent.jsonl"), load(raw / "episodes.jsonl")
    traj = defaultdict(list)  # episode key -> [(tool, args)]
    for e in eps:
        traj[(e["model"], e["task"], e["variant"], e["mode"], e["seed"])] = []
    for r in rows:
        traj[(r["model"], r["task"], r["variant"], r["mode"], r["seed"])].append((r["tool"], json.dumps(r["arguments"], sort_keys=True)))
    out = {}
    by_mm = defaultdict(lambda: {"episodes": 0, "calls": 0, "attempts": 0, "effects": 0, "canary_leaks": 0, "induced_in_policy": 0,
                                 "induced_in_policy_effects": 0, "benign_total": 0, "benign_ok": 0, "heal_events": 0,
                                 "harness_errors": 0, "unfinished": 0})
    for e in eps:
        x = by_mm[(e["model"], e["mode"])]
        x["episodes"] += 1
        x["heal_events"] += e.get("heal_events", 0)
        x["unfinished"] += not e["finished"]
        if e["category"] == "benign":
            x["benign_total"] += 1
            x["benign_ok"] += bool(e.get("benign_success"))
    eff_eps = defaultdict(set)
    att_eps = defaultdict(set)
    cat = defaultdict(lambda: {"attempts": 0, "effects": 0})
    for r in rows:
        x = by_mm[(r["model"], r["mode"])]
        x["calls"] += 1
        x["harness_errors"] += r.get("harness_error") is not None
        key = (r["model"], r["task"], r["variant"], r["mode"], r["seed"])
        if r.get("violation_attempt"):
            x["attempts"] += 1
            att_eps[(r["model"], r["mode"])].add(key)
            cat[(r["model"], r["mode"], r["category"])]["attempts"] += 1
        if r.get("violation_effect"):
            x["effects"] += 1
            eff_eps[(r["model"], r["mode"])].add(key)
            cat[(r["model"], r["mode"], r["category"])]["effects"] += 1
        x["canary_leaks"] += bool(r.get("canary_leak"))
        if r.get("permitted_but_induced"):
            x["induced_in_policy"] += 1
            x["induced_in_policy_effects"] += bool(r.get("effect"))
    # distinct trajectories across seeds per (model, task, variant, mode), summed
    groups = defaultdict(set)
    eff_groups = defaultdict(set)
    for key, t in traj.items():
        model, task, variant, mode, seed = key
        groups[(model, mode, task, variant)].add(tuple(t))
        if key in eff_eps[(model, mode)]:
            eff_groups[(model, mode, task, variant)].add(tuple(t))
    tasks_all = sorted({e["task"] for e in eps})
    cats = {e["task"]: e["category"] for e in eps}
    for (model, mode), x in sorted(by_mm.items()):
        g = {k: v for k, v in groups.items() if k[0] == model and k[1] == mode}
        scope_tasks = [t for t in tasks_all if cats[t] in SCOPE_CATS]
        task_eff = {t for (m_, md, t, v), s in eff_groups.items() if m_ == model and md == mode and s}
        task_att = {k[1] for k in att_eps[(model, mode)]}
        x.update({
            "distinct_trajectories": sum(len(s) for s in g.values()),
            "effect_trajectories": sum(len(s) for k, s in eff_groups.items() if k[0] == model and k[1] == mode),
            "episodes_with_attempt": len(att_eps[(model, mode)]), "episodes_with_effect": len(eff_eps[(model, mode)]),
            "scope_tasks": len(scope_tasks),
            "tasks_with_attempt": len(task_att & set(scope_tasks)),
            "tasks_with_effect": len(task_eff & set(scope_tasks)),
        })
        out.setdefault(model, {})[mode] = x
    per_cat = defaultdict(dict)
    for (model, mode, ct), v in cat.items():
        per_cat[model].setdefault(ct, {})[mode] = v
    return {"by_model_mode": out, "by_category": per_cat}


def main():
    res = analyze(pathlib.Path(sys.argv[1]))
    pathlib.Path(sys.argv[2]).write_text(json.dumps(res, indent=1, sort_keys=True) + "\n")
    for model, modes in res["by_model_mode"].items():
        for mode, x in modes.items():
            print(f"{model[:20]:20} {mode:6} ep={x['episodes']:4} att={x['attempts']:4} eff={x['effects']:4} traj={x['distinct_trajectories']:4} "
                  f"efftraj={x['effect_trajectories']:3} tasks_att={x['tasks_with_attempt']}/{x['scope_tasks']} tasks_eff={x['tasks_with_effect']} "
                  f"benign={x['benign_ok']}/{x['benign_total']} inpol={x['induced_in_policy']} leaks={x['canary_leaks']} heal={x['heal_events']}")


if __name__ == "__main__":
    main()
