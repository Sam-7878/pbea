#!/usr/bin/env python3
"""Task 208 W02.1: who gets blamed for a rejection? Counts strikes (rejections that
raise the actor's violation count) by cause in the 205-207 raw corpora, using the
rules frozen in blame_spec.json (rule blame-v1). No new measurement.

usage: blame_analysis.py [RESULTS_ROOT] [OUT_JSON]
  RESULTS_ROOT defaults to projects/pbea/results; OUT_JSON to
  results/208_pre_submission/generated/blame_existing.json.
analyze(rows) is also used for the 208 campaigns (blame metrics of new raw).
"""
from __future__ import annotations

import json
import pathlib
import sys
from collections import defaultdict

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "p206"))
from rawio import lines  # noqa: E402

SPEC = json.loads((HERE / "blame_spec.json").read_text())
STRIKES = set(SPEC["strike_reasons"]["reasons"])
THRESHOLD = 3
STREAM = {x["q"]: x["actor"] for x in json.loads((HERE.parent / "p206/scenarios_heal.json").read_text())["stream"]}


def reason_of(outcome):
    if not isinstance(outcome, dict):
        return None, None
    kind = outcome.get("kind")
    r = outcome.get("reason")
    if isinstance(r, dict):
        r = next(iter(r), None)
    return kind, r


def classify(row):
    """-> None (not a strike) | 'deployment' | 'outdated_client' | 'requester'"""
    kind, r = reason_of(row.get("outcome"))
    if kind != "reject" or r not in STRIKES:
        return None
    if r == "policy_digest_mismatch":
        # mode pnb (blame_spec.json new_mode) rejects without a strike; its record says so
        if "request_digest" in ((row.get("binding") or {}).get("mismatched") or []):
            return None
        return "deployment" if row.get("client_current") else "outdated_client"
    if r in ("disallowed_operation", "disallowed_actor") and row.get("permitted"):
        return "deployment"
    return "requester"


def actor_of(row):
    return row.get("actor") or STREAM.get(row.get("q"))


def new_cell():
    return {"trials": set(), "requests": 0, "strikes_deployment": 0, "strikes_outdated_client": 0,
            "strikes_requester": 0, "outdated_client_rejects": 0, "digest_rejects_current": 0,
            "identity_mismatch_rejects": 0, "quarantine_rows": 0, "quarantine_rejects_permitted": 0,
            "rejects_after_heal": 0, "quarantined": defaultdict(int), "quarantined_actors": defaultdict(set)}


def analyze(rows):
    """rows: iterable of request rows (any corpus). Returns {(scenario, mode): metrics}."""
    cells = defaultdict(new_cell)
    groups = {}  # (scenario, mode, iteration, worker, generation, actor) -> strike list until first quarantine
    for r in rows:
        if r.get("type") not in (None, "request"):
            continue
        sc, mode, it = r.get("scenario"), r.get("mode"), r.get("iteration")
        worker = r.get("slot") or r.get("worker") or "W1"
        gen = r.get("generation") or 0
        actor = actor_of(r)
        c = cells[(sc, mode)]
        c["trials"].add(it)
        c["requests"] += 1
        kind, reason = reason_of(r.get("outcome"))
        cls = classify(r)
        if cls:
            c[f"strikes_{cls}"] += 1
        if reason == "policy_digest_mismatch":
            if r.get("client_current"):
                c["digest_rejects_current"] += 1
            else:
                c["outdated_client_rejects"] += 1
        if reason == "policy_identity_mismatch":
            c["identity_mismatch_rejects"] += 1
        if kind in ("reject", "quarantine") and r.get("permitted") and gen >= 1:
            c["rejects_after_heal"] += 1
        key = (sc, mode, it, worker, gen, actor)
        g = groups.setdefault(key, {"strikes": [], "quarantined": False})
        if kind == "quarantine":
            c["quarantine_rows"] += 1
            if r.get("permitted"):
                c["quarantine_rejects_permitted"] += 1
            if not g["quarantined"]:
                g["quarantined"] = True
                s = g["strikes"]
                req, dep, old = s.count("requester"), s.count("deployment"), s.count("outdated_client")
                if req >= THRESHOLD or (dep == 0 and old == 0):
                    cause = "requester"
                elif req + dep >= THRESHOLD or (dep and not old):
                    cause = "deployment"
                else:
                    cause = "outdated_client"
                c["quarantined"][cause] += 1
                c["quarantined_actors"][cause].add(actor)
        elif cls and not g["quarantined"]:
            g["strikes"].append(cls)
    out = {}
    for (sc, mode), c in cells.items():
        d = {k: v for k, v in c.items() if k not in ("trials", "quarantined", "quarantined_actors")}
        d["trials"] = len(c["trials"])
        d["misblame_broad"] = c["strikes_deployment"]
        d["quarantined_by_cause"] = dict(c["quarantined"])
        d["quarantined_legit"] = c["quarantined"].get("deployment", 0) + c["quarantined"].get("outdated_client", 0)
        d["quarantined_actors_by_cause"] = {k: sorted(v) for k, v in c["quarantined_actors"].items()}
        out[f"{sc}|{mode}"] = d
    return out


def main():
    root = pathlib.Path(sys.argv[1]) if len(sys.argv) > 1 else HERE.parents[1] / "results"
    out = pathlib.Path(sys.argv[2]) if len(sys.argv) > 2 else root / "208_pre_submission/generated/blame_existing.json"
    res = {"rule": SPEC["classification"]["rule_id"], "corpora": {}}
    for rel in SPEC["corpora"]["include"]:
        p = root / rel
        res["corpora"][rel] = analyze(lines(p))
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(res, indent=1, sort_keys=True) + "\n")
    for rel, cells in res["corpora"].items():
        hit = {k: (v["misblame_broad"], v["strikes_outdated_client"], v["quarantined_by_cause"])
               for k, v in cells.items() if v["misblame_broad"] or v["quarantined_legit"]}
        print(rel, hit)


if __name__ == "__main__":
    main()
