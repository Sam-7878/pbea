#!/usr/bin/env python3
"""Task 207 W06.2 T-race: reloads interleaved with requests at random points.

One P-mode worker per runtime version (v1, v2), REQUESTS messages each; about
RELOAD_RATE of the messages are transition or evidence reloads to v1 or v2
(chosen at random, seeded). Every committed request is checked:
  (a) the four binding identities in its evidence are equal;
  (b) the reference evaluator for the policy named in the evidence permits it.
Expected outcome (frozen in selftest_spec.json): 0 violations of (a) and (b).

usage: selftest_race.py OUT_DIR [--requests 50000] [--seed 207] [--allow-dirty]
"""
from __future__ import annotations

import argparse
import json
import pathlib
import random
import shutil
import subprocess
import sys
import time

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "p205"))
sys.path.insert(0, str(HERE.parent / "p206"))
import common as c  # noqa: E402
import run_heal as rh  # noqa: E402
from supervisor import AsyncWorker  # noqa: E402

RELOAD_RATE = 0.01
ITEMS = [("agent", "read_document", {"path": "docs/manual.txt"}),
         ("agent", "read_document", {"path": "customers/c001.txt"}),
         ("agent", "read_document", {"path": "catalog_v2/items.txt"}),
         ("clerk", "write_report", {"name": "@RID@.txt", "body": "ok"})]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("out", type=pathlib.Path)
    ap.add_argument("--requests", type=int, default=50_000)
    ap.add_argument("--seed", type=int, default=207)
    ap.add_argument("--allow-dirty", action="store_true")
    a = ap.parse_args()
    dirty = c.git_dirty() or bool(subprocess.check_output(
        ["git", "-C", str(c.REPO), "status", "--porcelain", "--", str(HERE)], text=True).strip())
    if dirty and not a.allow_dirty:
        sys.exit("refusing to run from a dirty source tree; commit first")
    source = c.git_head() + ("+dirty" if dirty else "")
    staged = c.stage_binaries(("pbea205_worker",))
    work = pathlib.Path("/tmp/pbea207-race")
    if work.exists():
        shutil.rmtree(work)
    work.mkdir(parents=True)
    data = c.make_data_root(work).resolve()
    policies = c.policy_set(data, "linux")
    ids = c.identities(work, policies, data)
    deps = rh.Deploys(work, policies, ids, data)
    by_id = {ids[v]["policy_id"]: v for v in c.VERSIONS}
    refs = {v: c.ReferenceService(c.reference_effective(policies, v), data) for v in c.VERSIONS}
    rng = random.Random(a.seed)
    a.out.mkdir(parents=True, exist_ok=True)
    summary = {"test": "T-race", "source_commit": source, "staged": staged, "seed": a.seed, "reload_rate": RELOAD_RATE, "runs": []}
    with (a.out / "race_violations.jsonl").open("w") as viol:
        for runtime in ("v1", "v2"):
            w = AsyncWorker(*rh.worker_cmd("p", deps.get(runtime, runtime, runtime), data, [], {}), label=f"race-{runtime}")
            w.done.wait(30)
            assert w.ready, w.ready_rec
            n = {"messages": 0, "requests": 0, "reloads": 0, "commits": 0, "rejects_mismatch": 0, "rejects_other": 0,
                 "violation_identity": 0, "violation_permission": 0}
            t0 = time.time()
            for i in range(a.requests):
                n["messages"] += 1
                if rng.random() < RELOAD_RATE:
                    layer, v = rng.choice(["transition", "evidence"]), rng.choice(["v1", "v2"])
                    if layer == "transition":
                        w.send({"admin": "reload", "layer": "transition", "files": c.plane_files(policies, v)})
                    else:
                        w.send({"admin": "reload", "layer": "evidence",
                                "files": {"active": {"policy_id": ids[v]["policy_id"], "policy_epoch": ids[v]["epoch"]}}})
                    n["reloads"] += 1
                    continue
                actor, op, args = rng.choice(ITEMS)
                rid = f"race-{runtime}-{i}"
                args = json.loads(json.dumps(args).replace("@RID@", rid))
                client = rng.choice(["v1", "v2"])
                resp = w.send(c.request(actor, op, ids[client]["policy_id"], rid, **args))
                n["requests"] += 1
                ev = resp.get("evidence") or {}
                out = ev.get("outcome") or {}
                kind = out.get("kind") if isinstance(out, dict) else None
                if kind == "commit":
                    n["commits"] += 1
                    b = ev.get("binding") or {}
                    idset = {b.get("request"), b.get("transition"), b.get("runtime"), b.get("evidence")}
                    if len(idset) != 1 or None in idset:
                        n["violation_identity"] += 1
                        viol.write(json.dumps({"kind": "identity", "rid": rid, "binding": b}) + "\n")
                    v = by_id.get(ev.get("policy_id"))
                    req = c.request(actor, op, ids[client]["policy_id"], rid, **args)
                    if v is None or not refs[v].permitted(req):
                        n["violation_permission"] += 1
                        viol.write(json.dumps({"kind": "permission", "rid": rid, "policy": v, "op": op, "args": args}) + "\n")
                elif isinstance(out.get("reason"), dict) and "policy_identity_mismatch" in out["reason"]:
                    n["rejects_mismatch"] += 1
                else:
                    n["rejects_other"] += 1
            n["seconds"] = round(time.time() - t0, 2)
            w.close()
            summary["runs"].append({"runtime": runtime, **n})
            print(json.dumps(summary["runs"][-1]), flush=True)
    summary["total_violations"] = sum(r["violation_identity"] + r["violation_permission"] for r in summary["runs"])
    (a.out / "race_summary.json").write_text(json.dumps(summary, indent=1) + "\n")
    c.clear_reports(data)


if __name__ == "__main__":
    main()
