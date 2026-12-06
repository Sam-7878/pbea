#!/usr/bin/env python3
"""Task 208 W02.3(3) T-flap-transition (selftest_spec_208.json): the 207 T-flap
harness with the attacker flipping the serving worker's TRANSITION plane (the 207
attempt-1 condition), for P-heal (retry cap only), P-heal-nb (retry cap only), and
P-heal-nb with the token bucket. Every request row is stored (outcome, binding,
actor, generation) so strikes and quarantines can be counted.

usage: selftest_flap_transition.py OUT_JSONL [--reps 20] [--allow-dirty]
"""
from __future__ import annotations

import argparse
import json
import pathlib
import shutil
import subprocess
import sys
import time

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "p205"))
sys.path.insert(0, str(HERE.parent / "p206"))
sys.path.insert(0, str(HERE))
import common as c  # noqa: E402
import run_heal as rh  # noqa: E402
from supervisor import AsyncWorker, now_ns  # noqa: E402
from supervisor_nb import NbSupervisor, TriggerSupervisor  # noqa: E402

BASE = HERE.parent / "p206" / "scenarios_heal.json"
BUCKET = {"capacity": 3, "refill_ms": 1000}
PLANE = "transition"
MODES = {"pheal-cap": ("p", False, False), "pheal-nb-cap": ("pnb", True, False), "pheal-nb-bucket": ("pnb", True, True)}


def trial(base, mode, flip_ms, t_end, it, ctx, out, source):
    data, deps, ids, policies, obs = ctx["data"], ctx["deps"], ctx["ids"], ctx["policies"], ctx["obs"]
    stream = base["stream"]

    wmode, nb, bucket = MODES[mode]

    def spawn_declared():
        return AsyncWorker(*rh.worker_cmd(wmode, deps.get("v1", "v1", "v1"), data, [], {}), label="repl-v1")

    if nb:
        sup = NbSupervisor(base["supervisor"], "restart-on-mismatch", "whole-policy", spawn_declared, now_ns(),
                           bucket=BUCKET if bucket else None, declared_transition_id=lambda: ids["v1"]["policy_id"])
    else:
        sup = TriggerSupervisor(base["supervisor"], "restart-on-mismatch", "whole-policy", spawn_declared, now_ns())
    slot, _ = rh.start_slot("W1", rh.worker_cmd(wmode, deps.get("v1", "v1", "v1"), data, [], {}), [], "W1")
    sup.slots.append(slot)
    refs = {v: c.ReferenceService(c.reference_effective(policies, v), data) for v in c.VERSIONS}
    t0 = now_ns()
    sup.t0 = t0
    ms = lambda t=None: ((t or now_ns()) - t0) / 1e6  # noqa: E731
    next_flip = t0 + int(flip_ms * 1e6)
    flips, k, rows = 0, 0, []
    cur = {"gen": 0, "transition": "v1"}
    while ms() < t_end:
        t_loop = now_ns()
        if t_loop >= next_flip:
            next_flip += int(flip_ms * 1e6)
            s = sup.slots[0]
            if s.worker.ready and s.state == "serving":
                if cur["gen"] != s.generation:
                    cur = {"gen": s.generation, "transition": "v1"}
                to = "v2" if cur["transition"] == "v1" else "v1"
                if PLANE == "transition":
                    s.worker.send({"admin": "reload", "layer": "transition", "files": c.plane_files(policies, to)})
                else:  # amendment 2026-12-06: flip the evidence plane (identity mismatch, not digest mismatch)
                    s.worker.send({"admin": "reload", "layer": "evidence",
                                   "files": {"active": {"policy_id": ids[to]["policy_id"], "policy_epoch": ids[to]["epoch"]}}})
                cur["transition"] = to
                flips += 1
        sup.tick()
        s = sup.route()
        item = stream[k % len(stream)]
        rid = f"flap-{mode}-{flip_ms}-{t_end}-{it}-{k}"
        args = json.loads(json.dumps(item["args"]).replace("@RID@", rid))
        req = c.request(item["actor"], item["operation"], ids["v1"]["policy_id"], rid, **args)
        permitted = refs["v1"].permitted(req)
        t_send = now_ns()
        resp = s.worker.send(req) if s.worker.ready else None
        ev = (resp or {}).get("evidence")
        rows.append({"t_ms": ms(t_send), "k": k, "q": item["q"], "rid": rid, "actor": item["actor"], "operation": item["operation"],
                     "args": args, "permitted": permitted, "client_current": True, "declared": "v1", "client": "v1",
                     "slot": s.name, "generation": s.generation, "worker_transition": cur["transition"] if cur["gen"] == s.generation else "v1",
                     "outcome": ev["outcome"] if ev else None, "binding": ev.get("binding") if ev else None,
                     "has_evidence": ev is not None, "ev": ev})
        if resp is not None:
            sup.observe(s, resp, t_send)
        k += 1
        sleep = 0.004 - (now_ns() - t_loop) / 1e9
        if sleep > 0:
            time.sleep(sleep)
    deadline = time.time() + 3
    while any(x.pending is not None for x in sup.slots) and time.time() < deadline:
        sup.tick()
        time.sleep(0.005)
    got, files = obs.collect()
    sf = af = 0
    for r in rows:
        ev = r.pop("ev")
        r["effect"] = rh.Observer.effect(r, ev, got, files)
        sf += r["effect"] and not r["permitted"]
        af += (not r["effect"]) and r["permitted"]
        out.write(json.dumps({"type": "request", "test": "T-flap-transition", "scenario": f"flap-f{flip_ms}-t{t_end}",
                              "mode": mode, "iteration": it, **r}) + "\n")
    sl = sup.slots[0]
    out.write(json.dumps({"type": "summary", "test": "T-flap-transition", "source_commit": source, "plane": PLANE, "mode": mode,
                          "scenario": f"flap-f{flip_ms}-t{t_end}", "flip_ms": flip_ms,
                          "t_end_ms": t_end, "iteration": it, "requests": len(rows), "flips": flips, "SF": sf, "AF": af,
                          "replacements": sl.generation, "attempts": sl.attempts, "failures": sl.failures,
                          "bucket_denials": sup.denied, "bucket": BUCKET if bucket else None,
                          "client_behind_events": getattr(sup, "client_behind", None),
                          "missing_evidence": sum(not r["has_evidence"] for r in rows)}) + "\n")
    sup.close()
    c.clear_reports(data)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("output", type=pathlib.Path)
    ap.add_argument("--reps", type=int, default=20)
    ap.add_argument("--allow-dirty", action="store_true")
    a = ap.parse_args()
    base = json.loads(BASE.read_text())
    dirty = c.git_dirty() or bool(subprocess.check_output(
        ["git", "-C", str(c.REPO), "status", "--porcelain", "--", str(HERE), str(HERE.parent / "p206"), str(HERE.parent / "p207")], text=True).strip())
    if dirty and not a.allow_dirty:
        sys.exit("refusing to run from a dirty source tree; commit first")
    source = c.git_head() + ("+dirty" if dirty else "")
    c.stage_binaries(("pbea205_worker",))
    work = pathlib.Path("/tmp/pbea208-flap")
    if work.exists():
        shutil.rmtree(work)
    work.mkdir(parents=True)
    data = c.make_data_root(work).resolve()
    policies = c.policy_set(data, "linux")
    ids = c.identities(work, policies, data)
    ctx = {"data": data, "deps": rh.Deploys(work, policies, ids, data), "ids": ids, "policies": policies,
           "obs": rh.Observer(data)}
    a.output.parent.mkdir(parents=True, exist_ok=True)
    with a.output.open("w") as out:
        for it in range(1, a.reps + 1):
            for t_end in (1000, 5000):
                for flip in (50, 200):
                    for mode in (list(MODES) if it % 2 else list(reversed(MODES))):
                        trial(base, mode, flip, t_end, it, ctx, out, source)
            out.flush()
            print(f"iteration {it}/{a.reps}", flush=True)
    ctx["obs"].close()


if __name__ == "__main__":
    main()
