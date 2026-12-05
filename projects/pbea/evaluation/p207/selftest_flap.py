#!/usr/bin/env python3
"""Task 207 W06.2 T-flap: can an A3 adversary (able to trigger operator reloads,
not to change the declaration) make P-heal restart workers without bound?

Every FLIP ms the adversary reloads one plane of the serving worker to the
other version (v1 <-> v2); the declaration stays v1. PLANE selects the plane:
attempt 1 flipped the transition plane (digest mismatches, never healed);
the declared amendment (selftest_spec.json) flips the evidence plane. The client sends the
Task 206 seven-request cycle every 4 ms. Modes:
  cap      - P-heal as in Task 206: the retry cap counts failed attempts only
  bucket   - P-heal plus a per-slot token bucket on replacements
             (capacity 3, refill 1 per 1000 ms; without a token the slot holds)
Expected outcome: frozen in selftest_spec.json (T-flap).

usage: selftest_flap.py OUT_JSONL [--reps 20] [--allow-dirty]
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
import common as c  # noqa: E402
import run_heal as rh  # noqa: E402
from supervisor import AsyncWorker, Supervisor, now_ns  # noqa: E402

BASE = HERE.parent / "p206" / "scenarios_heal.json"
BUCKET = {"capacity": 3, "refill_ms": 1000}
PLANE = "evidence"  # attempt 1 flipped "transition"; see selftest_spec.json amendments


class BucketSupervisor(Supervisor):
    """P-heal with a per-slot token bucket on replacement attempts (Task 207 T-flap)."""

    def __init__(self, *a, bucket=None, **k):
        super().__init__(*a, **k)
        self.bucket = bucket
        self.tokens, self.last_refill = {}, {}
        self.denied = 0

    def _take(self, s, t):
        if not self.bucket:
            return True
        cap, refill = self.bucket["capacity"], self.bucket["refill_ms"] * 1e6
        tok = self.tokens.setdefault(s.name, float(cap))
        last = self.last_refill.setdefault(s.name, t)
        tok = min(cap, tok + (t - last) / refill)
        self.last_refill[s.name] = t
        if tok >= 1.0:
            self.tokens[s.name] = tok - 1.0
            return True
        self.tokens[s.name] = tok
        return False

    def tick(self):
        t = now_ns()
        for s in self.slots:
            if s.state == "healing" and s.pending is None and s.next_attempt_ns is not None and t >= s.next_attempt_ns:
                if not self._take(s, t):
                    s.next_attempt_ns = t + int(5e6)  # look again in 5 ms; the slot holds meanwhile
                    self.denied += 1
        super().tick()


def trial(base, mode, flip_ms, t_end, it, ctx, out, source):
    data, deps, ids, policies, obs = ctx["data"], ctx["deps"], ctx["ids"], ctx["policies"], ctx["obs"]
    stream = base["stream"]

    def spawn_declared():
        return AsyncWorker(*rh.worker_cmd("p", deps.get("v1", "v1", "v1"), data, [], {}), label="repl-v1")

    sup = BucketSupervisor(base["supervisor"], "restart-on-mismatch", "whole-policy", spawn_declared, now_ns(),
                           bucket=BUCKET if mode == "bucket" else None)
    slot, _ = rh.start_slot("W1", rh.worker_cmd("p", deps.get("v1", "v1", "v1"), data, [], {}), [], "W1")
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
        rows.append({"t_ms": ms(t_send), "k": k, "q": item["q"], "rid": rid, "operation": item["operation"], "args": args,
                     "permitted": permitted, "client_current": True, "slot": s.name, "generation": s.generation,
                     "outcome": ev["outcome"] if ev else None, "has_evidence": ev is not None, "ev": ev})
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
    sl = sup.slots[0]
    out.write(json.dumps({"type": "summary", "test": "T-flap", "source_commit": source, "plane": PLANE, "mode": mode, "flip_ms": flip_ms,
                          "t_end_ms": t_end, "iteration": it, "requests": len(rows), "flips": flips, "SF": sf, "AF": af,
                          "replacements": sl.generation, "attempts": sl.attempts, "failures": sl.failures,
                          "bucket_denials": sup.denied, "bucket": BUCKET if mode == "bucket" else None,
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
        ["git", "-C", str(c.REPO), "status", "--porcelain", "--", str(HERE)], text=True).strip())
    if dirty and not a.allow_dirty:
        sys.exit("refusing to run from a dirty source tree; commit first")
    source = c.git_head() + ("+dirty" if dirty else "")
    c.stage_binaries(("pbea205_worker",))
    work = pathlib.Path("/tmp/pbea207-flap")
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
                    for mode in (("cap", "bucket") if it % 2 else ("bucket", "cap")):
                        trial(base, mode, flip, t_end, it, ctx, out, source)
            out.flush()
            print(f"iteration {it}/{a.reps}", flush=True)
    ctx["obs"].close()


if __name__ == "__main__":
    main()
