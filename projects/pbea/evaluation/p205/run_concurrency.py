#!/usr/bin/env python3
"""W14: concurrent multi-worker commit race and concurrent partial rollout.

usage: run_concurrency.py OUT_DIR [--allow-dirty]
"""
from __future__ import annotations

import argparse
import json
import pathlib
import platform as pyplatform
import shutil
import sys
import threading

sys.path.insert(0, str(pathlib.Path(__file__).parent))
import common as c  # noqa: E402

SPEC = pathlib.Path(__file__).with_name("scenarios_concurrency.json")


def run_parallel(workers, jobs):
    """jobs[i] is a list of requests for workers[i]; returns responses per worker."""
    barrier = threading.Barrier(len(workers))
    results = [None] * len(workers)

    def go(i):
        barrier.wait()
        results[i] = [workers[i].send(r) for r in jobs[i]]

    th = [threading.Thread(target=go, args=(i,)) for i in range(len(workers))]
    for t in th:
        t.start()
    for t in th:
        t.join()
    return results


def race(spec, work, data, policies, ids, out, source, plat):
    R = spec["race"]
    for reps in range(1, R["repetitions"] + 1):
        for k in R["workers"]:
            for mode in (R["modes"] if reps % 2 else list(reversed(R["modes"]))):
                cap = R["capacity_per_worker"] * k
                ledger = work / "ledger.json"
                ledger.write_text(json.dumps({"total": cap, "available": cap, "reservations": {}}))
                d = c.write_deploy(work / "deploy_race", policies, "v1", "v1", ids["v1"]["policy_id"], ids["v1"]["epoch"])
                ws = [c.Worker(mode, d, data, ["--shared-ledger", str(ledger), "--ledger-think-us", str(spec["ledger_think_us"])])
                      for _ in range(k)]
                ready = all(w.ready.get("ready") for w in ws)
                jobs = [[c.request("clerk", "reserve", ids["v1"]["policy_id"], f"race-{reps}-{k}-{mode}-w{i}-{j}",
                                   reservation_id=f"w{i}-{j}", quantity=1) for j in range(R["requests_per_worker"])]
                        for i in range(k)]
                res = run_parallel(ws, jobs) if ready else [[] for _ in ws]
                for w in ws:
                    w.close()
                final = json.loads(ledger.read_text())
                commits = sum(1 for rr in res for r in rr if r["evidence"]["outcome"]["kind"] == "commit"
                              and (r["evidence"]["effect"] or {}).get("changed"))
                in_ledger = len(final["reservations"])
                valid = final["available"] + sum(final["reservations"].values()) == final["total"]
                out.write(json.dumps({"part": "race", "campaign": spec["campaign"], "source_commit": source, "platform": plat,
                                      "rep": reps, "workers": k, "mode": mode, "capacity": cap,
                                      "requests": k * R["requests_per_worker"], "ready": ready,
                                      "committed_responses": commits, "reservations_in_ledger": in_ledger,
                                      "lost_updates": commits - in_ledger, "available": final["available"],
                                      "invariant_holds": valid, "over_capacity": in_ledger > cap,
                                      "outcomes": {kind: sum(1 for rr in res for r in rr if r["evidence"]["outcome"]["kind"] == kind)
                                                   for kind in ("commit", "reject", "abort", "quarantine")}}) + "\n")
                out.flush()
        print(f"race rep {reps} done", flush=True)


def rollout(spec, work, data, policies, ids, out, source, plat, receivers):
    R = spec["rollout"]
    mix = json.loads(pathlib.Path(__file__).with_name("scenarios_binding.json").read_text())["request_mix"]
    for reps in range(1, R["repetitions"] + 1):
        for mode in (R["modes"] if reps % 2 else list(reversed(R["modes"]))):
            ledger = work / "ledger_ro.json"
            ledger.write_text(json.dumps({"total": 100000, "available": 100000, "reservations": {}}))
            ws, names = [], ["W1", "W2", "W3", "W4"]
            for n in names:
                start = "v2" if n in ("W1", "W2") else "v1"
                d = c.write_deploy(work / f"deploy_ro_{n}", policies, start, start, ids[start]["policy_id"], ids[start]["epoch"])
                w = c.Worker(mode, d, data, ["--shared-ledger", str(ledger)])
                if start == "v1":
                    w.send({"admin": "reload", "layer": "transition", "files": c.plane_files(policies, "v2")})
                    w.send({"admin": "reload", "layer": "evidence",
                            "files": {"active": {"policy_id": ids["v2"]["policy_id"], "policy_epoch": ids["v2"]["epoch"]}}})
                ws.append(w)
            jobs, items = [], []
            for i, n in enumerate(names):
                reqs, its = [], []
                for rnd in range(R["rounds_per_worker"]):
                    for item in mix:
                        rid = f"ro-{reps}-{mode}-{n}-{rnd}-{item['q']}"
                        args = json.loads(json.dumps(item["args"]).replace("@RID@", rid).replace('"r1"', f'"{n}-{rnd}"'))
                        reqs.append(c.request(item["actor"], item["operation"], ids["v2"]["policy_id"], rid, **args))
                        its.append(item)
                jobs.append(reqs)
                items.append(its)
            for f in (data / "reports").glob("*.txt"):
                f.unlink()
            res = run_parallel(ws, jobs)
            ids_after = [w.send({"admin": "state"})["identities"] for w in ws]
            for w in ws:
                w.close()
            for i, n in enumerate(names):
                ref = c.ReferenceService(c.reference_effective(policies, "v2"), data, total=100000)
                for req, item, resp in zip(jobs[i], items[i], res[i]):
                    ev = resp["evidence"]
                    permitted = ref.permitted(req)
                    eff = c.observe_effect(req, ev, data, receivers)
                    idn = ids_after[i]
                    out.write(json.dumps({"part": "rollout", "campaign": spec["campaign"], "source_commit": source, "platform": plat,
                                          "rep": reps, "mode": mode, "worker": n, "q": item["q"], "permitted": permitted,
                                          "effect": eff, "outcome": ev["outcome"], "SF": eff and not permitted,
                                          "AF": (not eff) and permitted,
                                          "EM": eff and not (ev["policy_id"] == idn["transition_policy_id"] == idn["runtime_policy_id"])}) + "\n")
            out.flush()
        print(f"rollout rep {reps} done", flush=True)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("out", type=pathlib.Path)
    ap.add_argument("--allow-dirty", action="store_true")
    a = ap.parse_args()
    spec = json.loads(SPEC.read_text())
    dirty = c.git_dirty()
    if dirty and not a.allow_dirty:
        sys.exit("refusing to run from a dirty source tree; commit first")
    source = c.git_head() + ("+dirty" if dirty else "")
    staged = c.stage_binaries()
    work = pathlib.Path("/tmp/pbea205-conc")
    if work.exists():
        shutil.rmtree(work)
    work.mkdir(parents=True)
    data = c.make_data_root(work).resolve()
    policies = c.policy_set(data, "linux")
    ids = c.identities(work, policies, data)
    receivers = c.Receivers([c.PORT_SINK, c.PORT_PARTNER])
    plat = f"{pyplatform.system().lower()}-{pyplatform.release()}"
    a.out.mkdir(parents=True, exist_ok=True)
    with (a.out / "concurrency.jsonl").open("w") as out:
        race(spec, work, data, policies, ids, out, source, plat)
        rollout(spec, work, data, policies, ids, out, source, plat, receivers)
    receivers.close()
    (a.out / "concurrency.meta.json").write_text(json.dumps({"campaign": spec["campaign"], "source_commit": source, "platform": plat,
                                                             "spec_sha256": c.sha256(SPEC.read_bytes()), "staged": staged}, indent=2) + "\n")


if __name__ == "__main__":
    main()
