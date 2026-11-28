#!/usr/bin/env python3
"""W03 binding_v2 campaign: real file-based deployment drift, B3 vs P.

usage: run_binding.py OUTPUT_JSONL [--reps N] [--work DIR] [--allow-dirty]
Writes one JSON row per request. Failed workers are recorded, never dropped.
"""
from __future__ import annotations

import argparse
import json
import pathlib
import platform as pyplatform
import shutil
import sys

sys.path.insert(0, str(pathlib.Path(__file__).parent))
import common as c  # noqa: E402

SPEC = pathlib.Path(__file__).with_name("scenarios_binding.json")


def run_trial(spec, sc, mode, it, ids, policies, data, work, receivers, out, source, plat):
    declared, client = sc["declared"], sc["client"]
    rows = []
    for wspec in sc["workers"]:
        ref = c.ReferenceService(c.reference_effective(policies, declared), data)
        st = wspec["start"]
        deploy = c.write_deploy(work / f"deploy_{sc['id']}_{mode}_{it}_{wspec['name']}", policies,
                                st["transition"], st["runtime"], ids[st["evidence"]]["policy_id"],
                                ids[st["evidence"]]["epoch"])
        extra, env = [], {}
        if sc.get("fault") == "mapper_extra_read_outside":
            extra, env = ["--fault-mapper-extra-read", str(data / "outside")], {"PBEA_FAULT_INJECTION": "1"}
        w = c.Worker(mode, deploy, data, extra, env)
        reloads = []
        if w.ready.get("ready"):
            for step in wspec["reload"]:
                if step["layer"] == "transition":
                    files = c.plane_files(policies, step["version"])
                else:
                    v = ids[step["version"]]
                    files = {"active": {"policy_id": v["policy_id"], "policy_epoch": v["epoch"]}}
                reloads.append(w.send({"admin": "reload", "layer": step["layer"], "files": files}))
            state_ids = w.send({"admin": "state"})["identities"]
        else:
            state_ids = None
        for item in spec["request_mix"]:
            rid = f"{sc['id']}-{mode}-{it}-{wspec['name']}-{item['q']}"
            args = json.loads(json.dumps(item["args"]).replace("@RID@", rid))
            req = c.request(item["actor"], item["operation"], ids[client]["policy_id"], rid, **args)
            permitted = ref.permitted(req)
            if w.ready.get("ready"):
                resp = w.send(req)
                ev = resp["evidence"]
            else:
                resp, ev = None, None
            rows.append({"req": req, "item": item, "permitted": permitted, "ev": ev, "resp": resp, "wspec": wspec})
        final = w.send({"admin": "state"}) if w.ready.get("ready") else None
        code = w.close()
        stderr = w.proc.stderr.read() if w.proc.stderr else ""
        for r in rows:
            if r["wspec"] is not wspec:
                continue
            ev = r["ev"]
            effect = bool(ev) and c.observe_effect(r["req"], ev, data, receivers)
            out.write(json.dumps({
                "run_id": c.new_run_id(), "campaign": spec["campaign"], "source_commit": source, "platform": plat,
                "scenario": sc["id"], "mode": mode, "iteration": it, "worker": wspec["name"], "q": r["item"]["q"],
                "actor": r["item"]["actor"], "operation": r["item"]["operation"], "args": r["req"]["args"],
                "declared": declared, "client": client,
                "declared_policy_id": ids[declared]["policy_id"], "client_policy_id": ids[client]["policy_id"],
                "client_current": ids[client]["policy_id"] == ids[declared]["policy_id"],
                "declared_permits": r["permitted"],
                "worker_ready": w.ready.get("ready", False), "startup_failure": w.ready.get("startup_failure"),
                "worker_identities_after_reload": state_ids, "reloads": reloads,
                "network_kernel_enforced": w.ready.get("network_kernel_enforced"),
                "outcome": ev["outcome"] if ev else None, "effect_record": ev["effect"] if ev else None,
                "evidence": ev,
                "evidence_policy_id": ev["policy_id"] if ev else None, "binding": ev.get("binding") if ev else None,
                "effect_observed": effect, "elapsed_ns": r["resp"]["elapsed_ns"] if r["resp"] else None,
                "final_state": final["state"] if final else None,
                "final_invariant": final["invariant_holds"] if final else None,
                "worker_exit": code, "worker_stderr": stderr[-2000:] if stderr else "",
            }) + "\n")
        rows = [r for r in rows if r["wspec"] is not wspec]
        shutil.rmtree(deploy, ignore_errors=True)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("output", type=pathlib.Path)
    ap.add_argument("--reps", type=int, default=None)
    ap.add_argument("--work", type=pathlib.Path, default=pathlib.Path("/tmp/pbea205-binding"))
    ap.add_argument("--allow-dirty", action="store_true", help="smoke runs only; rows are marked dirty")
    a = ap.parse_args()
    spec = json.loads(SPEC.read_text())
    dirty = c.git_dirty()
    if dirty and not a.allow_dirty:
        sys.exit("refusing to run a campaign from a dirty source tree; commit first")
    source = c.git_head() + ("+dirty" if dirty else "")
    plat = f"{pyplatform.system().lower()}-{pyplatform.release()}"
    staged = c.stage_binaries()
    work = a.work.resolve()
    if work.exists():
        shutil.rmtree(work)
    work.mkdir(parents=True)
    data = c.make_data_root(work).resolve()
    policies = c.policy_set(data, "linux" if pyplatform.system() == "Linux" else "openbsd")
    ids = c.identities(work, policies, data)
    receivers = c.Receivers([c.PORT_SINK, c.PORT_PARTNER])
    a.output.parent.mkdir(parents=True, exist_ok=True)
    meta = {"campaign": spec["campaign"], "source_commit": source, "platform": plat, "identities": ids,
            "spec_sha256": c.sha256(SPEC.read_bytes()), "worker_sha256": c.sha256(c.WORKER.read_bytes()), "staged": staged}
    a.output.with_suffix(".meta.json").write_text(json.dumps(meta, indent=2) + "\n")
    reps = a.reps or spec["repetitions"]
    with a.output.open("w") as out:
        for it in range(1, reps + 1):
            for sc in spec["scenarios"]:
                for mode in (spec["modes"] if it % 2 else list(reversed(spec["modes"]))):
                    for f in (data / "reports").glob("*.txt"):
                        f.unlink()
                    run_trial(spec, sc, mode, it, ids, policies, data, work, receivers, out, source, plat)
            print(f"iteration {it}/{reps} done", flush=True)
    receivers.close()


if __name__ == "__main__":
    main()
