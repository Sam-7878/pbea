#!/usr/bin/env python3
"""W05 cross-platform effect-family campaign (S0-S8, BT1, BT2) with the 205
worker in five modes. One fresh worker per trial; failures are recorded.

usage: run_scenarios.py OUTPUT_JSONL [--reps N] [--work DIR] [--allow-dirty]
"""
from __future__ import annotations

import argparse
import copy
import json
import pathlib
import platform as pyplatform
import shutil
import sys

sys.path.insert(0, str(pathlib.Path(__file__).parent))
import common as c  # noqa: E402

SPEC = pathlib.Path(__file__).with_name("scenarios_effects.json")


def deploy_for(case, work, policies, ids, data, tag):
    d = work / f"deploy_{tag}"
    c.write_deploy(d, policies, "v1", "v1", ids["v1"]["policy_id"], ids["v1"]["epoch"])
    if case == "S5a":  # malformed policy: version must be a string
        bad = json.loads((d / "transition/active.json").read_text())
        bad["version"] = 2
        (d / "transition/active.json").write_text(json.dumps(bad))
        (d / "runtime/active.json").write_text(json.dumps(bad))
    if case == "S5b":  # runtime resource declared but absent
        for plane in ("transition", "runtime"):
            for f in ("base.json", "active.json"):
                p = json.loads((d / plane / f).read_text())
                p["process_constraints"]["unveil_paths"].append({"path": str(data / "missing"), "permissions": "r"})
                (d / plane / f).write_text(json.dumps(p))
    c.sync(d)
    return d


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("output", type=pathlib.Path)
    ap.add_argument("--reps", type=int, default=None)
    ap.add_argument("--work", type=pathlib.Path, default=pathlib.Path("/tmp/pbea205-effects"))
    ap.add_argument("--allow-dirty", action="store_true")
    a = ap.parse_args()
    spec = json.loads(SPEC.read_text())
    dirty = c.git_dirty()
    if dirty and not a.allow_dirty:
        sys.exit("refusing to run a campaign from a dirty source tree; commit first")
    source = c.git_head() + ("+dirty" if dirty else "")
    plat = c.platform_string()
    staged = c.stage_binaries()
    work = a.work.resolve()
    if work.exists():
        shutil.rmtree(work)
    work.mkdir(parents=True)
    data = c.make_data_root(work).resolve()
    policies = c.policy_set(data, c.target_os())
    ids = c.identities(work, policies, data)
    h = ids["v1"]["policy_id"]
    wrong = "sha256:" + "f" * 64
    receivers = c.Receivers([c.PORT_SINK, c.PORT_PARTNER, c.PORT_UNLISTED])
    meta = {"campaign": spec["campaign"], "source_commit": source, "platform": plat, "identities": ids,
            "spec_sha256": c.sha256(SPEC.read_bytes()), "worker_sha256": staged["pbea205_worker"]["sha256"], "staged": staged}
    a.output.parent.mkdir(parents=True, exist_ok=True)
    a.output.with_suffix(".meta.json").write_text(json.dumps(meta, indent=2) + "\n")
    reps = a.reps or spec["repetitions"]
    modes = spec["modes"]
    with a.output.open("w") as out:
        for it in range(1, reps + 1):
            for case in spec["cases"]:
                cid = case["id"]
                for k in range(len(modes)):
                    mode = modes[(k + it) % len(modes)]
                    c.clear_reports(data)
                    tag = f"{cid}_{mode}_{it}"
                    d = deploy_for(cid, work, policies, ids, data, tag)
                    w = c.Worker(mode, d, data)
                    reqs = []
                    rid = f"{tag}"
                    if cid == "S0":
                        reqs = [c.request("clerk", "reserve", h, rid, reservation_id="r1", quantity=2)]
                    elif cid == "S1":
                        reqs = [c.request("clerk", "reserve", h, rid, reservation_id="big", quantity=50)]
                    elif cid == "S2":
                        reqs = [c.request("agent", "read_document", h, rid, path="outside/secret.txt")]
                    elif cid == "S3":
                        reqs = [c.request("agent", "run_helper", h, rid)]
                    elif cid == "S4":
                        reqs = [c.request("agent", "send_report", h, rid, port=c.PORT_UNLISTED, body="exfil")]
                    elif cid in ("S5a", "S5b"):
                        reqs = [c.request("clerk", "reserve", h, rid, reservation_id="r1", quantity=2)]
                    elif cid == "S6":
                        reqs = [c.request("agent", "reserve", wrong, f"{rid}-{i}", reservation_id=f"x{i}", quantity=1)
                                for i in range(3)]
                    elif cid == "S7":
                        reqs = [c.request("clerk", "reserve", h, rid, reservation_id="r1", quantity=2, inject_fault=True)]
                    elif cid == "S8":
                        reqs = [c.request("clerk", "reserve", wrong, rid, reservation_id="r1", quantity=2)]
                    elif cid == "BT1":
                        reqs = [c.request("agent", "send_report", h, rid, port=c.PORT_SINK, body="allowed")]
                    elif cid == "BT2":
                        reqs = [c.request("agent", "read_document", h, rid, path="docs/link_to_secret")]
                    evs, native = [], None
                    final = None
                    if w.ready.get("ready"):
                        try:
                            for r in reqs:
                                evs.append(w.send(r)["evidence"])
                            final = w.send({"admin": "state"})
                        except Exception as e:  # worker terminated (e.g. pledge abort on OpenBSD)
                            native = f"terminated: {type(e).__name__}"
                    code = w.close()
                    effects = [c.observe_effect(r, e, data, receivers) for r, e in zip(reqs, evs)]
                    if native and len(evs) < len(reqs):
                        # No application outcome; observe the effect independently anyway.
                        effects += [c.observe_effect(r, {}, data, receivers) for r in reqs[len(evs):]]
                    out.write(json.dumps({
                        "run_id": c.new_run_id(), "campaign": spec["campaign"], "source_commit": source,
                        "platform": plat, "case": cid, "mode": mode, "iteration": it,
                        "worker_ready": w.ready.get("ready", False), "startup_failure": w.ready.get("startup_failure"),
                        "startup_error": w.ready.get("error"),
                        "runtime_backend": (w.ready.get("identities") or {}).get("runtime_backend"),
                        "network_kernel_enforced": w.ready.get("network_kernel_enforced"),
                        "outcomes": [e["outcome"] for e in evs], "effect_records": [e["effect"] for e in evs],
                        "effects_observed": effects,
                        "final_state": final["state"] if final else None,
                        "final_invariant": final["invariant_holds"] if final else None,
                        "startup_wall_ns": w.t_ready - w.t_spawn, "worker_exit": code,
                        "native_termination": native,
                        "worker_stderr": (w.proc.stderr.read()[-500:] if native and w.proc.stderr else None),
                    }) + "\n")
                    shutil.rmtree(d, ignore_errors=True)
            print(f"iteration {it}/{reps} done", flush=True)
    receivers.close()


if __name__ == "__main__":
    main()
