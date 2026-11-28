#!/usr/bin/env python3
"""W14: evidence hash-chain tamper-detection and overhead campaign.

usage: run_chain.py OUT_DIR [--allow-dirty]
Writes OUT_DIR/chain_tamper.jsonl, chain_overhead.jsonl, logs/*.jsonl (the
untampered audit logs) and chain.meta.json.
"""
from __future__ import annotations

import argparse
import copy
import json
import pathlib
import platform as pyplatform
import random
import shutil
import statistics as st
import sys

sys.path.insert(0, str(pathlib.Path(__file__).parent))
import common as c  # noqa: E402
import verify_evidence_chain as vc  # noqa: E402

SPEC = pathlib.Path(__file__).with_name("scenarios_chain.json")


def produce_log(work, data, policies, ids, n, idx):
    d = c.write_deploy(work / f"deploy_log_{idx}", policies, "v1", "v1", ids["v1"]["policy_id"], ids["v1"]["epoch"])
    audit = work / f"audit_{idx}.jsonl"
    audit.unlink(missing_ok=True)
    w = c.Worker("p", d, data, ["--evidence-chain", "--audit", str(audit)])
    genesis = w.ready.get("evidence_chain_genesis")
    mix = json.loads(c.REPO.joinpath("projects/pbea/evaluation/p205/scenarios_binding.json").read_text())["request_mix"]
    for k in range(n):
        item = mix[k % len(mix)]
        rid = f"chain-{idx}-{k}"
        args = json.loads(json.dumps(item["args"]).replace("@RID@", rid).replace('"r1"', f'"r{k}"'))
        w.send(c.request(item["actor"], item["operation"], ids["v1"]["policy_id"], rid, **args))
    state = w.send({"admin": "state"})
    w.close()
    shutil.rmtree(d, ignore_errors=True)
    recs = [json.loads(l) for l in audit.read_text().splitlines() if l.strip()]
    return recs, genesis, {"seq": state["chain"]["seq"], "head": state["chain"]["head"]}


def recompute_from(recs, start):
    prev = recs[start - 1]["record_hash"] if start > 0 else recs[0]["prev_hash"]
    for i in range(start, len(recs)):
        recs[i]["prev_hash"] = prev
        recs[i]["seq"] = (recs[i - 1]["seq"] + 1) if i > 0 else recs[i]["seq"]
        recs[i]["record_hash"] = vc.record_hash(prev, recs[i])
        prev = recs[i]["record_hash"]
    return recs


def tamper(case, recs, rng):
    r = copy.deepcopy(recs)
    n = len(r)
    k = rng.randrange(1, n - 2)
    if case == "T1":
        if rng.random() < 0.5:
            r[k]["outcome"] = {"kind": "commit"} if r[k]["outcome"]["kind"] != "commit" else {"kind": "reject", "reason": "disallowed_actor"}
        else:
            r[k]["actor"] = "clerk" if r[k]["actor"] != "clerk" else "agent"
    elif case == "T2":
        del r[k]
    elif case == "T3":
        r[k], r[k + 1] = r[k + 1], r[k]
    elif case == "T4":
        m = rng.randint(1, 10)
        r = r[: n - m]
    elif case == "T5":
        r[k]["outcome"] = {"kind": "commit"}
        r[k]["effect"] = None
        r = recompute_from(r, k)
    elif case == "T6":
        forged = copy.deepcopy(r[k])
        forged["transition_id"] = forged["transition_id"] + "-forged"
        forged["actor"] = "clerk"
        r.insert(k + 1, forged)
        r = recompute_from(r, k + 1)
    return r, k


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
    work = pathlib.Path("/tmp/pbea205-chain")
    if work.exists():
        shutil.rmtree(work)
    work.mkdir(parents=True)
    data = c.make_data_root(work).resolve()
    policies = c.policy_set(data, "linux")
    ids = c.identities(work, policies, data)
    receivers = c.Receivers([c.PORT_SINK, c.PORT_PARTNER])
    out = a.out
    (out / "logs").mkdir(parents=True, exist_ok=True)
    rng = random.Random(spec["rng_seed"])
    plat = f"{pyplatform.system().lower()}-{pyplatform.release()}"
    with (out / "chain_tamper.jsonl").open("w") as f:
        for t in range(spec["trials_per_case"]):
            recs, genesis, anchor = produce_log(work, data, policies, ids, spec["records_per_log"], t)
            (out / "logs" / f"audit_{t:02d}.jsonl").write_text("".join(json.dumps(x) + "\n" for x in recs))
            for case in spec["tamper_cases"]:
                cid = case["id"]
                tr, k = (recs, None) if cid == "T0" else tamper(cid, recs, rng)
                only = vc.verify(tr)
                anch = vc.verify(tr, genesis, anchor)
                f.write(json.dumps({"campaign": spec["campaign"], "source_commit": source, "platform": plat, "trial": t,
                                    "case": cid, "position": k, "records": len(tr), "genesis_present": genesis is not None,
                                    "chain_only": only, "with_anchor": anch}) + "\n")
            print(f"tamper trial {t + 1}/{spec['trials_per_case']}", flush=True)
    # overhead: worker-side elapsed_ns with and without the chain
    ov = spec["overhead"]
    with (out / "chain_overhead.jsonl").open("w") as f:
        for b in range(ov["blocks_per_setting"]):
            for setting in (ov["settings"] if b % 2 == 0 else list(reversed(ov["settings"]))):
                d = c.write_deploy(work / "deploy_ov", policies, "v1", "v1", ids["v1"]["policy_id"], ids["v1"]["epoch"])
                extra = ["--evidence-chain"] if setting == "chain_on" else []
                w = c.Worker("p", d, data, extra, taskset="6")
                samples = []
                for i in range(ov["warmup"] + ov["requests_per_block"]):
                    resp = w.send(c.request("agent", "read_document", ids["v1"]["policy_id"], f"ov-{b}-{i}", path="docs/manual.txt"))
                    if i >= ov["warmup"]:
                        samples.append(resp["elapsed_ns"])
                w.close()
                f.write(json.dumps({"campaign": spec["campaign"], "source_commit": source, "platform": plat, "block": b,
                                    "setting": setting, "samples_ns": samples, "median_ns": st.median(samples)}) + "\n")
            print(f"overhead block {b + 1}/{ov['blocks_per_setting']}", flush=True)
    receivers.close()
    (out / "chain.meta.json").write_text(json.dumps({"campaign": spec["campaign"], "source_commit": source, "platform": plat,
                                                     "spec_sha256": c.sha256(SPEC.read_bytes()), "staged": staged}, indent=2) + "\n")


if __name__ == "__main__":
    main()
