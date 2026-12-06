#!/usr/bin/env python3
"""Task 208 W04 T-evid-keyed (selftest_spec_208.json): keyed evidence chain.

The worker writes the 205 unkeyed chain (--evidence-chain). A separate signer
process (target/release/evidence_signer) holds the key and returns
mac_n = HMAC(key, mac_{n-1} || n || record_hash_n); the mac is stored with each
record in the same log, as a log shipper would. An attacker who can rewrite the
log but has no key then tries the 205 W14 cases T0-T6 (same generator as
p205/run_chain.py). The verifier holds the key; "with anchor" adds the last
(seq, mac) held outside the log.

Overhead: blocks of requests with the unkeyed chain (chain_on) and with the
signer online (keyed); per request the worker's elapsed_ns, the signer's HMAC
compute time, and the harness round trip to the signer.

The per-trial keys are random test keys generated for this experiment (not
credentials); they are stored with the raw data so the verification can be
repeated (raw/selftest/keyed/keys.json).

usage: run_keyed_chain.py OUT_DIR [--allow-dirty]
"""
from __future__ import annotations

import argparse
import copy
import hashlib
import hmac
import json
import os
import pathlib
import random
import shutil
import statistics as st
import subprocess
import sys
import time

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "p205"))
import common as c  # noqa: E402
import run_chain as rc  # noqa: E402
import verify_evidence_chain as vc  # noqa: E402

SPEC = HERE / "selftest_spec_208.json"

# The mac travels with each record in the log, but it is not part of the worker's
# unkeyed record hash (attempt 1 hashed it; see raw/selftest/keyed/attempt1_mac_in_hash).
_unkeyed_record_hash = vc.record_hash


def _record_hash_without_mac(prev, rec):
    return _unkeyed_record_hash(prev, {k: v for k, v in rec.items() if k != "mac"})


vc.record_hash = _record_hash_without_mac  # used by vc.verify and by run_chain.recompute_from (attacker)
SIGNER = c.REPO / "target/release/evidence_signer"
P205_CHAIN = json.loads((HERE.parent / "p205/scenarios_chain.json").read_text())


def mac(key: bytes, msg: str) -> str:
    return "hmac-sha256:" + hmac.new(key, msg.encode(), hashlib.sha256).hexdigest()


def verify_keyed(recs, key, genesis, anchor=None):
    """Recompute the MAC chain with the key; also the unkeyed chain (205 verifier)."""
    base = vc.verify(recs, genesis, None)
    if not base["ok"]:
        return {"ok": False, "index": base["index"], "reason": "unkeyed: " + base["reason"]}
    prev = mac(key, f"pbea-keyed-chain-v1|{genesis}")
    for i, r in enumerate(recs):
        want = mac(key, f"{prev}\n{r['seq']}\n{r['record_hash']}")
        if r.get("mac") != want:
            return {"ok": False, "index": i, "reason": "mac mismatch"}
        prev = want
    if anchor is not None and (not recs or recs[-1]["seq"] != anchor["seq"] or prev != anchor["mac"]):
        return {"ok": False, "index": len(recs), "reason": "head does not match external anchor"}
    return {"ok": True, "index": None, "reason": None}


class Signer:
    def __init__(self, key_hex: str, genesis: str, work: pathlib.Path):
        kf = work / "signer.key"
        kf.write_text(key_hex)
        os.chmod(kf, 0o600)
        self.p = subprocess.Popen([str(SIGNER), "--key-file", str(kf), "--genesis", genesis],
                                  stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True, bufsize=1)
        self.genesis_mac = json.loads(self.p.stdout.readline())["mac"]
        kf.unlink()  # the signer has read the key; nothing else keeps it on disk during the run

    def sign(self, seq, record_hash):
        t = time.perf_counter_ns()
        self.p.stdin.write(json.dumps({"seq": seq, "record_hash": record_hash}) + "\n")
        self.p.stdin.flush()
        r = json.loads(self.p.stdout.readline())
        return r["mac"], r["ns"], time.perf_counter_ns() - t

    def close(self):
        self.p.stdin.close()
        self.p.wait(5)


def keyed_log(work, data, policies, ids, n, idx, key_hex):
    recs, genesis, anchor = rc.produce_log(work, data, policies, ids, n, idx)
    s = Signer(key_hex, genesis, work)
    last = None
    for r in recs:
        r["mac"], _, _ = s.sign(r["seq"], r["record_hash"])
        last = r["mac"]
    s.close()
    return recs, genesis, {"seq": recs[-1]["seq"], "mac": last}, anchor


def attack(case, recs, rng):
    """205 W14 tamper cases; the attacker has no key, so macs are only moved or copied."""
    t, k = rc.tamper(case, recs, rng)
    return t, k


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("out", type=pathlib.Path)
    ap.add_argument("--allow-dirty", action="store_true")
    ap.add_argument("--quick", action="store_true", help="2 trials, 2 blocks of 50 requests (functional check only)")
    a = ap.parse_args()
    trials = 2 if a.quick else P205_CHAIN["trials_per_case"]
    ov = dict(P205_CHAIN["overhead"], **({"blocks_per_setting": 2, "requests_per_block": 50, "warmup": 10} if a.quick else {}))
    dirty = c.git_dirty() or bool(subprocess.check_output(
        ["git", "-C", str(c.REPO), "status", "--porcelain", "--", str(HERE)], text=True).strip())
    if dirty and not a.allow_dirty:
        sys.exit("refusing to run from a dirty source tree; commit first")
    source = c.git_head() + ("+dirty" if dirty else "")
    subprocess.run(["cargo", "build", "--release", "--locked", "-p", "poa-verifier-example", "--bin", "evidence_signer"],
                   cwd=c.REPO, check=True, capture_output=True)
    staged = c.stage_binaries()
    work = pathlib.Path("/tmp/pbea208-keyed")
    if work.exists():
        shutil.rmtree(work)
    work.mkdir(parents=True)
    data = c.make_data_root(work).resolve()
    policies = c.policy_set(data, "linux")
    ids = c.identities(work, policies, data)
    receivers = c.Receivers([c.PORT_SINK, c.PORT_PARTNER])
    out = a.out
    (out / "logs").mkdir(parents=True, exist_ok=True)
    rng = random.Random(208)
    keys = {}
    with (out / "keyed_tamper.jsonl").open("w") as f:
        for t in range(trials):
            key_hex = os.urandom(32).hex()
            keys[f"trial_{t:02d}"] = key_hex
            recs, genesis, anchor, unkeyed_anchor = keyed_log(work, data, policies, ids, P205_CHAIN["records_per_log"], t, key_hex)
            (out / "logs" / f"keyed_audit_{t:02d}.jsonl").write_text("".join(json.dumps(x) + "\n" for x in recs))
            key = bytes.fromhex(key_hex)
            for case in P205_CHAIN["tamper_cases"]:
                cid = case["id"]
                tr, k = (copy.deepcopy(recs), None) if cid == "T0" else attack(cid, recs, rng)
                f.write(json.dumps({"campaign": "P208-keyed-chain", "source_commit": source, "trial": t, "case": cid,
                                    "position": k, "records": len(tr),
                                    "unkeyed_chain_only": vc.verify(tr),
                                    "keyed_no_anchor": verify_keyed(tr, key, genesis),
                                    "keyed_with_anchor": verify_keyed(tr, key, genesis, anchor)}) + "\n")
            print(f"tamper trial {t + 1}/{trials}", flush=True)
    (out / "keys.json").write_text(json.dumps({"note": "random test keys generated for this experiment; not credentials",
                                               "keys": keys}, indent=1) + "\n")
    with (out / "keyed_overhead.jsonl").open("w") as f:
        for b in range(ov["blocks_per_setting"]):
            for setting in (("chain_on", "keyed") if b % 2 == 0 else ("keyed", "chain_on")):
                d = c.write_deploy(work / "deploy_ov", policies, "v1", "v1", ids["v1"]["policy_id"], ids["v1"]["epoch"])
                w = c.Worker("p", d, data, ["--evidence-chain"], taskset="6")
                s = Signer(os.urandom(32).hex(), w.ready.get("evidence_chain_genesis"), work) if setting == "keyed" else None
                elapsed, sign_ns, rtt_ns = [], [], []
                for i in range(ov["warmup"] + ov["requests_per_block"]):
                    resp = w.send(c.request("agent", "read_document", ids["v1"]["policy_id"], f"ov-{b}-{i}", path="docs/manual.txt"))
                    if s:
                        ev = resp["evidence"]
                        _, ns, rtt = s.sign(ev["seq"], ev["record_hash"])
                    if i >= ov["warmup"]:
                        elapsed.append(resp["elapsed_ns"])
                        if s:
                            sign_ns.append(ns)
                            rtt_ns.append(rtt)
                w.close()
                if s:
                    s.close()
                f.write(json.dumps({"campaign": "P208-keyed-chain", "source_commit": source, "block": b, "setting": setting,
                                    "worker_elapsed_median_ns": st.median(elapsed),
                                    "signer_hmac_median_ns": st.median(sign_ns) if sign_ns else None,
                                    "signer_roundtrip_median_ns": st.median(rtt_ns) if rtt_ns else None,
                                    "samples_worker_ns": elapsed, "samples_signer_ns": sign_ns, "samples_roundtrip_ns": rtt_ns}) + "\n")
            print(f"overhead block {b + 1}/{ov['blocks_per_setting']}", flush=True)
    receivers.close()
    (out / "keyed.meta.json").write_text(json.dumps({"campaign": "P208-keyed-chain", "source_commit": source,
                                                     "platform": c.platform_string(), "spec_sha256": c.sha256(SPEC.read_bytes()),
                                                     "p205_chain_spec_sha256": c.sha256((HERE.parent / "p205/scenarios_chain.json").read_bytes()),
                                                     "signer_sha256": c.sha256(SIGNER.read_bytes()), "staged": staged}, indent=2) + "\n")


if __name__ == "__main__":
    main()
