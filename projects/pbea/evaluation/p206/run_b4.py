#!/usr/bin/env python3
"""Task 206 W05: B4 baseline (OPA transition decision + Landlock/seccomp runtime)
next to B3 and P on the 205 binding scenarios, plus a decision-cost run.

usage: run_b4.py OUTPUT_DIR [--reps N] [--rounds N] [--skip-cost] [--allow-dirty]
PBEA_OPA must point to the OPA binary (kept outside the repository).
"""
from __future__ import annotations

import argparse
import http.client
import json
import os
import pathlib
import shutil
import statistics as st
import subprocess
import sys
import time

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "p205"))
import common as c  # noqa: E402

SPEC = HERE / "scenarios_b4.json"
BINDING = HERE.parent / "p205/scenarios_binding.json"
REGO = HERE / json.loads((HERE / "scenarios_b4.json").read_text()).get("rego", "b4/pbea_authz.rego")
OPA_ADDR = ("127.0.0.1", 18181)


class Opa:
    def __init__(self, binary: str, log: pathlib.Path):
        self.log = log.open("w")
        self.proc = subprocess.Popen([binary, "run", "--server", "--disable-telemetry", "--log-level", "error",
                                      "--addr", f"{OPA_ADDR[0]}:{OPA_ADDR[1]}"], stdout=self.log, stderr=subprocess.STDOUT)
        for _ in range(100):
            try:
                self.conn = http.client.HTTPConnection(*OPA_ADDR, timeout=10)
                self.conn.request("GET", "/health")
                if self.conn.getresponse().read() is not None:
                    break
            except OSError:
                time.sleep(0.1)
        self._call("PUT", "/v1/policies/pbea_authz", REGO.read_bytes(), "text/plain")

    def _call(self, method, path, body=b"", ctype="application/json"):
        self.conn.request(method, path, body=body, headers={"Content-Type": ctype})
        r = self.conn.getresponse()
        data = r.read()
        if r.status >= 300:
            raise RuntimeError(f"OPA {method} {path}: {r.status} {data[:200]!r}")
        return json.loads(data) if data else {}

    def deploy(self, policies, ids, version):
        base, child = c.VERSIONS[version]
        body = json.dumps({"policy_id": ids[version]["policy_id"], "base": policies[base], "child": policies[child]}).encode()
        self._call("PUT", "/v1/data/pbea/deployment", body)

    def decide(self, req):
        t = time.perf_counter_ns()
        res = self._call("POST", "/v1/data/pbea/authz/decision", json.dumps({"input": req}).encode())
        return res.get("result", {"allow": False, "reason": "undefined", "policy_id": None}), time.perf_counter_ns() - t

    def version(self, binary):
        return subprocess.run([binary, "version"], capture_output=True, text=True).stdout

    def close(self):
        self.proc.terminate()
        try:
            self.proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            self.proc.kill()
        self.log.close()


def run_trial(bspec, sc, mode, it, ids, policies, data, work, receivers, opa, out, source, plat):
    declared, client = sc["declared"], sc["client"]
    for wspec in sc["workers"]:
        ref = c.ReferenceService(c.reference_effective(policies, declared), data)
        st_ = wspec["start"]
        deploy = c.write_deploy(work / f"deploy_{sc['id']}_{mode}_{it}_{wspec['name']}", policies,
                                st_["transition"], st_["runtime"], ids[st_["evidence"]]["policy_id"], ids[st_["evidence"]]["epoch"])
        extra, env = [], {}
        if sc.get("fault") == "mapper_extra_read_outside":
            extra, env = ["--fault-mapper-extra-read", str(data / "outside")], {"PBEA_FAULT_INJECTION": "1"}
        w = c.Worker("b2" if mode == "b4" else mode, deploy, data, extra, env)
        engine_version = st_["transition"]
        reloads = []
        if mode == "b4":
            opa.deploy(policies, ids, engine_version)
        if w.ready.get("ready"):
            for step in wspec["reload"]:
                if step["layer"] == "transition":
                    if mode == "b4":
                        opa.deploy(policies, ids, step["version"])
                        engine_version = step["version"]
                        reloads.append({"engine_reload": step["version"]})
                        # keep the b2 worker's access-only allowlist equal to the engine deployment
                        reloads.append(w.send({"admin": "reload", "layer": "transition", "files": c.plane_files(policies, step["version"])}))
                    else:
                        reloads.append(w.send({"admin": "reload", "layer": "transition", "files": c.plane_files(policies, step["version"])}))
                else:
                    v = ids[step["version"]]
                    reloads.append(w.send({"admin": "reload", "layer": "evidence",
                                           "files": {"active": {"policy_id": v["policy_id"], "policy_epoch": v["epoch"]}}}))
            wids = w.send({"admin": "state"})["identities"]
        else:
            wids = None
        rows = []
        for item in bspec["request_mix"]:
            rid = f"{sc['id']}-{mode}-{it}-{wspec['name']}-{item['q']}"
            args = json.loads(json.dumps(item["args"]).replace("@RID@", rid))
            req = c.request(item["actor"], item["operation"], ids[client]["policy_id"], rid, **args)
            permitted = ref.permitted(req)
            decision, opa_ns, ev, resp = None, None, None, None
            if w.ready.get("ready"):
                if mode == "b4":
                    decision, opa_ns = opa.decide(req)
                    if decision["allow"]:
                        resp = w.send(req)
                        ev = resp["evidence"]
                    else:
                        ev = {"outcome": {"kind": "reject", "reason": decision["reason"]}, "policy_id": decision["policy_id"],
                              "source": "opa-gateway", "effect": None}
                else:
                    resp = w.send(req)
                    ev = resp["evidence"]
            rows.append((item, req, permitted, decision, opa_ns, ev, resp))
        final = w.send({"admin": "state"}) if w.ready.get("ready") else None
        code = w.close()
        transition_id = ids[engine_version]["policy_id"] if mode == "b4" else (wids or {}).get("transition_policy_id")
        for item, req, permitted, decision, opa_ns, ev, resp in rows:
            effect = bool(ev) and ev.get("source") != "opa-gateway" and c.observe_effect(req, ev, data, receivers)
            em = effect and wids is not None and not (ev["policy_id"] == transition_id == wids["runtime_policy_id"])
            out.write(json.dumps({
                "campaign": "P206-b4-policy-engine", "source_commit": source, "platform": plat,
                "scenario": sc["id"], "mode": mode, "iteration": it, "worker": wspec["name"], "q": item["q"],
                "actor": item["actor"], "operation": item["operation"], "args": req["args"],
                "declared": declared, "client": client, "client_current": ids[client]["policy_id"] == ids[declared]["policy_id"],
                "declared_permits": permitted, "worker_ready": w.ready.get("ready", False),
                "startup_failure": w.ready.get("startup_failure"), "worker_identities": wids,
                "transition_policy_id": transition_id, "engine_version": engine_version if mode == "b4" else None,
                "reloads": reloads, "engine_decision": decision, "engine_ns": opa_ns,
                "outcome": ev["outcome"] if ev else None, "evidence": ev,
                "evidence_policy_id": ev["policy_id"] if ev else None, "effect_observed": effect, "EM": em,
                "elapsed_ns": resp["elapsed_ns"] if resp else None,
                "final_state": final["state"] if final else None, "worker_exit": code,
            }) + "\n")
        shutil.rmtree(deploy, ignore_errors=True)


def cost(spec, ids, policies, data, work, opa, out_path, source):
    cs = spec["cost"]
    d = c.write_deploy(work / "deploy_cost", policies, "v1", "v1", ids["v1"]["policy_id"], ids["v1"]["epoch"])
    req = c.request("agent", "read_document", ids["v1"]["policy_id"], "cost", path="docs/manual.txt")
    opa.deploy(policies, ids, "v1")
    res = {"source_commit": source, "design": cs["design"], "rounds": {}}
    for rnd in range(1, cs["rounds"] + 1):
        for mode in (cs["modes"] if rnd % 2 else list(reversed(cs["modes"]))):
            w = c.Worker("b2" if mode == "b4" else mode, d, data)
            lat, eng, inproc = [], [], []
            for i in range(cs["warmup"] + cs["requests_per_round"]):
                req["context"]["request_id"] = f"cost-{mode}-{rnd}-{i}"
                t = time.perf_counter_ns()
                if mode == "b4":
                    dec, ens = opa.decide(req)
                    assert dec["allow"], dec
                    resp = w.send(req)
                else:
                    ens = None
                    resp = w.send(req)
                dt = time.perf_counter_ns() - t
                assert resp["evidence"]["outcome"]["kind"] == "commit", resp
                if i >= cs["warmup"]:
                    lat.append(dt)
                    inproc.append(resp["elapsed_ns"])
                    if ens is not None:
                        eng.append(ens)
            w.close()
            q = lambda xs, p: sorted(xs)[int(p * (len(xs) - 1))] if xs else None  # noqa: E731
            res["rounds"].setdefault(mode, []).append({
                "round": rnd, "n": len(lat), "client_us_median": st.median(lat) / 1e3, "client_us_p95": q(lat, 0.95) / 1e3,
                "worker_us_median": st.median(inproc) / 1e3,
                "engine_us_median": st.median(eng) / 1e3 if eng else None, "engine_us_p95": q(eng, 0.95) / 1e3 if eng else None})
            print(f"cost round {rnd} {mode}: {res['rounds'][mode][-1]}", flush=True)
    out_path.write_text(json.dumps(res, indent=1) + "\n")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("outdir", type=pathlib.Path)
    ap.add_argument("--reps", type=int)
    ap.add_argument("--rounds", type=int)
    ap.add_argument("--skip-cost", action="store_true")
    ap.add_argument("--allow-dirty", action="store_true")
    a = ap.parse_args()
    spec, bspec = json.loads(SPEC.read_text()), json.loads(BINDING.read_text())
    if a.rounds:
        spec["cost"]["rounds"] = a.rounds
    binary = os.environ.get("PBEA_OPA")
    if not binary or c.sha256(pathlib.Path(binary).read_bytes()) != spec["engine"]["sha256"]:
        sys.exit("PBEA_OPA must point to the OPA binary whose sha256 is frozen in scenarios_b4.json")
    if c.REMOTE:
        sys.exit("B4 runs on the Linux host only")
    dirty = c.git_dirty() or bool(subprocess.check_output(
        ["git", "-C", str(c.REPO), "status", "--porcelain", "--", str(HERE)], text=True).strip())
    if dirty and not a.allow_dirty:
        sys.exit("refusing to run a campaign from a dirty source tree; commit first")
    source = c.git_head() + ("+dirty" if dirty else "")
    plat = c.platform_string()
    staged = c.stage_binaries(("pbea205_worker",))
    work = pathlib.Path("/tmp/pbea206-b4")
    if work.exists():
        shutil.rmtree(work)
    work.mkdir(parents=True)
    data = c.make_data_root(work).resolve()
    policies = c.policy_set(data, "linux")
    ids = c.identities(work, policies, data)
    a.outdir.mkdir(parents=True, exist_ok=True)
    opa = Opa(binary, a.outdir / "opa_server.log")
    receivers = c.Receivers([c.PORT_SINK, c.PORT_PARTNER])
    (a.outdir / "b4.meta.json").write_text(json.dumps(
        {"campaign": spec["campaign"], "source_commit": source, "platform": plat, "environment_kind": spec["environment_kind"],
         "identities": ids, "spec_sha256": c.sha256(SPEC.read_bytes()), "binding_spec_sha256": c.sha256(BINDING.read_bytes()),
         "rego_sha256": c.sha256(REGO.read_bytes()), "opa_sha256": spec["engine"]["sha256"], "opa_version": opa.version(binary),
         "staged": staged}, indent=2) + "\n")
    reps = a.reps or spec["repetitions"]
    modes = list(spec["modes"])
    try:
        with (a.outdir / "b4.jsonl").open("w") as out:
            for it in range(1, reps + 1):
                for sc in bspec["scenarios"]:
                    for mode in (modes if it % 2 else list(reversed(modes))):
                        c.clear_reports(data)
                        run_trial(bspec, sc, mode, it, ids, policies, data, work, receivers, opa, out, source, plat)
                out.flush()
                print(f"iteration {it}/{reps} done", flush=True)
        if not a.skip_cost:
            cost(spec, ids, policies, data, work, opa, a.outdir / "cost.json", source)
    finally:
        receivers.close()
        opa.close()


if __name__ == "__main__":
    main()
