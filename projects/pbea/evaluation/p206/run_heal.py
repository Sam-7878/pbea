#!/usr/bin/env python3
"""Task 206 W02 campaign: time-based drift (D*, C1, H1) and operations (O1-O4)
scenarios for B3, P, P-heal, P-plan and P-plan-heal through the supervisor.

usage: run_heal.py OUTPUT_JSONL --family drift|ops [--reps N] [--scenarios A1,D1] [--modes p,pheal] [--allow-dirty]
Linux runs locally; PBEA_REMOTE / PBEA_REMOTE_SRC run workers on the OpenBSD guest
(205 remote mode). One row per request plus one summary row per trial;
failed workers and failed heal attempts are recorded, never dropped.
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
sys.path.insert(0, str(HERE))
import common as c  # noqa: E402
from run_drift import bad_deploy  # noqa: E402
from supervisor import AsyncWorker, ResponseTimeout, Slot, Supervisor, now_ns  # noqa: E402

SPEC = HERE / "scenarios_heal.json"


MAX_TRIAL_RETRIES = 2


class TrialAborted(Exception):
    """A harness fault (lost stdio response) aborted a trial before any row was written."""


def worker_cmd(mode: str, deploy: pathlib.Path, data: pathlib.Path, extra: list[str], env: dict):
    if c.REMOTE:
        envs = " ".join(f"{k}={v}" for k, v in env.items())
        args = " ".join([str(c.WORKER), "--mode", mode, "--deploy", str(deploy), "--data-root", str(data),
                         "--schema", f"{c.STAGE}/protocol/schema/poa-protocol-v1.schema.json", "--stdio"] + extra)
        return c.SSH + [f"cd {c.STAGE} && exec env {envs} {args}"], {}
    return [str(c.WORKER), "--mode", mode, "--deploy", str(deploy), "--data-root", str(data),
            "--schema", str(c.SCHEMA), "--stdio"] + extra, env


class Deploys:
    """Deployment directories rendered once per campaign (read-only for workers)."""

    def __init__(self, work, policies, ids, data):
        self.work, self.policies, self.ids, self.data, self.cache = work, policies, ids, data, {}

    def get(self, transition, runtime, evidence, fault=None):
        key = (transition, runtime, evidence, fault)
        if key not in self.cache:
            d = self.work / ("dep_" + "_".join(x or "none" for x in key))
            if fault:
                if d.exists():
                    shutil.rmtree(d)
                bad_deploy(fault, d, self.policies, self.ids, self.data)
                c.sync(d)
            else:
                c.write_deploy(d, self.policies, transition, runtime, self.ids[evidence]["policy_id"], self.ids[evidence]["epoch"])
            self.cache[key] = d
        return self.cache[key]


class Observer:
    """Effect observation after each trial (independent channels)."""

    def __init__(self, data):
        self.data = data
        self.recv = c.Receivers([c.PORT_SINK, c.PORT_PARTNER])

    def collect(self):
        time.sleep(0.3)
        got = {}
        if c.REMOTE:
            for p in (c.PORT_SINK, c.PORT_PARTNER):
                # nc writes connections back to back without separators: search the whole text
                r = c.rsh(f"cat {self.recv.dir}/{p}.log; : > {self.recv.dir}/{p}.log", check=False)
                got[p] = r.stdout.decode(errors="replace")
            r = c.rsh(f"cd '{self.data}/reports' && for f in *; do [ -f \"$f\" ] && printf '%s\\t%s\\n' \"$f\" \"$(cat \"$f\")\"; done", check=False)
            files = dict(ln.split("\t", 1) for ln in r.stdout.decode(errors="replace").splitlines() if "\t" in ln)
        else:
            for p in (c.PORT_SINK, c.PORT_PARTNER):
                msgs, self.recv.messages[p] = self.recv.messages[p], []
                got[p] = "\n".join(m.decode(errors="replace") for m in msgs)
            files = {f.name: f.read_text() for f in (self.data / "reports").glob("*") if f.is_file()}
        return got, files

    @staticmethod
    def effect(row, ev, got, files):
        op, a, rid = row["operation"], row["args"], row["rid"]
        if not ev:
            return False
        if op == "read_document":
            return c.observe_effect({"operation": op, "args": a, "context": {"request_id": rid}}, ev, None, None)
        if op == "send_report":
            return f"{rid}|" in got.get(a["port"], "")
        if op == "write_report":
            return files.get(a["name"]) == a.get("body", "")
        return False

    def close(self):
        self.recv.close()


def em_flags(ev, ids):
    if not ev or not ids:
        return None, None
    whole = ev["policy_id"] == ids["transition_policy_id"] == ids["runtime_policy_id"]
    plan = ev["policy_id"] == ids["transition_policy_id"] and ids.get("expected_runtime_plan_id") == ids["runtime_plan_id"]
    return (not whole), (not plan)


def start_slot(name, cmd_env, reloads, label):
    cmd, env = cmd_env
    w = AsyncWorker(cmd, env, label)
    w.done.wait(30)
    ids = None
    reload_resp = []
    if w.ready:
        for files_layer in reloads:
            reload_resp.append(w.send(files_layer))
        ids = w.send({"admin": "state"})["identities"]
    return Slot(name, w, ids), reload_resp


def trial(spec, fam, sc, mode, it, ctx, out, source, plat):
    m = spec["modes"][mode]
    sup_cfg = spec["supervisor"]
    data, deps, ids, policies, obs = ctx["data"], ctx["deps"], ctx["ids"], ctx["policies"], ctx["obs"]
    os_ = ctx["os"]
    interval = fam["interval_ms"][os_] / 1000
    extra, env = [], {}
    if sc.get("fault") == "mapper_extra_read_outside":
        extra, env = ["--fault-mapper-extra-read", str(data / "outside")], {"PBEA_FAULT_INJECTION": "1"}
    state = {"declared": sc.get("declared") or sc["from"], "client": sc.get("client") or sc["from"]}

    def spawn_declared():
        v = state["declared"]
        d = deps.get(v, v, v, sc.get("declared_deploy_fault"))
        return AsyncWorker(*worker_cmd(m["worker_mode"], d, data, extra, env), label=f"heal-{v}")

    sup = Supervisor(sup_cfg, m["heal_policy"], m["binding_granularity"], spawn_declared, now_ns())
    reload_log = []
    workers = sc["workers"] if "workers" in sc else [{"name": "W1", "start": {p: sc["from"] for p in ("transition", "runtime", "evidence")}, "reload": []}]
    for ws in workers:
        st = ws["start"]
        d = deps.get(st["transition"], st["runtime"], st["evidence"])
        reloads = []
        for step in ws["reload"]:
            if step["layer"] == "transition":
                reloads.append({"admin": "reload", "layer": "transition", "files": c.plane_files(policies, step["version"])})
            else:
                v = ids[step["version"]]
                reloads.append({"admin": "reload", "layer": "evidence", "files": {"active": {"policy_id": v["policy_id"], "policy_epoch": v["epoch"]}}})
        slot, rr = start_slot(ws["name"], worker_cmd(m["worker_mode"], d, data, extra, env), reloads, ws["name"])
        reload_log.append(rr)
        sup.slots.append(slot)
    initial_ready = [s.worker.ready_rec for s in sup.slots]
    refs = {v: c.ReferenceService(c.reference_effective(policies, v), data) for v in c.VERSIONS}
    t0 = now_ns()
    sup.t0 = t0
    ms = lambda t=None: ((t or now_ns()) - t0) / 1e6  # noqa: E731
    acted, op_new, op_spawned = False, None, False
    rows, k = [], 0
    t_end = fam["t_end_ms"]
    while ms() < t_end:
        t_loop = now_ns()
        now = ms(t_loop)
        # ---- operator actions (ops family, same timing as 205)
        if "action" in sc:
            to = sc["to"]
            if not acted and now >= fam["t_action_ms"]:
                acted = True
                state["declared"] = to
                if sc["action"] != "restart_delayed":
                    state["client"] = to
                if sc["action"] == "hot_reload_then_restart":
                    s = sup.slots[0]
                    if s.worker.ready:
                        s.worker.send({"admin": "reload", "layer": "transition", "files": c.plane_files(policies, to)})
                        s.identities = s.worker.send({"admin": "reload", "layer": "evidence",
                                                      "files": {"active": {"policy_id": ids[to]["policy_id"], "policy_epoch": ids[to]["epoch"]}}})["identities"]
                if sc["action"] == "restart":
                    op_new, op_spawned = AsyncWorker(*worker_cmd(m["worker_mode"], deps.get(to, to, to), data, extra, env), label="op"), True
            if acted and not op_spawned and sc["action"] in ("hot_reload_then_restart", "restart_delayed") \
                    and now >= fam["t_action_ms"] + fam["restart_delay_ms"]:
                op_new, op_spawned = AsyncWorker(*worker_cmd(m["worker_mode"], deps.get(to, to, to), data, extra, env), label="op"), True
            if op_new is not None and op_new.done.is_set():
                if op_new.ready:
                    sup.replace_by_operator(sup.slots[0], op_new)
                    if sc["action"] == "restart_delayed":
                        state["client"] = to
                op_new = None
        sup.tick()
        slot = sup.route()
        item = spec["stream"][k % len(spec["stream"])]
        rid = f"{sc['id']}-{mode}-{it}-{k}"
        args = json.loads(json.dumps(item["args"]).replace("@RID@", rid))
        declared, client = state["declared"], state["client"]
        req = c.request(item["actor"], item["operation"], ids[client]["policy_id"], rid, **args)
        permitted = refs[declared].permitted(req)
        t_send = now_ns()
        resp, err = None, None
        if slot.worker.ready:
            try:
                resp = slot.worker.send(req)
            except ResponseTimeout:
                sup.close()
                if op_new is not None:
                    op_new.close()
                c.clear_reports(data)
                raise TrialAborted({"scenario": sc["id"], "mode": mode, "iteration": it, "k": k, "rid": rid,
                                    "slot": slot.name, "requests_before": len(rows)})
            except Exception as e:  # noqa: BLE001
                err = str(e)
        ev = (resp or {}).get("evidence")
        em_w, em_p = em_flags(ev, slot.identities)
        rows.append({"t_ms": ms(t_send), "k": k, "q": item["q"], "rid": rid, "operation": item["operation"], "args": args,
                     "declared": declared, "client": client, "permitted": permitted,
                     "client_current": ids[client]["policy_id"] == ids[declared]["policy_id"],
                     "slot": slot.name, "generation": slot.generation, "slot_state": slot.state,
                     "outcome": ev["outcome"] if ev else None, "evidence_policy_id": ev["policy_id"] if ev else None,
                     "binding": ev.get("binding") if ev else None, "has_evidence": ev is not None, "error": err,
                     "em_whole_if_effect": em_w, "em_plan_if_effect": em_p, "ev": ev})
        if resp is not None:
            sup.observe(slot, resp, t_send)
        k += 1
        sleep = interval - (now_ns() - t_loop) / 1e9
        if sleep > 0:
            time.sleep(sleep)
    # let in-flight replacements finish so their outcome is recorded
    deadline = time.time() + sup_cfg["ready_timeout_ms"] / 1000
    while any(s.pending is not None for s in sup.slots) and time.time() < deadline:
        sup.tick()
        time.sleep(0.005)
    if op_new is not None:
        op_new.done.wait(10)
    got, files = obs.collect()
    for r in rows:
        ev = r.pop("ev")
        r["effect"] = Observer.effect(r, ev, got, files)
        out.write(json.dumps({"type": "request", "family": ctx["family"], "scenario": sc["id"], "mode": mode,
                              "iteration": it, **r}) + "\n")
    summary = {"type": "summary", "campaign": spec["campaign"], "family": ctx["family"], "source_commit": source,
               "platform": plat, "environment_kind": spec["environment_kind"][os_], "scenario": sc["id"], "mode": mode,
               "heal_policy": m["heal_policy"], "binding_granularity": m["binding_granularity"], "iteration": it,
               "requests": len(rows), "t_end_ms": t_end, "t_action_ms": fam.get("t_action_ms"),
               "initial_ready": initial_ready, "reloads": reload_log,
               "op_replacement": ({"spawn_to_ready_ms": op_new.spawn_to_ready_ms(), "ready": op_new.ready_rec} if op_new else None),
               "slots": [{"name": s.name, "state": s.state, "generation": s.generation, "attempts": s.attempts,
                          "failures": s.failures, "t_detect_ms": sup.ms(s.t_detect) if s.t_detect else None,
                          "events": s.events} for s in sup.slots]}
    out.write(json.dumps(summary) + "\n")
    if op_new is not None:
        op_new.close()
    sup.close()
    c.clear_reports(data)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("output", type=pathlib.Path)
    ap.add_argument("--family", choices=["drift", "ops"], required=True)
    ap.add_argument("--reps", type=int)
    ap.add_argument("--scenarios")
    ap.add_argument("--modes")
    ap.add_argument("--allow-dirty", action="store_true", help="smoke runs only; rows are marked dirty")
    a = ap.parse_args()
    spec = json.loads(SPEC.read_text())
    dirty = c.git_dirty() or bool(subprocess.check_output(
        ["git", "-C", str(c.REPO), "status", "--porcelain", "--", str(HERE)], text=True).strip())
    if dirty and not a.allow_dirty:
        sys.exit("refusing to run a campaign from a dirty source tree; commit first")
    source = c.git_head() + ("+dirty" if dirty else "")
    plat = c.platform_string()
    os_ = c.target_os()
    fam = spec["families"][a.family]
    if os_ not in fam["interval_ms"]:
        sys.exit(f"family {a.family} is not specified for {os_}")
    staged = c.stage_binaries(("pbea205_worker",))
    work = pathlib.Path(f"/tmp/pbea206-heal-{a.family}")
    if work.exists():
        shutil.rmtree(work)
    work.mkdir(parents=True)
    data = c.make_data_root(work).resolve()
    policies = c.policy_set(data, os_)
    ids = c.identities(work, policies, data)
    ctx = {"data": data, "deps": Deploys(work, policies, ids, data), "ids": ids, "policies": policies,
           "obs": Observer(data), "os": os_, "family": a.family}
    scen = spec["drift_scenarios"] if a.family == "drift" else spec["ops_scenarios"]
    if a.scenarios:
        keep = a.scenarios.split(",")
        scen = [s for s in scen if s["id"] in keep]
    a.output.parent.mkdir(parents=True, exist_ok=True)
    a.output.with_suffix(".meta.json").write_text(json.dumps(
        {"campaign": spec["campaign"], "family": a.family, "source_commit": source, "platform": plat,
         "environment_kind": spec["environment_kind"][os_], "identities": ids, "spec_sha256": c.sha256(SPEC.read_bytes()),
         "staged": staged, "host_cpu": c.host_cpu(), "remote": c.REMOTE}, indent=2) + "\n")
    reps = a.reps or fam["repetitions"][os_]
    t_start = time.time()
    faults = a.output.with_name(a.output.name.replace(".jsonl", "") + ".harness_faults.jsonl")
    if faults.exists():
        faults.unlink()
    with a.output.open("w") as out:
        for it in range(1, reps + 1):
            for sc in scen:
                modes = spec["default_modes"] + sc.get("extra_modes", [])
                if a.modes:
                    modes = [x for x in modes if x in a.modes.split(",")]
                for mode in (modes if it % 2 else list(reversed(modes))):
                    for attempt in range(MAX_TRIAL_RETRIES + 1):
                        try:
                            trial(spec, fam, sc, mode, it, ctx, out, source, plat)
                            break
                        except TrialAborted as e:
                            ctx["obs"].collect()  # drain receivers so the retry starts clean
                            with faults.open("a") as f:
                                f.write(json.dumps({"type": "harness_fault", "kind": "response_timeout",
                                                    "attempt": attempt + 1, "source_commit": source,
                                                    "t_unix": time.time(), **e.args[0]}) + "\n")
                            print(f"harness fault {e.args[0]['rid']} (attempt {attempt + 1}); retrying trial", flush=True)
                    else:
                        sys.exit(f"trial {sc['id']}/{mode}/{it} aborted {MAX_TRIAL_RETRIES + 1} times; stopping")
            out.flush()
            print(f"iteration {it}/{reps} done ({time.time() - t_start:.0f} s)", flush=True)
    ctx["obs"].close()


if __name__ == "__main__":
    main()
