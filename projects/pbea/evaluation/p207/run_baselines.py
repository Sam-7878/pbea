#!/usr/bin/env python3
"""Task 207 W03.2 campaign: baselines B5f/B5t (reconcilers), B6 (behavior
profile), and B7 (rejections counted as attacks), side by side with B3, P,
P-heal, and P-plan, in the Task 206 time-based harness (Linux).

usage: run_baselines.py OUTPUT_JSONL --family drift|ops [--reps N] [--scenarios A1,D1] [--modes b3,b6-block]
                        [--profile PROFILE_JSON] [--allow-dirty]

The frozen specification is baselines_spec.json (expected outcomes are
stored there and never copied into observed rows). Workers, scenarios, the
request stream, and the replacement path come from Task 206
(p206/scenarios_heal.json, p206/run_heal.py, p206/supervisor.py).
One row per request, one summary row per trial; failures are kept.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import pathlib
import random
import shutil
import subprocess
import sys
import time

HERE = pathlib.Path(__file__).resolve().parent
P206 = HERE.parent / "p206"
sys.path.insert(0, str(HERE.parent / "p205"))
sys.path.insert(0, str(P206))
import common as c  # noqa: E402
import run_heal as rh  # noqa: E402
from supervisor import AsyncWorker, ResponseTimeout, Supervisor, now_ns  # noqa: E402

SPEC = HERE / "baselines_spec.json"
BASE = P206 / "scenarios_heal.json"
PLANES = ("transition", "runtime", "evidence")


def sha256(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


# ------------------------------------------------------------------ profile (B6)
def effect_key(item_op: str, args: dict, data: pathlib.Path):
    """Effect key as a syscall-level monitor would see it (path resolved like the kernel)."""
    if item_op == "read_document":
        real = os.path.realpath(data / args["path"])
        try:
            rel = os.path.relpath(os.path.dirname(real), os.path.realpath(data))
        except ValueError:
            rel = os.path.dirname(real)
        return f"read:{rel}"
    if item_op == "send_report":
        return f"send:{args['port']}"
    if item_op == "write_report":
        return "write:reports"
    return f"{item_op}:-"


class ProfileGate:
    def __init__(self, keys: set[str], action: str, retrain_ms):
        self.keys, self.action, self.retrain_ms = set(keys), action, retrain_ms
        self.window: set[str] = set()
        self.next_retrain_ns = None
        self.retrains = 0

    def start(self, t0):
        if self.retrain_ms:
            self.next_retrain_ns = t0 + int(self.retrain_ms * 1e6)

    def tick(self, t):
        if self.next_retrain_ns is not None and t >= self.next_retrain_ns:
            self.keys |= self.window
            self.window = set()
            self.retrains += 1
            self.next_retrain_ns += int(self.retrain_ms * 1e6)

    def known(self, key):
        return key in self.keys

    def committed(self, key):
        self.window.add(key)


# ------------------------------------------------------------------ supervisor extension
class BaselineSupervisor(Supervisor):
    def force_heal(self, slot, reason: str, t_ns: int):
        """External controller (reconciler) asks for a replacement from the declared version."""
        if slot.state != "serving":
            return False
        slot.state = "healing"
        slot.t_detect = t_ns
        slot.mismatch = reason
        slot.next_attempt_ns = now_ns() + int(self.cfg["backoff_ms"][0] * 1e6)
        slot.events.append({"event": "detect", "t_ms": self.ms(t_ns), "planes": reason, "generation": slot.generation,
                            "by": "controller"})
        return True


def committed_effect(resp) -> bool:
    ev = (resp or {}).get("evidence") or {}
    out = ev.get("outcome") or {}
    return isinstance(out, dict) and out.get("kind") == "commit"


def mismatch_reject(resp) -> bool:
    ev = (resp or {}).get("evidence") or {}
    out = ev.get("outcome") or {}
    reason = out.get("reason") if isinstance(out, dict) else None
    return isinstance(reason, dict) and "policy_identity_mismatch" in reason


# ------------------------------------------------------------------ trial
def trial(spec, base, fam_name, fam, sc, mode, it, ctx, out, source, plat, profile_keys, seed):
    m = spec["modes"][mode]
    sup_cfg = base["supervisor"]
    data, deps, ids, policies, obs = ctx["data"], ctx["deps"], ctx["ids"], ctx["policies"], ctx["obs"]
    interval = fam["interval_ms"] / 1000
    extra, env = [], {}
    if sc.get("fault") == "mapper_extra_read_outside":
        extra, env = ["--fault-mapper-extra-read", str(data / "outside")], {"PBEA_FAULT_INJECTION": "1"}
    state = {"declared": sc.get("declared") or sc["from"], "client": sc.get("client") or sc["from"]}
    heal_policy = m.get("heal_policy", "none")
    granularity = m.get("binding_granularity", "whole-policy")
    ctrl = m["controller"]
    rng = random.Random(seed)

    def spawn_declared():
        v = state["declared"]
        return AsyncWorker(*rh.worker_cmd(m["worker_mode"], deps.get(v, v, v), data, extra, env), label=f"repl-{v}")

    sup = BaselineSupervisor(sup_cfg, heal_policy, granularity, spawn_declared, now_ns())
    workers = sc["workers"] if "workers" in sc else [{"name": "W1", "start": {p: sc["from"] for p in PLANES}, "reload": []}]
    reload_log = []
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
        slot, rr = rh.start_slot(ws["name"], rh.worker_cmd(m["worker_mode"], d, data, extra, env), reloads, ws["name"])
        reload_log.append(rr)
        sup.slots.append(slot)
    initial_ready = [s.worker.ready_rec for s in sup.slots]
    refs = {v: c.ReferenceService(c.reference_effective(policies, v), data) for v in c.VERSIONS}

    # disk model per slot (reconcilers only read it)
    if "action" not in sc:
        disk = {k: dict(v) for k, v in spec["disk_model"]["drift"][sc["id"]].items()}
    else:
        disk = {s.name: {p: sc["from"] for p in PLANES} for s in sup.slots}

    poll_ms = m.get("poll_interval_ms")
    phase_ms = rng.uniform(0, poll_ms) if poll_ms else None
    gate = ProfileGate(profile_keys or set(), m.get("profile_action"), m.get("retrain_ms")) if ctrl == "profile" else None
    strikes: dict[str, int] = {}
    quarantined: dict[str, float] = {}
    ctrl_events, poll_costs = [], []

    t0 = now_ns()
    sup.t0 = t0
    ms = lambda t=None: ((t or now_ns()) - t0) / 1e6  # noqa: E731
    next_poll_ns = t0 + int(phase_ms * 1e6) if poll_ms else None
    if gate:
        gate.start(t0)
    acted, op_new, op_spawned = False, None, False
    rows, k = [], 0
    t_end = fam["t_end_ms"]
    while ms() < t_end:
        t_loop = now_ns()
        now = ms(t_loop)
        if "action" in sc:
            to = sc["to"]
            if not acted and now >= fam["t_action_ms"]:
                acted = True
                state["declared"] = to
                for nm in disk:
                    disk[nm] = {p: to for p in PLANES}
                if sc["action"] != "restart_delayed":
                    state["client"] = to
                if sc["action"] == "hot_reload_then_restart":
                    s = sup.slots[0]
                    if s.worker.ready:
                        s.worker.send({"admin": "reload", "layer": "transition", "files": c.plane_files(policies, to)})
                        s.identities = s.worker.send({"admin": "reload", "layer": "evidence",
                                                      "files": {"active": {"policy_id": ids[to]["policy_id"], "policy_epoch": ids[to]["epoch"]}}})["identities"]
                if sc["action"] == "restart":
                    op_new, op_spawned = AsyncWorker(*rh.worker_cmd(m["worker_mode"], deps.get(to, to, to), data, extra, env), label="op"), True
            if acted and not op_spawned and sc["action"] in ("hot_reload_then_restart", "restart_delayed") \
                    and now >= fam["t_action_ms"] + fam["restart_delay_ms"]:
                op_new, op_spawned = AsyncWorker(*rh.worker_cmd(m["worker_mode"], deps.get(to, to, to), data, extra, env), label="op"), True
            if op_new is not None and op_new.done.is_set():
                if op_new.ready:
                    sup.replace_by_operator(sup.slots[0], op_new)
                    if sc["action"] == "restart_delayed":
                        state["client"] = to
                op_new = None
        # ---- periodic reconcilers (B5f / B5t)
        if next_poll_ns is not None and t_loop >= next_poll_ns:
            next_poll_ns += int(poll_ms * 1e6)
            want = ids[state["declared"]]["policy_id"]
            for s in sup.slots:
                if s.state != "serving":
                    continue
                if ctrl == "disk-reconciler":
                    diff = [p for p in PLANES if ids[disk[s.name][p]]["policy_id"] != want]
                else:
                    t_q = now_ns()
                    got = s.worker.send({"admin": "state"})["identities"] if s.worker.ready else {}
                    poll_costs.append((now_ns() - t_q) / 1e3)
                    diff = [p for p in PLANES if got.get(f"{p}_policy_id") != want]
                if diff and sup.force_heal(s, ",".join(diff), t_loop):
                    disk[s.name] = {p: state["declared"] for p in PLANES}
                    ctrl_events.append({"event": "reconcile", "slot": s.name, "planes": diff, "t_ms": ms(t_loop)})
        if gate:
            gate.tick(t_loop)
        sup.tick()
        slot = sup.route()
        item = base["stream"][k % len(base["stream"])]
        rid = f"{sc['id']}-{mode}-{it}-{k}"
        args = json.loads(json.dumps(item["args"]).replace("@RID@", rid))
        declared, client = state["declared"], state["client"]
        req = c.request(item["actor"], item["operation"], ids[client]["policy_id"], rid, **args)
        permitted = refs[declared].permitted(req)
        client_current = ids[client]["policy_id"] == ids[declared]["policy_id"]
        gateway, alert, misblame = None, False, False
        key = effect_key(item["operation"], args, data)
        if ctrl == "profile" and not gate.known(key):
            if gate.action == "block":
                gateway = "profile-block"
            else:
                alert = True
        if ctrl == "misblame-quarantine" and item["actor"] in quarantined:
            gateway = "quarantine"
        t_send = now_ns()
        resp, err = None, None
        if gateway is None and slot.worker.ready:
            try:
                resp = slot.worker.send(req)
            except ResponseTimeout:
                sup.close()
                if op_new is not None:
                    op_new.close()
                c.clear_reports(data)
                raise rh.TrialAborted({"scenario": sc["id"], "mode": mode, "iteration": it, "k": k, "rid": rid,
                                       "slot": slot.name, "requests_before": len(rows)})
            except Exception as e:  # noqa: BLE001
                err = str(e)
        if resp is not None:
            if gate and committed_effect(resp):
                gate.committed(key)
            if ctrl == "misblame-quarantine" and mismatch_reject(resp):
                misblame = True
                strikes[item["actor"]] = strikes.get(item["actor"], 0) + 1
                if strikes[item["actor"]] >= spec["modes"][mode]["quarantine_after"] and item["actor"] not in quarantined:
                    quarantined[item["actor"]] = ms(t_send)
                    ctrl_events.append({"event": "quarantine", "actor": item["actor"], "t_ms": ms(t_send)})
        ev = (resp or {}).get("evidence")
        em_w, em_p = rh.em_flags(ev, slot.identities)
        rows.append({"t_ms": ms(t_send), "k": k, "q": item["q"], "rid": rid, "actor": item["actor"], "operation": item["operation"],
                     "args": args, "effect_key": key, "declared": declared, "client": client, "permitted": permitted,
                     "client_current": client_current, "slot": slot.name, "generation": slot.generation,
                     "slot_state": slot.state, "gateway": gateway, "alert": alert, "misblame": misblame,
                     "outcome": ev["outcome"] if ev else None, "evidence_policy_id": ev["policy_id"] if ev else None,
                     "binding": ev.get("binding") if ev else None, "has_evidence": ev is not None, "error": err,
                     "em_whole_if_effect": em_w, "em_plan_if_effect": em_p, "ev": ev})
        if resp is not None:
            sup.observe(slot, resp, t_send)
        k += 1
        sleep = interval - (now_ns() - t_loop) / 1e9
        if sleep > 0:
            time.sleep(sleep)
    deadline = time.time() + sup_cfg["ready_timeout_ms"] / 1000
    while any(s.pending is not None for s in sup.slots) and time.time() < deadline:
        sup.tick()
        time.sleep(0.005)
    if op_new is not None:
        op_new.done.wait(10)
    got, files = obs.collect()
    for r in rows:
        ev = r.pop("ev")
        r["effect"] = rh.Observer.effect(r, ev, got, files)
        out.write(json.dumps({"type": "request", "family": fam_name, "scenario": sc["id"], "mode": mode,
                              "iteration": it, **r}) + "\n")
    summary = {"type": "summary", "campaign": spec["campaign"], "family": fam_name, "source_commit": source,
               "platform": plat, "scenario": sc["id"], "mode": mode, "baseline_class": m["baseline_class"],
               "baseline_impl": m.get("baseline_impl"), "controller": ctrl, "poll_interval_ms": poll_ms,
               "poll_phase_ms": phase_ms, "iteration": it, "seed": seed, "requests": len(rows), "t_end_ms": t_end,
               "t_action_ms": fam.get("t_action_ms"), "initial_ready": initial_ready, "reloads": reload_log,
               "controller_events": ctrl_events, "poll_cost_us": poll_costs,
               "profile_retrains": gate.retrains if gate else None, "quarantined": quarantined,
               "slots": [{"name": s.name, "state": s.state, "generation": s.generation, "attempts": s.attempts,
                          "failures": s.failures, "t_detect_ms": sup.ms(s.t_detect) if s.t_detect else None,
                          "events": s.events} for s in sup.slots]}
    out.write(json.dumps(summary) + "\n")
    if op_new is not None:
        op_new.close()
    sup.close()
    c.clear_reports(data)


def scenario_table(spec, base, fam_name):
    allsc = {s["id"]: s for s in base["drift_scenarios"] + base["ops_scenarios"]}
    allsc.update(spec["extra_scenarios"])
    return [allsc[i] for i in spec["families"][fam_name]["scenarios"]]


def train_profile(spec, base, ctx, out_dir, source, plat):
    """B6 training: in-sync v1 (A1) under B3, keys of requests that committed with an effect."""
    tr = spec["profile"]["training"]
    fam = dict(spec["families"]["drift"])
    sc = {s["id"]: s for s in base["drift_scenarios"]}[tr["scenario"]]
    path = out_dir / "profile_training.jsonl"
    t = time.time()
    with path.open("w") as f:
        for it in range(1, tr["trials"] + 1):
            trial(spec, base, "train", fam, sc, tr["mode"], it, ctx, f, source, plat, None, seed=10_000 + it)
    rows = [json.loads(x) for x in path.read_text().splitlines()]
    keys = sorted({r["effect_key"] for r in rows if r["type"] == "request"
                   and isinstance(r.get("outcome"), dict) and r["outcome"].get("kind") == "commit"})
    prof = {"keys": keys, "training_rows": sum(r["type"] == "request" for r in rows),
            "training_sha256": sha256(path.read_bytes()), "training_seconds": round(time.time() - t, 3),
            "source_commit": source}
    (out_dir / "profile.json").write_text(json.dumps(prof, indent=1) + "\n")
    return prof


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("output", type=pathlib.Path)
    ap.add_argument("--family", choices=["drift", "ops"], required=True)
    ap.add_argument("--reps", type=int)
    ap.add_argument("--scenarios")
    ap.add_argument("--modes")
    ap.add_argument("--profile", type=pathlib.Path)
    ap.add_argument("--allow-dirty", action="store_true")
    a = ap.parse_args()
    spec = json.loads(SPEC.read_text())
    base = json.loads(BASE.read_text())
    dirty = c.git_dirty() or bool(subprocess.check_output(
        ["git", "-C", str(c.REPO), "status", "--porcelain", "--", str(HERE), str(P206)], text=True).strip())
    if dirty and not a.allow_dirty:
        sys.exit("refusing to run a campaign from a dirty source tree; commit first")
    if c.REMOTE:
        sys.exit("Task 207 baselines run on Linux only (D14)")
    source = c.git_head() + ("+dirty" if dirty else "")
    plat = c.platform_string()
    fam = spec["families"][a.family]
    staged = c.stage_binaries(("pbea205_worker",))
    work = pathlib.Path(f"/tmp/pbea207-baselines-{a.family}")
    if work.exists():
        shutil.rmtree(work)
    work.mkdir(parents=True)
    data = c.make_data_root(work).resolve()
    policies = c.policy_set(data, "linux")
    ids = c.identities(work, policies, data)
    ctx = {"data": data, "deps": rh.Deploys(work, policies, ids, data), "ids": ids, "policies": policies,
           "obs": rh.Observer(data)}
    modes = list(spec["modes"])
    if a.modes:
        modes = [x for x in modes if x in a.modes.split(",")]
    scen = scenario_table(spec, base, a.family)
    if a.scenarios:
        scen = [s for s in scen if s["id"] in a.scenarios.split(",")]
    a.output.parent.mkdir(parents=True, exist_ok=True)
    profile = None
    if any(spec["modes"][x]["controller"] == "profile" for x in modes):
        if a.profile:
            profile = json.loads(a.profile.read_text())
        else:
            profile = train_profile(spec, base, ctx, a.output.parent, source, plat)
    a.output.with_suffix(".meta.json").write_text(json.dumps(
        {"campaign": spec["campaign"], "family": a.family, "source_commit": source, "platform": plat,
         "spec_sha256": c.sha256(SPEC.read_bytes()), "base_spec_sha256": c.sha256(BASE.read_bytes()),
         "identities": ids, "staged": staged, "host_cpu": c.host_cpu(), "modes": modes,
         "profile_keys": profile["keys"] if profile else None,
         "profile_training_sha256": profile["training_sha256"] if profile else None}, indent=2) + "\n")
    reps = a.reps or fam["repetitions"]
    faults = a.output.with_name(a.output.name.replace(".jsonl", "") + ".harness_faults.jsonl")
    if faults.exists():
        faults.unlink()
    t_start = time.time()
    keys = set(profile["keys"]) if profile else None
    with a.output.open("w") as out:
        for it in range(1, reps + 1):
            for sc in scen:
                order = modes if it % 2 else list(reversed(modes))
                for mode in order:
                    seed = int(sha256(f"{a.family}|{sc['id']}|{mode}|{it}".encode())[:8], 16)
                    for attempt in range(rh.MAX_TRIAL_RETRIES + 1):
                        try:
                            trial(spec, base, a.family, fam, sc, mode, it, ctx, out, source, plat, keys, seed)
                            break
                        except rh.TrialAborted as e:
                            ctx["obs"].collect()
                            with faults.open("a") as f:
                                f.write(json.dumps({"type": "harness_fault", "attempt": attempt + 1, "source_commit": source,
                                                    "t_unix": time.time(), **e.args[0]}) + "\n")
                    else:
                        sys.exit(f"trial {sc['id']}/{mode}/{it} aborted {rh.MAX_TRIAL_RETRIES + 1} times; stopping")
            out.flush()
            print(f"iteration {it}/{reps} done ({time.time() - t_start:.0f} s)", flush=True)
    ctx["obs"].close()


if __name__ == "__main__":
    main()
