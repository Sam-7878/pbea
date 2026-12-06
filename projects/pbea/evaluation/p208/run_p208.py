#!/usr/bin/env python3
"""Task 208 campaign (W02.3, W03.2, W03.3): P-heal-nb and scenario D7, the combined
mode P-heal + B5t, and baseline parameter sensitivity, in the Task 207 time-based
harness. The trial loop is the Task 207 loop (p207/run_baselines.py, unchanged
there) with these changes: modes come from campaign_spec.json, mode pheal-nb uses
supervisor_nb.NbSupervisor, the other modes use the same force_heal supervisor as
207, scenario D7 and its disk model come from blame_spec.json, and B6 profiles
t5/t30 come from one 30-trial training run.

usage: run_p208.py OUTPUT_JSONL --family drift|ops|sens-drift|sens-ops [--reps N]
                   [--scenarios A2,D7] [--modes pheal,pheal-nb] [--profile PROFILE_JSON] [--allow-dirty]
One row per request, one summary row per trial; failures are kept.
"""
from __future__ import annotations

import argparse
import atexit
import json
import pathlib
import random
import shutil
import signal
import subprocess
import sys
import time

HERE = pathlib.Path(__file__).resolve().parent
P206, P207 = HERE.parent / "p206", HERE.parent / "p207"
sys.path.insert(0, str(HERE.parent / "p205"))
sys.path.insert(0, str(P206))
sys.path.insert(0, str(P207))
sys.path.insert(0, str(HERE))
import common as c  # noqa: E402
import run_heal as rh  # noqa: E402
from run_baselines import ProfileGate, committed_effect, effect_key, mismatch_reject, sha256  # noqa: E402
from supervisor import AsyncWorker, ResponseTimeout, now_ns  # noqa: E402
from supervisor_nb import NbSupervisor, TriggerSupervisor  # noqa: E402

SPEC_PATH = HERE / "campaign_spec.json"
BLAME_PATH = HERE / "blame_spec.json"
BASE = P206 / "scenarios_heal.json"
S207 = json.loads((P207 / "baselines_spec.json").read_text())
SPEC = json.loads(SPEC_PATH.read_text())
# W06: the OpenBSD subset has its own frozen spec (same mode definitions); campaign_spec.json is not changed
OB_PATH = HERE / "campaign_spec_openbsd.json"
OB = json.loads(OB_PATH.read_text())
SPEC["families"]["openbsd"] = OB["family"]
BLAME = json.loads(BLAME_PATH.read_text())
MODES = {**SPEC["modes"], **SPEC["sensitivity_modes"]}
MODES.update({m: S207["modes"][m] for m in OB["family"]["modes"] if m not in MODES})  # b6-block (207 definition)
DISK = {**S207["disk_model"]["drift"], "D7": BLAME["new_scenario"]["D7"]["disk_model"]}
PLANES = ("transition", "runtime", "evidence")


# ------------------------------------------------------------------ trial
def trial(spec, base, fam_name, fam, sc, mode, it, ctx, out, source, plat, profile_keys, seed):
    m = MODES[mode]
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

    if m.get("supervisor") == "nb":
        sup = NbSupervisor(sup_cfg, heal_policy, granularity, spawn_declared, now_ns(),
                           declared_transition_id=lambda: ids[state["declared"]]["policy_id"])
    else:
        sup = TriggerSupervisor(sup_cfg, heal_policy, granularity, spawn_declared, now_ns())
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
        disk = {k: dict(v) for k, v in DISK[sc["id"]].items()}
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
                if strikes[item["actor"]] >= m["quarantine_after"] and item["actor"] not in quarantined:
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
               "mode_variant": mode, "digest_mismatch_policy": m.get("digest_mismatch_policy", "strike"),
               "heal_trigger": m.get("heal_trigger", "identity-mismatch" if heal_policy != "none" else None),
               "sensitivity_of": m.get("sensitivity_of", "none"), "profile_variant": m.get("profile") if gate else None,
               "client_behind_events": getattr(sup, "client_behind", None),
               "slots": [{"name": s.name, "state": s.state, "generation": s.generation, "attempts": s.attempts,
                          "failures": s.failures, "t_detect_ms": sup.ms(s.t_detect) if s.t_detect else None,
                          "events": s.events} for s in sup.slots]}
    out.write(json.dumps(summary) + "\n")
    if op_new is not None:
        op_new.close()
    sup.close()
    c.clear_reports(data)



def scenario_table(base, fam_name):
    allsc = {s["id"]: s for s in base["drift_scenarios"] + base["ops_scenarios"]}
    allsc.update(S207["extra_scenarios"])
    allsc["D7"] = {k: v for k, v in BLAME["new_scenario"]["D7"].items() if k not in ("disk_model", "expected_behavior")}
    return [allsc[i] for i in SPEC["families"][fam_name]["scenarios"]]


def train_profiles(base, ctx, out_dir, source, plat, fam_name="drift"):
    """One B6 training run (A1 under B3): Linux 30 trials (t5 = trials 1-5, t30 = all); OpenBSD 5 trials."""
    tr = OB["profile"]["training"] if fam_name == "openbsd" else SPEC["profile"]["training"]
    fam = dict(SPEC["families"][fam_name])
    sc = {s["id"]: s for s in base["drift_scenarios"]}[tr["scenario"]]
    path = out_dir / "profile_training.jsonl"
    t = time.time()
    with path.open("w") as f:
        for it in range(1, tr["trials"] + 1):
            trial(SPEC, base, "train", fam, sc, tr["mode"], it, ctx, f, source, plat, None, seed=10_000 + it)
    rows = [json.loads(x) for x in path.read_text().splitlines()]

    def keys(upto):
        return sorted({r["effect_key"] for r in rows if r["type"] == "request" and r["iteration"] <= upto
                       and isinstance(r.get("outcome"), dict) and r["outcome"].get("kind") == "commit"})
    prof = {"variants": {"t5": keys(5), "t30": keys(30)} if tr["trials"] >= 30 else {"t5": keys(5)}, "training_rows": sum(r["type"] == "request" for r in rows),
            "training_sha256": sha256(path.read_bytes()), "training_seconds": round(time.time() - t, 3),
            "source_commit": source}
    (out_dir / "profile.json").write_text(json.dumps(prof, indent=1) + "\n")
    return prof


RECV_PORTS = (c.PORT_SINK, c.PORT_PARTNER)


def clear_stale_receivers() -> int:
    """Remote mode: kill nc listeners left by an earlier run that ended before closing its receivers.

    Found in the Task 208 OpenBSD smoke test: aborted runs left `nc -dlk` listeners whose log files had been deleted.
    OpenBSD nc listens with SO_REUSEPORT, so a stale listener can take the connections and the new log stays empty."""
    pat = "^nc -dlk 127[.]0[.]0[.]1 (" + "|".join(str(p) for p in RECV_PORTS) + ")$"
    n = c.rsh(f"pgrep -U $(id -u) -f '{pat}' | wc -l", check=False).stdout.decode().strip()
    c.rsh(f"pkill -U $(id -u) -f '{pat}'", check=False)
    time.sleep(0.3)
    return int(n or 0)


def check_receivers() -> dict:
    """Remote mode: exactly one listening socket per receiver port, or stop before any trial."""
    out = c.rsh("fstat -u $(id -u) | grep 'internet stream tcp'", check=False).stdout.decode()
    counts = {p: sum(ln.rstrip().endswith(f"127.0.0.1:{p}") for ln in out.splitlines()) for p in RECV_PORTS}
    if any(v != 1 for v in counts.values()):
        sys.exit(f"receiver check failed (listening sockets per port: {counts}); stop stale nc processes first")
    return {str(p): v for p, v in counts.items()}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("output", type=pathlib.Path)
    ap.add_argument("--family", choices=list(SPEC["families"]), required=True)
    ap.add_argument("--reps", type=int)
    ap.add_argument("--scenarios")
    ap.add_argument("--modes")
    ap.add_argument("--profile", type=pathlib.Path)
    ap.add_argument("--allow-dirty", action="store_true")
    a = ap.parse_args()
    base = json.loads(BASE.read_text())
    dirty = c.git_dirty() or bool(subprocess.check_output(
        ["git", "-C", str(c.REPO), "status", "--porcelain", "--", str(HERE), str(P206), str(P207)], text=True).strip())
    if dirty and not a.allow_dirty:
        sys.exit("refusing to run a campaign from a dirty source tree; commit first")
    if bool(c.REMOTE) != (a.family == "openbsd"):
        sys.exit("family 'openbsd' runs only in remote mode (PBEA_REMOTE), and the other families only locally")
    source = c.git_head() + ("+dirty" if dirty else "")
    plat = c.platform_string()
    fam = SPEC["families"][a.family]
    fam_kind = "ops" if "t_action_ms" in fam else "drift"
    staged = c.stage_binaries(("pbea205_worker",))
    work = pathlib.Path(f"/tmp/pbea208-{a.family}")
    if work.exists():
        shutil.rmtree(work)
    work.mkdir(parents=True)
    data = c.make_data_root(work).resolve()
    policies = c.policy_set(data, "openbsd" if c.REMOTE else "linux")
    ids = c.identities(work, policies, data)
    stale = clear_stale_receivers() if c.REMOTE else 0
    ctx = {"data": data, "deps": rh.Deploys(work, policies, ids, data), "ids": ids, "policies": policies,
           "obs": rh.Observer(data)}
    atexit.register(ctx["obs"].close)  # also on sys.exit and uncaught errors; SIGTERM is turned into sys.exit
    signal.signal(signal.SIGTERM, lambda *_: sys.exit("terminated"))
    receivers_check = check_receivers() if c.REMOTE else None
    modes = list(fam["modes"])
    if a.modes:
        modes = [x for x in modes if x in a.modes.split(",")]
    scen = scenario_table(base, a.family)
    if a.scenarios:
        scen = [s for s in scen if s["id"] in a.scenarios.split(",")]
    a.output.parent.mkdir(parents=True, exist_ok=True)
    profile = None
    if any(MODES[x]["controller"] == "profile" for x in modes):
        profile = json.loads(a.profile.read_text()) if a.profile else train_profiles(base, ctx, a.output.parent, source, plat, a.family)
    a.output.with_suffix(".meta.json").write_text(json.dumps(
        {"campaign": SPEC["campaign"], "family": a.family, "source_commit": source, "platform": plat,
         "spec_sha256": c.sha256(SPEC_PATH.read_bytes()), "blame_spec_sha256": c.sha256(BLAME_PATH.read_bytes()),
         "openbsd_spec_sha256": c.sha256(OB_PATH.read_bytes()) if a.family == "openbsd" else None, "remote": c.REMOTE,
         "stale_receivers_killed": stale, "receiver_listeners": receivers_check,
         "base_spec_sha256": c.sha256(BASE.read_bytes()), "spec207_sha256": c.sha256((P207 / "baselines_spec.json").read_bytes()),
         "identities": ids, "staged": staged, "host_cpu": c.host_cpu(), "modes": modes,
         "profile_variants": profile["variants"] if profile else None,
         "profile_training_sha256": profile["training_sha256"] if profile else None}, indent=2) + "\n")
    reps = a.reps or fam["repetitions"]
    faults = a.output.with_name(a.output.name.replace(".jsonl", "") + ".harness_faults.jsonl")
    if faults.exists():
        faults.unlink()
    t_start = time.time()
    with a.output.open("w") as out:
        for it in range(1, reps + 1):
            for sc in scen:
                order = modes if it % 2 else list(reversed(modes))
                for mode in order:
                    keys = set(profile["variants"][MODES[mode].get("profile", "t5")]) if profile and MODES[mode]["controller"] == "profile" else None
                    seed = int(sha256(f"{a.family}|{sc['id']}|{mode}|{it}".encode())[:8], 16)
                    for attempt in range(rh.MAX_TRIAL_RETRIES + 1):
                        try:
                            trial(SPEC, base, fam_kind, fam, sc, mode, it, ctx, out, source, plat, keys, seed)
                            break
                        except rh.TrialAborted as e:
                            ctx["obs"].collect()
                            with faults.open("a") as fh:
                                fh.write(json.dumps({"type": "harness_fault", "attempt": attempt + 1, "source_commit": source,
                                                     "t_unix": time.time(), **e.args[0]}) + "\n")
                    else:
                        sys.exit(f"trial {sc['id']}/{mode}/{it} aborted {rh.MAX_TRIAL_RETRIES + 1} times; stopping")
            out.flush()
            print(f"iteration {it}/{reps} done ({time.time() - t_start:.0f} s)", flush=True)
    ctx["obs"].close()


if __name__ == "__main__":
    main()
