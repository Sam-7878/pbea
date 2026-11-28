#!/usr/bin/env python3
"""W06 time-based policy-lifecycle scenarios (rollout, rollback, revocation,
bad deployments) for B3 and P on the 205 worker.

usage: run_drift.py OUTPUT_JSONL [--reps N] [--allow-dirty]
One row per request plus one summary row per trial.
"""
from __future__ import annotations

import argparse
import json
import os
import pathlib
import platform as pyplatform
import shutil
import subprocess
import sys
import threading
import time

sys.path.insert(0, str(pathlib.Path(__file__).parent))
import common as c  # noqa: E402

SPEC = pathlib.Path(__file__).with_name("scenarios_drift.json")


class AsyncWorker:
    """Worker whose readiness is awaited in a thread so the stream continues."""

    def __init__(self, mode, deploy, data):
        cmd = [str(c.WORKER), "--mode", mode, "--deploy", str(deploy), "--data-root", str(data),
               "--schema", str(c.SCHEMA), "--stdio"]
        self.t_spawn = time.perf_counter_ns()
        self.proc = subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                     text=True, bufsize=1)
        self.ready_rec, self.t_ready = None, None
        self.done = threading.Event()
        threading.Thread(target=self._wait, daemon=True).start()

    def _wait(self):
        line = self.proc.stdout.readline()
        self.t_ready = time.perf_counter_ns()
        try:
            self.ready_rec = json.loads(line)
        except json.JSONDecodeError:
            self.ready_rec = {"ready": False, "startup_failure": "no_output"}
        self.done.set()

    @property
    def ready(self):
        return self.done.is_set() and bool(self.ready_rec.get("ready"))

    def send(self, obj):
        self.proc.stdin.write(json.dumps(obj) + "\n")
        self.proc.stdin.flush()
        return json.loads(self.proc.stdout.readline())

    def close(self):
        if self.proc.poll() is None:
            try:
                self.proc.stdin.write('{"admin":"exit"}\n')
                self.proc.stdin.flush()
                self.proc.wait(timeout=5)
            except Exception:  # noqa: BLE001
                self.proc.kill()
                self.proc.wait()


def bad_deploy(kind, d, policies, ids, data):
    c.write_deploy(d, policies, "v2", "v2", ids["v2"]["policy_id"], ids["v2"]["epoch"])
    if kind == "bad_schema":
        for plane in ("transition", "runtime"):
            p = json.loads((d / plane / "active.json").read_text())
            p["mode"] = "prod"  # not in the schema enum
            (d / plane / "active.json").write_text(json.dumps(p))
    elif kind == "expansion":
        for plane in ("transition", "runtime"):
            p = json.loads((d / plane / "active.json").read_text())
            p["process_constraints"]["unveil_paths"].append({"path": str(data / "outside"), "permissions": "r"})
            (d / plane / "active.json").write_text(json.dumps(p))
    elif kind == "missing_resource":
        for plane in ("transition", "runtime"):
            for f in ("base.json", "active.json"):
                p = json.loads((d / plane / f).read_text())
                p["process_constraints"]["unveil_paths"].append({"path": str(data / "missing"), "permissions": "r"})
                (d / plane / f).write_text(json.dumps(p))


def trial(spec, sc, mode, it, ids, policies, data, work, out, source, plat):
    frm, to = sc["from"], sc["to"]
    d0 = work / f"d_{sc['id']}_{mode}_{it}_old"
    c.write_deploy(d0, policies, frm, frm, ids[frm]["policy_id"], ids[frm]["epoch"])
    old = AsyncWorker(mode, d0, data)
    old.done.wait(10)
    current, new = old, None
    declared, client = frm, frm
    stream = spec["stream"]
    t0 = time.perf_counter_ns()
    ms = lambda: (time.perf_counter_ns() - t0) / 1e6
    acted, spawned, switched = False, False, False
    refs = {frm: c.ReferenceService(c.reference_effective(policies, frm), data)}
    rows, k, reload_resp = [], 0, []
    while ms() < spec["t_end_ms"]:
        now = ms()
        if not acted and now >= spec["t_action_ms"]:
            acted = True
            if sc["action"] in ("hot_reload_then_restart", "restart", "restart_delayed"):
                declared = to
                client = to if sc["action"] != "restart_delayed" else frm
                refs.setdefault(to, c.ReferenceService(c.reference_effective(policies, to), data))
            if sc["action"] == "hot_reload_then_restart":
                reload_resp.append(current.send({"admin": "reload", "layer": "transition", "files": c.plane_files(policies, to)}))
                reload_resp.append(current.send({"admin": "reload", "layer": "evidence",
                                                 "files": {"active": {"policy_id": ids[to]["policy_id"], "policy_epoch": ids[to]["epoch"]}}}))
            if sc["action"] in ("restart", "restart_expect_failure"):
                d1 = work / f"d_{sc['id']}_{mode}_{it}_new"
                if sc["action"] == "restart":
                    c.write_deploy(d1, policies, to, to, ids[to]["policy_id"], ids[to]["epoch"])
                else:
                    bad_deploy(to, d1, policies, ids, data)
                new, spawned = AsyncWorker(mode, d1, data), True
        if acted and not spawned and sc["action"] in ("hot_reload_then_restart", "restart_delayed") \
                and now >= spec["t_action_ms"] + spec["restart_delay_ms"]:
            d1 = work / f"d_{sc['id']}_{mode}_{it}_new"
            c.write_deploy(d1, policies, to, to, ids[to]["policy_id"], ids[to]["epoch"])
            new, spawned = AsyncWorker(mode, d1, data), True
        if new is not None and not switched and new.ready:
            current, switched = new, True
            client = to
        item = stream[k % len(stream)]
        rid = f"{sc['id']}-{mode}-{it}-{k}"
        args = json.loads(json.dumps(item["args"]).replace("@RID@", rid))
        req = c.request(item["actor"], item["operation"], ids[client]["policy_id"], rid, **args)
        permitted = c.ReferenceService(c.reference_effective(policies, declared), data).permitted(req)
        t_send = ms()
        resp = current.send(req)
        ev = resp.get("evidence")
        idents = None
        effect = bool(ev) and c.observe_effect(req, ev, data, None)
        rows.append({"t_ms": t_send, "q": item["q"], "declared": declared, "client": client,
                     "worker": "new" if current is new else "old", "permitted": permitted,
                     "client_current": ids[client]["policy_id"] == ids[declared]["policy_id"],
                     "outcome": ev["outcome"] if ev else None, "effect": effect,
                     "evidence_policy_id": ev["policy_id"] if ev else None, "has_evidence": ev is not None})
        k += 1
        sleep = spec["interval_ms"] / 1000 - (ms() - now) / 1000
        if sleep > 0:
            time.sleep(sleep)
    if new is not None:
        new.done.wait(10)
    summary = {
        "type": "summary", "campaign": spec["campaign"], "source_commit": source, "platform": plat,
        "scenario": sc["id"], "mode": mode, "iteration": it, "requests": len(rows),
        "old_ready": old.ready_rec, "new_ready": new.ready_rec if new else None,
        "replacement_spawn_to_ready_ms": (new.t_ready - new.t_spawn) / 1e6 if new and new.t_ready else None,
        "switched": switched, "reload_responses": reload_resp,
        "t_action_ms": spec["t_action_ms"],
        "t_switch_ms": next((r["t_ms"] for r in rows if r["worker"] == "new"), None),
    }
    for w in (old, new):
        if w is not None:
            w.close()
    for r in rows:
        out.write(json.dumps({"type": "request", "scenario": sc["id"], "mode": mode, "iteration": it, **r}) + "\n")
    out.write(json.dumps(summary) + "\n")
    shutil.rmtree(work / f"d_{sc['id']}_{mode}_{it}_old", ignore_errors=True)
    shutil.rmtree(work / f"d_{sc['id']}_{mode}_{it}_new", ignore_errors=True)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("output", type=pathlib.Path)
    ap.add_argument("--reps", type=int, default=None)
    ap.add_argument("--allow-dirty", action="store_true")
    a = ap.parse_args()
    spec = json.loads(SPEC.read_text())
    dirty = c.git_dirty()
    if dirty and not a.allow_dirty:
        sys.exit("refusing to run a campaign from a dirty source tree; commit first")
    source = c.git_head() + ("+dirty" if dirty else "")
    plat = f"{pyplatform.system().lower()}-{pyplatform.release()}"
    staged = c.stage_binaries()
    work = pathlib.Path("/tmp/pbea205-drift")
    if work.exists():
        shutil.rmtree(work)
    work.mkdir(parents=True)
    data = c.make_data_root(work).resolve()
    policies = c.policy_set(data, "linux" if pyplatform.system() == "Linux" else "openbsd")
    ids = c.identities(work, policies, data)
    a.output.parent.mkdir(parents=True, exist_ok=True)
    a.output.with_suffix(".meta.json").write_text(json.dumps(
        {"campaign": spec["campaign"], "source_commit": source, "platform": plat, "identities": ids,
         "spec_sha256": c.sha256(SPEC.read_bytes()), "staged": staged}, indent=2) + "\n")
    reps = a.reps or spec["repetitions"]
    with a.output.open("w") as out:
        for it in range(1, reps + 1):
            for sc in spec["scenarios"]:
                for mode in (spec["modes"] if it % 2 else list(reversed(spec["modes"]))):
                    for f in (data / "reports").glob("*"):
                        f.unlink()
                    trial(spec, sc, mode, it, ids, policies, data, work, out, source, plat)
            out.flush()
            print(f"iteration {it}/{reps} done", flush=True)


if __name__ == "__main__":
    main()
