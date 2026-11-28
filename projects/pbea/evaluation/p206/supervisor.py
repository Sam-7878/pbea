"""Task 206 W02: PBEA supervisor (control-plane component, prototype).

The supervisor routes requests to worker slots and, under a heal policy,
replaces a worker that reported a policy identity mismatch with a new worker
rendered from the *declared* policy version. It never chooses a policy itself
and never retries or queues a request.

Workers are started asynchronously (spawn and readiness wait happen in a
thread), so the request stream continues while a replacement starts.
"""
from __future__ import annotations

import json
import queue
import os
import subprocess
import threading
import time


def now_ns() -> int:
    return time.perf_counter_ns()


RESPONSE_TIMEOUT_S = 10.0


class ResponseTimeout(RuntimeError):
    """A worker did not answer a request within RESPONSE_TIMEOUT_S (harness fault, not a worker outcome)."""


class AsyncWorker:
    """A pbea205_worker over stdio whose spawn and readiness run in a thread."""

    def __init__(self, cmd: list[str], env: dict | None = None, label: str = ""):
        self.cmd, self.env, self.label = cmd, env or {}, label
        self.proc = None
        self.t_spawn = now_ns()
        self.t_ready = None
        self.ready_rec = None
        self.done = threading.Event()
        self.lines = queue.Queue()
        threading.Thread(target=self._start, daemon=True).start()

    def _start(self):
        try:
            self.proc = subprocess.Popen(self.cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                         stderr=subprocess.PIPE, env={**os.environ, **self.env}, text=True, bufsize=1)
            line = self.proc.stdout.readline()
            self.t_ready = now_ns()
            self.ready_rec = json.loads(line) if line.strip() else {"ready": False, "startup_failure": "no_output"}
            if line.strip():
                threading.Thread(target=self._pump, daemon=True).start()
        except Exception as e:  # noqa: BLE001
            self.t_ready = now_ns()
            self.ready_rec = {"ready": False, "startup_failure": f"spawn: {e}"}
        self.done.set()

    def _pump(self):
        for line in self.proc.stdout:
            self.lines.put(line)
        self.lines.put("")

    @property
    def ready(self) -> bool:
        return self.done.is_set() and bool(self.ready_rec.get("ready"))

    @property
    def failed(self) -> bool:
        return self.done.is_set() and not self.ready_rec.get("ready")

    def spawn_to_ready_ms(self):
        return (self.t_ready - self.t_spawn) / 1e6 if self.t_ready else None

    def send(self, obj: dict) -> dict:
        self.proc.stdin.write(json.dumps(obj) + "\n")
        self.proc.stdin.flush()
        try:
            line = self.lines.get(timeout=RESPONSE_TIMEOUT_S)
        except queue.Empty:
            raise ResponseTimeout(f"worker {self.label}: no response within {RESPONSE_TIMEOUT_S} s") from None
        if not line.strip():
            raise RuntimeError(f"worker {self.label} closed its output")
        return json.loads(line)

    def close(self, timeout=15):
        self.done.wait(timeout)
        p = self.proc
        if p is None or p.poll() is not None:
            return
        try:
            p.stdin.write('{"admin":"exit"}\n')
            p.stdin.flush()
        except (BrokenPipeError, OSError):
            pass
        try:
            p.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            p.kill()
            p.wait()


def accepted(ready_rec: dict, granularity: str) -> bool:
    """Supervisor acceptance check on a replacement's readiness record."""
    if not ready_rec or not ready_rec.get("ready"):
        return False
    ids = ready_rec.get("identities", {})
    if granularity == "runtime-plan":
        return (ids.get("expected_runtime_plan_id") == ids.get("runtime_plan_id")
                and ids.get("evidence_policy_id") == ids.get("transition_policy_id"))
    return bool(ids.get("identity_consistent"))


class Slot:
    def __init__(self, name: str, worker: AsyncWorker, identities: dict | None):
        self.name = name
        self.worker = worker
        self.identities = identities  # identities in force (after reloads)
        self.generation = 0
        self.state = "serving"  # serving | healing | failed
        self.t_detect = None
        self.mismatch = None
        self.attempts = 0
        self.failures = 0
        self.pending = None  # replacement in flight
        self.next_attempt_ns = None
        self.events: list[dict] = []
        self.retired: list[AsyncWorker] = []


class Supervisor:
    def __init__(self, cfg: dict, heal_policy: str, granularity: str, spawn_declared, t0_ns: int):
        """spawn_declared() -> AsyncWorker for the version declared at call time."""
        self.cfg, self.heal_policy, self.granularity = cfg, heal_policy, granularity
        self.spawn_declared = spawn_declared
        self.t0 = t0_ns
        self.slots: list[Slot] = []
        self.rr = 0

    def ms(self, t_ns=None) -> float:
        return ((t_ns or now_ns()) - self.t0) / 1e6

    # ---------------------------------------------------------------- routing
    def route(self) -> Slot:
        slot = self.slots[self.rr % len(self.slots)]
        self.rr += 1
        if self.heal_policy == "reroute-then-restart" and slot.state != "serving":
            alt = [s for s in self.slots if s.state == "serving"]
            if alt:
                return alt[0]
        return slot

    # ---------------------------------------------------------------- healing
    def observe(self, slot: Slot, resp: dict, t_send_ns: int):
        """Called with every worker response; starts healing on identity mismatch."""
        if self.heal_policy == "none" or slot.state != "serving":
            return
        ev = resp.get("evidence") or {}
        reason = ((ev.get("outcome") or {}).get("reason")) if isinstance(ev.get("outcome"), dict) else None
        if isinstance(reason, dict) and "policy_identity_mismatch" in reason:
            slot.state = "healing"
            slot.t_detect = t_send_ns
            slot.mismatch = reason["policy_identity_mismatch"]
            slot.next_attempt_ns = now_ns() + int(self.cfg["backoff_ms"][0] * 1e6)
            slot.events.append({"event": "detect", "t_ms": self.ms(t_send_ns), "planes": slot.mismatch,
                                "generation": slot.generation})

    def tick(self):
        """Advance replacement attempts; swap in accepted replacements."""
        t = now_ns()
        for s in self.slots:
            if s.state != "healing":
                continue
            if s.pending is None and s.next_attempt_ns is not None and t >= s.next_attempt_ns:
                s.attempts += 1
                s.pending = self.spawn_declared()
                s.next_attempt_ns = None
                s.events.append({"event": "attempt", "n": s.attempts, "t_ms": self.ms(s.pending.t_spawn)})
            if s.pending is None:
                continue
            w = s.pending
            timed_out = (t - w.t_spawn) / 1e6 > self.cfg["ready_timeout_ms"]
            if w.done.is_set() or timed_out:
                ok = w.done.is_set() and accepted(w.ready_rec, self.granularity)
                s.events.append({"event": "attempt_result", "n": s.attempts, "accepted": ok,
                                 "t_ms": self.ms(w.t_ready or t), "spawn_to_ready_ms": w.spawn_to_ready_ms(),
                                 "startup_failure": (w.ready_rec or {}).get("startup_failure"),
                                 "timed_out": timed_out and not w.done.is_set()})
                s.pending = None
                if ok:
                    s.retired.append(s.worker)
                    s.worker = w
                    s.identities = w.ready_rec["identities"]
                    s.generation += 1
                    s.state = "serving"
                    s.mismatch = None
                else:
                    s.failures += 1
                    s.retired.append(w)
                    if s.attempts >= self.cfg["max_attempts"]:
                        s.state = "failed"
                        s.events.append({"event": "exhausted", "t_ms": self.ms(t)})
                    else:
                        s.next_attempt_ns = t + int(self.cfg["backoff_ms"][s.attempts] * 1e6)

    def replace_by_operator(self, slot: Slot, w: AsyncWorker):
        """Operator restart (ops scenarios): swap when ready, independent of healing."""
        slot.retired.append(slot.worker)
        slot.worker = w
        slot.identities = w.ready_rec["identities"]
        slot.generation += 1
        if slot.state == "healing" and slot.pending is not None:
            slot.retired.append(slot.pending)
            slot.pending = None
        slot.state = "serving"
        slot.events.append({"event": "operator_swap", "t_ms": self.ms(w.t_ready)})

    def close(self):
        for s in self.slots:
            for w in [s.worker, s.pending, *s.retired]:
                if w is not None:
                    w.close()
