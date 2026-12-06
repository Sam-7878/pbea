"""Task 208 W02.2: supervisor for P-heal-nb (blame_spec.json new_mode).

Subclasses the Task 206 supervisor without changing it. On a
policy_identity_mismatch it heals as P-heal. On a policy_digest_mismatch it reads
the worker's transition identity from the reject record (mode pnb writes it) and
compares it with the declared transition identity:
  different -> worker drift on the transition plane: heal (same retry cap/backoff)
  equal     -> the client is behind the declaration: no healing, event recorded.
force_heal() (external reconcilers) and an optional per-slot token bucket on
replacement attempts (T-flap) are provided for the combined and flap harnesses.
"""
from __future__ import annotations

import pathlib
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent / "p206"))
from supervisor import Supervisor, now_ns  # noqa: E402


def outcome_reason(resp):
    ev = (resp or {}).get("evidence") or {}
    out = ev.get("outcome")
    if not isinstance(out, dict):
        return ev, None
    return ev, out.get("reason")


class TriggerSupervisor(Supervisor):
    """Shared helpers: force_heal (controllers) and an optional token bucket."""

    def __init__(self, *a, bucket=None, **k):
        super().__init__(*a, **k)
        self.bucket = bucket
        self.tokens, self.last_refill = {}, {}
        self.denied = 0

    def start_heal(self, slot, reason, t_ns, by):
        if slot.state != "serving":
            return False
        slot.state = "healing"
        slot.t_detect = t_ns
        slot.mismatch = reason
        slot.next_attempt_ns = now_ns() + int(self.cfg["backoff_ms"][0] * 1e6)
        slot.events.append({"event": "detect", "t_ms": self.ms(t_ns), "planes": reason,
                            "generation": slot.generation, "by": by})
        return True

    def force_heal(self, slot, reason: str, t_ns: int):
        return self.start_heal(slot, reason, t_ns, "controller")

    def _take(self, s, t):
        if not self.bucket:
            return True
        cap, refill = self.bucket["capacity"], self.bucket["refill_ms"] * 1e6
        tok = self.tokens.setdefault(s.name, float(cap))
        last = self.last_refill.setdefault(s.name, t)
        tok = min(cap, tok + (t - last) / refill)
        self.last_refill[s.name] = t
        if tok >= 1.0:
            self.tokens[s.name] = tok - 1.0
            return True
        self.tokens[s.name] = tok
        return False

    def tick(self):
        if self.bucket:
            t = now_ns()
            for s in self.slots:
                if s.state == "healing" and s.pending is None and s.next_attempt_ns is not None and t >= s.next_attempt_ns:
                    if not self._take(s, t):
                        s.next_attempt_ns = t + int(5e6)
                        self.denied += 1
        super().tick()


class NbSupervisor(TriggerSupervisor):
    def __init__(self, *a, declared_transition_id=None, **k):
        """declared_transition_id() -> transition identity of the version declared now."""
        super().__init__(*a, **k)
        self.declared_transition_id = declared_transition_id
        self.client_behind = 0

    def observe(self, slot, resp, t_send_ns):
        if self.heal_policy == "none" or slot.state != "serving":
            return
        ev, reason = outcome_reason(resp)
        if isinstance(reason, dict) and "policy_identity_mismatch" in reason:
            self.start_heal(slot, reason["policy_identity_mismatch"], t_send_ns, "identity")
        elif reason == "policy_digest_mismatch":
            h_i = (ev.get("binding") or {}).get("transition")
            if h_i is None:
                return  # worker mode without the transition identity in the record (not pnb)
            if h_i != self.declared_transition_id():
                self.start_heal(slot, "transition", t_send_ns, "transition-drift")
            else:
                self.client_behind += 1
                if self.client_behind <= 3 or self.client_behind % 100 == 0:
                    slot.events.append({"event": "client_behind_declaration", "t_ms": self.ms(t_send_ns),
                                        "count": self.client_behind})
