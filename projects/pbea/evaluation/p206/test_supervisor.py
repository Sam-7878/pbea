"""Unit tests for the 206 supervisor logic with fake workers (no processes)."""
import sys
import pathlib
import threading

sys.path.insert(0, str(pathlib.Path(__file__).parent))
from supervisor import Slot, Supervisor, accepted, now_ns  # noqa: E402

CFG = {"max_attempts": 3, "backoff_ms": [0, 0, 0], "ready_timeout_ms": 1000}
CONSISTENT = {"ready": True, "identities": {"identity_consistent": True, "transition_policy_id": "a",
                                            "evidence_policy_id": "a", "runtime_plan_id": "x", "expected_runtime_plan_id": "x"}}
MISMATCH = {"evidence": {"outcome": {"kind": "reject", "reason": {"policy_identity_mismatch": "runtime"}}}}
DIGEST = {"evidence": {"outcome": {"kind": "reject", "reason": "policy_digest_mismatch"}}}


class Fake:
    def __init__(self, rec):
        self.t_spawn, self.t_ready, self.ready_rec = now_ns(), now_ns(), rec
        self.done = threading.Event()
        self.done.set()

    @property
    def ready(self):
        return bool(self.ready_rec.get("ready"))

    def spawn_to_ready_ms(self):
        return 0.0

    def close(self):
        pass


def make(heal, recs, n_slots=1):
    it = iter(recs)
    sup = Supervisor(CFG, heal, "whole-policy", lambda: Fake(next(it)), now_ns())
    for i in range(n_slots):
        sup.slots.append(Slot(f"W{i+1}", Fake(CONSISTENT), {}))
    return sup


def test_digest_mismatch_never_heals():
    sup = make("restart-on-mismatch", [])
    sup.observe(sup.slots[0], DIGEST, now_ns())
    assert sup.slots[0].state == "serving"


def test_no_heal_policy_ignores_mismatch():
    sup = make("none", [])
    sup.observe(sup.slots[0], MISMATCH, now_ns())
    assert sup.slots[0].state == "serving"


def test_heal_swaps_accepted_replacement():
    sup = make("restart-on-mismatch", [CONSISTENT])
    s = sup.slots[0]
    sup.observe(s, MISMATCH, now_ns())
    assert s.state == "healing"
    sup.tick()
    assert s.state == "serving" and s.generation == 1 and s.attempts == 1


def test_retry_cap_then_fail_closed():
    bad = {"ready": False, "startup_failure": "runtime_install"}
    inconsistent = {"ready": True, "identities": {"identity_consistent": False}}
    sup = make("restart-on-mismatch", [bad, inconsistent, bad, CONSISTENT])
    s = sup.slots[0]
    sup.observe(s, MISMATCH, now_ns())
    for _ in range(10):
        sup.tick()
    assert s.state == "failed" and s.attempts == 3 and s.failures == 3 and s.generation == 0
    sup.observe(s, MISMATCH, now_ns())  # no restart of healing after exhaustion
    sup.tick()
    assert s.attempts == 3


def test_reroute_only_with_serving_alternative():
    sup = make("reroute-then-restart", [], n_slots=2)
    sup.slots[1].state = "healing"
    assert [sup.route().name for _ in range(4)] == ["W1", "W1", "W1", "W1"]
    sup.slots[0].state = "healing"
    assert [sup.route().name for _ in range(2)] == ["W1", "W2"]


def test_acceptance_by_granularity():
    plan_ok = {"ready": True, "identities": {"identity_consistent": False, "transition_policy_id": "a",
                                             "evidence_policy_id": "a", "runtime_plan_id": "x", "expected_runtime_plan_id": "x"}}
    assert accepted(plan_ok, "runtime-plan") and not accepted(plan_ok, "whole-policy")
    assert not accepted({"ready": False}, "runtime-plan")
