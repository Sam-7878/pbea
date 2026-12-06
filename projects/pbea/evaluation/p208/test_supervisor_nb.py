"""Unit tests for the P-heal-nb supervisor decision (blame_spec.json new_mode):
(a) transition-only drift -> heal; (b) outdated client -> no heal;
identity mismatch -> heal as P-heal; non-pnb record without h_i -> no action."""
import pathlib
import sys
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
from supervisor_nb import NbSupervisor  # noqa: E402

CFG = {"backoff_ms": [0, 50, 200], "max_attempts": 3, "ready_timeout_ms": 1000}
DECL = "sha256:" + "1" * 64
OTHER = "sha256:" + "2" * 64


class FakeSlot:
    def __init__(self):
        self.name, self.state, self.generation = "W1", "serving", 0
        self.events, self.t_detect, self.mismatch, self.next_attempt_ns, self.pending = [], None, None, None, None


def digest_reject(h_i):
    b = {"transition": h_i, "mismatched": ["request_digest"]} if h_i else None
    return {"evidence": {"outcome": {"kind": "reject", "reason": "policy_digest_mismatch"}, "binding": b}}


class NbDecision(unittest.TestCase):
    def sup(self):
        return NbSupervisor(CFG, "restart-on-mismatch", "whole-policy", lambda: None, 0,
                            declared_transition_id=lambda: DECL)

    def test_transition_drift_heals(self):
        s, slot = self.sup(), FakeSlot()
        s.observe(slot, digest_reject(OTHER), 1)
        self.assertEqual(slot.state, "healing")
        self.assertEqual(slot.events[-1]["by"], "transition-drift")

    def test_outdated_client_no_heal(self):
        s, slot = self.sup(), FakeSlot()
        for _ in range(5):
            s.observe(slot, digest_reject(DECL), 1)
        self.assertEqual(slot.state, "serving")
        self.assertEqual(s.client_behind, 5)

    def test_identity_mismatch_heals_as_pheal(self):
        s, slot = self.sup(), FakeSlot()
        s.observe(slot, {"evidence": {"outcome": {"kind": "reject", "reason": {"policy_identity_mismatch": "runtime"}}}}, 1)
        self.assertEqual(slot.state, "healing")

    def test_record_without_transition_identity_is_ignored(self):
        s, slot = self.sup(), FakeSlot()
        s.observe(slot, digest_reject(None), 1)
        self.assertEqual(slot.state, "serving")

    def test_no_heal_policy(self):
        s = NbSupervisor(CFG, "none", "whole-policy", lambda: None, 0, declared_transition_id=lambda: DECL)
        slot = FakeSlot()
        s.observe(slot, digest_reject(OTHER), 1)
        self.assertEqual(slot.state, "serving")


if __name__ == "__main__":
    unittest.main()
