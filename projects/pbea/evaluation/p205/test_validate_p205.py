"""Negative fixtures for validate_p205: corrupted corpora must be rejected,
and an observed security failure must not be. Uses small synthetic rows."""
import copy
import json
import pathlib
import sys
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).parent))
import validate_p205 as v  # noqa: E402

SRC = "a" * 40


def binding_rows():
    rows = []
    for sc in v.SPEC_B["scenarios"]:
        for mode in v.SPEC_B["modes"]:
            for it in range(1, v.SPEC_B["repetitions"] + 1):
                for w in sc["workers"]:
                    for item in v.SPEC_B["request_mix"]:
                        rows.append({"run_id": f"{sc['id']}{mode}{it}{w['name']}{item['q']}", "source_commit": SRC,
                                     "scenario": sc["id"], "mode": mode, "iteration": it, "worker": w["name"], "q": item["q"],
                                     "effect_observed": False, "declared_permits": True, "client_current": True,
                                     "worker_ready": True, "outcome": {"kind": "commit"}, "evidence_policy_id": "sha256:x",
                                     "binding": {"mismatched": []} if mode == "p" else None})
    return rows


class BindingValidation(unittest.TestCase):
    def setUp(self):
        self.rows = binding_rows()

    def test_valid(self):
        self.assertEqual(v.validate_binding(self.rows), [])

    def test_security_failure_is_valid_data(self):
        rows = copy.deepcopy(self.rows)
        rows[0]["effect_observed"], rows[0]["declared_permits"] = True, False
        self.assertEqual(v.validate_binding(rows), [])

    def test_missing_row(self):
        self.assertTrue(v.validate_binding(self.rows[1:]))

    def test_duplicate_run_id(self):
        rows = copy.deepcopy(self.rows)
        rows[1]["run_id"] = rows[0]["run_id"]
        self.assertTrue(any("duplicate run_id" in x for x in v.validate_binding(rows)))

    def test_dirty_source(self):
        rows = copy.deepcopy(self.rows)
        for r in rows:
            r["source_commit"] = SRC + "+dirty"
        self.assertTrue(any("clean full hash" in x for x in v.validate_binding(rows)))

    def test_mixed_sources(self):
        rows = copy.deepcopy(self.rows)
        rows[5]["source_commit"] = "b" * 40
        self.assertTrue(any("one source commit" in x for x in v.validate_binding(rows)))

    def test_non_boolean_observation(self):
        rows = copy.deepcopy(self.rows)
        rows[3]["effect_observed"] = "yes"
        self.assertTrue(any("not boolean" in x for x in v.validate_binding(rows)))

    def test_ready_without_evidence(self):
        rows = copy.deepcopy(self.rows)
        rows[7]["evidence_policy_id"] = None
        self.assertTrue(any("without outcome/evidence" in x for x in v.validate_binding(rows)))

    def test_bound_without_identities(self):
        rows = copy.deepcopy(self.rows)
        i = next(k for k, r in enumerate(rows) if r["mode"] == "p")
        rows[i]["binding"] = None
        self.assertTrue(any("without binding identities" in x for x in v.validate_binding(rows)))


class PerfValidation(unittest.TestCase):
    def block(self, b, n=500):
        return {"source_commit": SRC, "part": "A", "argv": ["payment", "full", "optimized", "state1"], "block": b, "exit": 0,
                "observation": {"kind": "payment", "samples_ns": [1] * n, "timer_empty_ns": [1] * 100}}

    def test_valid_and_truncated(self):
        rows = [self.block(b) for b in range(20)]
        self.assertEqual(v.validate_perf(rows), [])
        rows[3] = self.block(3, n=499)
        self.assertTrue(v.validate_perf(rows))

    def test_failed_block_is_data_only_with_recorded_stderr(self):
        rows = [self.block(b) for b in range(20)]
        rows[0] = {**rows[0], "exit": 1, "stderr": "unveil failed: errno=7"}
        self.assertEqual(v.validate_perf(rows), [])
        rows[0] = {**rows[0], "exit": 1, "stderr": ""}
        self.assertTrue(any("without recorded stderr" in x for x in v.validate_perf(rows)))


if __name__ == "__main__":
    unittest.main()
