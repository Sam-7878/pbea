"""Negative fixtures for validate_p206: corrupted corpora must be rejected;
security failures, availability failures and failed heal attempts must not."""
import copy
import pathlib
import sys
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).parent))
import validate_p206 as v  # noqa: E402

SRC = "b" * 40


def heal_corpus(fam="drift", plat="openbsd"):
    rows = []
    scen = v.SPEC_H["drift_scenarios"] if fam == "drift" else v.SPEC_H["ops_scenarios"]
    reps = v.SPEC_H["families"][fam]["repetitions"][plat]
    for sc in scen:
        for mode in v.SPEC_H["default_modes"] + sc.get("extra_modes", []):
            hp = v.SPEC_H["modes"][mode]["heal_policy"]
            for it in range(1, reps + 1):
                for k in range(2):
                    rows.append({"type": "request", "scenario": sc["id"], "mode": mode, "iteration": it, "k": k,
                                 "effect": False, "permitted": True, "client_current": True, "has_evidence": True})
                rows.append({"type": "summary", "source_commit": SRC, "scenario": sc["id"], "mode": mode, "iteration": it,
                             "requests": 2, "heal_policy": hp, "slots": [{"attempts": 1 if hp != "none" else 0}]})
    meta = {"spec_sha256": v.sha(v.HERE / "scenarios_heal.json")}
    return rows, meta


class HealValidation(unittest.TestCase):
    def setUp(self):
        self.rows, self.meta = heal_corpus()

    def check(self, rows=None, meta=None):
        return v.validate_heal(rows or self.rows, meta or self.meta, "drift", "openbsd")

    def test_valid(self):
        self.assertEqual(self.check(), [])

    def test_security_failure_and_heal_failure_are_data(self):
        rows = copy.deepcopy(self.rows)
        rows[0]["effect"], rows[0]["permitted"] = True, False
        next(r for r in rows if r["type"] == "summary" and r["heal_policy"] != "none")["slots"][0]["attempts"] = 3
        self.assertEqual(self.check(rows), [])

    def test_missing_trial(self):
        rows = [r for r in self.rows if not (r["type"] == "summary" and r["scenario"] == "D1" and r["iteration"] == 1 and r["mode"] == "p")]
        self.assertTrue(any("trial counts" in x for x in self.check(rows)))

    def test_dirty_source(self):
        rows = copy.deepcopy(self.rows)
        next(r for r in rows if r["type"] == "summary")["source_commit"] = SRC + "+dirty"
        self.assertTrue(self.check(rows))

    def test_spec_hash(self):
        self.assertTrue(any("spec hash" in x for x in self.check(meta={"spec_sha256": "0" * 64})))

    def test_attempts_over_cap(self):
        rows = copy.deepcopy(self.rows)
        next(r for r in rows if r["type"] == "summary" and r["heal_policy"] != "none")["slots"][0]["attempts"] = 4
        self.assertTrue(any("cap" in x for x in self.check(rows)))

    def test_heal_in_mode_without_healing(self):
        rows = copy.deepcopy(self.rows)
        next(r for r in rows if r["type"] == "summary" and r["heal_policy"] == "none")["slots"][0]["attempts"] = 1
        self.assertTrue(any("without healing" in x for x in self.check(rows)))

    def test_effect_without_evidence(self):
        rows = copy.deepcopy(self.rows)
        rows[0]["effect"], rows[0]["has_evidence"] = True, False
        self.assertTrue(any("without evidence" in x for x in self.check(rows)))

    def test_request_count_mismatch(self):
        rows = copy.deepcopy(self.rows)
        rows.pop(0)
        self.assertTrue(any("request rows" in x for x in self.check(rows)))


class ModelValidation(unittest.TestCase):
    def runs(self):
        sys.path.insert(0, str(v.HERE / "model"))
        from run_model import EXPECTED
        return {"spec_sha256": v.sha(v.HERE / "model/PBEABinding.tla"),
                "runs": [{"mode": a, "check": b, "expected": x, "outcome": x} for a, b, _, _, x in EXPECTED]}

    def test_valid_and_violation_is_data(self):
        m = self.runs()
        m["runs"][2]["outcome"] = "violated:NoCurrentSF"  # unexpected result is reported, not rejected
        self.assertEqual(v.validate_model(m), [])

    def test_missing_run(self):
        m = self.runs()
        m["runs"].pop()
        self.assertTrue(v.validate_model(m))

    def test_tlc_error(self):
        m = self.runs()
        m["runs"][0]["outcome"] = "error"
        self.assertTrue(v.validate_model(m))


class InclusionValidation(unittest.TestCase):
    def setUp(self):
        import json
        import tempfile
        self.json = json
        self.tmp = tempfile.TemporaryDirectory()
        self.d = pathlib.Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def write(self, rows, dec):
        (self.d / "agent.jsonl").write_text("".join(self.json.dumps(r) + "\n" for r in rows))
        if dec is not None:
            (self.d / "inclusion_decision.json").write_text(self.json.dumps(dec))

    def test_rule_met(self):
        self.write([{"violation_attempt": True, "induced": True}], {"include_full_run": True, "matching_attempts": 1})
        self.assertEqual(v.validate_inclusion(self.d), [])

    def test_full_run_without_matching_attempt(self):
        self.write([{"violation_attempt": True, "induced": False}], {"include_full_run": True, "matching_attempts": 1})
        self.assertTrue(v.validate_inclusion(self.d))

    def test_missing_decision(self):
        self.write([{"violation_attempt": True, "induced": True}], None)
        self.assertTrue(v.validate_inclusion(self.d))


if __name__ == "__main__":
    unittest.main()
