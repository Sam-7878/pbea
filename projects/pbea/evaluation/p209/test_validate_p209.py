"""Negative fixtures for validate_p209: corrupted corpora and model records must be
rejected; expected violations (counterexamples) and quarantines must not."""
import copy
import pathlib
import sys
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).parent))
import validate_p209 as v  # noqa: E402

SRC = "e" * 40


def corpus(fam="combined-nb-ops"):
    f = v.SPEC209["families"][fam]
    rows = []
    for sc in f["scenarios"]:
        for m in f["modes"]:
            for it in range(1, f["repetitions"] + 1):
                for k in range(2):
                    rows.append({"type": "request", "scenario": sc, "mode": m, "iteration": it, "k": k, "effect": False,
                                 "permitted": True, "client_current": True, "has_evidence": True})
                rows.append({"type": "summary", "source_commit": SRC, "scenario": sc, "mode": m, "iteration": it, "requests": 2})
    meta = {"spec_sha256": v.v8.sha(v.v8.HERE / "campaign_spec.json"), "blame_spec_sha256": v.v8.sha(v.v8.HERE / "blame_spec.json"),
            "spec209_sha256": v.sha(v.SPEC209_PATH), "modes": f["modes"]}
    return rows, meta


def model():
    runs = [{"part": p, "mode": mo, "check": ch, "expected": ex, "outcome": ex, "matches_expected": True}
            for p, mo, ch, _i, _p, ex in v.expected_checks()]
    return {"spec_sha256": v.sha(v.MODEL_SPEC), "runner_sha256": v.sha(v.MODEL_RUNNER), "source_commit": SRC, "runs": runs}


class Combined(unittest.TestCase):
    def setUp(self):
        self.rows, self.meta = corpus()

    def check(self, rows=None, meta=None):
        return v.validate_combined(iter(rows if rows is not None else self.rows), meta or self.meta, "combined-nb-ops")

    def test_valid(self):
        self.assertEqual(self.check(), [])

    def test_quarantine_is_data(self):
        rows = copy.deepcopy(self.rows)
        rows[0].update(effect=True, permitted=False, outcome={"kind": "quarantine"})
        self.assertEqual(self.check(rows), [])

    def test_wrong_209_spec_or_modes(self):
        errs = self.check(meta={**self.meta, "spec209_sha256": "0", "modes": ["b5t-100"]})
        self.assertTrue(any("209 spec hash" in x for x in errs) and any("modes in meta" in x for x in errs))

    def test_missing_trial(self):
        rows = [r for r in self.rows if not (r["type"] == "summary" and r["mode"] == "pheal-nb+b5t-100" and r["iteration"] == 3)]
        self.assertTrue(any("trial counts" in x for x in self.check(rows)))


class Model(unittest.TestCase):
    def test_valid_including_expected_violations(self):
        m = model()
        self.assertTrue(any(r["expected"].startswith("violated") for r in m["runs"]))
        self.assertEqual(v.validate_model(m, None), [])

    def test_unexpected_outcome(self):
        m = model()
        m["runs"][-1].update(outcome="violated:ConvergeNB", matches_expected=False)
        self.assertTrue(any("outcome" in x for x in v.validate_model(m, None)))

    def test_missing_run_and_hashes(self):
        m = model()
        m["runs"] = m["runs"][:-1]
        m["spec_sha256"] = "0"
        errs = v.validate_model(m, None)
        self.assertTrue(any("frozen list" in x for x in errs) and any("spec hash" in x for x in errs))


if __name__ == "__main__":
    unittest.main()
