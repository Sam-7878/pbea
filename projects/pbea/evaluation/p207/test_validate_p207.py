"""Negative fixtures for validate_p207: corrupted corpora must be rejected;
security failures, false blocks, misblame, quarantines, replacements and
fuzz crashes must not."""
import copy
import pathlib
import sys
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).parent))
import validate_p207 as v  # noqa: E402

SRC = "c" * 40


def bl_corpus(fam="ops"):
    rows = []
    f = v.SPEC_BL["families"][fam]
    for sc in f["scenarios"]:
        for mode in v.SPEC_BL["modes"]:
            for it in range(1, f["repetitions"] + 1):
                for k in range(2):
                    rows.append({"type": "request", "scenario": sc, "mode": mode, "iteration": it, "k": k, "effect": False,
                                 "permitted": True, "client_current": True, "has_evidence": True, "misblame": False})
                rows.append({"type": "summary", "source_commit": SRC, "scenario": sc, "mode": mode, "iteration": it,
                             "requests": 2})
    meta = {"spec_sha256": v.sha(v.HERE / "baselines_spec.json"), "source_commit": SRC,
            "base_spec_sha256": v.sha(v.HERE.parent / "p206" / "scenarios_heal.json")}
    return rows, meta


class Baselines(unittest.TestCase):
    def setUp(self):
        self.rows, self.meta = bl_corpus()

    def check(self, rows=None, meta=None):
        return v.validate_baselines(iter(rows or self.rows), meta or self.meta, "ops")

    def test_valid(self):
        self.assertEqual(self.check(), [])

    def test_outcomes_are_data(self):
        rows = copy.deepcopy(self.rows)
        rows[0].update(effect=True, permitted=False)  # security failure
        rows[1].update(effect=False, permitted=True, misblame=True)  # false block with blame
        self.assertEqual(self.check(rows), [])

    def test_missing_trial(self):
        rows = [r for r in self.rows if not (r["type"] == "summary" and r["scenario"] == "O2" and r["mode"] == "b7"
                                             and r["iteration"] == 3)]
        self.assertTrue(any("trial counts" in x for x in self.check(rows)))

    def test_duplicate_summary(self):
        rows = self.rows + [copy.deepcopy(next(r for r in self.rows if r["type"] == "summary"))]
        self.assertTrue(any("duplicate trial summary" in x for x in self.check(rows)))

    def test_dirty_source(self):
        rows = copy.deepcopy(self.rows)
        next(r for r in rows if r["type"] == "summary")["source_commit"] = SRC + "+dirty"
        self.assertTrue(any("source commit" in x for x in self.check(rows)))

    def test_spec_hash(self):
        self.assertTrue(any("spec hash" in x for x in self.check(meta=dict(self.meta, spec_sha256="0" * 64))))

    def test_request_count(self):
        rows = [r for i, r in enumerate(self.rows) if i != 0]
        self.assertTrue(any("request rows" in x for x in self.check(rows)))

    def test_duplicate_request(self):
        rows = copy.deepcopy(self.rows)
        rows[1]["k"] = 0
        self.assertTrue(any("duplicate request index" in x for x in self.check(rows)))

    def test_non_boolean(self):
        rows = copy.deepcopy(self.rows)
        rows[0]["misblame"] = None
        self.assertTrue(any("not boolean" in x for x in self.check(rows)))

    def test_effect_without_evidence(self):
        rows = copy.deepcopy(self.rows)
        rows[0].update(effect=True, has_evidence=False)
        self.assertTrue(any("without evidence" in x for x in self.check(rows)))


def flap_rows():
    rows = []
    for it in range(1, 21):
        for m in ("cap", "bucket"):
            for f in (50, 200):
                for t in (1000, 5000):
                    rows.append({"source_commit": SRC, "plane": "evidence", "mode": m, "flip_ms": f, "t_end_ms": t,
                                 "iteration": it, "replacements": 90 if m == "cap" else 7, "SF": 0,
                                 "bucket": {"capacity": 3} if m == "bucket" else None,
                                 "bucket_denials": 5 if m == "bucket" else 0})
    return rows


class Flap(unittest.TestCase):
    def test_valid_and_outcomes_are_data(self):
        rows = flap_rows()
        rows[0]["SF"] = 4
        self.assertEqual(v.validate_flap(rows), [])

    def test_wrong_plane(self):
        rows = flap_rows()
        rows[0]["plane"] = "transition"
        self.assertTrue(any("plane" in x for x in v.validate_flap(rows)))

    def test_missing_and_duplicate(self):
        rows = flap_rows()
        rows[1] = copy.deepcopy(rows[0])
        errs = v.validate_flap(rows)
        self.assertTrue(any("trial counts" in x for x in errs) and any("duplicate" in x for x in errs))

    def test_bucket_in_cap_mode(self):
        rows = flap_rows()
        next(r for r in rows if r["mode"] == "cap")["bucket_denials"] = 2
        self.assertTrue(any("cap mode" in x for x in v.validate_flap(rows)))


class RaceFuzz(unittest.TestCase):
    RACE = {"source_commit": SRC, "total_violations": 1, "runs": [
        {"runtime": "v1", "messages": 50000, "requests": 49500, "reloads": 500, "commits": 4000, "rejects_mismatch": 20000,
         "rejects_other": 25500, "violation_identity": 1, "violation_permission": 0},
        {"runtime": "v2", "messages": 50000, "requests": 49500, "reloads": 500, "commits": 4000, "rejects_mismatch": 20000,
         "rejects_other": 25500, "violation_identity": 0, "violation_permission": 0}]}

    def test_race_violation_is_data(self):
        self.assertEqual(v.validate_race(self.RACE), [])

    def test_race_inconsistent(self):
        s = copy.deepcopy(self.RACE)
        s["runs"][0]["commits"] += 1
        s["total_violations"] = 0
        errs = v.validate_race(s)
        self.assertTrue(any("add up" in x for x in errs) and any("total_violations" in x for x in errs))

    FUZZ = {"source_commit": SRC, "targets": [{"name": n, "seconds": 14400, "executions": 10, "crashes": 0}
                                              for n in ("request_parser", "policy_parser", "inheritance")]}

    def test_fuzz_crash_is_data(self):
        s = copy.deepcopy(self.FUZZ)
        s["targets"][0]["crashes"] = 2
        self.assertEqual(v.validate_fuzz(s), [])

    def test_fuzz_short_or_missing(self):
        s = copy.deepcopy(self.FUZZ)
        s["targets"][0]["seconds"] = 600
        s["targets"].pop()
        errs = v.validate_fuzz(s)
        self.assertTrue(any("< 4 h" in x for x in errs) and any("targets differ" in x for x in errs))


if __name__ == "__main__":
    unittest.main()
