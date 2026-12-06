"""Negative fixtures for validate_p208: corrupted corpora must be rejected; strikes,
quarantines, security failures and missed attacks must not."""
import copy
import pathlib
import sys
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).parent))
import validate_p208 as v  # noqa: E402

SRC = "d" * 40


def corpus(fam="sens-ops"):
    f = v.OB["family"] if fam == "openbsd" else v.SPEC["families"][fam]
    rows = []
    for sc in f["scenarios"]:
        for m in f["modes"]:
            for it in range(1, f["repetitions"] + 1):
                for k in range(2):
                    rows.append({"type": "request", "scenario": sc, "mode": m, "iteration": it, "k": k, "effect": False,
                                 "permitted": True, "client_current": True, "has_evidence": True})
                rows.append({"type": "summary", "source_commit": SRC, "scenario": sc, "mode": m, "iteration": it, "requests": 2})
    meta = {"spec_sha256": v.sha(v.HERE / "campaign_spec.json"), "blame_spec_sha256": v.sha(v.HERE / "blame_spec.json")}
    return rows, meta


class OpenBSD(unittest.TestCase):
    def setUp(self):
        self.rows, meta = corpus("openbsd")
        self.meta = {**meta, "openbsd_spec_sha256": v.sha(v.HERE / "campaign_spec_openbsd.json"),
                     "spec207_sha256": v.sha(v.SPEC207), "remote": "user@host", "platform": "openbsd-7.9",
                     "receiver_listeners": {"17901": 1, "17902": 1}}

    def test_valid(self):
        self.assertEqual(v.validate_campaign(iter(self.rows), self.meta, "openbsd"), [])

    def test_stale_receiver_or_local_run(self):
        meta = {**self.meta, "receiver_listeners": {"17901": 2, "17902": 1}, "remote": None, "openbsd_spec_sha256": "0"}
        errs = v.validate_campaign(iter(self.rows), meta, "openbsd")
        self.assertTrue(any("receiver check" in x for x in errs) and any("remote OpenBSD" in x for x in errs)
                        and any("OpenBSD spec hash" in x for x in errs))


class Campaign(unittest.TestCase):
    def setUp(self):
        self.rows, self.meta = corpus()

    def check(self, rows=None, meta=None):
        return v.validate_campaign(iter(rows if rows is not None else self.rows), meta or self.meta, "sens-ops")

    def test_valid(self):
        self.assertEqual(self.check(), [])

    def test_outcomes_are_data(self):
        rows = copy.deepcopy(self.rows)
        rows[0].update(effect=True, permitted=False, outcome={"kind": "quarantine"})
        self.assertEqual(self.check(rows), [])

    def test_missing_trial(self):
        rows = [r for r in self.rows if not (r["type"] == "summary" and r["mode"] == "b7-k1" and r["iteration"] == 2)]
        self.assertTrue(any("trial counts" in x for x in self.check(rows)))

    def test_dirty_or_mixed_source(self):
        rows = copy.deepcopy(self.rows)
        next(r for r in rows if r["type"] == "summary")["source_commit"] = SRC + "+dirty"
        errs = self.check(rows)
        self.assertTrue(any("one source commit" in x for x in errs) and any("clean" in x for x in errs))

    def test_spec_hashes(self):
        errs = self.check(meta={"spec_sha256": "0", "blame_spec_sha256": "0"})
        self.assertEqual(sum("hash differs" in x for x in errs), 2)

    def test_request_rows_and_duplicates(self):
        rows = copy.deepcopy(self.rows)
        rows[1]["k"] = 0
        self.assertTrue(any("duplicate request index" in x for x in self.check(rows)))
        rows2 = [r for i, r in enumerate(self.rows) if i != 0]
        self.assertTrue(any("request rows" in x for x in self.check(rows2)))

    def test_shape_and_evidence(self):
        rows = copy.deepcopy(self.rows)
        rows[0]["permitted"] = None
        rows[1].update(effect=True, has_evidence=False)
        errs = self.check(rows)
        self.assertTrue(any("not boolean" in x for x in errs) and any("without evidence" in x for x in errs))


def flap_rows():
    rows = []
    for m in ("pheal-cap", "pheal-nb-cap", "pheal-nb-bucket"):
        for f in (50, 200):
            for t in (1000, 5000):
                for it in range(1, 21):
                    sc = f"flap-f{f}-t{t}"
                    rows.append({"type": "request", "mode": m, "scenario": sc, "iteration": it, "k": 0})
                    rows.append({"type": "summary", "source_commit": SRC, "plane": "transition", "mode": m, "flip_ms": f,
                                 "t_end_ms": t, "scenario": sc, "iteration": it, "requests": 1})
    return rows


class FlapKeyed(unittest.TestCase):
    def test_flap_valid_and_errors(self):
        rows = flap_rows()
        self.assertEqual(v.validate_flap(rows), [])
        bad = copy.deepcopy(rows)
        next(r for r in bad if r["type"] == "summary")["plane"] = "evidence"
        bad = [r for r in bad if not (r["type"] == "summary" and r["mode"] == "pheal-cap" and r["iteration"] == 3
                                      and r["flip_ms"] == 50 and r["t_end_ms"] == 1000)]
        errs = v.validate_flap(bad)
        self.assertTrue(any("plane" in x for x in errs) and any("trial counts" in x for x in errs))

    def test_keyed(self):
        rows = [{"case": f"T{i}", "source_commit": SRC} for i in range(7) for _ in range(30)]
        ov = [{"setting": s, "source_commit": SRC} for s in ("chain_on", "keyed") for _ in range(20)]
        self.assertEqual(v.validate_keyed(rows, ov), [])
        self.assertTrue(v.validate_keyed(rows[:-1], ov[:-1]))


if __name__ == "__main__":
    unittest.main()
