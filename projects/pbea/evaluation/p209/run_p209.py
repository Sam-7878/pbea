#!/usr/bin/env python3
"""Task 209 W03 runner: the Task 208 trial loop (run_p208, unchanged) with the
209 families and the two modes of campaign_spec_209.json added.

usage: run_p209.py OUTPUT.jsonl --family {combined-nb-drift,combined-nb-ops} [--reps N] [--scenarios ..] [--modes ..]
Refuses to run if the 209 runner or spec is not committed (in addition to the
208 runner's own dirty-tree check). After the run, the meta file is extended with
the hashes of both specs.
"""
from __future__ import annotations

import hashlib
import json
import pathlib
import subprocess
import sys

HERE = pathlib.Path(__file__).resolve().parent
P208 = HERE.parent / "p208"
SPEC209_PATH = HERE / "campaign_spec_209.json"
sys.path.insert(0, str(P208))
import run_p208 as r8  # noqa: E402

SPEC209 = json.loads(SPEC209_PATH.read_text())


def sha(p) -> str:
    return hashlib.sha256(pathlib.Path(p).read_bytes()).hexdigest()


def main():
    dirty = subprocess.check_output(["git", "-C", str(HERE), "status", "--porcelain", "--", str(HERE)], text=True).strip()
    if dirty and "--allow-dirty" not in sys.argv:
        sys.exit("refusing to run a campaign from a dirty source tree (evaluation/p209); commit first")
    spec208_sha = sha(r8.SPEC_PATH)
    r8.SPEC["campaign"] = SPEC209["campaign"]
    r8.SPEC["families"].update(SPEC209["families"])
    r8.MODES.update(SPEC209["modes"])
    out = pathlib.Path(next(a for a in sys.argv[1:] if not a.startswith("--") and a.endswith(".jsonl")))
    r8.main()
    meta_p = out.with_suffix(".meta.json")
    meta = json.loads(meta_p.read_text())
    meta.update({"runner": "evaluation/p209/run_p209.py (reuses evaluation/p208/run_p208.trial)",
                 "spec209_sha256": sha(SPEC209_PATH), "spec208_sha256": spec208_sha,
                 "note_spec_sha256": "spec_sha256 above is the 208 campaign spec, whose mode definitions are reused"})
    meta_p.write_text(json.dumps(meta, indent=2) + "\n")


if __name__ == "__main__":
    main()
