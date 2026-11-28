#!/usr/bin/env python3
"""Run the frozen TLC checks of PBEABinding.tla and record outcomes.

usage: run_model.py OUTPUT_DIR
Environment: PBEA_JAVA (java binary), PBEA_TLA2TOOLS (tla2tools.jar), both
outside the repository. Expected outcomes are frozen in EXPECTED before the run.
"""
from __future__ import annotations

import hashlib
import json
import os
import pathlib
import re
import shutil
import subprocess
import sys
import time

HERE = pathlib.Path(__file__).resolve().parent
SPEC = HERE / "PBEABinding.tla"
CONST = {"Slots": '{"s1", "s2"}', "MaxOps": "2", "MaxAttempts": "3"}
SAFE_P = ["TypeOK", "NoCurrentSF", "Contract", "NoEMWhole", "RetryBounded"]
SAFE_PLAN = ["TypeOK", "NoCurrentSF", "Contract", "NoEMPlan", "RetryBounded"]
# (mode, check, invariants, properties, expected outcome) -- frozen 2026-11-28
EXPECTED = [
    ("B3", "sf", ["TypeOK", "NoCurrentSF"], [], "violated:NoCurrentSF"),
    ("B3", "em", ["TypeOK", "NoEMWhole"], [], "violated:NoEMWhole"),
    ("P", "safety", SAFE_P, [], "pass"),
    ("P", "liveness", [], ["Converges"], "violated:Converges"),
    ("PHEAL", "safety", SAFE_P, [], "pass"),
    ("PHEAL", "liveness", [], ["Converges"], "pass"),
    ("PPLAN", "safety", SAFE_PLAN, [], "pass"),
    ("PPLAN", "em_whole", ["TypeOK", "NoEMWhole"], [], "violated:NoEMWhole"),
    ("PPLAN", "liveness", [], ["Converges"], "violated:Converges"),
    ("PPLANHEAL", "safety", SAFE_PLAN, [], "pass"),
    ("PPLANHEAL", "liveness", [], ["Converges"], "pass"),
]


def sha(p):
    return hashlib.sha256(pathlib.Path(p).read_bytes()).hexdigest()


def parse(out: str) -> dict:
    res = {"outcome": None}
    m = re.search(r"Error: Invariant (\w+) is violated", out)
    if m:
        res["outcome"] = f"violated:{m.group(1)}"
    elif re.search(r"Error: Temporal properties were violated", out):
        res["outcome"] = "violated:Converges"
    elif "Model checking completed. No error has been found." in out:
        res["outcome"] = "pass"
    else:
        res["outcome"] = "error"
    m = re.search(r"([\d,]+) states generated, ([\d,]+) distinct states found", out)
    if m:
        res["states_generated"] = int(m.group(1).replace(",", ""))
        res["distinct_states"] = int(m.group(2).replace(",", ""))
    m = re.search(r"The depth of the complete state graph search is (\d+)", out)
    if m:
        res["depth"] = int(m.group(1))
    return res


def main():
    out = pathlib.Path(sys.argv[1]).resolve()
    out.mkdir(parents=True, exist_ok=True)
    java, jar = os.environ["PBEA_JAVA"], os.environ["PBEA_TLA2TOOLS"]
    meta = {"spec_sha256": sha(SPEC), "tla2tools_sha256": sha(jar), "constants": CONST,
            "java": subprocess.run([java, "-version"], capture_output=True, text=True).stderr.strip().splitlines()[0],
            "tlc_version": None, "runs": []}
    for mode, check, inv, props, expected in EXPECTED:
        name = f"{mode}_{check}"
        work = pathlib.Path(f"/tmp/pbea206-tlc/{name}")
        if work.exists():
            shutil.rmtree(work)
        work.mkdir(parents=True)
        shutil.copy(SPEC, work / SPEC.name)
        cfg = ["SPECIFICATION Spec", f'CONSTANT MODE = "{mode}"'] + [f"CONSTANT {k} = {v}" for k, v in CONST.items()]
        cfg += [f"INVARIANT {i}" for i in inv] + [f"PROPERTY {p}" for p in props]
        (work / f"{name}.cfg").write_text("\n".join(cfg) + "\n")
        shutil.copy(work / f"{name}.cfg", out / f"{name}.cfg")
        t = time.time()
        r = subprocess.run([java, "-XX:+UseParallelGC", "-Xmx6g", "-cp", jar, "tlc2.TLC", "-workers", "4", "-deadlock",
                            "-config", f"{name}.cfg", SPEC.name], cwd=work, capture_output=True, text=True)
        (out / f"{name}.log").write_text(r.stdout + r.stderr)
        res = parse(r.stdout + r.stderr)
        if meta["tlc_version"] is None:
            m = re.search(r"TLC2 Version ([^\n]+)", r.stdout)
            meta["tlc_version"] = m.group(1).strip() if m else None
        res.update({"mode": mode, "check": check, "invariants": inv, "properties": props, "expected": expected,
                    "matches_expected": res["outcome"] == expected, "seconds": round(time.time() - t, 1)})
        meta["runs"].append(res)
        print(json.dumps(res), flush=True)
        shutil.rmtree(work, ignore_errors=True)
    (out / "model_check.json").write_text(json.dumps(meta, indent=1) + "\n")


if __name__ == "__main__":
    main()
