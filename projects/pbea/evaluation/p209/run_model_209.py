#!/usr/bin/env python3
"""Task 209 W02: TLC checks of PBEABinding.tla extended with PHEALNB.

usage: run_model_209.py OUTPUT_DIR
Environment: PBEA_JAVA, PBEA_TLA2TOOLS (outside the repository; same tools as Task 206).

EXPECTED is frozen before the first run (commit it first). It has two parts:
  regression -- the eleven Task 206 checks, rerun on the extended spec; the
                existing modes are unchanged, so the outcomes must be the same
                (state counts differ because of the two bookkeeping variables);
  new        -- blame and convergence for PHEAL vs PHEALNB.
Each run checks one invariant set or one temporal property, so a temporal
violation is attributed to the property that was checked.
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
SPEC = HERE.parent / "p206/model/PBEABinding.tla"
CONST = {"Slots": '{"s1", "s2"}', "MaxOps": "2", "MaxAttempts": "3"}
SAFE_P = ["TypeOK", "NoCurrentSF", "Contract", "NoEMWhole", "RetryBounded"]
SAFE_PLAN = ["TypeOK", "NoCurrentSF", "Contract", "NoEMPlan", "RetryBounded"]
# (part, mode, check, invariants, properties, expected) -- frozen 2026-12-09 before the first run
EXPECTED = [
    # regression: Task 206 checks on the extended spec (expected = the 206 outcomes)
    ("regression", "B3", "sf", ["TypeOK", "NoCurrentSF"], [], "violated:NoCurrentSF"),
    ("regression", "B3", "em", ["TypeOK", "NoEMWhole"], [], "violated:NoEMWhole"),
    ("regression", "P", "safety", SAFE_P, [], "pass"),
    ("regression", "P", "liveness", [], ["Converges"], "violated:Converges"),
    ("regression", "PHEAL", "safety", SAFE_P, [], "pass"),
    ("regression", "PHEAL", "liveness", [], ["Converges"], "pass"),
    ("regression", "PPLAN", "safety", SAFE_PLAN, [], "pass"),
    ("regression", "PPLAN", "em_whole", ["TypeOK", "NoEMWhole"], [], "violated:NoEMWhole"),
    ("regression", "PPLAN", "liveness", [], ["Converges"], "violated:Converges"),
    ("regression", "PPLANHEAL", "safety", SAFE_PLAN, [], "pass"),
    ("regression", "PPLANHEAL", "liveness", [], ["Converges"], "pass"),
    # new: blame -- P and P-heal count a digest mismatch caused by a drifted
    # transition plane against a client that sends the declared version (D7, O1)
    ("new", "P", "noblame", ["TypeOK", "NoBlameCurrentClient"], [], "violated:NoBlameCurrentClient"),
    ("new", "PHEAL", "noblame", ["TypeOK", "NoBlameCurrentClient"], [], "violated:NoBlameCurrentClient"),
    # P-heal-nb: all safety properties, no blame, and no replacement because a client is behind
    ("new", "PHEALNB", "safety", SAFE_P + ["NoBlameCurrentClient", "NoNeedlessHeal"], [], "pass"),
    # P-heal never starts healing from a slot that already runs the declaration
    ("new", "PHEAL", "needless", ["TypeOK", "NoNeedlessHeal"], [], "pass"),
    # convergence without the 'client # w[s].t' exception: P-heal stays stuck on a
    # drifted transition plane (D7); P-heal-nb converges
    ("new", "PHEAL", "convergenb", [], ["ConvergeNB"], "violated:ConvergeNB"),
    ("new", "PHEALNB", "convergenb", [], ["ConvergeNB"], "pass"),
    ("new", "PHEALNB", "liveness", [], ["Converges"], "pass"),
]


def sha(p):
    return hashlib.sha256(pathlib.Path(p).read_bytes()).hexdigest()


def parse(out: str, props: list[str]) -> dict:
    res = {"outcome": None}
    m = re.search(r"Error: Invariant (\w+) is violated", out)
    if m:
        res["outcome"] = f"violated:{m.group(1)}"
    elif re.search(r"Error: Temporal properties were violated", out):
        res["outcome"] = "violated:" + ("+".join(props) if props else "temporal")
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
    res["trace_states"] = len(re.findall(r"^State \d+:", out, re.M))
    return res


def main():
    out = pathlib.Path(sys.argv[1]).resolve()
    out.mkdir(parents=True, exist_ok=True)
    java, jar = os.environ["PBEA_JAVA"], os.environ["PBEA_TLA2TOOLS"]
    head = subprocess.check_output(["git", "-C", str(HERE), "rev-parse", "HEAD"], text=True).strip()
    dirty = subprocess.check_output(["git", "-C", str(HERE), "status", "--porcelain", "--", str(SPEC), __file__], text=True).strip()
    if dirty:
        sys.exit("refusing to run: spec or runner not committed (expectations must be frozen first)")
    meta = {"spec_sha256": sha(SPEC), "runner_sha256": sha(__file__), "source_commit": head,
            "tla2tools_sha256": sha(jar), "constants": CONST,
            "java": subprocess.run([java, "-version"], capture_output=True, text=True).stderr.strip().splitlines()[0],
            "tlc_version": None, "runs": []}
    for part, mode, check, inv, props, expected in EXPECTED:
        name = f"{mode}_{check}"
        work = pathlib.Path(f"/tmp/pbea209-tlc/{name}")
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
        res = parse(r.stdout + r.stderr, props)
        if meta["tlc_version"] is None:
            m = re.search(r"TLC2 Version ([^\n]+)", r.stdout)
            meta["tlc_version"] = m.group(1).strip() if m else None
        res.update({"part": part, "mode": mode, "check": check, "invariants": inv, "properties": props,
                    "expected": expected, "matches_expected": res["outcome"] == expected,
                    "seconds": round(time.time() - t, 1)})
        meta["runs"].append(res)
        print(json.dumps(res), flush=True)
        shutil.rmtree(work, ignore_errors=True)
    (out / "model_check.json").write_text(json.dumps(meta, indent=1) + "\n")


if __name__ == "__main__":
    main()
