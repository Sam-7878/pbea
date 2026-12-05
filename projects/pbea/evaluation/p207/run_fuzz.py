#!/usr/bin/env python3
"""Task 207 W06.2 T-fuzz: run the three cargo-fuzz targets in parallel and record
the outcome (selftest_spec.json, T-fuzz).

Each target runs for SECONDS (default 4 h) from its committed seeds
(crates/poa-protocol/fuzz/seeds/<target>) into a working corpus
(crates/poa-protocol/fuzz/corpus/<target>, git-ignored). A per-input timeout of
10 s turns hangs into findings. Crash, timeout and out-of-memory inputs are
written by libFuzzer to crates/poa-protocol/fuzz/artifacts/<target>/ and copied
to OUT_DIR/fuzz_artifacts/<target>/; findings are data, never deleted.

usage: run_fuzz.py OUT_DIR [--seconds 14400] [--allow-dirty]
-> OUT_DIR/fuzz_<target>.log, OUT_DIR/fuzz_summary.json
"""
from __future__ import annotations

import argparse
import json
import pathlib
import re
import shutil
import subprocess
import sys
import time

HERE = pathlib.Path(__file__).resolve().parent
REPO = HERE.parents[3]
FUZZ = REPO / "crates/poa-protocol/fuzz"
TARGETS = ("request_parser", "policy_parser", "inheritance")


def git(*a):
    return subprocess.check_output(["git", "-C", str(REPO), *a], text=True).strip()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("out", type=pathlib.Path)
    ap.add_argument("--seconds", type=int, default=14400)
    ap.add_argument("--allow-dirty", action="store_true")
    a = ap.parse_args()
    dirty = bool(git("status", "--porcelain", "--", "crates", "protocol", "Cargo.lock", "projects/pbea/evaluation/p207"))
    if dirty and not a.allow_dirty:
        sys.exit("refusing to run from a dirty source tree; commit first")
    source = git("rev-parse", "HEAD") + ("+dirty" if dirty else "")
    a.out.mkdir(parents=True, exist_ok=True)
    versions = {
        "cargo_fuzz": subprocess.run(["cargo", "fuzz", "--version"], capture_output=True, text=True).stdout.strip(),
        "rustc_nightly": subprocess.run(["rustc", "+nightly", "--version"], capture_output=True, text=True).stdout.strip(),
    }
    t0 = time.time()
    b = subprocess.run(["cargo", "+nightly", "fuzz", "build", "-O"], cwd=FUZZ, capture_output=True, text=True)
    (a.out / "fuzz_build.log").write_text(b.stdout + b.stderr)
    if b.returncode:
        sys.exit(f"fuzz build failed (see {a.out / 'fuzz_build.log'})")
    build_s = time.time() - t0
    procs = {}
    for t in TARGETS:
        (FUZZ / "corpus" / t).mkdir(parents=True, exist_ok=True)
        log = (a.out / f"fuzz_{t}.log").open("w")
        cmd = ["cargo", "+nightly", "fuzz", "run", "-O", t, f"corpus/{t}", f"seeds/{t}", "--",
               f"-max_total_time={a.seconds}", "-timeout=10", "-rss_limit_mb=2048", "-print_final_stats=1"]
        procs[t] = (subprocess.Popen(cmd, cwd=FUZZ, stdout=log, stderr=subprocess.STDOUT), log, time.time(), cmd)
        print(f"started {t} pid {procs[t][0].pid}", flush=True)
    results = []
    for t, (p, log, start, cmd) in procs.items():
        rc = p.wait()
        log.close()
        secs = time.time() - start
        text = (a.out / f"fuzz_{t}.log").read_text(errors="replace")
        m = re.findall(r"Done (\d+) runs in (\d+) second", text)
        st = dict(re.findall(r"^stat::(\w+):\s+(\d+)", text, re.M))
        execs = int(m[-1][0]) if m else int(st.get("number_of_executed_units", 0))
        art = FUZZ / "artifacts" / t
        found = sorted(x.name for x in art.glob("*") if x.is_file()) if art.exists() else []
        if found:
            dst = a.out / "fuzz_artifacts" / t
            dst.mkdir(parents=True, exist_ok=True)
            for x in found:
                shutil.copy(art / x, dst / x)
        corpus = list((FUZZ / "corpus" / t).glob("*"))
        results.append({"name": t, "exit_code": rc, "seconds": round(secs, 1),
                        "fuzzer_seconds": int(m[-1][1]) if m else None, "executions": execs,
                        "crashes": sum(x.startswith("crash-") for x in found),
                        "timeouts": sum(x.startswith("timeout-") for x in found),
                        "ooms": sum(x.startswith("oom-") for x in found),
                        "artifacts": found, "corpus_files": len(corpus),
                        "corpus_bytes": sum(x.stat().st_size for x in corpus),
                        "peak_rss_mb": int(st["peak_rss_mb"]) if "peak_rss_mb" in st else None,
                        "command": " ".join(cmd)})
        print(f"{t}: exit {rc}, {execs} executions, artifacts {found}", flush=True)
    summary = {"test": "T-fuzz", "source_commit": source, "versions": versions, "build_seconds": round(build_s, 1),
               "max_total_time": a.seconds, "targets": results,
               "note": "the worker parses requests with serde_json (not the strict policy parser); the request target "
                       "runs both parsers and then the worker's request checks in order (see the target's header)"}
    (a.out / "fuzz_summary.json").write_text(json.dumps(summary, indent=1) + "\n")


if __name__ == "__main__":
    main()
