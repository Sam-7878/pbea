#!/usr/bin/env python3
"""W04 perf_v2 campaign driver. Every block is an independent process; the
order of cells is rotated per block; raw samples and empty timers are kept.

usage: run_perf.py OUTPUT_JSONL [--blocks N] [--cpu CORE] [--allow-dirty] [--parts A,B,C,D,E]
"""
from __future__ import annotations

import argparse
import json
import os
import pathlib
import platform as pyplatform
import subprocess
import sys
import time

sys.path.insert(0, str(pathlib.Path(__file__).parent))
import common as c  # noqa: E402

BENCH = c.STAGE / "bin/p205_bench"


def cells(parts):
    out = []
    if "A" in parts:  # main comparison: modes x profiles x workloads
        for wl in ("state1", "state128", "allowed-io", "net-io"):
            for mode in ("access-only", "runtime-only"):
                out.append(("A", ["payment", mode, "optimized", wl]))
            for mode in ("transition-only", "unbound", "full"):
                for prof in ("legacy-204", "compile-once", "optimized"):
                    out.append(("A", ["payment", mode, prof, wl]))
    if "B" in parts:  # stage decomposition (instrumented, separate from A)
        for mode in ("transition-only", "full"):
            for prof in ("legacy-204", "compile-once", "optimized"):
                out.append(("B", ["payment", mode, prof, "state1", "--profiled"]))
    if "C" in parts:  # state-size scaling
        for wl in ("state1", "state128", "state1024", "state8192"):
            out.append(("C", ["payment", "access-only", "optimized", wl]))
            for prof in ("legacy-204", "optimized"):
                out.append(("C", ["payment", "full", prof, wl]))
    if "D" in parts:  # startup / install vs policy size
        for n in (1, 16, 64, 256):
            out.append(("D", ["startup", str(n), "1"]))
        for m in (16, 64, 256):
            out.append(("D", ["startup", "1", str(m)]))
    if "E" in parts:  # application endpoint predicate vs rule count
        for m in (1, 16, 64, 256):
            out.append(("E", ["endpoint", str(m)]))
    return out


def cpu_mhz():
    try:
        vals = [float(l.split(":")[1]) for l in open("/proc/cpuinfo") if l.startswith("cpu MHz")]
        return {"min": min(vals), "max": max(vals), "mean": sum(vals) / len(vals)}
    except OSError:
        return None


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("output", type=pathlib.Path)
    ap.add_argument("--blocks", type=int, default=20)
    ap.add_argument("--cpu", default="6")
    ap.add_argument("--parts", default="A,B,C,D,E")
    ap.add_argument("--allow-dirty", action="store_true")
    ap.add_argument("--skip-workloads", default="", help="comma-separated payment workloads to omit (e.g. net-io)")
    ap.add_argument("--cell-timeout", type=float, default=300.0, help="seconds before a block process is recorded as timed out")
    a = ap.parse_args()
    dirty = c.git_dirty()
    if dirty and not a.allow_dirty:
        sys.exit("refusing to run a campaign from a dirty source tree; commit first")
    source = c.git_head() + ("+dirty" if dirty else "")
    plat = c.platform_string()
    for d in ("allowed", "bin", "markers", "logs", "outside"):
        os.makedirs(f"/tmp/pbea-eval/{d}", exist_ok=True)
    pathlib.Path("/tmp/pbea-eval/allowed/input.json").write_bytes(b'{"synthetic":true}')
    sroot = pathlib.Path("/tmp/pbea205-startup")
    for i in range(256):
        (sroot / f"u{i:04}").mkdir(parents=True, exist_ok=True)
    if c.REMOTE:
        c.rsh("mkdir -p /tmp/pbea-eval/allowed /tmp/pbea-eval/bin /tmp/pbea-eval/markers /tmp/pbea-eval/logs /tmp/pbea-eval/outside"
              " && printf '{\"synthetic\":true}' > /tmp/pbea-eval/allowed/input.json"
              " && for i in $(jot 256 0); do mkdir -p $(printf '/tmp/pbea205-startup/u%04d' $i); done")
    staged = c.stage_binaries()
    skip = {w for w in a.skip_workloads.split(",") if w}
    plan = [x for x in cells(set(a.parts.split(","))) if not (x[1][0] == "payment" and x[1][3] in skip)]
    meta = {"campaign": "P205-perf-v2", "source_commit": source, "platform": plat, "blocks": a.blocks,
            "cpu_pin": a.cpu if not c.REMOTE else "none (OpenBSD: no affinity tool)", "remote": c.REMOTE, "cells": len(plan), "skipped_workloads": sorted(skip), "cell_timeout_s": a.cell_timeout, "bench_sha256": staged["p205_bench"]["sha256"], "staged": staged, "remote_host_cpu": c.host_cpu(),
            "cpu_model": next((l.split(":")[1].strip() for l in open("/proc/cpuinfo") if l.startswith("model name")), None)
            if os.path.exists("/proc/cpuinfo") else None,
            "nproc": os.cpu_count(), "cpu_mhz_start": cpu_mhz(), "started": time.strftime("%Y-%m-%dT%H:%M:%S%z")}
    a.output.parent.mkdir(parents=True, exist_ok=True)
    with a.output.open("w") as out:
        for block in range(a.blocks):
            offset = (block * 7) % len(plan)
            order = plan[offset:] + plan[:offset]
            for part, argv in order:
                extra = [str(sroot)] if argv[0] == "startup" else []
                cmd = c.cpu_pin_prefix(a.cpu) + [str(BENCH)] + argv + extra
                t0 = time.perf_counter_ns()
                try:
                    if c.REMOTE:
                        r = subprocess.run(c.SSH + [f"cd {c.STAGE} && " + " ".join(cmd)], capture_output=True, text=True,
                                           timeout=a.cell_timeout)
                    else:
                        r = subprocess.run(cmd, cwd=c.STAGE, capture_output=True, text=True, timeout=a.cell_timeout)
                except subprocess.TimeoutExpired:
                    if c.REMOTE:
                        c.rsh("for p in $(pgrep -x p205_bench); do kill $p; done", check=False)
                    r = subprocess.CompletedProcess(cmd, 124, "", f"timeout after {a.cell_timeout} s")
                wall = time.perf_counter_ns() - t0
                row = {"campaign": "P205-perf-v2", "source_commit": source, "platform": plat, "part": part,
                       "block": block, "argv": argv, "process_wall_ns": wall, "exit": r.returncode}
                if r.returncode == 0:
                    row["observation"] = json.loads(r.stdout)
                else:
                    row["stderr"] = r.stderr[-2000:]
                out.write(json.dumps(row) + "\n")
            out.flush()
            print(f"block {block + 1}/{a.blocks} done", flush=True)
    meta["cpu_mhz_end"] = cpu_mhz()
    meta["finished"] = time.strftime("%Y-%m-%dT%H:%M:%S%z")
    a.output.with_suffix(".meta.json").write_text(json.dumps(meta, indent=2) + "\n")


if __name__ == "__main__":
    main()
