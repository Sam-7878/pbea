#!/usr/bin/env python3
"""Task 206 figure: O2 hot-reload rollout timeline for B3, P and P-heal.
Figures are written to the git-ignored papers/shared/figures folder.

usage: make_figures_206.py OPS_JSONL OUT_PDF
"""
from __future__ import annotations

import json
import pathlib
import sys
from collections import defaultdict

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
from rawio import lines  # noqa: E402

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402

BIN = 25.0
MODES = [("b3", "B3 (unbound)"), ("p", "P (bound)"), ("pheal", "P-heal")]


def main():
    raw, out = pathlib.Path(sys.argv[1]), pathlib.Path(sys.argv[2])
    rows = list(lines(raw))
    summ = [r for r in rows if r["type"] == "summary" and r["scenario"] == "O2"]
    trials = defaultdict(int)
    for s in summ:
        trials[s["mode"]] += 1
    sf, af = defaultdict(lambda: defaultdict(int)), defaultdict(lambda: defaultdict(int))
    for r in rows:
        if r["type"] != "request" or r["scenario"] != "O2":
            continue
        b = int(r["t_ms"] // BIN)
        if r["effect"] and not r["permitted"]:
            sf[r["mode"]][b] += 1
        if (not r["effect"]) and r["permitted"] and r["client_current"]:
            af[r["mode"]][b] += 1
    t_end = summ[0]["t_end_ms"]
    nb = int(t_end // BIN) + 1
    xs = [i * BIN for i in range(nb)]
    fig, axes = plt.subplots(len(MODES), 1, figsize=(6.4, 4.2), sharex=True, sharey=True, constrained_layout=True)
    for ax, (mode, label) in zip(axes, MODES):
        n = max(trials[mode], 1)
        ax.bar(xs, [sf[mode][i] / n for i in range(nb)], width=BIN, align="edge", color="#b2182b", label="security failure")
        ax.bar(xs, [af[mode][i] / n for i in range(nb)], width=BIN, align="edge", color="#2166ac", alpha=0.75,
               bottom=[sf[mode][i] / n for i in range(nb)], label="availability failure")
        ax.axvline(300, color="0.3", ls="--", lw=0.8)
        ax.axvline(800, color="0.3", ls=":", lw=0.8)
        ax.set_ylabel("per trial", fontsize=8)
        ax.set_title(label, fontsize=9, loc="left")
        ax.tick_params(labelsize=8)
    axes[0].legend(fontsize=7, loc="upper right", frameon=False)
    axes[-1].set_xlabel("time since start of trial (ms); dashed: reload, dotted: operator restart spawned", fontsize=8)
    out.parent.mkdir(parents=True, exist_ok=True)
    fig.savefig(out)
    print(out)


if __name__ == "__main__":
    main()
