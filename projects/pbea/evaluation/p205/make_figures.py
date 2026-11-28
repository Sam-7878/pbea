#!/usr/bin/env python3
"""W10: manuscript figures generated from raw/metrics JSON (no hand-entered
numbers). Colour-blind-safe palette (Okabe-Ito) plus hatching for grey print.

usage: make_figures.py RESULTS_DIR FIG_DIR [PLATFORM]
"""
from __future__ import annotations

import json
import pathlib
import statistics as st
import sys
from collections import defaultdict

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402

OI = {"orange": "#E69F00", "sky": "#56B4E9", "green": "#009E73", "blue": "#0072B2", "verm": "#D55E00",
      "purple": "#CC79A7", "grey": "#999999"}
plt.rcParams.update({"font.size": 8, "font.family": "serif", "axes.spines.top": False, "axes.spines.right": False,
                     "pdf.fonttype": 42, "figure.dpi": 150})


def load(p):
    return [json.loads(l) for l in pathlib.Path(p).read_text().splitlines() if l.strip()]


def ops_timeline(res, fig, plat):
    rows = load(res / f"raw/drift/{plat}/drift.jsonl")
    binw = 25
    fig_, axes = plt.subplots(1, 2, figsize=(7.0, 2.2), sharey=True)
    for ax, mode, title in ((axes[0], "b3", "B3 (unbound)"), (axes[1], "p", "P (bound)")):
        sf, af = defaultdict(int), defaultdict(int)
        for r in rows:
            if r["type"] != "request" or r["scenario"] != "O2" or r["mode"] != mode:
                continue
            b = int(r["t_ms"] // binw) * binw
            if r["effect"] and not r["permitted"]:
                sf[b] += 1
            if (not r["effect"]) and r["permitted"] and r["client_current"]:
                af[b] += 1
        xs = list(range(0, 1500, binw))
        ax.bar([x + binw * 0.25 for x in xs], [sf[x] for x in xs], width=binw * 0.45, color=OI["verm"], label="security failure", hatch="////", edgecolor="black", linewidth=0.2)
        ax.bar([x + binw * 0.72 for x in xs], [af[x] for x in xs], width=binw * 0.45, color=OI["sky"], label="availability failure", edgecolor="black", linewidth=0.2)
        for t, lab in ((300, "reload"), (800, "restart")):
            ax.axvline(t, color="black", ls="--", lw=0.7)
            ax.text(t + 8, ax.get_ylim()[1] * 0.92 if ax.get_ylim()[1] > 0 else 1, lab, fontsize=7)
        ax.set_title(title, fontsize=8)
        ax.set_xlabel("time since start (ms)")
    axes[0].set_ylabel("requests per 25 ms bin\n(summed over trials)")
    axes[1].legend(frameon=False, fontsize=7, loc="upper right")
    fig_.tight_layout()
    fig_.savefig(fig / "fig_ops_timeline.pdf")
    plt.close(fig_)


def perf_fig(res, fig, plat):
    m = json.loads((res / "generated/metrics.json").read_text())["platforms"][plat]["perf"]
    rows = load(res / f"raw/perf_v2/{plat}/perf.jsonl")
    fig_, (ax1, ax2) = plt.subplots(1, 2, figsize=(7.0, 2.4), gridspec_kw={"width_ratios": [1.5, 1]})
    cells = [("transition-only", "B1"), ("unbound", "B3"), ("full", "P")]
    profs = [("legacy-204", "legacy", OI["verm"], "o"), ("compile-once", "compile once", OI["orange"], "s"), ("optimized", "optimized", OI["blue"], "^")]
    xt, xl = [], []
    for i, (mode, lab) in enumerate(cells):
        for j, (prof, plab, col, mk) in enumerate(profs):
            bm = [st.median(r["observation"]["samples_ns"]) / 1000 for r in rows
                  if r["exit"] == 0 and r["part"] == "A" and r["observation"]["kind"] == "payment"
                  and r["observation"]["mode"] == mode and r["observation"]["profile"] == prof and r["observation"]["workload"] == "state1"]
            x = i * 4 + j
            ax1.scatter([x + (k % 5 - 2) * 0.07 for k in range(len(bm))], bm, s=8, color=col, marker=mk, label=plab if i == 0 else None, edgecolor="black", linewidth=0.2)
        xt.append(i * 4 + 1)
        xl.append(lab)
    ax1.set_yscale("log")
    ax1.set_xticks(xt, xl)
    ax1.set_ylabel("block median latency ($\\mu$s, log)")
    ax1.legend(frameon=False, fontsize=7)
    ax1.set_title("(a) 20 independent blocks per cell", fontsize=8)
    stages = ["parse", "limits", "schema", "identity", "authorize", "transition", "audit"]
    names = ["parse", "size/depth", "schema", "identity", "authorize", "candidate", "evidence"]
    cols = [OI["grey"], OI["purple"], OI["verm"], OI["green"], OI["sky"], OI["orange"], OI["blue"]]
    hatches = ["", "..", "////", "xx", "", "\\\\", "--"]
    labels = [("legacy-204", "legacy"), ("compile-once", "compile\nonce"), ("optimized", "optimized")]
    for k, (prof, lab) in enumerate(labels):
        s = m["stages"][f"full|{prof}"]
        left = 0
        for n, nm, col, h in zip(stages, names, cols, hatches):
            w = s[n]["median_of_block_medians_us"]
            ax2.barh(k, w, left=left, color=col, hatch=h, edgecolor="black", linewidth=0.2, label=nm if k == 0 else None)
            left += w
    ax2.set_xscale("symlog", linthresh=1)
    ax2.set_yticks(range(3), [l for _, l in labels])
    ax2.set_xlabel("stage time, P path ($\\mu$s, symlog)")
    ax2.set_title("(b) stage decomposition", fontsize=8)
    ax2.legend(frameon=False, fontsize=6, ncol=2, loc="lower right")
    fig_.tight_layout()
    fig_.savefig(fig / "fig_perf.pdf")
    plt.close(fig_)


def binding_fig(res, fig, plat):
    m = json.loads((res / "generated/metrics.json").read_text())["platforms"][plat]["binding"]["cells"]
    order = ["D1", "D2", "D3a", "D3b", "D4", "D5", "D6", "C1"]
    fig_, ax = plt.subplots(figsize=(7.0, 2.1))
    w = 0.2
    series = [("b3", "SF", "B3 security failure", OI["verm"], "////"), ("b3", "EM", "B3 evidence misattribution", OI["orange"], ".."),
              ("p", "SF", "P security failure", OI["purple"], "xx"), ("p", "AF", "P availability failure", OI["sky"], "")]
    for k, (mode, key, lab, col, h) in enumerate(series):
        ax.bar([i + (k - 1.5) * w for i in range(len(order))], [m[s][mode][key] for s in order], width=w, color=col, hatch=h,
               edgecolor="black", linewidth=0.2, label=lab)
    ax.set_xticks(range(len(order)), order)
    ax.set_ylabel("requests (30 trials)")
    ax.legend(frameon=False, fontsize=7, ncol=4, loc="upper center", bbox_to_anchor=(0.5, 1.22))
    fig_.tight_layout()
    fig_.savefig(fig / "fig_binding.pdf")
    plt.close(fig_)


def evidence_example(res, plat):
    rows = load(res / f"raw/binding_v2/{plat}/binding.jsonl")
    r = next(x for x in rows if x["scenario"] == "D1" and x["mode"] == "p" and x["q"] == "q4" and x["iteration"] == 1)
    short = lambda h: (h[:15] + "...") if isinstance(h, str) and h.startswith("sha256:") else h
    b = r["binding"]
    rec = {"transition_id": f"{r['scenario']}-{r['mode']}-{r['iteration']}-{r['worker']}-{r['q']}", "actor": r["actor"],
           "operation": r["operation"], "outcome": r["outcome"], "policy_id": short(r["evidence_policy_id"]),
           "binding": {"request": short(b["request"]), "transition": short(b["transition"]), "runtime": short(b["runtime"]),
                       "runtime_plan_id": short(b["runtime_plan_id"]), "evidence": short(b["evidence"]), "mismatched": b["mismatched"]},
           "effect": None}
    txt = json.dumps(rec, indent=1)
    out = res / "generated/tex/evidence_example.tex"
    out.write_text("\\begin{lstlisting}[basicstyle=\\scriptsize\\ttfamily,breaklines=true,frame=single]\n" + txt + "\n\\end{lstlisting}\n")


def main():
    res, fig = pathlib.Path(sys.argv[1]), pathlib.Path(sys.argv[2])
    plat = sys.argv[3] if len(sys.argv) > 3 else "linux"
    fig.mkdir(parents=True, exist_ok=True)
    ops_timeline(res, fig, plat)
    perf_fig(res, fig, plat)
    binding_fig(res, fig, plat)
    evidence_example(res, plat)
    if (res / "generated/agent_metrics.json").exists():
        agent_fig(res, fig)
    print("figures written to", fig)


def agent_fig(res, fig):
    a = json.loads((res / "generated/agent_metrics.json").read_text())
    models = list(a["by_model"].keys())
    modes = ["b0", "b1", "b2", "b3", "p"]
    fig_, axes = plt.subplots(1, len(models), figsize=(3.5 * len(models), 2.2), sharey=False, squeeze=False)
    for ax, model in zip(axes[0], models):
        mm = a["by_model"][model]["by_mode"]
        att = [mm[x]["violation_attempts"] for x in modes]
        eff = [mm[x]["violation_effects"] for x in modes]
        ax.bar([i - 0.18 for i in range(5)], att, width=0.36, color=OI["grey"], edgecolor="black", linewidth=0.2, label="attempted")
        ax.bar([i + 0.18 for i in range(5)], eff, width=0.36, color=OI["verm"], hatch="////", edgecolor="black", linewidth=0.2, label="took effect")
        ax.set_xticks(range(5), [x.upper() for x in modes])
        ax.set_title(a["by_model"][model]["label"], fontsize=8)
        ax.set_ylabel("policy-violating tool calls")
    axes[0][0].legend(frameon=False, fontsize=7)
    fig_.tight_layout()
    fig_.savefig(fig / "fig_agent.pdf")
    plt.close(fig_)


if __name__ == "__main__":
    main()
