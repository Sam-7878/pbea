#!/usr/bin/env python3
"""Write generated/tex/numbers.tex: every number quoted in the manuscript
text is a \\V{key} lookup into this file, generated from metrics.json.

usage: make_numbers.py RESULTS_DIR [PLATFORM]
"""
from __future__ import annotations

import json
import pathlib
import sys


def fmt(x, nd=None):
    if isinstance(x, bool):
        return "yes" if x else "no"
    if isinstance(x, int):
        return f"{x:,}".replace(",", "{,}")
    if isinstance(x, float):
        if nd is None:
            nd = 3 if abs(x) < 1 else 2 if abs(x) < 10 else 1
        return f"{x:,.{nd}f}".replace(",", "{,}")
    return str(x)


def platform_values(P: dict) -> dict:
    v: dict[str, str] = {}
    # binding
    b = P.get("binding", {})
    v["binding.rows"] = fmt(b.get("rows", 0))
    tot = {"b3": {"SF": 0, "AF": 0, "EM": 0}, "p": {"SF": 0, "AF": 0, "EM": 0}}
    for sc, modes in b.get("cells", {}).items():
        for mode, c in modes.items():
            for k in ("SF", "AF", "EM", "requests", "stale_client_rejected", "identity_rejected", "trials"):
                v[f"binding.{sc}.{mode}.{k}"] = fmt(c[k])
            if sc not in ("A1", "A2"):
                for k in ("SF", "AF", "EM"):
                    tot[mode][k] += c[k]
    drift_sc = [s for s in b.get("cells", {}) if s.startswith("D")]
    for mode in tot:
        for k in tot[mode]:
            v[f"binding.drift.{mode}.{k}"] = fmt(tot[mode][k])
        v[f"binding.drift.{mode}.SFnoC1"] = fmt(sum(b["cells"][s][mode]["SF"] for s in drift_sc))
    v["binding.drift.scenarios"] = fmt(len(drift_sc))
    # effects
    e = P.get("effects", {})
    v["effects.rows"] = fmt(e.get("rows", 0))
    for case, modes in e.get("cells", {}).items():
        for mode, c in modes.items():
            for k, x in c.items():
                v[f"effects.{case}.{mode}.{k}"] = fmt(x)
    # perf
    pf = P.get("perf", {})
    for key, x in pf.get("payment", {}).items():
        part, mode, prof, wl = key.split("|")
        base = f"perf.{part}.{mode}.{prof}.{wl}"
        v[base + ".med"] = fmt(x["median_of_block_medians_us"])
        v[base + ".lo"] = fmt(x["block_median_min_us"])
        v[base + ".hi"] = fmt(x["block_median_max_us"])
        v[base + ".p99"] = fmt(x["pooled_p99_us"])
        v[base + ".ciLo"] = fmt(x["block_median_ci95_us"][0])
        v[base + ".ciHi"] = fmt(x["block_median_ci95_us"][1])
        v[base + ".ops"] = fmt(int(round(x["throughput_median_ops_s"], -2)))
        v[base + ".rss"] = fmt(x["maxrss_kib_max"])
        v[base + ".blocks"] = fmt(x["blocks"])
        v[base + ".timer"] = fmt(x["empty_timer_median_ns"], 0)
    A = pf.get("payment", {})
    g = lambda mode, prof, wl="state1", part="A": A.get(f"{part}|{mode}|{prof}|{wl}", {}).get("median_of_block_medians_us")
    def d(a, b, nd):
        return fmt(a - b, nd) if a is not None and b is not None else None
    if g("full", "legacy-204") and g("full", "optimized"):
        v["perf.ratio.full.legacy_over_opt"] = fmt(g("full", "legacy-204") / g("full", "optimized"), 1)
        v["perf.ratio.full.compile_over_opt"] = fmt(g("full", "compile-once") / g("full", "optimized"), 2)
        v["perf.ratio.full.opt_over_b0"] = fmt(g("full", "optimized") / g("access-only", "optimized"), 0)
        v["perf.ratio.full.legacy_over_b0"] = fmt(g("full", "legacy-204") / g("access-only", "optimized"), 0)
        v["perf.delta.p_minus_b3.state1"] = fmt(g("full", "optimized") - g("unbound", "optimized"), 3)
        v["perf.delta.p_minus_b3.state128"] = fmt(g("full", "optimized", "state128") - g("unbound", "optimized", "state128"), 3)
        v["perf.delta.p_minus_b3.io"] = fmt(g("full", "optimized", "allowed-io") - g("unbound", "optimized", "allowed-io"), 3)
        net = d(g("full", "optimized", "net-io"), g("unbound", "optimized", "net-io"), 1)
        if net is not None:
            v["perf.delta.p_minus_b3.net"] = net
        v["perf.delta.p_minus_b0.opt"] = fmt(g("full", "optimized") - g("access-only", "optimized"), 2)
        v["perf.delta.io_minus_state1.full"] = fmt(g("full", "optimized", "allowed-io") - g("full", "optimized"), 2)
    for key, s in pf.get("stages", {}).items():
        mode, prof = key.split("|")
        tot_s = 0.0
        for n, x in s.items():
            if n == "blocks":
                continue
            v[f"stage.{mode}.{prof}.{n}"] = fmt(x["median_of_block_medians_us"])
            tot_s += x["median_of_block_medians_us"]
        v[f"stage.{mode}.{prof}.sum"] = fmt(tot_s)
        if "schema" in s:
            v[f"stage.{mode}.{prof}.schemaShare"] = fmt(100 * s["schema"]["median_of_block_medians_us"] / tot_s, 0)
    for key, x in pf.get("startup", {}).items():
        u, ep = key.split("|")
        if x.get("failed_blocks"):
            v[f"startup.{u}.{ep}.failed"] = fmt(x["failed_blocks"])
            continue
        v[f"startup.{u}.{ep}.install"] = fmt(x["install_median_us"], 1)
        v[f"startup.{u}.{ep}.inproc"] = fmt(x["in_process_total_median_ms"], 2)
        v[f"startup.{u}.{ep}.wall"] = fmt(x["process_wall_median_ms"], 1)
    for key, x in pf.get("endpoint", {}).items():
        v[f"endpoint.{key}.ns"] = fmt(x["median_of_block_medians_ns"], 0)
    meta = pf.get("meta", {})
    v["perf.blocks"] = fmt(meta.get("blocks", 0))
    v["perf.nproc"] = fmt(meta.get("nproc", 0))
    v["perf.cpu"] = meta.get("cpu_model", "unknown").replace("(R)", "").replace("(TM)", "")
    return v


def main():
    res = pathlib.Path(sys.argv[1])
    plat = sys.argv[2] if len(sys.argv) > 2 else "linux"
    m = json.loads((res / "generated/metrics.json").read_text())
    P = m["platforms"].get(plat, {})
    v: dict[str, str] = {}
    v.update(platform_values(P))
    for k, val in platform_values(m["platforms"].get("openbsd", {})).items():
        v["obsd." + k] = val
    # archived OpenBSD corpus (Task 204 canonical metrics; reanalyzed, not merged)
    h204 = res.parent / "204_Astra_review/generated"
    hm = json.loads((h204 / "historical_metrics.json").read_text())
    nm = json.loads((h204 / "metrics.json").read_text())
    v["hist.records"] = fmt(sum(hm[m]["effect_families"]["benign_preservation"]["S0_BRSR"]["denominator"] * 9 for m in hm))
    v["hist.native_records"] = fmt(nm["security_records"])
    cc = hm["full-pbea"]["effect_families"]["runtime_capability_containment"]["aggregate_CCR"]
    v["hist.P.contained"] = fmt(cc["numerator"])
    v["hist.P.contained_of"] = fmt(cc["denominator"])
    guarded = [nm["timing_us"]["state1"][m]["p50"] for m in ("transition-only", "full-pbea", "unbound-composition")]
    if guarded:
        v["hist.guarded.p50.min"] = fmt(min(guarded), 0)
        v["hist.guarded.p50.max"] = fmt(max(guarded), 0)
    # platform / spec metadata
    bplat = P.get("binding", {}).get("platform", "linux-unknown")
    v["meta.linux.kernel"] = bplat.split("-", 1)[1].split("-microsoft")[0] if "-" in bplat else bplat
    spec_dir = pathlib.Path(__file__).parent
    ds = json.loads((spec_dir / "scenarios_drift.json").read_text())
    v["ops.interval"] = fmt(ds["interval_ms"])
    v["ops.reps"] = fmt(ds["repetitions"])
    # drift
    d = m.get("drift", {})
    v["drift.missing_evidence_all"] = fmt(sum(x.get("missing_evidence_total", 0) for modes in d.get("cells", {}).values() for x in modes.values()))
    for sc, modes in d.get("cells", {}).items():
        for mode, x in modes.items():
            for k, val in x.items():
                if isinstance(val, (int, float)) and not isinstance(val, bool):
                    v[f"drift.{sc}.{mode}.{k}"] = fmt(val, 1 if isinstance(val, float) else None)
    # W14
    w14p = res / "generated/w14_metrics.json"
    if w14p.exists():
        w = json.loads(w14p.read_text())
        for k, x in w.get("chain_tamper", {}).items():
            v[f"w14.chain.{k}.only"] = fmt(x["chain_only_detected"])
            v[f"w14.chain.{k}.anchor"] = fmt(x["anchor_detected"])
            v[f"w14.chain.{k}.trials"] = fmt(x["trials"])
        o = w.get("chain_overhead", {})
        if o:
            v["w14.chain.off.us"] = fmt(o["chain_off"]["median_us"])
            v["w14.chain.on.us"] = fmt(o["chain_on"]["median_us"])
            v["w14.chain.delta.us"] = fmt(o["delta_us"])
            v["w14.chain.off.ci"] = fmt(o["chain_off"]["ci95_us"][0]) + "--" + fmt(o["chain_off"]["ci95_us"][1])
            v["w14.chain.on.ci"] = fmt(o["chain_on"]["ci95_us"][0]) + "--" + fmt(o["chain_on"]["ci95_us"][1])
            v["w14.chain.blocks"] = fmt(o["chain_on"]["blocks"])
        for k, x in w.get("race", {}).items():
            n, mode = k.split("|")
            for f in ("lost_total", "invariant_held", "reps", "committed_median", "ledger_median", "capacity", "requests"):
                val = x[f]
                if isinstance(val, float):
                    v[f"w14.race.{n}.{mode}.{f}"] = fmt(int(val)) if val.is_integer() else fmt(val, 1)
                else:
                    v[f"w14.race.{n}.{mode}.{f}"] = fmt(val)
        for k, x in w.get("rollout", {}).items():
            mode, wk = k.split("|")
            for f, val in x.items():
                v[f"w14.roll.{mode}.{wk}.{f}"] = fmt(val)
    # agent
    ag = m.get("agent", {})
    for k, val in ag.get("numbers", {}).items():
        v[f"agent.{k}"] = fmt(val) if not isinstance(val, str) else val
    lines = ["% Generated by make_numbers.py from metrics.json. Do not edit.",
             r"\providecommand{\V}[1]{\ifcsname pbea@#1\endcsname\csname pbea@#1\endcsname\else\textbf{[?#1]}\PackageWarning{pbea}{Missing value #1}\fi}"]
    for k in sorted(v):
        lines.append(rf"\expandafter\def\csname pbea@{k}\endcsname{{{v[k]}}}")
    out = res / "generated/tex/numbers.tex"
    out.write_text("\n".join(lines) + "\n")
    print(f"{len(v)} values -> {out}")


if __name__ == "__main__":
    main()
