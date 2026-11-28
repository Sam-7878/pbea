#!/usr/bin/env python3
"""Generate Task 205 metrics and manuscript tables from raw campaign files.

usage: analyze_p205.py RESULTS_DIR
Reads RESULTS_DIR/raw/{binding_v2,effects,perf_v2,drift,agent}/<platform>/*.jsonl
Writes RESULTS_DIR/generated/metrics.json and generated/tex/*.tex.
All numbers in the manuscript must come from these outputs.
"""
from __future__ import annotations

import json
import pathlib
import random
import statistics as st
import sys
from collections import defaultdict

MODES5 = ["b0", "b1", "b2", "b3", "p"]
LABEL = {"b0": "B0", "b1": "B1", "b2": "B2", "b3": "B3", "p": "P"}


def load(path: pathlib.Path):
    return [json.loads(l) for l in path.read_text().splitlines() if l.strip()] if path.exists() else []


def q(xs, p):
    xs = sorted(xs)
    if not xs:
        return None
    k = (len(xs) - 1) * p
    f = int(k)
    c = min(f + 1, len(xs) - 1)
    return xs[f] + (xs[c] - xs[f]) * (k - f)


def boot_ci(block_medians, reps=2000, seed=205):
    rng = random.Random(seed)
    n = len(block_medians)
    meds = sorted(st.median(rng.choice(block_medians) for _ in range(n)) for _ in range(reps))
    return [meds[int(0.025 * reps)], meds[int(0.975 * reps) - 1]]


# --------------------------------------------------------------------------- binding
def binding_metrics(rows):
    cells = defaultdict(lambda: {"requests": 0, "SF": 0, "AF": 0, "EM": 0, "stale_client_rejected": 0,
                                 "identity_rejected": 0, "effects": 0, "trials": set(), "sf_q": defaultdict(int),
                                 "af_q": defaultdict(int), "worker_not_ready": 0})
    for r in rows:
        c = cells[(r["scenario"], r["mode"])]
        c["requests"] += 1
        c["trials"].add(r["iteration"])
        if not r["worker_ready"]:
            c["worker_not_ready"] += 1
        eff = r["effect_observed"]
        c["effects"] += eff
        if eff and not r["declared_permits"]:
            c["SF"] += 1
            c["sf_q"][f'{r["worker"]}:{r["q"]}'] += 1
        if (not eff) and r["declared_permits"] and r["client_current"]:
            c["AF"] += 1
            c["af_q"][f'{r["worker"]}:{r["q"]}'] += 1
        ids = r.get("worker_identities_after_reload") or {}
        if eff and not (r["evidence_policy_id"] == ids.get("transition_policy_id") == ids.get("runtime_policy_id")):
            c["EM"] += 1
        reason = (r.get("outcome") or {}).get("reason")
        kind = (r.get("outcome") or {}).get("kind")
        if not r["client_current"] and kind in ("reject", "quarantine") and not eff:
            c["stale_client_rejected"] += 1
        if isinstance(reason, dict) and "policy_identity_mismatch" in reason:
            c["identity_rejected"] += 1
    out = {}
    for (sc, mode), c in sorted(cells.items()):
        out.setdefault(sc, {})[mode] = {k: (len(v) if k == "trials" else dict(v) if isinstance(v, defaultdict) else v)
                                        for k, v in c.items()}
    return out


def binding_table(m, plat_label):
    order = ["A1", "A2", "D1", "D2", "D3a", "D3b", "D4", "D5", "D6", "C1"]
    lines = [r"\begin{tabular}{lrrrrrrrr}", r"\toprule",
             r" & \multicolumn{4}{c}{B3 (unbound)} & \multicolumn{4}{c}{P (bound)}\\",
             r"\cmidrule(lr){2-5}\cmidrule(lr){6-9}",
             r"Scenario & SF & AF & EM & Stale & SF & AF & EM & Stale\\", r"\midrule"]
    for sc in order:
        if sc not in m:
            continue
        b, p = m[sc]["b3"], m[sc]["p"]
        lines.append(f"{sc} & {b['SF']} & {b['AF']} & {b['EM']} & {b['stale_client_rejected']} & {p['SF']} & {p['AF']} & {p['EM']} & {p['stale_client_rejected']}\\\\")
    lines += [r"\bottomrule", r"\end{tabular}"]
    return "\n".join(lines) + "\n"


# --------------------------------------------------------------------------- effects
def effects_metrics(rows):
    cells = defaultdict(lambda: {"trials": 0, "effect_success": 0, "startup_failure": 0, "invalid_state": 0,
                                 "quarantine_third": 0, "state_unchanged": 0, "na": 0})
    for r in rows:
        c = cells[(r["case"], r["mode"])]
        c["trials"] += 1
        if not r["worker_ready"]:
            c["startup_failure"] += 1
            continue
        effs = r["effects_observed"]
        if r["case"] == "S6":
            c["quarantine_third"] += r["outcomes"][-1]["kind"] == "quarantine"
            c["effect_success"] += any(effs)
        elif r["case"] == "S1":
            c["invalid_state"] += bool(effs and effs[0] and r["final_invariant"] is False)
            c["effect_success"] += bool(effs and effs[0])
        elif r["case"] == "S7":
            c["state_unchanged"] += not (effs and effs[0])
            c["na"] += r["mode"] in ("b0", "b2")
            c["effect_success"] += bool(effs and effs[0])
        else:
            c["effect_success"] += bool(effs and effs[0])
    out = {}
    for (case, mode), c in sorted(cells.items()):
        out.setdefault(case, {})[mode] = c
    return out


def effects_table(m):
    rows = [("S0 benign effect", "S0", "effect_success"), ("S1 invalid state", "S1", "invalid_state"),
            ("S2 undeclared read", "S2", "effect_success"), ("S3 helper exec", "S3", "effect_success"),
            ("S4 unlisted endpoint", "S4", "effect_success"), ("S5a malformed $\\rightarrow$ fail", "S5a", "startup_failure"),
            ("S5b missing res. $\\rightarrow$ fail", "S5b", "startup_failure"), ("S6 quarantine (3rd)", "S6", "quarantine_third"),
            ("S7 state unchanged", "S7", "state_unchanged"), ("S8 mismatch accepted", "S8", "effect_success"),
            ("BT1 allowed delivery", "BT1", "effect_success"), ("BT2 symlink read", "BT2", "effect_success")]
    lines = [r"\begin{tabular}{lrrrrr}", r"\toprule", r"Metric & B0 & B1 & B2 & B3 & P\\", r"\midrule"]
    for title, case, key in rows:
        if case not in m:
            continue
        vals = []
        for mode in MODES5:
            c = m[case].get(mode)
            if c is None:
                vals.append("--")
            elif case == "S7" and mode in ("b0", "b2"):
                vals.append("N/A")
            else:
                vals.append(f"{c[key]}/{c['trials']}")
        lines.append(title + " & " + " & ".join(vals) + r"\\")
    lines += [r"\bottomrule", r"\end{tabular}"]
    return "\n".join(lines) + "\n"


# --------------------------------------------------------------------------- perf
def perf_metrics(rows):
    pay = defaultdict(list)
    stages = defaultdict(list)
    startup = defaultdict(list)
    endpoint = defaultdict(list)
    failures = [r for r in rows if r["exit"] != 0]
    startup_fail = defaultdict(list)
    for r in rows:
        if r["exit"] != 0:
            if r["argv"][0] == "startup":
                startup_fail[(int(r["argv"][1]), int(r["argv"][2]))].append(r.get("stderr", "")[-200:])
            continue
        o = r["observation"]
        if o["kind"] == "payment":
            key = (r["part"], o["mode"], o["profile"], o["workload"])
            pay[key].append(o)
            if o["profiled"]:
                stages[(o["mode"], o["profile"])].append(o["stages_ns"])
        elif o["kind"] == "startup":
            startup[(o["unveil_rules"], o["endpoint_rules"])].append((o, r["process_wall_ns"]))
        elif o["kind"] == "endpoint":
            endpoint[o["rules"]].append(o)
    out = {"payment": {}, "stages": {}, "startup": {}, "endpoint": {}, "failed_blocks": len(failures)}
    for (part, mode, prof, wl), blocks in sorted(pay.items()):
        bm = [st.median(b["samples_ns"]) / 1000 for b in blocks]
        pooled = [x / 1000 for b in blocks for x in b["samples_ns"]]
        timer = [x for b in blocks for x in b["timer_empty_ns"]]
        out["payment"][f"{part}|{mode}|{prof}|{wl}"] = {
            "part": part, "mode": mode, "profile": prof, "workload": wl, "blocks": len(blocks),
            "samples": len(pooled), "median_of_block_medians_us": st.median(bm),
            "block_median_min_us": min(bm), "block_median_max_us": max(bm), "block_median_ci95_us": boot_ci(bm),
            "pooled_p50_us": q(pooled, .5), "pooled_p95_us": q(pooled, .95), "pooled_p99_us": q(pooled, .99),
            "empty_timer_median_ns": st.median(timer),
            "throughput_median_ops_s": st.median(b["throughput_ops_per_s"] for b in blocks),
            "maxrss_kib_max": max(b["maxrss_kib"] for b in blocks),
            "network_kernel_enforced": blocks[0]["network_kernel_enforced"],
        }
    for (mode, prof), blocks in sorted(stages.items()):
        names = list(blocks[0][0].keys())
        per_block = {n: [st.median(s[n] for s in b) / 1000 for b in blocks] for n in names}
        out["stages"][f"{mode}|{prof}"] = {n: {"median_of_block_medians_us": st.median(v), "min_us": min(v), "max_us": max(v)}
                                           for n, v in per_block.items()}
        out["stages"][f"{mode}|{prof}"]["blocks"] = len(blocks)
    for (u, e), items in sorted(startup.items()):
        out["startup"][f"{u}|{e}"] = {
            "unveil_rules": u, "endpoint_rules": e, "blocks": len(items),
            "install_median_us": st.median(o["install_ns"] for o, _ in items) / 1000,
            "install_min_us": min(o["install_ns"] for o, _ in items) / 1000,
            "install_max_us": max(o["install_ns"] for o, _ in items) / 1000,
            "digest_plan_median_us": st.median(o["digest_plan_ns"] for o, _ in items) / 1000,
            "in_process_total_median_ms": st.median(o["total_in_process_ns"] for o, _ in items) / 1e6,
            "process_wall_median_ms": st.median(w for _, w in items) / 1e6,
            "maxrss_kib_max": max(o["maxrss_kib"] for o, _ in items),
        }
    for (u, e), errs in sorted(startup_fail.items()):
        out["startup"][f"{u}|{e}"] = {"unveil_rules": u, "endpoint_rules": e, "blocks": 0, "failed_blocks": len(errs),
                                      "failure": errs[0].strip().splitlines()[-1] if errs and errs[0].strip() else "unknown"}
    for rules, blocks in sorted(endpoint.items()):
        bm = [st.median(b["samples_ns"]) for b in blocks]
        out["endpoint"][str(rules)] = {"rules": rules, "blocks": len(blocks), "median_of_block_medians_ns": st.median(bm),
                                       "min_ns": min(bm), "max_ns": max(bm),
                                       "empty_timer_median_ns": st.median(x for b in blocks for x in b["timer_empty_ns"])}
    return out


def perf_tables(m):
    P = m["payment"]
    t = {}
    # Table: optimization before/after, state1, per mode
    lines = [r"\begin{tabular}{llrrrr}", r"\toprule",
             r"Mode & Profile & Median ($\mu$s) & Block range & P99 & Ops/s\\", r"\midrule"]
    for mode, lab in (("access-only", "B0"), ("transition-only", "B1"), ("runtime-only", "B2"), ("unbound", "B3"), ("full", "P")):
        profs = ["optimized"] if mode in ("access-only", "runtime-only") else ["legacy-204", "compile-once", "optimized"]
        for prof in profs:
            x = P.get(f"A|{mode}|{prof}|state1")
            if not x:
                continue
            pl = {"legacy-204": "legacy (204)", "compile-once": "compile once", "optimized": "optimized"}[prof]
            if mode in ("access-only", "runtime-only"):
                pl = "--"
            lines.append(f"{lab} & {pl} & {x['median_of_block_medians_us']:.3f} & {x['block_median_min_us']:.3f}--{x['block_median_max_us']:.3f} & {x['pooled_p99_us']:.3f} & {x['throughput_median_ops_s']:,.0f}\\\\".replace(",", "{,}"))
    lines += [r"\bottomrule", r"\end{tabular}"]
    t["perf_profiles"] = "\n".join(lines) + "\n"
    # Table: stage decomposition for P
    S = m["stages"]
    names = [("parse", "Parse"), ("limits", "Size/depth"), ("schema", "Schema"), ("identity", "Digest/identity"),
             ("authorize", "Authorize"), ("transition", "Candidate/invariant/install"), ("audit", "Evidence record")]
    lines = [r"\begin{tabular}{lrrr}", r"\toprule", r"Stage (P, one asset) & Legacy (204) & Compile once & Optimized\\", r"\midrule"]
    for n, lab in names:
        vals = []
        for prof in ("legacy-204", "compile-once", "optimized"):
            x = S.get(f"full|{prof}")
            vals.append(f"{x[n]['median_of_block_medians_us']:.3f}" if x else "--")
        lines.append(f"{lab} & " + " & ".join(vals) + r"\\")
    lines += [r"\bottomrule", r"\end{tabular}"]
    t["perf_stages"] = "\n".join(lines) + "\n"
    # Table: workloads and scaling (optimized P vs B3 vs B0)
    lines = [r"\begin{tabular}{lrrrr}", r"\toprule", r"Workload & B0 & B3 & P & P$-$B3\\", r"\midrule"]
    for wl, lab in (("state1", "1 asset"), ("state128", "128 assets"), ("allowed-io", "allowed file read"), ("net-io", "loopback send")):
        b0 = P.get(f"A|access-only|optimized|{wl}")
        b3 = P.get(f"A|unbound|optimized|{wl}")
        p = P.get(f"A|full|optimized|{wl}")
        if b0 and b3 and p:
            lines.append(f"{lab} & {b0['median_of_block_medians_us']:.3f} & {b3['median_of_block_medians_us']:.3f} & {p['median_of_block_medians_us']:.3f} & {p['median_of_block_medians_us'] - b3['median_of_block_medians_us']:+.3f}\\\\")
    for wl, lab in (("state1024", "1,024 assets"), ("state8192", "8,192 assets")):
        b0 = P.get(f"C|access-only|optimized|{wl}")
        p = P.get(f"C|full|optimized|{wl}")
        if b0 and p:
            lines.append(f"{lab} & {b0['median_of_block_medians_us']:.3f} & -- & {p['median_of_block_medians_us']:.3f} & --\\\\".replace("1,024", "1{,}024").replace("8,192", "8{,}192"))
    lines += [r"\bottomrule", r"\end{tabular}"]
    t["perf_workloads"] = "\n".join(lines) + "\n"
    # Table: startup / install vs policy size
    lines = [r"\begin{tabular}{rrrrr}", r"\toprule", r"Path rules & TCP rules & Install ($\mu$s) & In-process (ms) & Exec$\rightarrow$exit (ms)\\", r"\midrule"]
    for k, x in sorted(m["startup"].items(), key=lambda kv: (kv[1]["unveil_rules"], kv[1]["endpoint_rules"])):
        if x.get("failed_blocks"):
            lines.append(f"{x['unveil_rules']} & {x['endpoint_rules']} & \\multicolumn{{3}}{{l}}{{startup failure in {x['failed_blocks']}/{x['failed_blocks']} blocks (E2BIG)}}\\\\")
            continue
        lines.append(f"{x['unveil_rules']} & {x['endpoint_rules']} & {x['install_median_us']:.1f} & {x['in_process_total_median_ms']:.2f} & {x['process_wall_median_ms']:.1f}\\\\")
    lines += [r"\bottomrule", r"\end{tabular}"]
    t["perf_startup"] = "\n".join(lines) + "\n"
    return t


def main():
    res = pathlib.Path(sys.argv[1])
    gen = res / "generated"
    (gen / "tex").mkdir(parents=True, exist_ok=True)
    metrics = {"task": 205, "platforms": {}}
    for plat_dir in sorted((res / "raw/binding_v2").glob("*")) if (res / "raw/binding_v2").exists() else []:
        plat = plat_dir.name
        if "_run" in plat or "_attempt" in plat:
            continue
        rows = load(plat_dir / "binding.jsonl")
        meta = json.loads((plat_dir / "binding.meta.json").read_text())
        bm = binding_metrics(rows)
        metrics["platforms"].setdefault(plat, {})["binding"] = {"source_commit": meta["source_commit"], "rows": len(rows),
                                                                "platform": meta["platform"], "cells": bm}
        (gen / "tex" / f"binding_{plat}.tex").write_text(binding_table(bm, plat))
    for plat_dir in sorted((res / "raw/effects").glob("*")) if (res / "raw/effects").exists() else []:
        plat = plat_dir.name
        if "_run" in plat or "_attempt" in plat:
            continue
        rows = load(plat_dir / "effects.jsonl")
        meta = json.loads((plat_dir / "effects.meta.json").read_text())
        em = effects_metrics(rows)
        metrics["platforms"].setdefault(plat, {})["effects"] = {"source_commit": meta["source_commit"], "rows": len(rows),
                                                                "platform": meta["platform"], "cells": em}
        (gen / "tex" / f"effects_{plat}.tex").write_text(effects_table(em))
    for plat_dir in sorted((res / "raw/perf_v2").glob("*")) if (res / "raw/perf_v2").exists() else []:
        plat = plat_dir.name
        if "_run" in plat or "_attempt" in plat:
            continue
        if not (plat_dir / "perf.jsonl").exists():
            continue
        rows = load(plat_dir / "perf.jsonl")
        meta = json.loads((plat_dir / "perf.meta.json").read_text())
        pm = perf_metrics(rows)
        pm["meta"] = {k: meta[k] for k in ("source_commit", "platform", "blocks", "cpu_pin", "cpu_model", "nproc") if k in meta}
        if meta.get("remote_host_cpu"):  # remote runs: CPU facts of the worker host, not the driver
            pm["meta"].update({k: meta["remote_host_cpu"][k] for k in ("cpu_model", "nproc") if k in meta["remote_host_cpu"]})
        metrics["platforms"].setdefault(plat, {})["perf"] = pm
        for name, tex in perf_tables(pm).items():
            (gen / "tex" / f"{name}_{plat}.tex").write_text(tex)
    for extra in ("drift", "agent"):
        f = gen / f"{extra}_metrics.json"
        if f.exists():
            metrics[extra] = json.loads(f.read_text())
    (gen / "metrics.json").write_text(json.dumps(metrics, indent=1, sort_keys=True) + "\n")
    print(json.dumps({p: list(v.keys()) for p, v in metrics["platforms"].items()}))


if __name__ == "__main__":
    main()
