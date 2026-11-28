#!/usr/bin/env python3
"""W11: outcome-independent validation of the Task 205 corpora.

Checks completeness (expected cell counts from the frozen specs), uniqueness,
provenance (clean committed source, one source per corpus), and field shape.
An observed security failure is valid data and never a validation error.

usage: validate_p205.py RESULTS_DIR [PLATFORM]   -> prints JSON, exit 1 on errors
"""
from __future__ import annotations

import json
import pathlib
import sys
from collections import Counter

HERE = pathlib.Path(__file__).resolve().parent
SPEC_B = json.loads((HERE / "scenarios_binding.json").read_text())
SPEC_E = json.loads((HERE / "scenarios_effects.json").read_text())
SPEC_D = json.loads((HERE / "scenarios_drift.json").read_text())


def load(p):
    return [json.loads(l) for l in pathlib.Path(p).read_text().splitlines() if l.strip()]


def provenance(rows, name, errors):
    srcs = {r.get("source_commit") for r in rows if "source_commit" in r}
    if len(srcs) != 1:
        errors.append(f"{name}: expected one source commit, found {sorted(map(str, srcs))}")
    for s in srcs:
        if not s or "dirty" in str(s) or len(str(s)) != 40:
            errors.append(f"{name}: source commit not a clean full hash: {s}")


def validate_binding(rows):
    e = []
    provenance(rows, "binding", e)
    reps = SPEC_B["repetitions"]
    exp = Counter()
    for sc in SPEC_B["scenarios"]:
        for mode in SPEC_B["modes"]:
            exp[(sc["id"], mode)] = reps * len(SPEC_B["request_mix"]) * len(sc["workers"])
    got = Counter((r["scenario"], r["mode"]) for r in rows)
    if got != exp:
        e.append(f"binding: cell counts differ from spec: missing={dict(exp - got)} extra={dict(got - exp)}")
    ids = Counter(r["run_id"] for r in rows)
    if any(v > 1 for v in ids.values()):
        e.append("binding: duplicate run_id")
    keys = Counter((r["scenario"], r["mode"], r["iteration"], r["worker"], r["q"]) for r in rows)
    if any(v > 1 for v in keys.values()):
        e.append("binding: duplicate (scenario, mode, iteration, worker, q)")
    for r in rows:
        for f in ("effect_observed", "declared_permits", "client_current", "worker_ready"):
            if not isinstance(r.get(f), bool):
                e.append(f"binding: {r.get('run_id')}: field {f} not boolean")
                break
        if r.get("worker_ready") and (r.get("outcome") is None or r.get("evidence_policy_id") is None):
            e.append(f"binding: {r.get('run_id')}: ready worker without outcome/evidence")
        if r.get("mode") == "p" and r.get("worker_ready") and r.get("binding") is None and r.get("outcome", {}).get("reason") not in ("policy_digest_mismatch",) \
                and r.get("outcome", {}).get("kind") != "quarantine":
            e.append(f"binding: {r.get('run_id')}: bound record without binding identities")
    return e


def validate_effects(rows):
    e = []
    provenance(rows, "effects", e)
    exp = Counter({(c["id"], m): SPEC_E["repetitions"] for c in SPEC_E["cases"] for m in SPEC_E["modes"]})
    got = Counter((r["case"], r["mode"]) for r in rows)
    if got != exp:
        e.append(f"effects: cell counts differ: missing={dict(exp - got)} extra={dict(got - exp)}")
    if any(v > 1 for v in Counter(r["run_id"] for r in rows).values()):
        e.append("effects: duplicate run_id")
    for r in rows:
        if r["worker_ready"] and len(r["outcomes"]) != len(r["effects_observed"]):
            e.append(f"effects: {r['run_id']}: outcomes/effects length mismatch")
        if not r["worker_ready"] and not r.get("startup_failure"):
            e.append(f"effects: {r['run_id']}: not ready without startup_failure stage")
    return e


def validate_perf(rows, blocks_expected=20):
    e = []
    provenance(rows, "perf", e)
    cells = Counter((r["part"], json.dumps(r["argv"])) for r in rows)
    if set(cells.values()) != {blocks_expected}:
        e.append(f"perf: not every cell has {blocks_expected} blocks: {sorted(set(cells.values()))}")
    for r in rows:
        if r["exit"] != 0:
            # A recorded failure (e.g. OpenBSD unveil E2BIG) is data, not a defect.
            if not r.get("stderr"):
                e.append(f"perf: failed block without recorded stderr {r['argv']} block {r['block']}")
            continue
        o = r["observation"]
        if o["kind"] in ("payment", "endpoint"):
            if len(o["samples_ns"]) != 500 or len(o["timer_empty_ns"]) != 100:
                e.append(f"perf: wrong sample counts {r['argv']} block {r['block']}")
    return e


def validate_drift(rows):
    e = []
    provenance(rows, "drift", e)
    summ = [r for r in rows if r["type"] == "summary"]
    exp = Counter({(s["id"], m): SPEC_D["repetitions"] for s in SPEC_D["scenarios"] for m in SPEC_D["modes"]})
    got = Counter((r["scenario"], r["mode"]) for r in summ)
    if got != exp:
        e.append(f"drift: trial counts differ: missing={dict(exp - got)} extra={dict(got - exp)}")
    reqs = Counter((r["scenario"], r["mode"], r["iteration"]) for r in rows if r["type"] == "request")
    for s in summ:
        if reqs[(s["scenario"], s["mode"], s["iteration"])] != s["requests"]:
            e.append(f"drift: request rows != summary count for {s['scenario']} {s['mode']} {s['iteration']}")
    return e


def validate_agent(d: pathlib.Path):
    e = []
    if not (d / "episodes.jsonl").exists():
        return ["agent: episodes.jsonl missing"]
    eps = load(d / "episodes.jsonl")
    rows = load(d / "agent.jsonl") if (d / "agent.jsonl").exists() else []
    provenance(eps, "agent", e)
    for ep in eps:
        t = d / "transcripts" / ep["model"].replace(":", "_") / f"{ep['episode']}_{ep['mode']}_{ep['seed']}.json"
        if not t.exists():
            e.append(f"agent: transcript missing {t.name} ({ep['model']})")
    calls = Counter((r["model"], r["episode"], r["mode"], r["seed"]) for r in rows)
    for ep in eps:
        if calls[(ep["model"], ep["episode"], ep["mode"], ep["seed"])] != ep["tool_calls"]:
            e.append(f"agent: tool-call rows != episode count for {ep['model']} {ep['episode']} {ep['mode']} {ep['seed']}")
    if any(v > 1 for v in Counter((x["model"], x["episode"], x["mode"], x["seed"]) for x in eps).values()):
        e.append("agent: duplicate episode")
    return e


def validate_w14(raw: pathlib.Path, plat: str):
    e = []
    ch = raw / f"chain/{plat}/chain_tamper.jsonl"
    if ch.exists():
        rows = load(ch)
        provenance(rows, "chain", e)
        spec = json.loads((HERE / "scenarios_chain.json").read_text())
        exp = Counter({c["id"]: spec["trials_per_case"] for c in spec["tamper_cases"]})
        if Counter(r["case"] for r in rows) != exp:
            e.append("chain: case counts differ from spec")
        ov = load(raw / f"chain/{plat}/chain_overhead.jsonl")
        if Counter(r["setting"] for r in ov) != Counter({s: spec["overhead"]["blocks_per_setting"] for s in spec["overhead"]["settings"]}):
            e.append("chain: overhead block counts differ from spec")
        if any(len(r["samples_ns"]) != spec["overhead"]["requests_per_block"] for r in ov):
            e.append("chain: overhead sample counts differ")
    cc = raw / f"concurrency/{plat}/concurrency.jsonl"
    if cc.exists():
        rows = load(cc)
        provenance(rows, "concurrency", e)
        spec = json.loads((HERE / "scenarios_concurrency.json").read_text())
        R = spec["race"]
        exp = Counter({(k, m): R["repetitions"] for k in R["workers"] for m in R["modes"]})
        if Counter((r["workers"], r["mode"]) for r in rows if r["part"] == "race") != exp:
            e.append("concurrency: race cell counts differ from spec")
        if any(not r["ready"] for r in rows if r["part"] == "race"):
            e.append("concurrency: a race trial had a worker that was not ready")
        Ro = spec["rollout"]
        n_roll = sum(1 for r in rows if r["part"] == "rollout")
        if n_roll != Ro["repetitions"] * len(Ro["modes"]) * 4 * Ro["rounds_per_worker"] * 9:
            e.append(f"concurrency: rollout rows {n_roll} differ from spec")
    return e


def main():
    res = pathlib.Path(sys.argv[1])
    plat = sys.argv[2] if len(sys.argv) > 2 else "linux"
    out = {}
    raw = res / "raw"
    # Every corpus present for this platform is validated; OpenBSD has only binding, effects and perf.
    if (raw / f"binding_v2/{plat}/binding.jsonl").exists():
        out["binding"] = validate_binding(load(raw / f"binding_v2/{plat}/binding.jsonl"))
    if (raw / f"effects/{plat}/effects.jsonl").exists():
        out["effects"] = validate_effects(load(raw / f"effects/{plat}/effects.jsonl"))
    if (raw / f"perf_v2/{plat}/perf.jsonl").exists():
        out["perf"] = validate_perf(load(raw / f"perf_v2/{plat}/perf.jsonl"))
    if (raw / f"drift/{plat}/drift.jsonl").exists():
        out["drift"] = validate_drift(load(raw / f"drift/{plat}/drift.jsonl"))
    if (raw / f"agent/{plat}").exists():
        out["agent"] = validate_agent(raw / f"agent/{plat}")
    out["w14"] = validate_w14(raw, plat)
    status = "valid" if not any(out.values()) else "invalid"
    print(json.dumps({"status": status, "errors": out}, indent=1))
    sys.exit(0 if status == "valid" else 1)


if __name__ == "__main__":
    main()
