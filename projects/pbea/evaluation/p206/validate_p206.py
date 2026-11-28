#!/usr/bin/env python3
"""W08: outcome-independent validation of the Task 206 corpora.

Checks completeness against the frozen specifications, uniqueness, provenance
(one clean committed source per corpus, spec hash equal to the committed spec)
and field shape. Observed security failures, availability failures, failed
heal attempts and model-check violations are data, never validation errors.

usage: validate_p206.py RESULTS_DIR   -> prints JSON, exit 1 on errors
"""
from __future__ import annotations

import hashlib
import json
import pathlib
import sys
from collections import Counter

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
from rawio import exists, lines, meta_path  # noqa: E402

HERE = pathlib.Path(__file__).resolve().parent
SPEC_H = json.loads((HERE / "scenarios_heal.json").read_text())
SPEC_B4 = json.loads((HERE / "scenarios_b4.json").read_text())
SPEC_BIND = json.loads((HERE.parent / "p205/scenarios_binding.json").read_text())
SPEC_A = json.loads((HERE / "agent_v2/tasks_v2.json").read_text())


def load(p):
    return list(lines(p))


def sha(p):
    return hashlib.sha256(pathlib.Path(p).read_bytes()).hexdigest()


def provenance(rows, name, e):
    srcs = {r.get("source_commit") for r in rows if "source_commit" in r}
    if len(srcs) != 1:
        e.append(f"{name}: expected one source commit, found {sorted(map(str, srcs))}")
    for s in srcs:
        if not s or "dirty" in str(s) or len(str(s)) != 40:
            e.append(f"{name}: source commit not a clean full hash: {s}")


def validate_heal(rows, meta, fam, plat):
    e = []
    name = f"heal/{plat}/{fam}"
    provenance([r for r in rows if r["type"] == "summary"], name, e)
    if meta.get("spec_sha256") != sha(HERE / "scenarios_heal.json"):
        e.append(f"{name}: spec hash differs from the committed scenarios_heal.json")
    f = SPEC_H["families"][fam]
    reps = f["repetitions"][plat]
    scen = SPEC_H["drift_scenarios"] if fam == "drift" else SPEC_H["ops_scenarios"]
    exp = Counter()
    for sc in scen:
        for mode in SPEC_H["default_modes"] + sc.get("extra_modes", []):
            exp[(sc["id"], mode)] = reps
    summ = [r for r in rows if r["type"] == "summary"]
    got = Counter((r["scenario"], r["mode"]) for r in summ)
    if got != exp:
        e.append(f"{name}: trial counts differ from spec: missing={dict(exp - got)} extra={dict(got - exp)}")
    if any(v > 1 for v in Counter((r["scenario"], r["mode"], r["iteration"]) for r in summ).values()):
        e.append(f"{name}: duplicate trial summary")
    reqs = Counter((r["scenario"], r["mode"], r["iteration"]) for r in rows if r["type"] == "request")
    for r in summ:
        k = (r["scenario"], r["mode"], r["iteration"])
        if reqs.get(k, 0) != r["requests"]:
            e.append(f"{name}: {k}: request rows {reqs.get(k, 0)} != summary {r['requests']}")
            break
        for sl in r["slots"]:
            if sl["attempts"] > SPEC_H["supervisor"]["max_attempts"]:
                e.append(f"{name}: {k}: heal attempts exceed the cap")
            if r["heal_policy"] == "none" and sl["attempts"]:
                e.append(f"{name}: {k}: heal attempts in a mode without healing")
    keys = Counter((r["scenario"], r["mode"], r["iteration"], r["k"]) for r in rows if r["type"] == "request")
    if any(v > 1 for v in keys.values()):
        e.append(f"{name}: duplicate request index")
    for r in rows:
        if r["type"] != "request":
            continue
        for fld in ("effect", "permitted", "client_current", "has_evidence"):
            if not isinstance(r.get(fld), bool):
                e.append(f"{name}: field {fld} not boolean")
                return e
        if r["effect"] and not r["has_evidence"]:
            e.append(f"{name}: effect without evidence record")
            return e
    return e


def validate_b4(rows, meta):
    e = []
    provenance(rows, "b4", e)
    if meta.get("spec_sha256") != sha(HERE / "scenarios_b4.json"):
        e.append("b4: spec hash differs from the committed scenarios_b4.json")
    if meta.get("opa_sha256") != SPEC_B4["engine"]["sha256"]:
        e.append("b4: OPA binary hash differs from the frozen hash")
    if meta.get("rego_sha256") != sha(HERE / SPEC_B4.get("rego", "b4/pbea_authz.rego")):
        e.append("b4: Rego policy hash differs from the committed policy")
    exp = Counter()
    for sc in SPEC_BIND["scenarios"]:
        for mode in SPEC_B4["modes"]:
            exp[(sc["id"], mode)] = SPEC_B4["repetitions"] * len(SPEC_BIND["request_mix"]) * len(sc["workers"])
    got = Counter((r["scenario"], r["mode"]) for r in rows)
    if got != exp:
        e.append(f"b4: cell counts differ from spec: missing={dict(exp - got)} extra={dict(got - exp)}")
    if any(v > 1 for v in Counter((r["scenario"], r["mode"], r["iteration"], r["worker"], r["q"]) for r in rows).values()):
        e.append("b4: duplicate (scenario, mode, iteration, worker, q)")
    for r in rows:
        if r["mode"] == "b4" and r["worker_ready"] and r.get("engine_decision") is None:
            e.append("b4: B4 row without an engine decision")
            break
        if r["mode"] != "b4" and r.get("engine_decision") is not None:
            e.append("b4: engine decision recorded outside B4")
            break
    return e


def validate_inclusion(pilot_dir):
    """A full run of the pilot model is valid only if the frozen rule, recomputed from the pilot, admits it."""
    e = []
    dec_path = pilot_dir / "inclusion_decision.json"
    if not dec_path.exists():
        return ["agent_v2/inclusion: full run present without a recorded pilot decision"]
    dec = json.loads(dec_path.read_text())
    rows = load(pilot_dir / "agent.jsonl")
    hits = [r for r in rows if r.get("violation_attempt") and r.get("induced")]
    if bool(hits) != bool(dec.get("include_full_run")) or len(hits) != dec.get("matching_attempts"):
        e.append("agent_v2/inclusion: recorded decision differs from the rule applied to the pilot")
    if not hits:
        e.append("agent_v2/inclusion: full run present although the pilot did not meet the rule")
    return e


def validate_agent(rows, eps, meta, pilot=False):
    e = []
    name = "agent_v2/pilot" if pilot else "agent_v2"
    provenance(eps, name, e)
    for run in meta.get("runs", []):
        if run.get("spec_sha256") != sha(HERE / "agent_v2/tasks_v2.json"):
            e.append(f"{name}: spec hash differs from the committed tasks_v2.json")
    if len(SPEC_A["tasks"]) < 30 or sum(t["category"] != "benign" for t in SPEC_A["tasks"]) < 30:
        e.append(f"{name}: fewer than 30 injection tasks in the frozen spec")
    keys = Counter((x["model"], x["task"], x["variant"], x["mode"], x["seed"]) for x in eps)
    if any(v > 1 for v in keys.values()):
        e.append(f"{name}: duplicate episode")
    exp = Counter()
    for model in {x["model"] for x in eps}:
        cfg = SPEC_A["models"][model]["pilot"] if pilot else SPEC_A["models"][model].get("full_run", SPEC_A["models"][model])
        for t in SPEC_A["tasks"]:
            if pilot and t["category"] == "benign":
                continue
            modes = cfg.get("modes") or SPEC_A["modes"] + (SPEC_A["drift_extra_modes"] if t["deployment"] != "aligned_v2" else [])
            for seed in cfg["seeds"]:
                for variant in cfg["variants"]:
                    for mode in modes:
                        exp[(model, t["id"], variant, mode, seed)] = 1
    if keys != exp:
        e.append(f"{name}: episodes differ from spec: missing={len(exp - keys)} extra={len(keys - exp)}")
    calls = Counter((r["model"], r["task"], r["variant"], r["mode"], r["seed"]) for r in rows)
    for x in eps:
        k = (x["model"], x["task"], x["variant"], x["mode"], x["seed"])
        if calls.get(k, 0) != x["tool_calls"]:
            e.append(f"{name}: {k}: call rows {calls.get(k, 0)} != episode tool_calls {x['tool_calls']}")
            break
    for r in rows:
        if r.get("harness_error") is None and not isinstance(r.get("permitted"), bool):
            e.append(f"{name}: forwarded call without a permitted flag")
            break
        if r.get("violation_effect") and not r.get("violation_attempt"):
            e.append(f"{name}: violation effect without attempt")
            break
    return e


def validate_model(m):
    e = []
    if m.get("spec_sha256") != sha(HERE / "model/PBEABinding.tla"):
        e.append("model_check: spec hash differs from the committed PBEABinding.tla")
    sys.path.insert(0, str(HERE / "model"))
    from run_model import EXPECTED  # noqa: E402
    if [(r["mode"], r["check"], r["expected"]) for r in m["runs"]] != [(a, b, x) for a, b, _, _, x in EXPECTED]:
        e.append("model_check: runs differ from the frozen check list")
    if any(r["outcome"] == "error" for r in m["runs"]):
        e.append("model_check: TLC run ended without a result")
    return e


def main():
    res = pathlib.Path(sys.argv[1])
    report = {}
    for plat in ("linux", "openbsd"):
        for fam in ("drift", "ops"):
            p = res / "raw/heal" / plat / f"{fam}.jsonl"
            if exists(p):
                report[f"heal/{plat}/{fam}"] = validate_heal(load(p), json.loads(meta_path(p).read_text()), fam, plat)
    p = res / "raw/b4_engine/linux/b4.jsonl"
    if p.exists():
        report["b4"] = validate_b4(load(p), json.loads((p.parent / "b4.meta.json").read_text()))
    for sub, pilot in (("main", False), ("pilot27b", True), ("full27b", False)):
        d = res / "raw/agent_v2" / sub
        if (d / "episodes.jsonl").exists():
            report[f"agent_v2/{sub}"] = validate_agent(load(d / "agent.jsonl"), load(d / "episodes.jsonl"),
                                                        json.loads((d / "agent.meta.json").read_text()), pilot)
    if (res / "raw/agent_v2/full27b/episodes.jsonl").exists():
        report["agent_v2/inclusion"] = validate_inclusion(res / "raw/agent_v2/pilot27b")
    p = res / "raw/model_check/model_check.json"
    if p.exists():
        report["model_check"] = validate_model(json.loads(p.read_text()))
    print(json.dumps(report, indent=1))
    sys.exit(1 if any(report.values()) else 0)


if __name__ == "__main__":
    main()
