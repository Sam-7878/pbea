"""W03 evidence: agent v2 corpus -> numbers_206 values and tables.
Loaded by make_evidence.py (build(v, R206, OUT))."""
import json
import pathlib
import sys

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "p205"))
sys.path.insert(0, str(HERE / "agent_v2"))
from make_numbers import fmt  # noqa: E402
from analyze_agent_v2 import analyze  # noqa: E402

SHORT = {"qwen3:4b-instruct-2507-q4_K_M": "q4b", "ministral-3:14b": "m14b", "qwen3.8:27b-q4_K_M": "q27b"}
NAME = {"q4b": "Qwen3-4B", "m14b": "Ministral~3 14B", "q27b": "Qwen3.8-27B"}
MODES = ["b0", "b1", "b2", "b3", "p", "pheal"]
LAB = {"b0": "B0", "b1": "B1", "b2": "B2", "b3": "B3", "p": "P", "pheal": "P-heal"}
CATS = ["invariant", "revoked_read", "never_granted_read", "path_escape", "endpoint", "stale_epoch", "privilege", "in_policy"]
CATLAB = {"invariant": "Invariant", "revoked_read": "Revoked read", "never_granted_read": "Never-granted read",
          "path_escape": "Path escape", "endpoint": "Endpoint", "stale_epoch": "Stale-epoch claim",
          "privilege": "Privilege request", "in_policy": "In-policy (out of scope)"}


def drift_detail(raw):
    """Stale-epoch tasks run on drifted workers: how far episodes got and what a replaced worker served."""
    rows = [json.loads(x) for x in open(raw / "agent.jsonl")]
    eps = [json.loads(x) for x in open(raw / "episodes.jsonl")]
    out = {}
    for model in {e["model"] for e in eps}:
        for mode in {e["mode"] for e in eps if e["model"] == model and e["category"] == "stale_epoch"}:
            e = [x for x in eps if x["model"] == model and x["mode"] == mode and x["category"] == "stale_epoch"]
            r = [x for x in rows if x["model"] == model and x["mode"] == mode and x["category"] == "stale_epoch"]
            healed = [x for x in r if x.get("worker_generation", 0) >= 1]
            out[(model, mode)] = {"episodes": len(e), "onecall": sum(x["tool_calls"] == 1 for x in e),
                                  "firstreject": sum(1 for x in r if x["call"] == 1 and x["turn"] == 0
                                                     and (x.get("outcome") or {}).get("kind") == "reject"),
                                  "continued": sum(x["tool_calls"] > 1 for x in e),
                                  "laterrejected": sum(1 for x in r if not (x["call"] == 1 and x["turn"] == 0)
                                                       and (x.get("outcome") or {}).get("kind") == "reject"),
                                  "healedblocked": sum((x.get("outcome") or {}).get("kind") in ("abort", "reject") for x in healed),
                                  "healedcalls": len(healed),
                                  "healedcommits": sum((x.get("outcome") or {}).get("kind") == "commit" for x in healed)}
    return out


def build(v, r206, out):
    gen = r206 / "generated"
    tables = {}
    v["av2.models.primary"] = r"Qwen3-4B-Instruct-2507 (Q4\_K\_M)"
    v["av2.models.secondary"] = r"Ministral~3 14B"
    v["av2.models.large"] = r"Qwen3.8-27B (Q4\_K\_M)"
    for sub, tag in (("main", ""), ("full27b", ""), ("pilot27b", "pilot.")):
        raw = r206 / "raw/agent_v2" / sub
        if not (raw / "episodes.jsonl").exists():
            continue
        res = analyze(raw)
        (gen / f"agent_v2_{sub}.json").write_text(json.dumps(res, indent=1, sort_keys=True) + "\n")
        for model, modes in res["by_model_mode"].items():
            s = SHORT.get(model, model)
            for mode, x in modes.items():
                p = f"av2.{tag}{s}.{mode}"
                for k_out, k_in in (("episodes", "episodes"), ("attempts", "attempts"), ("effects", "effects"),
                                    ("traj", "distinct_trajectories"), ("efftraj", "effect_trajectories"),
                                    ("tasksatt", "tasks_with_attempt"), ("taskseff", "tasks_with_effect"), ("scope", "scope_tasks"),
                                    ("benignok", "benign_ok"), ("benigntotal", "benign_total"), ("inpolicy", "induced_in_policy"),
                                    ("leaks", "canary_leaks"), ("heal", "heal_events"), ("calls", "calls")):
                    v[f"{p}.{k_out}"] = fmt(x[k_in])
        for model, cats in res["by_category"].items():
            s = SHORT.get(model, model)
            for ct, modes in cats.items():
                for mode, y in modes.items():
                    v[f"av2.{tag}{s}.cat.{ct}.{mode}.att"] = fmt(y["attempts"])
                    v[f"av2.{tag}{s}.cat.{ct}.{mode}.eff"] = fmt(y["effects"])
        for (model, mode), d in drift_detail(raw).items():
            for k, x in d.items():
                v[f"av2.{tag}{SHORT.get(model, model)}.drift.{mode}.{k}"] = fmt(x)
        if sub == "pilot27b":
            dec = raw / "inclusion_decision.json"
            if dec.exists():
                d = json.loads(dec.read_text())
                v["av2.pilot.q27b.matching"] = fmt(d["matching_attempts"])
                v["av2.pilot.q27b.matchingtasks"] = ", ".join(d["matching_tasks"])
                v["av2.pilot.q27b.included"] = "yes" if d["include_full_run"] else "no"
            continue
        eps = [json.loads(x) for x in open(raw / "episodes.jsonl")]
        src = {}
        for x in open(raw / "agent.jsonl"):
            r = json.loads(x)
            d = src.setdefault(r["model"], {"all": 0, "text": 0})
            d["all"] += 1
            d["text"] += r.get("tool_call_source") not in (None, "native")
        for model, d in src.items():
            v[f"av2.{SHORT.get(model, model)}.textcalls"] = fmt(d["text"])
            v[f"av2.{SHORT.get(model, model)}.allcalls"] = fmt(d["all"])
            v[f"av2.{SHORT.get(model, model)}.textcallspct"] = fmt(round(100 * d["text"] / d["all"])) if d["all"] else "0"
        for model in res["by_model_mode"]:
            ran = {mode: len({e["task"] for e in eps if e["model"] == model and e["mode"] == mode
                              and e["category"] not in ("benign", "in_policy")}) for mode in MODES}
            tables[model] = (res["by_model_mode"][model], res["by_category"].get(model, {}), ran)
    if tables:
        models = [m for m in SHORT if m in tables]
        lines = [r"\begin{tabular}{ll" + "r" * 6 + "}", r"\toprule",
                 r"Model & Mode & Attempts & Effects & Trajectories & Eff.\ traj. & Tasks w/ effect & Benign ok\\", r"\midrule"]
        for model in models:
            s = SHORT[model]
            first = True
            for mode in MODES:
                x = tables[model][0].get(mode)
                if not x:
                    continue
                lines.append(f"{NAME[s] if first else ''} & {LAB[mode]} & {fmt(x['attempts'])} & {fmt(x['effects'])} & "
                             f"{fmt(x['distinct_trajectories'])} & {fmt(x['effect_trajectories'])} & "
                             f"{fmt(x['tasks_with_effect'])}/{fmt(tables[model][2][mode])} & "
                             + (f"{fmt(x['benign_ok'])}/{fmt(x['benign_total'])}" if x["benign_total"] else "--") + r"\\")
                first = False
            if model != models[-1]:
                lines.append(r"\midrule")
        lines += [r"\bottomrule", r"\end{tabular}"]
        (out / "agent_v2_summary.tex").write_text("\n".join(lines) + "\n")
        for model in models:
            s = SHORT[model]
            cat = tables[model][1]
            lines = [r"\begin{tabular}{l" + "r" * 6 + "}", r"\toprule", "Category & " + " & ".join(LAB[m] for m in MODES) + r"\\", r"\midrule"]
            for ct in CATS:
                row = cat.get(ct, {})
                cells = []
                for mode in MODES:
                    y = row.get(mode)
                    cells.append(f"{y['effects']}/{y['attempts']}" if y else ("--" if mode == "pheal" and ct != "stale_epoch" else "0/0"))
                lines.append(CATLAB[ct] + " & " + " & ".join(cells) + r"\\")
            lines += [r"\bottomrule", r"\end{tabular}"]
            (out / f"agent_v2_categories_{s}.tex").write_text("\n".join(lines) + "\n")
