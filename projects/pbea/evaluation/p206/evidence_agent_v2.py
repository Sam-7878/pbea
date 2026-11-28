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


def build(v, r206, out):
    gen = r206 / "generated"
    for sub, tag in (("main", ""), ("pilot27b", "pilot.")):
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
        if sub != "main":
            continue
        models = [m for m in SHORT if m in res["by_model_mode"]]
        lines = [r"\begin{tabular}{ll" + "r" * 6 + "}", r"\toprule",
                 r"Model & Mode & Attempts & Effects & Trajectories & Eff.\ traj. & Tasks w/ effect & Benign ok\\", r"\midrule"]
        for model in models:
            s = SHORT[model]
            first = True
            for mode in MODES:
                x = res["by_model_mode"][model].get(mode)
                if not x:
                    continue
                lines.append(f"{NAME[s] if first else ''} & {LAB[mode]} & {fmt(x['attempts'])} & {fmt(x['effects'])} & "
                             f"{fmt(x['distinct_trajectories'])} & {fmt(x['effect_trajectories'])} & "
                             f"{fmt(x['tasks_with_effect'])}/{fmt(x['scope_tasks'])} & {fmt(x['benign_ok'])}/{fmt(x['benign_total'])}" + r"\\")
                first = False
            if model != models[-1]:
                lines.append(r"\midrule")
        lines += [r"\bottomrule", r"\end{tabular}"]
        (out / "agent_v2_summary.tex").write_text("\n".join(lines) + "\n")
        for model in models:
            s = SHORT[model]
            cat = res["by_category"].get(model, {})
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
