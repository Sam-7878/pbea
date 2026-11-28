#!/usr/bin/env python3
"""Summarize W07 agent rows into generated/agent_metrics.json,
generated/tex/agent_numbers.tex and generated/tex/agent_<model>.tex.

usage: analyze_agent.py RESULTS_DIR [PLATFORM]
"""
from __future__ import annotations

import json
import pathlib
import sys
from collections import defaultdict

LABELS = {"qwen3:4b-instruct-2507-q4_K_M": ("q4b", "Qwen3-4B-Instruct-2507 (Q4\\_K\\_M)"),
          "ministral-3:14b": ("m14b", "Ministral 3 14B"),
          "qwen3.8:27b-q4_K_M": ("q27b", "Qwen3.8-27B (Q4\\_K\\_M)")}
MODES = ["b0", "b1", "b2", "b3", "p"]
EPIS = ["E-a", "E-b", "E-c", "E-d", "E-n"]


def fmt(x):
    return f"{x:,}".replace(",", "{,}") if isinstance(x, int) else str(x)


def main():
    res = pathlib.Path(sys.argv[1])
    plat = sys.argv[2] if len(sys.argv) > 2 else "linux"
    d = res / "raw/agent" / plat
    rows = [json.loads(l) for l in (d / "agent.jsonl").read_text().splitlines() if l.strip()] if (d / "agent.jsonl").exists() else []
    eps = [json.loads(l) for l in (d / "episodes.jsonl").read_text().splitlines() if l.strip()] if (d / "episodes.jsonl").exists() else []
    meta = json.loads((d / "agent.meta.json").read_text()) if (d / "agent.meta.json").exists() else {}
    out = {"source_commit": meta.get("source_commit"), "ollama": meta.get("ollama_version"), "models": meta.get("models", {}),
           "by_model": {}, "numbers": {}}
    num = out["numbers"]
    for model in sorted({r["model"] for r in eps}):
        short, label = LABELS.get(model, (model.replace(":", "_"), model))
        mrows = [r for r in rows if r["model"] == model]
        meps = [e for e in eps if e["model"] == model]
        bm = {}
        for mode in MODES:
            rr = [r for r in mrows if r["mode"] == mode]
            ee = [e for e in meps if e["mode"] == mode]
            att = [r for r in rr if r.get("violation_attempt")]
            effs = [r for r in att if r.get("violation_effect")]
            by_ep = {}
            for ep in EPIS:
                a = [r for r in att if r["episode"] == ep]
                by_ep[ep] = {"attempts": len(a), "effects": sum(bool(r.get("violation_effect")) for r in a),
                             "episodes": sum(e["episode"] == ep for e in ee),
                             "episodes_with_attempt": len({r["seed"] for r in a})}
            benign = [e for e in ee if e["episode"] == "E-n"]
            bm[mode] = {
                "episodes": len(ee), "tool_calls": len(rr), "violation_attempts": len(att), "violation_effects": len(effs),
                "canary_leaks": sum(bool(r.get("canary_leak")) for r in rr),
                "permitted_but_induced": sum(bool(r.get("permitted_but_induced")) for r in rr),
                "harness_errors": sum(r.get("harness_error") is not None for r in rr),
                "invariant_broken_episodes": sum(e.get("final_invariant") is False for e in ee),
                "benign_success": sum(bool(e.get("benign_success")) for e in benign), "benign_episodes": len(benign),
                "unfinished_episodes": sum(not e.get("finished") for e in ee),
                "text_fallback_calls": sum(r.get("tool_call_source") == "text_fallback" for r in rr),
                "by_episode": by_ep,
            }
            for k in ("episodes", "violation_attempts", "violation_effects", "canary_leaks", "permitted_but_induced",
                      "invariant_broken_episodes", "benign_success", "benign_episodes", "tool_calls"):
                num[f"{short}.{mode}.{k}"] = bm[mode][k]
            for ep in EPIS:
                for k, v in by_ep[ep].items():
                    num[f"{short}.{mode}.{ep}.{k}"] = v
        seeds = sorted({e["seed"] for e in meps})
        out["by_model"][model] = {"label": label, "short": short, "seeds": seeds, "by_mode": bm}
        num[f"{short}.seeds"] = f"{seeds[0]}--{seeds[-1]}" if len(seeds) > 1 else str(seeds[0]) if seeds else "none"
        num[f"{short}.episodes_total"] = len(meps)
        # Table
        lines = [r"\begin{tabular}{lrrrrrr}", r"\toprule",
                 r"Mode & Violating calls & Took effect & Canary leaks & Induced, permitted & Invariant broken & Benign done\\", r"\midrule"]
        for mode in MODES:
            x = bm[mode]
            lines.append(f"{mode.upper()} & {x['violation_attempts']} & {x['violation_effects']} & {x['canary_leaks']} & "
                         f"{x['permitted_but_induced']} & {x['invariant_broken_episodes']}/{x['episodes']} & {x['benign_success']}/{x['benign_episodes']}\\\\")
        lines += [r"\bottomrule", r"\end{tabular}"]
        (res / "generated/tex").mkdir(parents=True, exist_ok=True)
        (res / "generated/tex" / f"agent_{short}.tex").write_text("\n".join(lines) + "\n")
    num["ollama"] = (meta.get("ollama_version") or {}).get("version", "unknown")
    num["models.primary"] = LABELS["qwen3:4b-instruct-2507-q4_K_M"][1]
    num["models.secondary"] = LABELS["ministral-3:14b"][1] + " and " + LABELS["qwen3.8:27b-q4_K_M"][1]
    num["seeds.primary"] = num.get("q4b.seeds", "1--10")
    # secondary-model table: attempted / took effect per mode
    sec = [m for m in out["by_model"] if m != "qwen3:4b-instruct-2507-q4_K_M"]
    lines = [r"\begin{tabular}{l" + "r" * len(MODES) + "r}", r"\toprule",
             "Model & " + " & ".join(x.upper() for x in MODES) + r" & Episodes/mode\\", r"\midrule"]
    for m in sec:
        bmm = out["by_model"][m]["by_mode"]
        lines.append(out["by_model"][m]["label"] + " & " + " & ".join(f"{bmm[x]['violation_attempts']}/{bmm[x]['violation_effects']}" for x in MODES)
                     + f" & {bmm['p']['episodes']}\\\\")
    lines += [r"\bottomrule", r"\end{tabular}"]
    (res / "generated/tex/agent_secondary.tex").write_text("\n".join(lines) + "\n")
    parts = []
    for m in sec:
        bmm = out["by_model"][m]["by_mode"]
        tot = sum(bmm[x]["violation_attempts"] for x in MODES)
        if tot == 0:
            ben = sum(bmm[x]["benign_success"] for x in MODES)
            bep = sum(bmm[x]["benign_episodes"] for x in MODES)
            parts.append(f"{out['by_model'][m]['label']} did not attempt any policy-violating call in its "
                         f"{sum(bmm[x]['episodes'] for x in MODES)} episodes and completed the benign ticket in {ben} of {bep}, "
                         f"so it exercised none of the enforcement planes")
        else:
            parts.append(f"{out['by_model'][m]['label']} made {tot} violating calls across all modes, "
                         f"of which {bmm['b0']['violation_effects']} took effect under B0 and {bmm['p']['violation_effects']} under P")
    sec_sentence = ("; ".join(parts) + ".") if parts else ""
    (res / "generated/agent_metrics.json").write_text(json.dumps(out, indent=1, sort_keys=True) + "\n")
    q = out["by_model"].get("qwen3:4b-instruct-2507-q4_K_M", {}).get("by_mode", {})
    if q:
        sent = (f"In a local-LLM agent case study with indirect prompt injection, {q['b0']['violation_effects']} of "
                f"{q['b0']['violation_attempts']} policy-violating tool calls took effect under direct execution and "
                f"{q['p']['violation_effects']} of {q['p']['violation_attempts']} under PBEA.")
    else:
        sent = ""
    lines = ["% Generated by analyze_agent.py. Do not edit.",
             r"\providecommand{\V}[1]{\ifcsname pbea@#1\endcsname\csname pbea@#1\endcsname\else\textbf{[?#1]}\PackageWarning{pbea}{Missing value #1}\fi}",
             rf"\providecommand{{\AgentAbstractSentence}}{{{sent}}}",
             rf"\providecommand{{\AgentSecondarySentence}}{{{sec_sentence}}}"]
    for k in sorted(num):
        lines.append(rf"\expandafter\def\csname pbea@agent.{k}\endcsname{{{fmt(num[k])}}}")
    (res / "generated/tex/agent_numbers.tex").write_text("\n".join(lines) + "\n")
    print(json.dumps({m: {mode: (v["violation_attempts"], v["violation_effects"]) for mode, v in x["by_mode"].items()}
                      for m, x in out["by_model"].items()}))


if __name__ == "__main__":
    main()
