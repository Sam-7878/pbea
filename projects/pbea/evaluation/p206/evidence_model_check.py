"""W04 evidence: TLC results -> numbers_206 values and model_check.tex.
Loaded by make_evidence.py (build(v, R206, OUT))."""
import json
import pathlib
import re
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent / "p205"))
from make_numbers import fmt  # noqa: E402

LABEL = {"B3": "B3", "P": "P", "PHEAL": "P-heal", "PPLAN": "P-plan", "PPLANHEAL": "P-plan-heal"}
CHECK = {"sf": "no SF (current client)", "em": "no EM (whole policy)", "safety": "safety invariants",
         "liveness": "convergence", "em_whole": "no EM (whole policy)"}


def build(v, r206, out):
    d = r206 / "raw/model_check"
    f = d / "model_check.json"
    if not f.exists():
        return
    m = json.loads(f.read_text())
    v["mc.runs.total"] = fmt(len(m["runs"]))
    v["mc.runs.matched"] = fmt(sum(r["matches_expected"] for r in m["runs"]))
    v["mc.slots"] = fmt(m["constants"]["Slots"].count('"') // 2)
    v["mc.maxops"] = m["constants"]["MaxOps"]
    v["mc.maxattempts"] = m["constants"]["MaxAttempts"]
    v["mc.tlc"] = (m.get("tlc_version") or "").split(" (")[0]
    lines = [r"\begin{tabular}{llllr}", r"\toprule", r"Variant & Check & Expected & Outcome & Distinct states\\", r"\midrule"]
    for r in m["runs"]:
        key = f"mc.{r['mode']}.{r['check']}"
        v[f"{key}.outcome"] = r["outcome"].replace("violated:", "violated ")
        v[f"{key}.states"] = fmt(r.get("distinct_states", 0))
        log = (d / f"{r['mode']}_{r['check']}.log").read_text()
        trace = len(re.findall(r"^State \d+:", log, re.M))
        if trace:
            v[f"{key}.trace"] = fmt(trace)
        show = lambda s: "holds" if s == "pass" else "violated"  # noqa: E731
        lines.append(f"{LABEL[r['mode']]} & {CHECK[r['check']]} & {show(r['expected'])} & {show(r['outcome'])}"
                     f"{'' if r['matches_expected'] else ' (unexpected)'} & {fmt(r.get('distinct_states', 0))}" + r"\\")
    lines += [r"\bottomrule", r"\end{tabular}"]
    (out / "model_check.tex").write_text("\n".join(lines) + "\n")
