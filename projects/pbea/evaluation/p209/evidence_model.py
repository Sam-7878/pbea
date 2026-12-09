"""Task 209 W02 evidence: TLC results of the extended model -> values mc9.* and model_check_209.tex.
Input raw/model/model_check.json (+ logs). Loaded by make_evidence_209.py."""
import json
import pathlib
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent / "p205"))
from make_numbers import fmt  # noqa: E402

LABEL = {"B3": "B3", "P": "P", "PHEAL": "P-heal", "PPLAN": "P-plan", "PPLANHEAL": "P-plan-heal", "PHEALNB": "P-heal-nb"}
CHECK = {"sf": "no SF (current client)", "em": "no EM (whole policy)", "safety": "safety invariants",
         "liveness": "convergence", "em_whole": "no EM (whole policy)", "noblame": "no blame of current client",
         "needless": "no replacement for a client behind", "convergenb": "convergence without D7 exception"}
CHECK_NB_SAFETY = "safety + no blame + no needless replacement"


def build(v, r209, out):
    f = r209 / "raw/model/model_check.json"
    if not f.exists():
        return {"model": "no raw data"}
    m = json.loads(f.read_text())
    runs = m["runs"]
    v["mc9.runs.total"] = fmt(len(runs))
    v["mc9.runs.matched"] = fmt(sum(r["matches_expected"] for r in runs))
    v["mc9.runs.regression"] = fmt(sum(r["part"] == "regression" for r in runs))
    v["mc9.runs.new"] = fmt(sum(r["part"] == "new" for r in runs))
    v["mc9.tlc"] = (m.get("tlc_version") or "").split(" (")[0]
    for r in runs:
        key = f"mc9.{r['mode']}.{r['check']}"
        v[f"{key}.states"] = fmt(r.get("distinct_states", 0))
        if r.get("trace_states"):
            v[f"{key}.trace"] = fmt(r["trace_states"])
    show = lambda s: "holds" if s == "pass" else "violated"  # noqa: E731
    lines = [r"\begin{tabular}{llllr}", r"\toprule", r"Variant & Check & Expected & Outcome & Distinct states\\", r"\midrule"]
    part = None
    for r in runs:
        if part is not None and r["part"] != part:
            lines.append(r"\midrule")
        part = r["part"]
        chk = CHECK_NB_SAFETY if (r["mode"] == "PHEALNB" and r["check"] == "safety") else CHECK[r["check"]]
        lines.append(f"{LABEL[r['mode']]} & {chk} & {show(r['expected'])} & {show(r['outcome'])}"
                     f"{'' if r['matches_expected'] else ' (unexpected)'} & {fmt(r.get('distinct_states', 0))}" + r"\\")
    lines += [r"\bottomrule", r"\end{tabular}"]
    (out / "model_check_209.tex").write_text("\n".join(lines) + "\n")
    summary = {"runs": [{k: r.get(k) for k in ("part", "mode", "check", "outcome", "expected", "matches_expected",
                                               "distinct_states", "trace_states")} for r in runs],
               "spec_sha256": m["spec_sha256"], "source_commit": m["source_commit"]}
    (r209 / "generated/model_check_209.json").write_text(json.dumps(summary, indent=1) + "\n")
    return {"model": len(runs)}
