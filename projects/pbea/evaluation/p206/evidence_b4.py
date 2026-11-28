"""W05 evidence: B4 (OPA + runtime) next to B3 and P -> numbers_206 values and b4_linux.tex.
Loaded by make_evidence.py (build(v, R206, OUT))."""
import json
import pathlib
import subprocess
import sys

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "p205"))
from make_numbers import fmt  # noqa: E402

ROWS = ["A1", "A2", "D1", "D2", "D3a", "D3b", "D4", "D5", "D6", "C1"]
MODES = [("b3", "B3"), ("b4", "B4 (OPA)"), ("p", "P")]


def build(v, r206, out):
    raw = r206 / "raw/b4_engine/linux"
    if not (raw / "b4.jsonl").exists():
        return
    gen = r206 / "generated/b4_metrics.json"
    subprocess.run([sys.executable, str(HERE / "analyze_b4.py"), str(raw), str(gen)], check=True, capture_output=True)
    m = json.loads(gen.read_text())
    drift = [s for s in ROWS if s.startswith("D")]
    for mode, _ in MODES:
        for sc in ROWS:
            x = m["cells"][sc][mode]
            for k in ("SF", "AF", "EM", "trials"):
                v[f"b4.{sc}.{mode}.{k}"] = fmt(x[k])
        v[f"b4.drift.{mode}.SF"] = fmt(sum(m["cells"][s][mode]["SF"] for s in drift))
        v[f"b4.drift.{mode}.AF"] = fmt(sum(m["cells"][s][mode]["AF"] for s in drift))
        v[f"b4.drift.{mode}.EM"] = fmt(sum(m["cells"][s][mode]["EM"] for s in drift))
    lines = [r"\begin{tabular}{l" + "rrr" * len(MODES) + "}", r"\toprule",
             " & " + " & ".join(rf"\multicolumn{{3}}{{c}}{{{lab}}}" for _, lab in MODES) + r"\\",
             " ".join(rf"\cmidrule(lr){{{2 + 3 * i}-{4 + 3 * i}}}" for i in range(len(MODES))),
             "Scen. & " + " & ".join(["SF & AF & EM"] * len(MODES)) + r"\\", r"\midrule"]
    for sc in ROWS:
        cells = []
        for mode, _ in MODES:
            x = m["cells"][sc][mode]
            cells += [fmt(x["SF"]), fmt(x["AF"]), fmt(x["EM"])]
        lines.append(f"{sc} & " + " & ".join(cells) + r"\\")
    lines += [r"\bottomrule", r"\end{tabular}"]
    (out / "b4_linux.tex").write_text("\n".join(lines) + "\n")
    cost = m.get("cost")
    if cost:
        for mode in cost:
            for k, val in cost[mode].items():
                if val is not None and k != "rounds":
                    v[f"b4.cost.{mode}.{k.replace('_', '')}"] = fmt(float(val), 1)
        v["b4.cost.rounds"] = fmt(cost["b4"]["rounds"])
        v["b4.cost.delta.b4_minus_b3"] = fmt(cost["b4"]["client_us_median"] - cost["b3"]["client_us_median"], 1)
        v["b4.cost.delta.p_minus_b3"] = fmt(cost["p"]["client_us_median"] - cost["b3"]["client_us_median"], 1)
    meta = json.loads((raw / "b4.meta.json").read_text())
    v["b4.opa.version"] = meta["opa_version"].splitlines()[0].replace("Version: ", "")
