"""Task 208 W03.1(3): the comparison table (Table 10) with the source of each K6 cell.
Reads the 207 table (results/207_prof_review/generated/tex/compare.tex, unchanged) and
writes generated/tex/compare.tex for 208 with a superscript naming the configuration
behind each K6 cell. The mapping follows p207/evidence_baselines.compare_table:
B6-block for the attack rows, B6-alert for D2, B6-block / B6-alert for A2 and O1,
B7 for D1; the agent row is by construction.
Loaded by make_evidence_208.py (build(v, R208, OUT)).
"""
import pathlib

HERE = pathlib.Path(__file__).resolve().parent
R207 = HERE.parents[1] / "results/207_prof_review"
SRC = {"(D5)": "B6-block", "(O2)": "B6-block", "(D3b)": "B6-block", "(D6)": "B6-block", "(D2)": "B6-alert",
       "(A2)": "B6-block / B6-alert", "(O1)": "B6-block / B6-alert", "(D1)": "B7", "(O4)": "B6-block", "(C1)": "B6-block"}


def build(v, r208, out):
    lines = (R207 / "generated/tex/compare.tex").read_text().splitlines()
    res, n = [], 0
    for ln in lines:
        if ln.strip().startswith("& (B0)"):
            ln = ln.replace("(B6 or B7)", "(B6 / B7)")
        cells = ln.split(" & ")
        if len(cells) == 8:
            label = next((s for k, s in SRC.items() if k in cells[0]), None)
            if label:
                cells[5] = cells[5] + r"\,\textsuperscript{" + label.replace(" / ", "/") + "}"
                n += 1
        res.append(" & ".join(cells))
    (out / "compare.tex").write_text("\n".join(res) + "\n")
    return {"compare_k6_sources": n}
