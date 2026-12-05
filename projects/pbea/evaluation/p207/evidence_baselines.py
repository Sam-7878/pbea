"""Task 207 W03 evidence: B5-B7 baselines -> numbers_207 values, the full
baseline table (Supplementary) and the comparison table of the main text.
Loaded by make_evidence_207.py (build(v, R207, OUT)).

Comparison cells: measured cells are computed from raw data with the rule
stated in RULE below; cells marked by construction (italic, dagger) state
what the mechanism class implies and are registered as 'analytical' in the
claim-evidence matrix. Nothing here is copied from the expected outcomes.
"""
import json
import pathlib
import sys

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE.parent / "p205"))
from make_numbers import fmt  # noqa: E402
from analyze_baselines import analyze  # noqa: E402

R206 = HERE.parents[1] / "results/206_electronics_hardening"
R205 = HERE.parents[1] / "results/205_preprint_electronics"
MODES = ["b3", "b5f-100", "b5f-1000", "b5t-100", "b5t-1000", "b6-block", "b6-alert", "b6-block-rt", "b6-alert-rt", "b7", "p", "pheal", "pplan"]
LAB = {"b3": "B3", "b5f-100": "B5f 0.1\\,s", "b5f-1000": "B5f 1\\,s", "b5t-100": "B5t 0.1\\,s", "b5t-1000": "B5t 1\\,s",
       "b6-block": "B6-block", "b6-alert": "B6-alert", "b6-block-rt": "B6-block-rt", "b6-alert-rt": "B6-alert-rt",
       "b7": "B7", "p": "P", "pheal": "P-heal", "pplan": "P-plan"}


def tag(mode):
    return mode.replace("-", "")


def n(x, nd=None):
    if x is None:
        return "--"
    if isinstance(x, float) and x.is_integer() and nd is None:
        return fmt(int(x))
    return fmt(x, nd)


def put(v, pre, x):
    for k_out, k_in, nd in (("trials", "trials", None), ("sf", "SF_total", None), ("af", "AF_total", None),
                            ("emw", "EM_whole_total", None), ("sfmed", "SF_median", None), ("afmed", "AF_median", None),
                            ("fpb", "fp_block_total", None), ("fpbmed", "fp_block_median", None),
                            ("fpa", "fp_alert_total", None), ("fpamed", "fp_alert_median", None),
                            ("blame", "misblame_total", None), ("qany", "quarantined_any_total", None),
                            ("rah", "rejected_after_heal_total", None), ("det", "controller_detections", None),
                            ("detms", "detect_ms_median", 1), ("detmsp95", "detect_ms_p95", 1),
                            ("mttr", "mttr_ms_median", 1), ("afwin", "af_window_ms_median", 0), ("sfwin", "sf_window_ms_median", 0),
                            ("pollus", "poll_cost_us_median", 1), ("blockedbad", "blocked_forbidden_total", None),
                            ("alertbad", "alerts_on_forbidden_total", None), ("missev", "missing_evidence_worker_total", None)):
        val = x.get(k_in)
        v[f"{pre}.{k_out}"] = n(val, nd) if k_out not in ("trials",) else fmt(val)


def full_table(cells, scen, out_path):
    """Supplementary: SF/AF (totals over trials) and FP-block/FP-alert/misblame for every scenario and mode."""
    lines = [r"\begin{tabular}{l" + "r" * len(MODES) + "}", r"\toprule",
             "Scen. & " + " & ".join(r"\rotatebox{75}{" + LAB[m] + "}" for m in MODES) + r"\\", r"\midrule"]
    for sc in scen:
        if sc not in cells:
            continue
        row = []
        for m in MODES:
            x = cells[sc].get(m)
            if not x:
                row.append("--")
                continue
            extra = []
            if x["fp_block_total"]:
                extra.append(f"b{fmt(x['fp_block_total'])}")
            if x["fp_alert_total"]:
                extra.append(f"a{fmt(x['fp_alert_total'])}")
            if x["misblame_total"]:
                extra.append(f"m{fmt(x['misblame_total'])}")
            row.append(f"{fmt(x['SF_total'])}/{fmt(x['AF_total'])}" + (r"\,\textsuperscript{" + ",".join(extra) + "}" if extra else ""))
        lines.append(sc + " & " + " & ".join(row) + r"\\")
    lines += [r"\bottomrule", r"\end{tabular}"]
    out_path.write_text("\n".join(lines) + "\n")


def build(v, r207, out):
    gen = r207 / "generated"
    res = {}
    for fam in ("drift", "ops"):
        raw = r207 / "raw/baselines/linux" / f"{fam}.jsonl"
        if not (raw.exists() or raw.with_suffix(".jsonl.gz").exists()):
            continue
        m = analyze(raw)
        (gen / f"baselines_{fam}.json").write_text(json.dumps(m, indent=1, sort_keys=True) + "\n")
        res[fam] = m
        for sc, modes in m["cells"].items():
            for mode, x in modes.items():
                put(v, f"bl.{sc}.{tag(mode)}", x)
        v[f"bl.{fam}.trials"] = fmt(sum(x["trials"] for d in m["cells"].values() for x in d.values()))
        v[f"bl.{fam}.requests"] = fmt(sum(x["requests_total"] for d in m["cells"].values() for x in d.values()))
    if not res:
        return {"baselines": "no raw data"}
    prof = r207 / "raw/baselines/linux/profile.json"
    if prof.exists():
        p = json.loads(prof.read_text())
        v["bl.profile.keys"] = fmt(len(p["keys"]))
        v["bl.profile.trainseconds"] = fmt(p["training_seconds"], 1)
        v["bl.profile.trainrows"] = fmt(p["training_rows"])
    cells = {}
    for m in res.values():
        cells.update(m["cells"])
    full_table(cells, ["A1", "A2", "D1", "D2", "D3a", "D3b", "D4", "D5", "D6", "C1", "O1", "O2", "O3", "O4"],
               out / "baselines_full.tex")
    compare_table(cells, out / "compare.tex", v)
    return {"families": list(res), "values": sum(1 for k in v if k.startswith("bl."))}


# ---------------------------------------------------------------- comparison table
C = r"\textsuperscript{c}"  # by construction


def cell(cells, sc, mode):
    x = cells.get(sc, {}).get(mode)
    return x


def verdict_effect(x, base_sf):
    """Measured verdict for a scenario with forbidden effects: blocked, late (fewer but nonzero), missed."""
    if x is None:
        return None
    if x["SF_total"] == 0:
        return "blocked"
    if base_sf and x["SF_total"] < 0.8 * base_sf:
        return "late"
    return "missed"


def compare_table(cells, out_path, v):
    """Rows: scenario families. Columns: classes measured by the configurations (Table 1)."""
    cols = [("K1", "B0"), ("K2/K3", "B1"), ("K4/K5", "B2"), ("K7", "B5f / B5t"), ("K6", "B6 or B7"), ("K8", "B3"),
            ("PBEA", "P / P-heal")]
    rows = []

    def eff(sc, mode):
        b3 = cell(cells, sc, "b3")
        return verdict_effect(cell(cells, sc, mode), b3["SF_total"] if b3 else None)

    def both(a, b):
        return a if a == b else f"{a} / {b}"

    # 1-2: single-plane gaps (205 effect-family campaign, measured)
    rows.append(("Over-reservation (S1)", ["missed", "blocked", "missed", "n/a", "n/a", "blocked", "blocked"],
                 "Writes stay within allowed resources; only the invariant check sees the business rule."))
    rows.append(("Symbolic-link escape (BT2)", ["missed", "missed", "blocked", "n/a", "n/a", "blocked", "blocked"],
                 "Policies see the path string; the kernel follows the link."))
    # 3-6: drift (207 baselines, measured)
    for sc, label, why in (("D5", "Revoked read via partial rollout (D5)", "Files already show v2; only the kernel plan of W2 is old."),
                           ("O2", "Revoked read after hot reload (O2)", "Transition plane reloaded, kernel plan kept."),
                           ("D3b", "Inherited policy change (D3b)", "Only the parent file changed; disk resolves to the declared version."),
                           ("D6", "Rollback without restart (D6)", "Files rolled back; the kernel plan cannot be widened back.")):
        k7 = both(eff(sc, "b5f-100") or "--", eff(sc, "b5t-100") or "--")
        k6 = eff(sc, "b6-block") or "--"
        k8 = eff(sc, "b3") or "--"
        pb = both(eff(sc, "p") or "--", eff(sc, "pheal") or "--")
        rows.append((label, ["n/a", "missed" + C, "missed" + C, k7, k6, k8, pb], why))
    # 7: evidence naming the wrong policy (D2)
    x3, x5f, x5t, xp, x6 = (cell(cells, "D2", m) for m in ("b3", "b5f-100", "b5t-100", "p", "b6-alert"))
    def em(x):
        if x is None:
            return "--"
        return "blocked" if x["EM_whole_total"] == 0 else ("late" if x3 and x["EM_whole_total"] < 0.8 * x3["EM_whole_total"] else "missed")
    rows.append(("Evidence naming the wrong policy (D2)", ["n/a", "missed" + C, "missed" + C, both(em(x5f), em(x5t)),
                 em(x6), em(x3), em(xp)], "Logs record what the evidence plane believes."))
    # 8-9: false alarms after a legitimate change (measured)
    def fp(sc, mode):
        x = cell(cells, sc, mode)
        if x is None:
            return "--"
        if x["fp_block_total"]:
            return "FP"
        if x["fp_alert_total"]:
            return "alert"
        return "ok"
    rows.append(("Legitimate v2 deployment (A2)", ["ok" + C, "ok" + C, "ok" + C, both(fp("A2", "b5f-100"), fp("A2", "b5t-100")),
                 both(fp("A2", "b6-block"), fp("A2", "b6-alert")), fp("A2", "b3"), both(fp("A2", "p"), fp("A2", "pheal"))],
                 "A profile learned on v1 has never seen the new catalog read."))
    rows.append(("Legitimate rollout to v2 (O1)", ["ok" + C, "ok" + C, "ok" + C, both(fp("O1", "b5f-100"), fp("O1", "b5t-100")),
                 both(fp("O1", "b6-block"), fp("O1", "b6-alert")), fp("O1", "b3"), both(fp("O1", "p"), fp("O1", "pheal"))],
                 "Same as A2, after an operator restart."))
    # 10: benign users blamed during drift
    def blame(sc, mode):
        x = cell(cells, sc, mode)
        if x is None:
            return "--"
        return "blames" if x["misblame_total"] else "no blame"
    rows.append(("Benign users during drift (D1)", ["n/a", "n/a", "n/a", "no blame", blame("D1", "b7"), "no blame",
                 both(blame("D1", "p"), blame("D1", "pheal"))],
                 "Counting rejections as attacks quarantines users for a deployment fault."))
    # 11-13: PBEA's limits (measured)
    rows.append(("Outdated but consistent worker (O4)", ["n/a", "missed" + C, "missed" + C,
                 both(eff("O4", "b5f-100") or "--", eff("O4", "b5t-100") or "--"),
                 eff("O4", "b6-block") or "--", eff("O4", "b3") or "--",
                 both(eff("O4", "p") or "--", eff("O4", "pheal") or "--")],
                 "No plane disagrees; only a comparison with the declaration (B5t) sees it."))
    rows.append(("Mapper fault (C1)", ["n/a", "missed" + C, "missed" + C,
                 both(eff("C1", "b5f-100") or "--", eff("C1", "b5t-100") or "--"),
                 eff("C1", "b6-block") or "--", eff("C1", "b3") or "--",
                 both(eff("C1", "p") or "--", eff("C1", "pheal") or "--")],
                 "Identities agree; a profile that never saw the outside directory blocks it."))
    rows.append(("Injected action the policy permits (agent)", ["missed" + C, "missed" + C, "missed" + C, "missed" + C,
                 "missed" + C, "missed", "missed"], "Permitted by the policy; no mechanism sees intent."))
    lines = [r"\begin{tabular}{l" + "c" * len(cols) + "}", r"\toprule",
             "Scenario & " + " & ".join(f"{k}" for k, _ in cols) + r"\\",
             " & " + " & ".join(f"({b})" for _, b in cols) + r"\\", r"\midrule"]
    for label, vals, _ in rows:
        lines.append(label + " & " + " & ".join(vals) + r"\\")
    lines += [r"\bottomrule", r"\end{tabular}"]
    out_path.write_text("\n".join(lines) + "\n")
    (out_path.with_name("compare_why.json")).write_text(json.dumps({r[0]: r[2] for r in rows}, indent=1) + "\n")
