"""Task 208 W02/W03.2 evidence: who is blamed, and what the combined mode buys.

Inputs
  generated/blame_existing.json            (blame_analysis.py over the 205-207 raw)
  raw/blame/linux/{drift,ops}.jsonl[.gz]   (208 campaign: P-heal-nb, D7, P-heal+B5t, 207 modes)
Outputs (generated/tex): blame_existing.tex, blame.tex, combined.tex, heal_outdated.tex; values bl8.*, bx.*
Loaded by make_evidence_208.py (build(v, R208, OUT)).
"""
import json
import pathlib
import sys

HERE = pathlib.Path(__file__).resolve().parent
for d in ("p205", "p206", "p207", "p208"):
    sys.path.insert(0, str(HERE.parent / d))
from make_numbers import fmt  # noqa: E402
from rawio import exists, lines  # noqa: E402
from analyze_baselines import analyze as analyze_bl  # noqa: E402
from blame_analysis import analyze as analyze_blame  # noqa: E402

LAB = {"b3": "B3", "b5t-100": "B5t 0.1\\,s", "b7": "B7", "p": "P", "pheal": "P-heal", "pplan": "P-plan",
       "pheal-nb": "P-heal-nb", "pheal+b5t-100": "P-heal+B5t 0.1\\,s", "pheal+b5t-1000": "P-heal+B5t 1\\,s"}
BLAME_SCEN = ["D7", "D3b", "O1", "D1", "D5"]
BLAME_MODES = ["p", "pheal", "pheal-nb", "b7"]
COMB_SCEN = ["O4", "D1", "D5", "D7", "C1"]
COMB_MODES = ["pheal", "b5t-100", "pheal+b5t-100", "pheal+b5t-1000"]


def hdr(a, b):
    """two-line right-aligned column header"""
    return r"\begin{tabular}[b]{@{}r@{}}" + a + r"\\" + b + r"\end{tabular}"


def t(mode):
    return mode.replace("-", "").replace("+", "x")


def num(x, nd=None):
    if x is None:
        return "--"
    if isinstance(x, float) and x.is_integer() and nd is None:
        return fmt(int(x))
    return fmt(x, nd)


def campaign(r208):
    cells, blame = {}, {}
    for fam in ("drift", "ops"):
        p = r208 / "raw/blame/linux" / f"{fam}.jsonl"
        if not exists(p):
            continue
        cells.update(analyze_bl(p)["cells"])
        blame.update(analyze_blame(lines(p)))
    return cells, blame


def existing_table(ex, v, out):
    """Where existing modes put strikes on requesters for deployment reasons (205-207 raw)."""
    rows = []
    pick = [("207_prof_review/raw/baselines/linux/ops.jsonl.gz", "O1", ["b3", "p", "pheal", "b7"], "207"),
            ("206_electronics_hardening/raw/heal/linux/ops.jsonl.gz", "O1", ["p", "pheal"], "206"),
            ("207_prof_review/raw/baselines/linux/drift.jsonl.gz", "D3b", ["pheal", "b7", "b5t-100"], "207"),
            ("206_electronics_hardening/raw/heal/linux/drift.jsonl.gz", "D3b", ["pheal"], "206"),
            ("207_prof_review/raw/baselines/linux/drift.jsonl.gz", "D4", ["p", "pheal"], "207")]
    for corpus, sc, modes, task in pick:
        for m in modes:
            c = ex["corpora"][corpus][f"{sc}|{m}"]
            q = c["quarantined_by_cause"]
            key = f"bx.{task}.{sc}.{t(m)}"
            vals = {"trials": c["trials"], "broad": c["misblame_broad"], "oldstrikes": c["strikes_outdated_client"],
                    "qdep": q.get("deployment", 0), "qold": q.get("outdated_client", 0),
                    "qrejperm": c["quarantine_rejects_permitted"]}
            for k, x in vals.items():
                v[f"{key}.{k}"] = fmt(x)
            actors = sorted({a for k2 in ("deployment", "outdated_client") for a in c["quarantined_actors_by_cause"].get(k2, [])})
            v[f"{key}.actors"] = ", ".join(f"\\texttt{{{a}}}" for a in actors) or "--"
            rows.append(f"{sc} ({task}) & {LAB.get(m, m)} & {fmt(c['trials'])} & {fmt(c['misblame_broad'])} & "
                        f"{fmt(c['strikes_outdated_client'])} & {fmt(q.get('deployment', 0))} & {fmt(q.get('outdated_client', 0))} & "
                        f"{fmt(c['quarantine_rejects_permitted'])}" + r"\\")
    lines_ = [r"\begin{tabular}{llrrrrrr}", r"\toprule",
              r"Scenario (campaign) & Mode & Trials & Deployment strikes & Outdated-client strikes & "
              r"Quarantined (deployment) & Quarantined (outdated client) & Permitted requests refused in quarantine\\",
              r"\midrule", *rows, r"\bottomrule", r"\end{tabular}"]
    (out / "blame_existing.tex").write_text("\n".join(lines_) + "\n")
    # totals across all included corpora
    tot = {"broad": 0, "qdep": 0, "qold": 0}
    for corpus, cells in ex["corpora"].items():
        for c in cells.values():
            tot["broad"] += c["misblame_broad"]
            tot["qdep"] += c["quarantined_by_cause"].get("deployment", 0)
            tot["qold"] += c["quarantined_by_cause"].get("outdated_client", 0)
    for k, x in tot.items():
        v[f"bx.total.{k}"] = fmt(x)


def build(v, r208, out):
    done = {}
    exj = r208 / "generated/blame_existing.json"
    if exj.exists():
        existing_table(json.loads(exj.read_text()), v, out)
        done["existing"] = "ok"
    cells, blame = campaign(r208)
    if not cells:
        return {**done, "campaign": "no raw data"}
    res = {}
    for sc, modes in cells.items():
        for m, x in modes.items():
            b = blame.get(f"{sc}|{m}", {})
            q = b.get("quarantined_by_cause", {})
            key = f"bl8.{sc}.{t(m)}"
            vals = {"trials": x["trials"], "sf": x["SF_total"], "af": x["AF_total"], "em": x["EM_whole_total"],
                    "afmed": x["AF_median"], "mttr": x["mttr_ms_median"], "afwin": x["af_window_ms_median"],
                    "rah": x.get("rejected_after_heal_total"), "pollus": x.get("poll_cost_us_median"),
                    "broad": b.get("misblame_broad"), "oldrej": b.get("outdated_client_rejects"),
                    "oldstrikes": b.get("strikes_outdated_client"), "qdep": q.get("deployment", 0),
                    "qold": q.get("outdated_client", 0), "qlegit": b.get("quarantined_legit"),
                    "qrejperm": b.get("quarantine_rejects_permitted"), "rejafterheal": b.get("rejects_after_heal")}
            for k, val in vals.items():
                v[f"{key}.{k}"] = num(val, 1 if k in ("mttr", "pollus") else (0 if k == "afwin" else None))
            res.setdefault(sc, {})[m] = vals
    (r208 / "generated/blame_campaign.json").write_text(json.dumps(res, indent=1, sort_keys=True) + "\n")
    # blame table: SF/AF/EM | outdated-client rejections | deployment strikes | legit quarantines | MTTR
    rows = []
    for sc in BLAME_SCEN:
        for m in BLAME_MODES:
            if sc in res and m in res[sc]:
                r = res[sc][m]
                rows.append(f"{sc} & {LAB[m]} & {fmt(r['sf'])}/{fmt(r['af'])}/{fmt(r['em'])} & {fmt(r['oldrej'])} & "
                            f"{fmt(r['broad'])} & {fmt(r['qdep'])}/{fmt(r['qold'])} & {num(r['mttr'], 1)}" + r"\\")
        rows.append(r"\addlinespace")
    lines_ = [r"\begin{tabular}{llrrrrr}", r"\toprule",
              r"Scenario & Mode & SF/AF/EM & " + hdr("Outdated-client", "rejections") + " & " + hdr("Deployment", "strikes") + " & "
              + hdr("Quarantined", "(dep./old)") + " & " + hdr("MTTR", "(ms)") + r"\\",
              r"\midrule", *rows[:-1], r"\bottomrule", r"\end{tabular}"]
    (out / "blame.tex").write_text("\n".join(lines_) + "\n")
    rows = []
    for sc in COMB_SCEN:
        if sc not in res:
            continue
        rows.append(sc + " & " + " & ".join(
            f"{fmt(res[sc][m]['sf'])}/{fmt(res[sc][m]['af'])}/{fmt(res[sc][m]['em'])}" if m in res[sc] else "--"
            for m in COMB_MODES) + r"\\")
    lines_ = [r"\begin{tabular}{l" + "r" * len(COMB_MODES) + "}", r"\toprule",
              "Scenario & " + " & ".join(LAB[m] for m in COMB_MODES) + r"\\", r"\midrule", *rows,
              r"\bottomrule", r"\end{tabular}"]
    (out / "combined.tex").write_text("\n".join(lines_) + "\n")
    # P-heal-nb against P-heal outside the scenarios it was built for (D7, D3b, O1) and outside C1/O4
    other = [sc for sc in res if sc not in ("D7", "D3b", "O1", "C1", "O4", "D4", "A2")]
    nb_sf = sum(res[sc]["pheal-nb"]["sf"] for sc in other)
    nb_em = sum(res[sc]["pheal-nb"]["em"] for sc in other)
    ratios = [res[sc]["pheal-nb"]["af"] / res[sc]["pheal"]["af"] for sc in other if res[sc]["pheal"]["af"]]
    v["bl8.nb.other.scenarios"] = ", ".join(sorted(other))
    v["bl8.nb.other.sf"], v["bl8.nb.other.em"] = fmt(nb_sf), fmt(nb_em)
    v["bl8.nb.other.afratio.min"], v["bl8.nb.other.afratio.max"] = fmt(min(ratios), 2), fmt(max(ratios), 2)
    v["bl8.nb.qlegit.total"] = fmt(sum(res[sc]["pheal-nb"]["qlegit"] or 0 for sc in res))
    v["bl8.nb.broad.total"] = fmt(sum(res[sc]["pheal-nb"]["broad"] or 0 for sc in res))
    order = ["A2", "D1", "D2", "D3a", "D3b", "D4", "D5", "D6", "D7", "C1", "O1", "O2", "O3", "O4"]
    modes = ["b3", "b5t-100", "b7", "p", "pheal", "pplan", "pheal-nb", "pheal+b5t-100", "pheal+b5t-1000"]
    rows = []
    for sc in [s for s in order if s in res]:
        cells_ = []
        for m in modes:
            r = res[sc].get(m)
            if r is None:
                cells_.append("--")
                continue
            sup = []
            if r["oldrej"]:
                sup.append(f"o{fmt(r['oldrej'])}")
            if r["qlegit"]:
                sup.append(f"q{fmt(r['qlegit'])}")
            cells_.append(f"{fmt(r['sf'])}/{fmt(r['af'])}/{fmt(r['em'])}" + (r"\,\textsuperscript{" + ",".join(sup) + "}" if sup else ""))
        rows.append(sc + " & " + " & ".join(cells_) + r"\\")
    lines_ = [r"\begin{tabular}{l" + "r" * len(modes) + "}", r"\toprule",
              "Scenario & " + " & ".join(LAB[m] for m in modes) + r"\\", r"\midrule", *rows, r"\bottomrule", r"\end{tabular}"]
    (out / "blame_full.tex").write_text("\n".join(lines_) + "\n")
    done.update({"campaign_cells": sum(len(x) for x in res.values())})
    return done
