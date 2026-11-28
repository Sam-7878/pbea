"""W02 evidence: heal/plan metrics -> numbers_206 values and tables.
Loaded by make_evidence.py (build(v, R206, OUT))."""
import json
import pathlib
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent / "p205"))
from make_numbers import fmt  # noqa: E402
from analyze_heal import analyze  # noqa: E402
from rawio import exists  # noqa: E402

MODES = ["b3", "p", "pheal", "pplan", "pplan-heal"]
LABEL = {"b3": "B3", "p": "P", "pheal": "P-heal", "pheal-reroute": "P-heal-rr", "pplan": "P-plan", "pplan-heal": "P-plan-heal"}
DRIFT_ROWS = ["A1", "D1", "D2", "D3a", "D3b", "D4", "D5", "D6", "C1", "H1"]
OPS_ROWS = ["O1", "O2", "O3", "O4"]


def n(x, nd=None):
    if x is None:
        return "--"
    if isinstance(x, float) and x.is_integer() and nd is None:
        return fmt(int(x))
    return fmt(x, nd)


def put(v, pre, x):
    v[f"{pre}.trials"] = fmt(x["trials"])
    v[f"{pre}.sf"] = n(x["SF_median"])
    v[f"{pre}.af"] = n(x["AF_median"])
    v[f"{pre}.sftot"] = fmt(x["SF_total"])
    v[f"{pre}.aftot"] = fmt(x["AF_total"])
    v[f"{pre}.emw"] = fmt(x["EM_whole_total"])
    v[f"{pre}.emp"] = fmt(x["EM_plan_total"])
    v[f"{pre}.afwin"] = n(x["af_window_ms_median"], 0)
    v[f"{pre}.afwinpninetyfive"] = n(x["af_window_ms_p95"], 0)
    v[f"{pre}.afcens"] = fmt(x["af_censored_trials"])
    v[f"{pre}.sfwin"] = n(x["sf_window_ms_median"], 0)
    v[f"{pre}.mttr"] = n(x["mttr_ms_median"], 1)
    v[f"{pre}.mttrpninetyfive"] = n(x["mttr_ms_p95"], 1)
    v[f"{pre}.mttrmax"] = n(x["mttr_ms_max"], 1)
    v[f"{pre}.att"] = fmt(x["heal_attempts_total"])
    v[f"{pre}.fail"] = fmt(x["heal_failures_total"])
    v[f"{pre}.exh"] = fmt(x["heal_exhausted_slots"])
    v[f"{pre}.det"] = fmt(x["detections"])
    v[f"{pre}.miss"] = fmt(x["missing_evidence_total"])
    v[f"{pre}.spawn"] = n(x["heal_spawn_to_ready_ms_median"], 1)
    v[f"{pre}.reqs"] = fmt(x["requests_total"])


def drift_table(m, out_path):
    lines = [r"\begin{tabular}{l" + "c" * len(MODES) + "r}", r"\toprule",
             "Scen. & " + " & ".join(LABEL[x] for x in MODES) + r" & MTTR (ms)\\", r"\midrule"]
    for sc in DRIFT_ROWS:
        if sc not in m["cells"]:
            continue
        c = m["cells"][sc]
        cells = [f"{n(c[x]['SF_median'])}/{n(c[x]['AF_median'])}" if x in c else "--" for x in MODES]
        mt = c.get("pheal", {}).get("mttr_ms_median")
        mt_s = n(mt, 1) if mt is not None else ("fail" if c.get("pheal", {}).get("heal_exhausted_slots") else "--")
        lines.append(f"{sc} & " + " & ".join(cells) + f" & {mt_s}" + r"\\")
    lines += [r"\bottomrule", r"\end{tabular}"]
    out_path.write_text("\n".join(lines) + "\n")


def ops_table(m, out_path):
    lines = [r"\begin{tabular}{l" + "c" * len(MODES) + "}", r"\toprule",
             "Scen. & " + " & ".join(LABEL[x] for x in MODES) + r"\\", r"\midrule"]
    for sc in OPS_ROWS:
        if sc not in m["cells"]:
            continue
        c = m["cells"][sc]
        cells = []
        for x in MODES:
            y = c[x]
            win = y["sf_window_ms_median"] if y["SF_median"] else y["af_window_ms_median"]
            kind = "SF" if y["SF_median"] else "AF"
            cells.append(f"{kind} {n(y['SF_median'] or y['AF_median'])} ({n(win, 0)} ms)" if (y["SF_median"] or y["AF_median"]) else "0")
        lines.append(f"{sc} & " + " & ".join(cells) + r"\\")
    lines += [r"\bottomrule", r"\end{tabular}"]
    out_path.write_text("\n".join(lines) + "\n")


def build(v, r206, out):
    gen = r206 / "generated"
    for plat in ("linux", "openbsd"):
        for fam in ("drift", "ops"):
            raw = r206 / "raw/heal" / plat / f"{fam}.jsonl"
            if not exists(raw):
                continue
            m = analyze(raw)
            (gen / f"heal_{fam}_{plat}.json").write_text(json.dumps(m, indent=1, sort_keys=True) + "\n")
            for sc, modes in m["cells"].items():
                for mode, x in modes.items():
                    put(v, f"heal.{plat}.{sc}.{mode}", x)
            v[f"heal.{plat}.{fam}.trials"] = fmt(sum(x["trials"] for d in m["cells"].values() for x in d.values()))
            v[f"heal.{plat}.{fam}.requests"] = fmt(sum(x["requests_total"] for d in m["cells"].values() for x in d.values()))
            if fam == "drift":
                drift_table(m, out / f"heal_drift_{plat}.tex")
                hm = [x["mttr_ms_median"] for sc, d in m["cells"].items() for md, x in d.items()
                      if md in ("pheal", "pplan-heal") and x["mttr_ms_median"] is not None]
                if hm:
                    v[f"heal.{plat}.mttr.min"] = n(min(hm), 1)
                    v[f"heal.{plat}.mttr.max"] = n(max(hm), 1)
                sf_heal = sum(x["SF_total"] for sc, d in m["cells"].items() if sc != "C1" for md, x in d.items() if md != "b3")
                v[f"heal.{plat}.sf.boundmodes.noncone"] = fmt(sf_heal)
            else:
                ops_table(m, out / f"heal_ops_{plat}.tex")
