"""Task 208 W02.3(3)/W04 evidence: T-flap on the transition plane and the keyed chain.
Inputs raw/selftest/flap_transition.jsonl[.gz], raw/selftest/keyed/{keyed_tamper,keyed_overhead}.jsonl.
Outputs tex/flap_transition.tex, tex/keyed_chain.tex and values ft.*, kc.*.
Loaded by make_evidence_208.py (build(v, R208, OUT)).
"""
import json
import pathlib
import statistics
import sys
from collections import defaultdict

HERE = pathlib.Path(__file__).resolve().parent
for d in ("p205", "p206", "p208"):
    sys.path.insert(0, str(HERE.parent / d))
from make_numbers import fmt  # noqa: E402
from rawio import exists, lines  # noqa: E402
from blame_analysis import analyze as analyze_blame  # noqa: E402

LAB = {"pheal-cap": "P-heal (retry cap)", "pheal-nb-cap": "P-heal-nb (retry cap)", "pheal-nb-bucket": "P-heal-nb (token bucket)"}
CASES = {"T0": "untampered", "T1": "modify a record", "T2": "delete a record", "T3": "swap two records",
         "T4": "truncate the tail", "T5": "modify and recompute later hashes", "T6": "insert a forged record and recompute"}


def med(xs):
    x = statistics.median(xs)
    return int(x) if float(x).is_integer() else x


def flap(v, r208, out):
    p = r208 / "raw/selftest/flap_transition.jsonl"
    if not exists(p):
        return None
    rows = list(lines(p))
    summ = [r for r in rows if r["type"] == "summary"]
    blame = analyze_blame(r for r in rows if r["type"] == "request")
    cells = defaultdict(list)
    for r in summ:
        cells[(r["mode"], r["flip_ms"], r["t_end_ms"])].append(r)
    lines_ = [r"\begin{tabular}{lrrrrrrr}", r"\toprule",
              r"Mode & Flip (ms) & Trial (s) & Replacements & Max. repl. & AF & SF & Quarantined (deployment)\\", r"\midrule"]
    for mode in LAB:
        for t_end in (1000, 5000):
            for flip in (50, 200):
                rs = cells.get((mode, flip, t_end))
                if not rs:
                    continue
                b = blame.get(f"flap-f{flip}-t{t_end}|{mode}", {})
                qd = b.get("quarantined_by_cause", {}).get("deployment", 0)
                key = f"ft.{mode.replace('-', '')}.f{flip}.t{t_end // 1000}"
                vals = {"trials": len(rs), "repl": med([r["replacements"] for r in rs]),
                        "replmax": max(r["replacements"] for r in rs), "af": med([r["AF"] for r in rs]),
                        "sf": sum(r["SF"] for r in rs), "qdep": qd, "broad": b.get("misblame_broad", 0),
                        "missev": sum(r["missing_evidence"] for r in rs)}
                for k, x in vals.items():
                    v[f"{key}.{k}"] = fmt(x)
                lines_.append(f"{LAB[mode]} & {flip} & {t_end // 1000} & {fmt(vals['repl'])} & {fmt(vals['replmax'])} & "
                              f"{fmt(vals['af'])} & {fmt(vals['sf'])} & {fmt(qd)}" + r"\\")
    lines_ += [r"\bottomrule", r"\end{tabular}"]
    (out / "flap_transition.tex").write_text("\n".join(lines_) + "\n")
    v["ft.trials"] = fmt(len(summ))
    v["ft.sf.total"] = fmt(sum(r["SF"] for r in summ))
    return len(summ)


def keyed(v, r208, out):
    d = r208 / "raw/selftest/keyed"
    if not (d / "keyed_tamper.jsonl").exists():
        return None
    rows = [json.loads(x) for x in (d / "keyed_tamper.jsonl").read_text().splitlines() if x.strip()]
    lines_ = [r"\begin{tabular}{lrrr}", r"\toprule",
              r"Tampering (no key) & Unkeyed chain & Keyed chain & Keyed chain + anchor\\", r"\midrule"]
    for cid, label in CASES.items():
        rs = [r for r in rows if r["case"] == cid]
        det = {k: sum(not r[k]["ok"] for r in rs) for k in ("unkeyed_chain_only", "keyed_no_anchor", "keyed_with_anchor")}
        for k, x in det.items():
            v[f"kc.{cid}.{k.replace('_', '')}"] = fmt(x)
        v[f"kc.{cid}.trials"] = fmt(len(rs))
        lines_.append(f"{cid} {label} & {det['unkeyed_chain_only']}/{len(rs)} & {det['keyed_no_anchor']}/{len(rs)} & "
                      f"{det['keyed_with_anchor']}/{len(rs)}" + r"\\")
    lines_ += [r"\bottomrule", r"\end{tabular}"]
    (out / "keyed_chain.tex").write_text("\n".join(lines_) + "\n")
    ovp = d / "keyed_overhead.jsonl"
    if ovp.exists():
        ov = [json.loads(x) for x in ovp.read_text().splitlines() if x.strip()]
        on = [r["worker_elapsed_median_ns"] for r in ov if r["setting"] == "chain_on"]
        ky = [r for r in ov if r["setting"] == "keyed"]
        v["kc.worker.chainon.us"] = fmt(statistics.median(on) / 1000, 2)
        v["kc.worker.keyed.us"] = fmt(statistics.median([r["worker_elapsed_median_ns"] for r in ky]) / 1000, 2)
        v["kc.signer.hmac.us"] = fmt(statistics.median([r["signer_hmac_median_ns"] for r in ky]) / 1000, 2)
        v["kc.signer.rtt.us"] = fmt(statistics.median([r["signer_roundtrip_median_ns"] for r in ky]) / 1000, 1)
        v["kc.blocks"] = fmt(len(ky))
    return len(rows)


def build(v, r208, out):
    return {"flap_transition": flap(v, r208, out), "keyed_chain": keyed(v, r208, out)}
