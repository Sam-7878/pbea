"""Task 207 W06.2 evidence: self-test results -> numbers_207 values and a table.
Loaded by make_evidence_207.py (build(v, R207, OUT)). Missing tests are skipped.
"""
import json
import pathlib
import re
import statistics
import sys
from collections import defaultdict

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "p205"))
from make_numbers import fmt  # noqa: E402


def build(v, r207, out):
    d = r207 / "raw/selftest"
    done = {}
    log = d / "canon_test.log"
    if log.exists():
        m = re.search(r"test result: (\w+)\. (\d+) passed; (\d+) failed", log.read_text())
        if m:
            v["st.canon.passed"], v["st.canon.failed"] = m.group(2), m.group(3)
            v["st.canon.attempt1.failed"] = "3" if (d / "canon_test_attempt1.log").exists() else "0"
            done["canon"] = m.group(1)
    race = d / "race_summary.json"
    if race.exists():
        s = json.loads(race.read_text())
        tot = lambda k: sum(r[k] for r in s["runs"])  # noqa: E731
        for k in ("messages", "requests", "reloads", "commits", "rejects_mismatch", "violation_identity", "violation_permission"):
            v[f"st.race.{k.replace('_', '')}"] = fmt(tot(k))
        done["race"] = s["total_violations"]
    flap = d / "flap.jsonl"
    if flap.exists():
        rows = [json.loads(x) for x in flap.read_text().splitlines() if x.strip()]
        cells = defaultdict(list)
        for r in rows:
            cells[(r["mode"], r["flip_ms"], r["t_end_ms"])].append(r)
        lines = [r"\begin{tabular}{lrrrrrrr}", r"\toprule",
                 r"Mode & Flip (ms) & Trial (s) & Flips & Replacements & Max. repl. & AF & SF\\", r"\midrule"]
        for (mode, flip, t_end), rs in sorted(cells.items(), key=lambda kv: (kv[0][2], kv[0][1], kv[0][0])):
            def med(k, rs=rs):
                x = statistics.median(r[k] for r in rs)
                return int(x) if float(x).is_integer() else x
            key = f"st.flap.{mode}.f{flip}.t{t_end // 1000}"
            v[f"{key}.trials"] = fmt(len(rs))
            v[f"{key}.flips"] = fmt(med("flips"))
            v[f"{key}.repl"] = fmt(med("replacements"))
            v[f"{key}.replmax"] = fmt(max(r["replacements"] for r in rs))
            v[f"{key}.af"] = fmt(med("AF"))
            v[f"{key}.sf"] = fmt(sum(r["SF"] for r in rs))
            v[f"{key}.missev"] = fmt(sum(r["missing_evidence"] for r in rs))
            lines.append(f"{'token bucket' if mode == 'bucket' else 'retry cap only'} & {flip} & {t_end // 1000} & "
                         f"{fmt(med('flips'))} & {fmt(med('replacements'))} & {fmt(max(r['replacements'] for r in rs))} & "
                         f"{fmt(med('AF'))} & {fmt(sum(r['SF'] for r in rs))}" + r"\\")
        lines += [r"\bottomrule", r"\end{tabular}"]
        (out / "selftest_flap.tex").write_text("\n".join(lines) + "\n")
        v["st.flap.sf.total"] = fmt(sum(r["SF"] for r in rows))
        v["st.flap.trials"] = fmt(len(rows))
        b = rows[0].get("bucket") or next((r["bucket"] for r in rows if r.get("bucket")), None)
        if b:
            v["st.flap.bucket.capacity"], v["st.flap.bucket.refillms"] = fmt(b["capacity"]), fmt(b["refill_ms"])
        done["flap"] = len(rows)
    fz = d / "fuzz_summary.json"
    if fz.exists():
        s = json.loads(fz.read_text())
        for t in s["targets"]:
            k = t["name"].replace("_", "")
            v[f"st.fuzz.{k}.hours"] = fmt(t["seconds"] / 3600, 1)
            v[f"st.fuzz.{k}.execs"] = fmt(t["executions"])
            v[f"st.fuzz.{k}.crashes"] = fmt(t["crashes"])
            v[f"st.fuzz.{k}.findings"] = fmt(t["crashes"] + t.get("timeouts", 0) + t.get("ooms", 0))
            v[f"st.fuzz.{k}.corpus"] = fmt(t.get("corpus_files", 0))
        v["st.fuzz.targets"] = fmt(len(s["targets"]))
        v["st.fuzz.execs.total"] = fmt(sum(t["executions"] for t in s["targets"]))
        # crashes, hangs (per-input timeout) and out-of-memory inputs: everything libFuzzer reports as a finding
        v["st.fuzz.crashes.total"] = fmt(sum(t["crashes"] + t.get("timeouts", 0) + t.get("ooms", 0) for t in s["targets"]))
        done["fuzz"] = len(s["targets"])
    return done
