"""Task 207 W06.3 evidence: CSF 2.0 subcategories for the SP 800-53 controls of
the compliance table, from NIST's CSF 2.0 informative references
(generated/compliance_csf2.json, made by compliance_map.py). ISO/IEC
27001:2022 Annex A numbers are emitted only from the direct NIST OLIR
crosswalk file (raw/compliance/, see its README) via olir_map.py. Both mapping
JSON files are regenerated from the raw spreadsheets on every run.
Loaded by make_evidence_207.py (build(v, R207, OUT)).
"""
import json
import pathlib
import subprocess
import sys

HERE = pathlib.Path(__file__).resolve().parent

GROUPS = {  # rows of tab:compliance -> controls
    "acthree": ["AC-3"], "acsix": ["AC-6", "CM-7"], "scthirtynine": ["SC-39"], "cm": ["CM-2", "CM-3", "CM-6"],
    "scfail": ["SC-24", "SI-17"], "si": ["SI-7", "SI-10"], "au": ["AU-2", "AU-3", "AU-12"], "aunine": ["AU-9"],
    "acfour": ["AC-4"],
}


def regenerate(r207):
    raw, gen = r207 / "raw/compliance", r207 / "generated"
    jobs = [("compliance_map.py", raw / "csf2_core_informative_references.xlsx", gen / "compliance_csf2.json")]
    jobs += [("olir_map.py", x, gen / "compliance_iso27001.json") for x in sorted(raw.glob("sp800-53r5-to-iso-27001*.xlsx"))[:1]]
    for script, src, dst in jobs:
        if src.exists():
            subprocess.run([sys.executable, "-I", str(HERE / script), str(src), str(dst)], check=True, capture_output=True)


def build(v, r207, out):
    regenerate(r207)
    src = r207 / "generated/compliance_csf2.json"
    if not src.exists():
        return {"compliance": "no csf2 mapping"}
    m = json.loads(src.read_text())["controls"]
    for g, ctls in GROUPS.items():
        subs = sorted({s for c in ctls for s in m.get(c, {}).get("csf2_subcategories", [])})
        v[f"cmp.{g}.csf"] = ", ".join(subs) if subs else "none listed"
    iso = r207 / "generated/compliance_iso27001.json"
    v["cmp.iso.direct"] = "yes" if iso.exists() else "no"
    if not iso.exists():
        return {"compliance": "ok", "iso_direct_crosswalk": None}
    im = json.loads(iso.read_text())["controls"]
    order = lambda e: (e.startswith("A."), [int(x) if x.isdigit() else x for x in e.removeprefix("A.").split(".")])  # noqa: E731
    for g, ctls in GROUPS.items():
        els = sorted({e for c in ctls for e in im[c]["iso27001_2022"]}, key=order)
        v[f"cmp.{g}.iso"] = ", ".join(els) if els else "none listed"
    v["cmp.iso.controls"] = str(len(im))
    v["cmp.iso.withelements"] = str(sum(1 for c in im.values() if c["iso27001_2022"]))
    return {"compliance": "ok", "iso_direct_crosswalk": json.loads(iso.read_text())["source"]}
