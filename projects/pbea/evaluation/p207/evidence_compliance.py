"""Task 207 W06.3 evidence: CSF 2.0 subcategories for the SP 800-53 controls of
the compliance table, from NIST's CSF 2.0 informative references
(generated/compliance_csf2.json, made by compliance_map.py). ISO/IEC
27001:2022 Annex A numbers are emitted only from the direct NIST OLIR
crosswalk file, if it has been placed in raw/compliance/ (see its README).
Loaded by make_evidence_207.py (build(v, R207, OUT)).
"""
import json
import pathlib

GROUPS = {  # rows of tab:compliance -> controls
    "acthree": ["AC-3"], "acsix": ["AC-6", "CM-7"], "scthirtynine": ["SC-39"], "cm": ["CM-2", "CM-3", "CM-6"],
    "scfail": ["SC-24", "SI-17"], "si": ["SI-7", "SI-10"], "au": ["AU-2", "AU-3", "AU-12"], "aunine": ["AU-9"],
    "acfour": ["AC-4"],
}


def build(v, r207, out):
    src = r207 / "generated/compliance_csf2.json"
    if not src.exists():
        return {"compliance": "no csf2 mapping"}
    m = json.loads(src.read_text())["controls"]
    for g, ctls in GROUPS.items():
        subs = sorted({s for c in ctls for s in m.get(c, {}).get("csf2_subcategories", [])})
        v[f"cmp.{g}.csf"] = ", ".join(subs) if subs else "none listed"
    direct = sorted((r207 / "raw/compliance").glob("*27001*"))
    v["cmp.iso.direct"] = "yes" if direct else "no"
    return {"compliance": "ok", "iso_direct_crosswalk": [p.name for p in direct]}
