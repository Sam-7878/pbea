#!/usr/bin/env python3
"""Task 207 W06.3: map the SP 800-53 Rev. 5 controls of the compliance table to
NIST CSF 2.0 subcategories using only NIST's published informative references
(CSF 2.0 core download, 'SP 800-53 Rev 5.2.0' entries). ISO/IEC 27001:2022
Annex A controls listed for the same subcategories are recorded as a *derived*
relationship (through CSF 2.0), which NIST does not present as equivalence and
which is not the direct 800-53-to-ISO crosswalk.

usage: compliance_map.py CSF2_XLSX OUT_JSON
"""
from __future__ import annotations

import json
import re
import sys
import zipfile
import xml.etree.ElementTree as ET

NS = {"m": "http://schemas.openxmlformats.org/spreadsheetml/2006/main"}
# controls of the compliance table (shared/sections/discussion.tex, tab:compliance)
TABLE = {"AC-3": ["AC-03"], "AC-6": ["AC-06"], "CM-7": ["CM-07"], "SC-39": ["SC-39"],
         "CM-2": ["CM-02"], "CM-3": ["CM-03"], "CM-6": ["CM-06"], "SC-24": ["SC-24"], "SI-17": ["SI-17"],
         "SI-7": ["SI-07"], "SI-10": ["SI-10"], "AU-2": ["AU-02"], "AU-3": ["AU-03"], "AU-12": ["AU-12"],
         "AU-9": ["AU-09"], "AC-4": ["AC-04"]}


def rows(path):
    z = zipfile.ZipFile(path)
    ss = ET.fromstring(z.read("xl/sharedStrings.xml"))
    strs = ["".join(t.text or "" for t in si.iter("{%s}t" % NS["m"])) for si in ss.findall("m:si", NS)]
    sh = ET.fromstring(z.read("xl/worksheets/sheet2.xml"))
    for r in sh.iter("{%s}row" % NS["m"]):
        vals = {}
        for cel in r.findall("m:c", NS):
            col = re.match(r"[A-Z]+", cel.get("r")).group(0)
            v = cel.find("m:v", NS)
            if v is not None:
                vals[col] = strs[int(v.text)] if cel.get("t") == "s" else v.text
        yield vals


def main():
    src, out = sys.argv[1], sys.argv[2]
    subcats = []
    for r in rows(src):
        sc = (r.get("C") or "").strip()
        m = re.match(r"([A-Z]{2}\.[A-Z]{2}-\d{2})", sc)
        if not m:
            continue
        refs = (r.get("E") or "").splitlines()
        sp = sorted({x.split(":", 1)[1].strip() for x in refs if x.startswith("SP 800-53 Rev 5.2.0:")})
        iso = sorted({x.split("Annex A Controls:", 1)[1].strip() for x in refs
                      if x.startswith("ISO/IEC 27001:2022: Annex A Controls:") and x.split("Annex A Controls:", 1)[1].strip()})
        subcats.append({"id": m.group(1), "text": sc[len(m.group(1)) + 1:].strip(), "sp800_53": sp, "iso27001_annex_a": iso})
    res = {}
    for ctl, keys in TABLE.items():
        hits = [s for s in subcats if any(k in s["sp800_53"] or any(x.startswith(k + "(") for x in s["sp800_53"]) for k in keys)]
        res[ctl] = {"csf2_subcategories": [s["id"] for s in hits],
                    "iso27001_annex_a_derived_via_csf2": sorted({a for s in hits for a in s["iso27001_annex_a"]})}
    json.dump({"source": "results/207_prof_review/raw/compliance/" + src.split("/")[-1], "note": __doc__.split("\n\n")[0].replace("\n", " "), "controls": res,
               "subcategories": subcats}, open(out, "w"), indent=1)
    for ctl, x in res.items():
        print(f"{ctl:6} CSF2: {', '.join(x['csf2_subcategories']) or '-'}")


if __name__ == "__main__":
    main()
