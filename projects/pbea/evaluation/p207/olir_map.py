#!/usr/bin/env python3
"""Task 207 W06.3: ISO/IEC 27001:2022 elements for the SP 800-53 Rev. 5 controls of
the compliance table, read from NIST's direct OLIR crosswalk
("SP 800-53 Rev. 5 to ISO/IEC 27001:2022", 2023-10-12 update; one sheet per
control family, column A = 800-53 control, column D = ISO/IEC 27001:2022
element). Elements starting with "A." are Annex A controls; the others are
clauses of the main body (e.g. 8.1, 9.3.3). A control row with an empty column D
means the crosswalk lists no ISO element for the base control. The file gives no
relationship type or strength for these rows (columns F and G are empty), so the
manuscript states "listed by the crosswalk", not equivalence or compliance.

usage: olir_map.py OLIR_XLSX OUT_JSON
"""
from __future__ import annotations

import hashlib
import json
import re
import sys
import zipfile
import xml.etree.ElementTree as ET

NS = {"m": "http://schemas.openxmlformats.org/spreadsheetml/2006/main"}
# controls of the compliance table (shared/sections/discussion.tex, tab:compliance)
TABLE = {"AC-3": "AC-03", "AC-6": "AC-06", "CM-7": "CM-07", "SC-39": "SC-39", "CM-2": "CM-02", "CM-3": "CM-03",
         "CM-6": "CM-06", "SC-24": "SC-24", "SI-17": "SI-17", "SI-7": "SI-07", "SI-10": "SI-10", "AU-2": "AU-02",
         "AU-3": "AU-03", "AU-12": "AU-12", "AU-9": "AU-09", "AC-4": "AC-04"}


def rows(path):
    z = zipfile.ZipFile(path)
    ss = ET.fromstring(z.read("xl/sharedStrings.xml"))
    strs = ["".join(t.text or "" for t in si.iter("{%s}t" % NS["m"])) for si in ss.findall("m:si", NS)]
    for name in sorted(n for n in z.namelist() if re.match(r"xl/worksheets/sheet\d+\.xml$", n)):
        for r in ET.fromstring(z.read(name)).iter("{%s}row" % NS["m"]):
            vals = {}
            for cel in r.findall("m:c", NS):
                col = re.match(r"[A-Z]+", cel.get("r")).group(0)
                v = cel.find("m:v", NS)
                if v is not None:
                    vals[col] = strs[int(v.text)] if cel.get("t") == "s" else v.text
            yield vals


def key(e):
    return [int(x) if x.isdigit() else x for x in re.split(r"[.]", e)]


def main():
    src, out = sys.argv[1], sys.argv[2]
    want = {v: k for k, v in TABLE.items()}
    found = {k: {"rows": 0, "elements": set(), "relationship": set(), "strength": set()} for k in TABLE}
    for r in rows(src):
        a = (r.get("A") or "").strip()
        if a not in want:
            continue
        f = found[want[a]]
        f["rows"] += 1
        d = (r.get("D") or "").strip()
        if d:
            f["elements"].add(d)
        for col, fld in (("F", "relationship"), ("G", "strength")):
            if (r.get(col) or "").strip():
                f[fld].add(r[col].strip())
    res = {}
    for ctl, f in found.items():
        els = sorted(f["elements"], key=lambda e: (e.startswith("A."), key(e.removeprefix("A."))))
        res[ctl] = {"crosswalk_rows": f["rows"], "iso27001_2022": els,
                    "annex_a": [e for e in els if e.startswith("A.")], "clauses": [e for e in els if not e.startswith("A.")],
                    "comments": sorted(f["relationship"]), "strength": sorted(f["strength"])}
    missing = [c for c, f in found.items() if f["rows"] == 0]
    if missing:
        sys.exit(f"controls not present in the crosswalk: {missing}")
    sha = hashlib.sha256(open(src, "rb").read()).hexdigest()
    json.dump({"source": src.split("/")[-1], "source_sha256": sha,
               "note": __doc__.split("\n\n")[0].replace("\n", " "), "controls": res},
              open(out, "w"), indent=1)
    print(json.dumps({c: r["iso27001_2022"] for c, r in res.items()}))


if __name__ == "__main__":
    main()
