"""Task 209 W01.3 evidence: mapper size (generated/mapper_loc.json from mapper_loc.py).
Values: map9.loc.translation, map9.loc.install. Loaded by make_evidence_209.py."""
import json


def build(v, r209, out):
    p = r209 / "generated/mapper_loc.json"
    if not p.exists():
        return {"mapper": "no mapper_loc.json"}
    m = json.loads(p.read_text())
    v["map9.loc.translation"] = str(m["boundaries"]["translation"]["lines"])
    v["map9.loc.install"] = str(m["boundaries"]["with_install"]["lines"])
    return {"mapper": "ok"}
