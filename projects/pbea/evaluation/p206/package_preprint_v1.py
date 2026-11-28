#!/usr/bin/env python3
"""W01: Preprints.org LaTeX zip of the frozen preprint v1 snapshot, with a
standalone build check from the extracted zip.

usage: package_preprint_v1.py
-> results/206_electronics_hardening/packages/preprint_v1.zip (git-ignored)
   and package_preprint_v1.json (hashes, build check).
Build artifacts, secrets, and model files are never packaged.
"""
from __future__ import annotations

import hashlib
import json
import pathlib
import re
import shutil
import subprocess
import tempfile
import zipfile

HERE = pathlib.Path(__file__).resolve().parent
REPO = HERE.parents[3]
SNAP = REPO / "projects/pbea/papers/snapshots/preprint_v1"
RES = REPO / "projects/pbea/results/206_electronics_hardening"
PDF = REPO / "projects/pbea/papers/build/206_electronics_hardening/output/PBEA_preprint_v1.pdf"
SKIP_SUFFIX = {".aux", ".log", ".bbl", ".blg", ".out", ".toc", ".synctex", ".fls", ".fdb_latexmk"}
FORBIDDEN = ("local_security", ".ssh", "id_ed25519", ".gguf", "open_bsd_connection", ".env")


def sha(p: pathlib.Path) -> str:
    return hashlib.sha256(p.read_bytes()).hexdigest()


def members():
    for f in sorted(SNAP.rglob("*")):
        if not f.is_file():
            continue
        rel = f.relative_to(SNAP)
        if f.suffix in SKIP_SUFFIX or rel.as_posix() == "preprints/main.pdf":
            continue
        assert not any(x in rel.as_posix() for x in FORBIDDEN), rel
        yield f, rel


def main():
    out_dir = RES / "packages"
    out_dir.mkdir(parents=True, exist_ok=True)
    out = out_dir / "preprint_v1.zip"
    files = list(members())
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as z:
        for f, rel in files:
            zi = zipfile.ZipInfo(rel.as_posix(), date_time=(2026, 11, 28, 0, 0, 0))
            zi.compress_type = zipfile.ZIP_DEFLATED
            z.writestr(zi, f.read_bytes())
    with tempfile.TemporaryDirectory(prefix="pbea206-zip-") as tmp:
        with zipfile.ZipFile(out) as z:
            z.extractall(tmp)
        cwd = pathlib.Path(tmp) / "preprints"
        cmds = [["pdflatex", "-interaction=nonstopmode", "-halt-on-error", "main.tex"], ["bibtex", "main"],
                ["pdflatex", "-interaction=nonstopmode", "-halt-on-error", "main.tex"],
                ["pdflatex", "-interaction=nonstopmode", "-halt-on-error", "main.tex"]]
        codes = [subprocess.run(c, cwd=cwd, capture_output=True).returncode for c in cmds]
        log = (cwd / "main.log").read_text(errors="replace")
        pages = re.search(r"Output written on main\.pdf \((\d+) pages", log)
        check = {"exit_codes": codes, "builds_standalone": all(c == 0 for c in codes),
                 "undefined_references": len(re.findall(r"LaTeX Warning: (?:Reference|Citation) .* undefined", log)),
                 "overfull_hbox": len(re.findall(r"Overfull \\hbox", log)),
                 "pages": int(pages.group(1)) if pages else None}
    report = {"zip": {"path": str(out.relative_to(REPO)), "sha256": sha(out), "bytes": out.stat().st_size, "files": len(files)},
              "pdf": {"path": str(PDF.relative_to(REPO)), "sha256": sha(PDF), "bytes": PDF.stat().st_size} if PDF.exists() else None,
              "standalone_build": check,
              "source_commit": subprocess.check_output(["git", "-C", str(REPO), "rev-parse", "HEAD"], text=True).strip()}
    (out_dir / "package_preprint_v1.json").write_text(json.dumps(report, indent=1) + "\n")
    print(json.dumps(report, indent=1))


if __name__ == "__main__":
    main()
