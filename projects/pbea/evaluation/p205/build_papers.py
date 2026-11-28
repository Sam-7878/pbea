#!/usr/bin/env python3
"""W01: build the Preprints.org and MDPI Electronics editions from the shared
body with one command (pdflatex -> bibtex -> pdflatex x2), save logs, copy PDFs
to the results folder, and run basic log checks.

usage: build_papers.py [--final] [--only preprints|mdpi_electronics]
--final aborts if any \\AuthorTODO remains (author gates unresolved).
"""
from __future__ import annotations

import argparse
import json
import os
import pathlib
import re
import shutil
import subprocess
import sys

HERE = pathlib.Path(__file__).resolve().parent
REPO = HERE.parents[3]
PAPER = REPO / "projects/pbea/papers"
RES = REPO / "projects/pbea/results/205_preprint_electronics"
# Rendered manuscripts stay in the git-ignored papers/build folder (not pushed to GitHub).
LOCAL = REPO / "projects/pbea/papers/build/205_preprint_electronics"
EDITIONS = {"preprints": "PBEA_preprint", "mdpi_electronics": "PBEA_electronics"}


# Extra TeX tree: official Ubuntu texlive-plain-generic (soul.sty for the MDPI
# class) extracted without root under /tmp/pbea-tex-tree; system TeX unchanged.
EXTRA_TEX = pathlib.Path("/tmp/pbea-tex-tree/usr/share/texlive/texmf-dist")
ENV = dict(os.environ)
if EXTRA_TEX.exists():
    ENV["TEXINPUTS"] = f".:{EXTRA_TEX}/tex//:"


def run(cmd, cwd, log):
    r = subprocess.run(cmd, cwd=cwd, capture_output=True, text=True, errors="replace", env=ENV)
    log.write(f"$ {' '.join(cmd)}\n{r.stdout[-20000:]}\n{r.stderr[-5000:]}\nexit={r.returncode}\n")
    return r.returncode


def checks(logtext, blg):
    return {
        "overfull_hbox": len(re.findall(r"Overfull \\hbox", logtext)),
        "underfull_hbox": len(re.findall(r"Underfull \\hbox", logtext)),
        "undefined_references": len(re.findall(r"LaTeX Warning: Reference .* undefined", logtext)),
        "undefined_citations": len(re.findall(r"Citation .* undefined", logtext)),
        "missing_values": sorted(set(re.findall(r"Missing value ([^\s.]+)", logtext))),
        "author_todo_rendered": "AUTHOR TO CONFIRM" in logtext or None,
        "bibtex_warnings": len(re.findall(r"^Warning--", blg, re.M)),
        "rerun_needed": "Rerun to get" in logtext,
    }


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--final", action="store_true")
    ap.add_argument("--only")
    a = ap.parse_args()
    (RES / "logs").mkdir(parents=True, exist_ok=True)
    (LOCAL / "output").mkdir(parents=True, exist_ok=True)
    summary = {}
    for ed, pdfname in EDITIONS.items():
        if a.only and a.only != ed:
            continue
        cwd = PAPER / ed
        job = "main"
        pre = r"\PBEAfinaltrue" if a.final else ""
        tex_cmd = ["pdflatex", "-interaction=nonstopmode", "-halt-on-error", "-file-line-error", "-jobname", job,
                   (r"\AtBeginDocument{" + pre + "}" if pre else "") + r"\input{main.tex}"]
        for ext in ("aux", "bbl", "blg", "out", "toc", "lol", "log"):
            (cwd / f"{job}.{ext}").unlink(missing_ok=True)
        with (RES / "logs" / f"build_{ed}.log").open("w") as log:
            codes = [run(tex_cmd, cwd, log), run(["bibtex", job], cwd, log), run(tex_cmd, cwd, log), run(tex_cmd, cwd, log)]
        logtext = (cwd / f"{job}.log").read_text(errors="replace") if (cwd / f"{job}.log").exists() else ""
        blg = (cwd / f"{job}.blg").read_text(errors="replace") if (cwd / f"{job}.blg").exists() else ""
        c = checks(logtext, blg)
        c["exit_codes"] = codes
        ok = all(x == 0 for x in (codes[0], codes[2], codes[3])) and (cwd / f"{job}.pdf").exists()
        c["built"] = ok
        if ok:
            shutil.copyfile(cwd / f"{job}.pdf", LOCAL / "output" / f"{pdfname}.pdf")
            pages = subprocess.run(["pdfinfo", str(cwd / f"{job}.pdf")], capture_output=True, text=True).stdout
            m = re.search(r"Pages:\s+(\d+)", pages)
            c["pages"] = int(m.group(1)) if m else None
        shutil.copyfile(cwd / f"{job}.log", RES / "logs" / f"latex_{ed}.log") if (cwd / f"{job}.log").exists() else None
        summary[ed] = c
    (RES / "logs" / "build_summary.json").write_text(json.dumps(summary, indent=1) + "\n")
    print(json.dumps(summary, indent=1))
    if not all(s["built"] for s in summary.values()):
        sys.exit(1)


if __name__ == "__main__":
    main()
