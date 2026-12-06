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
# PBEA_TASK selects the results/build folder (default 205; later tasks reuse these tools).
RES = REPO / "projects/pbea/results" / os.environ.get("PBEA_TASK", "205_preprint_electronics")
# Rendered manuscripts stay in the git-ignored papers/build folder (not pushed to GitHub).
LOCAL = REPO / "projects/pbea/papers/build" / os.environ.get("PBEA_TASK", "205_preprint_electronics")
# Output PDFs carry the task number and edition (e.g. pbea_207_korean.pdf), not "main".
TASKNO = re.match(r"\d+", os.environ.get("PBEA_TASK", "205_preprint_electronics")).group(0)
EDITIONS = {"preprints": f"pbea_{TASKNO}_preprint", "mdpi_electronics": f"pbea_{TASKNO}_electronics",
            "korean": f"pbea_{TASKNO}_korean"}
# Task 206: Supplementary Materials (cross-referenced with xr) are built before
# and again after the editions when the folder exists.
if (PAPER / "supplement/main.tex").exists():
    EDITIONS = {"supplement": f"pbea_{TASKNO}_supplement", **EDITIONS}
# PBEA_EDITIONS="dir:pdfname,..." builds other edition folders (e.g. frozen snapshots) instead.
if os.environ.get("PBEA_EDITIONS"):
    EDITIONS = dict(x.split(":", 1) for x in os.environ["PBEA_EDITIONS"].split(","))


# Extra TeX tree: official Ubuntu texlive-plain-generic (soul.sty for the MDPI
# class) extracted without root under /tmp/pbea-tex-tree; system TeX unchanged.
# The same tree holds texlive-lang-korean, texlive-luatex (luatexko, luaotfload)
# and fonts-nanum for the Korean reading edition. Restored automatically.
TREE = pathlib.Path("/tmp/pbea-tex-tree")
EXTRA_TEX = TREE / "usr/share/texlive/texmf-dist"
DEBS = ("texlive-plain-generic", "texlive-lang-korean", "texlive-luatex", "fonts-nanum")


def ensure_tex_tree():
    if (EXTRA_TEX / "tex/luatex/luatexko/luatexko.sty").exists() and (TREE / "usr/share/fonts/truetype/nanum").exists() \
            and list(EXTRA_TEX.glob("tex/generic/soul/soul.sty")):
        return
    d = pathlib.Path("/tmp/pbea-tex-debs")
    d.mkdir(parents=True, exist_ok=True)
    subprocess.run(["apt-get", "download", *DEBS], cwd=d, check=True)
    for deb in d.glob("*.deb"):
        subprocess.run(["dpkg-deb", "-x", str(deb), str(TREE)], check=True)


ensure_tex_tree()
ENV = dict(os.environ)
ENV["TEXINPUTS"] = f".:{EXTRA_TEX}/tex//:"
ENV["LUAINPUTS"] = f".:{EXTRA_TEX}/tex//:{EXTRA_TEX}/scripts//:"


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
        "rerun_needed": "Rerun to get" in logtext or "Label(s) may have changed" in logtext,
    }


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--final", action="store_true")
    ap.add_argument("--only")
    a = ap.parse_args()
    (RES / "logs").mkdir(parents=True, exist_ok=True)
    (LOCAL / "output").mkdir(parents=True, exist_ok=True)
    summary = {}
    order = list(EDITIONS.items())
    if "supplement" in EDITIONS and not a.only:
        order.append(("supplement", EDITIONS["supplement"]))
    for ed, pdfname in order:
        if a.only and a.only != ed:
            continue
        cwd = PAPER / ed
        job = "main"
        pre = r"\PBEAfinaltrue" if a.final else ""
        engine = "lualatex" if ed == "korean" else "pdflatex"
        if ed == "korean":
            subprocess.run([sys.executable, str(cwd / "assemble.py"), *map(str, sorted((cwd / "sections").glob("*.src.tex")))], check=True)
        tex_cmd = [engine, "-interaction=nonstopmode", "-halt-on-error", "-file-line-error", "-jobname", job,
                   (r"\AtBeginDocument{" + pre + "}" if pre else "") + r"\input{main.tex}"]
        for ext in ("aux", "bbl", "blg", "out", "toc", "lol", "log"):
            (cwd / f"{job}.{ext}").unlink(missing_ok=True)
        with (RES / "logs" / f"build_{ed.replace('/', '_')}.log").open("w") as log:
            codes = [run(tex_cmd, cwd, log), run(["bibtex", job], cwd, log), run(tex_cmd, cwd, log), run(tex_cmd, cwd, log)]
            # Task 208 W01.2: rerun until cross-references settle (at most 5 LaTeX passes after bibtex)
            for _ in range(3):
                lt = (cwd / f"{job}.log").read_text(errors="replace") if (cwd / f"{job}.log").exists() else ""
                if "Rerun to get" not in lt and "Label(s) may have changed" not in lt:
                    break
                codes.append(run(tex_cmd, cwd, log))
        logtext = (cwd / f"{job}.log").read_text(errors="replace") if (cwd / f"{job}.log").exists() else ""
        blg = (cwd / f"{job}.blg").read_text(errors="replace") if (cwd / f"{job}.blg").exists() else ""
        c = checks(logtext, blg)
        c["exit_codes"] = codes
        ok = all(x == 0 for x in (codes[0], *codes[2:])) and (cwd / f"{job}.pdf").exists()
        c["built"] = ok
        if ok:
            shutil.copyfile(cwd / f"{job}.pdf", LOCAL / "output" / f"{pdfname}.pdf")
            pages = subprocess.run(["pdfinfo", str(cwd / f"{job}.pdf")], capture_output=True, text=True).stdout
            # keep no anonymous main.pdf next to the sources: the same file under its distinct name
            (cwd / f"{job}.pdf").replace(cwd / f"{pdfname}.pdf")
            m = re.search(r"Pages:\s+(\d+)", pages)
            c["pages"] = int(m.group(1)) if m else None
            mt = re.search(r"^Title:\s*(.*)$", pages, re.M)
            c["pdf_title"] = mt.group(1).strip() if mt else ""
            c["latex_passes"] = len(codes) - 1
        shutil.copyfile(cwd / f"{job}.log", RES / "logs" / f"latex_{ed.replace('/', '_')}.log") if (cwd / f"{job}.log").exists() else None
        summary[ed] = c
    (RES / "logs" / ("build_summary.json" if not os.environ.get("PBEA_EDITIONS") else "build_summary_" + "_".join(EDITIONS.values()) + ".json")).write_text(json.dumps(summary, indent=1) + "\n")
    print(json.dumps(summary, indent=1))
    if not all(s["built"] for s in summary.values()):
        sys.exit(1)


if __name__ == "__main__":
    main()
