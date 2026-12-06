#!/usr/bin/env python3
"""Render every page of the built manuscripts for visual QA into git-ignored
local storage (paper images are not committed or pushed).

usage: render_qa.py [DPI]   (default 60) -> projects/pbea/papers/build/205_preprint_electronics/qa_<edition>/page-NN.png
"""
import os
import pathlib
import shutil
import subprocess
import sys

REPO = pathlib.Path(__file__).resolve().parents[4]
LOCAL = REPO / "projects/pbea/papers/build" / os.environ.get("PBEA_TASK", "205_preprint_electronics")
dpi = sys.argv[1] if len(sys.argv) > 1 else "60"
import re  # noqa: E402
N = re.match(r"\d+", os.environ.get("PBEA_TASK", "205_preprint_electronics")).group(0)
for pdf, ed in ((f"pbea_{N}_preprint.pdf", "qa_preprints"), (f"pbea_{N}_electronics.pdf", "qa_electronics"),
                (f"pbea_{N}_korean.pdf", "qa_korean")):
    src = LOCAL / "output" / pdf
    if not src.exists():
        continue
    out = LOCAL / ed
    shutil.rmtree(out, ignore_errors=True)
    out.mkdir(parents=True)
    subprocess.run(["pdftoppm", "-r", dpi, "-png", str(src), str(out / "page")], check=True)
    print(ed, len(list(out.glob("page-*.png"))), "pages ->", out)
