#!/usr/bin/env python3
"""W11/W12: build (1) the Preprints.org LaTeX zip, (2) the reproduction
package, (3) the manifest, and (4) an isolated regeneration check.

usage: package_p205.py [--skip-build-check]
Secrets (local_security/), model weights, and build caches are never packaged.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import pathlib
import re
import shutil
import subprocess
import sys
import tarfile
import zipfile

HERE = pathlib.Path(__file__).resolve().parent
REPO = HERE.parents[3]
PAPER = REPO / "projects/pbea/papers"
RES = REPO / "projects/pbea/results/205_preprint_electronics"
HIST = REPO / "projects/pbea/results/204_Astra_review/generated"
LOCAL = REPO / "projects/pbea/papers/build/205_preprint_electronics"
FORBIDDEN = ("local_security", ".ssh", "id_ed25519", ".gguf", "open_bsd_connection")


def sha(p):
    return hashlib.sha256(pathlib.Path(p).read_bytes()).hexdigest()


def preprint_zip():
    stage = pathlib.Path("/tmp/pbea205-preprint-zip")
    if stage.exists():
        shutil.rmtree(stage)
    (stage / "sections").mkdir(parents=True)
    (stage / "figures").mkdir()
    (stage / "generated/historical").mkdir(parents=True)
    for f in (PAPER / "shared/sections").glob("*.tex"):
        shutil.copy(f, stage / "sections" / f.name)
    for f in (PAPER / "shared/figures").iterdir():
        if f.suffix in (".tex", ".pdf"):
            shutil.copy(f, stage / "figures" / f.name)
    for f in ("macros.tex", "frontmatter.tex", "backmatter.tex", "body.tex", "edition_flags.tex"):
        shutil.copy(PAPER / "shared" / f, stage / f)
    for f in (RES / "generated/tex").glob("*.tex"):
        shutil.copy(f, stage / "generated" / f.name)
    shutil.copy(HIST / "historical_security.tex", stage / "generated/historical/historical_security.tex")
    shutil.copy(PAPER / "references_205.bib", stage / "references_205.bib")
    main = (PAPER / "preprints/main.tex").read_text()
    main = main.replace(r"\newcommand{\PBEAroot}{..}", r"\newcommand{\PBEAroot}{.}")
    repl = {r"\providecommand{\EvidenceDir}{\PBEAroot/../results/205_preprint_electronics/generated/tex}": r"\providecommand{\EvidenceDir}{generated}",
            r"\providecommand{\HistoricalDir}{\PBEAroot/../results/204_Astra_review/generated}": r"\providecommand{\HistoricalDir}{generated/historical}",
            r"\providecommand{\FigDir}{\PBEAroot/shared/figures}": r"\providecommand{\FigDir}{figures}",
            r"\providecommand{\SectionDir}{\PBEAroot/shared/sections}": r"\providecommand{\SectionDir}{sections}",
            r"\providecommand{\SharedDir}{\PBEAroot/shared}": r"\providecommand{\SharedDir}{.}",
            r"\bibliography{\PBEAroot/references_205}": r"\bibliography{references_205}"}
    for a, b in repl.items():
        assert a in main, a
        main = main.replace(a, b)
    (stage / "main.tex").write_text(main)
    # build check inside the flattened tree
    for _ in range(1):
        cmds = [["pdflatex", "-interaction=nonstopmode", "-halt-on-error", "main.tex"], ["bibtex", "main"],
                ["pdflatex", "-interaction=nonstopmode", "-halt-on-error", "main.tex"],
                ["pdflatex", "-interaction=nonstopmode", "-halt-on-error", "main.tex"]]
        ok = all(subprocess.run(c, cwd=stage, capture_output=True).returncode == 0 for c in cmds)
    log = (stage / "main.log").read_text(errors="replace")
    check = {"builds_standalone": ok, "undefined": len(re.findall(r"undefined", log)),
             "overfull": len(re.findall(r"Overfull \\hbox", log))}
    shutil.copy(stage / "main.pdf", LOCAL / "output/preprints_v1_build_check.pdf") if ok else None
    for f in stage.glob("main.*"):
        if f.suffix != ".tex":
            f.unlink()
    out = RES / "packages/preprints_v1.zip"
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as z:
        for f in sorted(stage.rglob("*")):
            if f.is_file():
                assert not any(x in str(f) for x in FORBIDDEN)
                z.write(f, f.relative_to(stage).as_posix())
    return {"path": str(out.relative_to(REPO)), "sha256": sha(out), "files": sum(1 for f in stage.rglob("*") if f.is_file()), **check}


def repro_package():
    head = subprocess.check_output(["git", "-C", str(REPO), "rev-parse", "HEAD"], text=True).strip()
    stage = pathlib.Path("/tmp/pbea205-repro/pbea-205-artifact")
    if stage.parent.exists():
        shutil.rmtree(stage.parent)
    stage.mkdir(parents=True)
    # source at the committed revision (git archive excludes untracked/ignored files)
    src = subprocess.run(["git", "-C", str(REPO), "archive", "--format=tar", head], capture_output=True, check=True).stdout
    (stage.parent / "src.tar").write_bytes(src)
    with tarfile.open(stage.parent / "src.tar") as t:
        t.extractall(stage / "source", filter="data")
    (stage.parent / "src.tar").unlink()
    # results (raw, generated, logs, qa summaries, literature, compliance) without page images and packages
    dst = stage / "source/projects/pbea/results/205_preprint_electronics"
    if dst.exists():
        shutil.rmtree(dst)
    def ignore(d, names):
        return [n for n in names if n in ("packages",) or (n.endswith(".png") and "page-" in n)]
    shutil.copytree(RES, dst, ignore=ignore)
    # manuscript sources (paper/ is git-ignored except selected files)
    pdst = stage / "source/projects/pbea/papers"
    for sub in ("shared", "preprints", "mdpi_electronics", "korean"):
        if (pdst / sub).exists():
            shutil.rmtree(pdst / sub)
        shutil.copytree(PAPER / sub, pdst / sub, ignore=shutil.ignore_patterns("main.aux", "main.log", "main.bbl", "main.blg", "main.out", "main.pdf", "main.lol"))
    shutil.copy(PAPER / "references_205.bib", pdst / "references_205.bib")
    for f in stage.rglob("*"):
        if any(x in str(f) for x in FORBIDDEN):
            raise SystemExit(f"forbidden content in package: {f}")
    (stage / "README.md").write_text(README.format(head=head))
    (LOCAL / "packages").mkdir(parents=True, exist_ok=True)
    out = LOCAL / "packages/pbea-205-reproduction.tar.gz"
    with tarfile.open(out, "w:gz") as t:
        t.add(stage, arcname="pbea-205-artifact")
    return {"path": str(out.relative_to(REPO)), "sha256": sha(out), "source_commit": head}, stage


def isolated_check(stage: pathlib.Path):
    """Regenerate generated/ from raw inside the extracted package and compare."""
    root = stage / "source"
    r = root / "projects/pbea/results/205_preprint_electronics"
    before = {p.name: sha(p) for p in (r / "generated/tex").glob("*.tex")}
    before["metrics.json"] = sha(r / "generated/metrics.json")
    ev = root / "projects/pbea/evaluation"
    cmds = [[sys.executable, ev / "p205/validate_p205.py", r], [sys.executable, ev / "p205/analyze_drift.py", r],
            [sys.executable, ev / "agent_case/analyze_agent.py", r], [sys.executable, ev / "p205/analyze_w14.py", r],
            [sys.executable, ev / "p205/analyze_p205.py", r],
            [sys.executable, ev / "p205/make_numbers.py", r]]
    logs = []
    for c in cmds:
        p = subprocess.run([str(x) for x in c], capture_output=True, text=True, cwd=root)
        logs.append({"cmd": " ".join(str(x).replace(str(root), "<pkg>") for x in c[1:2]), "exit": p.returncode})
    after = {p.name: sha(p) for p in (r / "generated/tex").glob("*.tex")}
    after["metrics.json"] = sha(r / "generated/metrics.json")
    diff = sorted(k for k in set(before) | set(after) if before.get(k) != after.get(k))
    return {"commands": logs, "files_compared": len(before), "differences": diff, "identical": not diff}


README = """# PBEA Task 205 reproduction package

Source revision: `{head}` (the `source/` tree is `git archive` of this commit plus the
Task 205 results folder and manuscript sources). Secrets, SSH material, and model weights are excluded;
model identities (GGUF blob digests) are recorded in `results/.../raw/agent/linux/agent.meta.json`.

## Re-analysis (no special hardware)
```sh
cd source
R=projects/pbea/results/205_preprint_electronics
python3 projects/pbea/evaluation/p205/validate_p205.py $R
python3 projects/pbea/evaluation/p205/analyze_drift.py $R
python3 projects/pbea/evaluation/agent_case/analyze_agent.py $R
python3 projects/pbea/evaluation/p205/analyze_w14.py $R
python3 projects/pbea/evaluation/p205/analyze_p205.py $R
python3 projects/pbea/evaluation/p205/make_numbers.py $R
python3 -m unittest projects/pbea/evaluation/p205/test_validate_p205.py
```
## Re-running campaigns (Linux with Landlock ABI >= 5)
```sh
cargo test --workspace --locked
cargo build --release --locked -p poa-verifier-example --bins
python3 projects/pbea/evaluation/p205/run_scenarios.py OUT/effects.jsonl
python3 projects/pbea/evaluation/p205/run_binding.py OUT/binding.jsonl
python3 projects/pbea/evaluation/p205/run_drift.py OUT/drift.jsonl
python3 projects/pbea/evaluation/p205/run_perf.py OUT/perf.jsonl
python3 projects/pbea/evaluation/agent_case/run_agent.py OUT/agent   # needs Ollama and the listed models
```
Campaign runners refuse to start from a source tree with uncommitted changes.
## Manuscripts
`python3 projects/pbea/evaluation/p205/build_papers.py` builds the Preprints.org and MDPI editions
(the MDPI class needs `soul.sty`; see the build script).
"""


def manifest():
    files = {}
    for p in sorted(RES.rglob("*")):
        if p.is_file() and "packages" not in p.parts and not (p.suffix == ".png" and p.name.startswith("page-")):
            files[str(p.relative_to(REPO))] = sha(p)
    (RES / "manifests").mkdir(exist_ok=True)
    (RES / "manifests/manifest.json").write_text(json.dumps({"files": files, "count": len(files)}, indent=1) + "\n")
    (RES / "manifests/sha256.txt").write_text("".join(f"{h}  {p}\n" for p, h in files.items()))
    return len(files)


def main():
    argparse.ArgumentParser().parse_args()
    (RES / "packages").mkdir(exist_ok=True)
    out = {"preprints_zip": preprint_zip()}
    rp, stage = repro_package()
    out["reproduction"] = rp
    out["isolated_regeneration"] = isolated_check(stage)
    out["manifest_files"] = manifest()
    (RES / "packages/package_report.json").write_text(json.dumps(out, indent=1) + "\n")
    print(json.dumps(out, indent=1))


if __name__ == "__main__":
    main()
