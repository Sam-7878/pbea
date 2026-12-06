#!/usr/bin/env python3
"""W08: Task 208 reproduction package at the committed revision, with an
isolated regeneration check and a secret/user-information scan.

usage: package_p208.py
-> papers/build/208_pre_submission/packages/pbea-208-reproduction.tar.gz (git-ignored)
   results/208_pre_submission/packages/package_report.json
   results/208_pre_submission/manifests/{manifest.json,sha256.txt}

The source tree is `git archive HEAD` plus the 208 results folder and the
manuscript sources (papers/ is git-ignored). In text files of the package, the
local home directory and the SSH user of the OpenBSD guest are replaced by
placeholders; the scan then fails if any user information, secret, or model
weight remains. Refuses to run from a dirty source tree.
"""
from __future__ import annotations

import gzip
import hashlib
import json
import os
import pathlib
import re
import shutil
import subprocess
import sys
import tarfile

HERE = pathlib.Path(__file__).resolve().parent
REPO = HERE.parents[3]
PAPER = REPO / "projects/pbea/papers"
RES = REPO / "projects/pbea/results/208_pre_submission"
LOCAL = PAPER / "build/208_pre_submission"
TAG = "208_pre_submission"
FORBIDDEN_PATHS = ("local_security", ".ssh", "id_ed25519", "id_rsa", ".gguf", "open_bsd_connection", ".env")
HOME = str(pathlib.Path.home())
USER = pathlib.Path.home().name
REDACT = [(re.compile(re.escape(HOME) + r"\b"), "/home/USER"),
          (re.compile(r"\b" + re.escape(USER) + r"@(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})"), r"USER@\1")]
LEAK = [re.compile(re.escape(HOME) + r"\b"), re.compile(r"\b" + re.escape(USER) + r"@\d"),
        re.compile("BEGIN [A-Z ]*" + "PRIVATE" + " KEY"),
        re.compile("gh" + "p_[A-Za-z0-9]{20}|github" + "_pat_|AK" + "IA[0-9A-Z]{16}")]  # split so this file does not match itself
TEXT = {".json", ".jsonl", ".log", ".md", ".txt", ".tex", ".py", ".cfg", ".tla", ".rego", ".toml", ".sh", ".bib", ".yml", ".yaml", ".csv"}
SKIP_BUILD = ("main.aux", "main.log", "main.bbl", "main.blg", "main.out", "main.pdf", "main.lol", "*.synctex.gz")


def sha(p) -> str:
    return hashlib.sha256(pathlib.Path(p).read_bytes()).hexdigest()


def git(*a) -> str:
    return subprocess.check_output(["git", "-C", str(REPO), *a], text=True).strip()


def stage_tree(stage: pathlib.Path, head: str):
    src = subprocess.run(["git", "-C", str(REPO), "archive", "--format=tar", head], capture_output=True, check=True).stdout
    tmp = stage.parent / "src.tar"
    tmp.write_bytes(src)
    with tarfile.open(tmp) as t:
        t.extractall(stage / "source", filter="data")
    tmp.unlink()
    # earlier tasks' delivered packages are not needed to reproduce 208 (and predate the redaction rule)
    for d in (stage / "source/projects/pbea/results").glob("*/packages"):
        shutil.rmtree(d)
    # generated TeX is git-ignored (*.tex); Task 208 copies the read-only Task 207 tables (which contain the 206
    # tables), so ship both folders as they are
    for task in ("206_electronics_hardening", "207_prof_review"):
        src = REPO / "projects/pbea/results" / task / "generated/tex"
        shutil.copytree(src, stage / "source/projects/pbea/results" / task / "generated/tex", dirs_exist_ok=True)
    dst = stage / "source/projects/pbea/results" / TAG
    shutil.rmtree(dst, ignore_errors=True)
    shutil.copytree(RES, dst, ignore=lambda d, names: [n for n in names if n == "packages"])
    pdst = stage / "source/projects/pbea/papers"
    for sub in ("shared", "preprints", "mdpi_electronics", "korean", "supplement", "snapshots"):
        if (PAPER / sub).exists():
            shutil.rmtree(pdst / sub, ignore_errors=True)
            shutil.copytree(PAPER / sub, pdst / sub, ignore=shutil.ignore_patterns(*SKIP_BUILD))
    for bib in ("references_206.bib", "references_207.bib", "references_208.bib"):
        shutil.copy(PAPER / bib, pdst / bib)


def redact_and_scan(stage: pathlib.Path):
    redacted, leaks, forbidden = [], [], []
    for f in sorted(stage.rglob("*")):
        rel = f.relative_to(stage).as_posix()
        if any(x in rel for x in FORBIDDEN_PATHS):
            forbidden.append(rel)
        if not f.is_file():
            continue
        if f.suffix in TEXT:
            t = f.read_text(errors="surrogateescape")
            n = t
            for rx, rep in REDACT:
                n = rx.sub(rep, n)
            if n != t:
                f.write_text(n, errors="surrogateescape")
                redacted.append(rel)
            body = n
        elif f.name.endswith(".jsonl.gz") or f.name.endswith(".tar.gz"):
            body = gzip.decompress(f.read_bytes()).decode(errors="replace")
        else:
            continue
        # the manuscript author block legitimately contains author e-mail addresses; user paths never
        for rx in LEAK:
            if rx.search(body):
                leaks.append({"file": rel, "pattern": rx.pattern[:40]})
    return {"redacted_files": len(redacted), "redacted": redacted, "leaks": leaks, "forbidden_paths": forbidden,
            "clean": not leaks and not forbidden}


def isolated_check(stage: pathlib.Path):
    """Regenerate generated/ from raw inside the package and compare with the shipped files."""
    root = stage / "source"
    r = root / "projects/pbea/results" / TAG
    gen = [p for p in (r / "generated").rglob("*") if p.is_file() and p.suffix in (".tex", ".json")]
    before = {p.relative_to(r).as_posix(): sha(p) for p in gen}
    ev = root / "projects/pbea/evaluation/p208"
    logs = []
    for c in ([sys.executable, ev / "make_evidence_208.py"], [sys.executable, ev / "validate_p208.py", r],
              [sys.executable, "-m", "unittest", str(ev / "test_validate_p208.py")],
              [sys.executable, "-m", "unittest", str(ev / "test_supervisor_nb.py")]):
        p = subprocess.run([str(x) for x in c], capture_output=True, text=True, cwd=root)
        logs.append({"cmd": " ".join(str(x).replace(str(root), "<pkg>") for x in c[1:]), "exit": p.returncode,
                     "tail": p.stdout[-300:].replace(str(root), "<pkg>")})
    after = {p.relative_to(r).as_posix(): sha(p) for p in (r / "generated").rglob("*") if p.is_file() and p.suffix in (".tex", ".json")}
    diff = sorted(k for k in set(before) | set(after) if before.get(k) != after.get(k))
    return {"commands": logs, "files_compared": len(before), "differences": diff, "identical": not diff}


README = """# PBEA Task 208 reproduction package

Source revision: `{head}`. The `source/` tree is `git archive` of this commit plus the Task 208
results folder and the manuscript sources. Secrets, SSH material, and model weights are excluded.
In text files the local home directory is written as `/home/USER`. Task 208 reuses the read-only
205-207 corpora (included through `git archive`); its own raw data are the blame and combined-mode
campaign (`raw/blame/linux`), the sensitivity campaign (`raw/fairness/linux`), and the self-tests
(`raw/selftest`: T-flap on the transition plane, keyed evidence chain with its random test keys).

## Re-analysis (no special hardware)
```sh
cd source
python3 projects/pbea/evaluation/p208/blame_analysis.py projects/pbea/results
python3 projects/pbea/evaluation/p208/make_evidence_208.py
python3 projects/pbea/evaluation/p208/validate_p208.py projects/pbea/results/208_pre_submission
python3 -m unittest projects/pbea/evaluation/p208/test_validate_p208.py projects/pbea/evaluation/p208/test_supervisor_nb.py
```
## Re-running campaigns (Linux with Landlock ABI >= 5; runners refuse a dirty tree)
```sh
cargo test --workspace --locked
cargo build --release --locked -p poa-verifier-example --bins
bash projects/pbea/evaluation/p208/run_all_208.sh        # blame/combined, sensitivity, T-flap (about 2.5 h)
python3 projects/pbea/evaluation/p208/run_keyed_chain.py OUT
```
## Manuscripts
`PBEA_TASK=208_pre_submission python3 projects/pbea/evaluation/p205/build_papers.py` builds the
supplement and the Preprints.org, MDPI, and Korean editions (the MDPI class needs `soul.sty`).
"""


def manifest():
    files = {}
    for p in sorted(RES.rglob("*")):
        if p.is_file() and "packages" not in p.parts and "manifests" not in p.parts:
            files[str(p.relative_to(REPO))] = sha(p)
    (RES / "manifests").mkdir(exist_ok=True)
    (RES / "manifests/manifest.json").write_text(json.dumps({"files": files, "count": len(files)}, indent=1) + "\n")
    (RES / "manifests/sha256.txt").write_text("".join(f"{h}  {p}\n" for p, h in files.items()))
    return len(files)


def main():
    dirty = git("status", "--porcelain", "--", "crates", "protocol", "Cargo.lock", "projects/pbea/evaluation")
    if dirty:
        sys.exit("refusing to package from a dirty source tree; commit first")
    head = git("rev-parse", "HEAD")
    stage = pathlib.Path("/tmp/pbea208-repro/pbea-208-artifact")
    shutil.rmtree(stage.parent, ignore_errors=True)
    stage.mkdir(parents=True)
    stage_tree(stage, head)
    (stage / "README.md").write_text(README.format(head=head))
    scan = redact_and_scan(stage)
    if not scan["clean"]:
        print(json.dumps(scan, indent=1))
        sys.exit("package scan failed: user information, secrets, or forbidden files remain")
    iso = isolated_check(stage)
    for p in stage.rglob("__pycache__"):
        shutil.rmtree(p, ignore_errors=True)
    (LOCAL / "packages").mkdir(parents=True, exist_ok=True)
    out = LOCAL / "packages/pbea-208-reproduction.tar.gz"
    with tarfile.open(out, "w:gz") as t:
        t.add(stage, arcname="pbea-208-artifact")
    report = {"reproduction": {"path": str(out.relative_to(REPO)), "sha256": sha(out), "bytes": out.stat().st_size,
                               "source_commit": head},
              "scan": {k: v for k, v in scan.items() if k != "redacted"}, "redacted_files": scan["redacted"],
              "isolated_regeneration": iso, "manifest_files": manifest()}
    (RES / "packages").mkdir(exist_ok=True)
    (RES / "packages/package_report.json").write_text(json.dumps(report, indent=1) + "\n")
    print(json.dumps({k: v for k, v in report.items() if k != "redacted_files"}, indent=1))


if __name__ == "__main__":
    main()
