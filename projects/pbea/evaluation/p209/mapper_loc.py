#!/usr/bin/env python3
"""Task 209 W01.3: size of the mapper (runtime policy -> kernel rules).

Counting rule (stated because tokei/cloc were not available on this host):
a line counts if, after stripping whitespace, it is not empty and does not
start with '//' (line comments and doc comments). Lines inside a
`#[cfg(test)]` module are excluded. Block comments are not used in these files
(checked below). Two boundaries are reported:

  translation   mapper.rs (whole) + linux.rs from `pub struct LandlockPathRule`
                up to `pub struct LinuxBackend` (plan types, access names,
                TCP ports, linux_plan)
  with_install  all non-test code of mapper.rs, linux.rs, openbsd.rs
                (translation plus the calls that install the rules: Landlock,
                seccomp, unveil, pledge)

usage: mapper_loc.py OUT.json
"""
from __future__ import annotations

import hashlib
import json
import pathlib
import subprocess
import sys

REPO = pathlib.Path(__file__).resolve().parents[4]
SRC = REPO / "crates/poa-sandbox/src"


def code_lines(lines: list[str]) -> int:
    n, in_test, depth = 0, False, 0
    pending_test = False
    for ln in lines:
        s = ln.strip()
        if s.startswith("#[cfg(test)]"):
            pending_test = True
            continue
        if pending_test and s.startswith("mod "):
            in_test, pending_test, depth = True, False, 0
        if in_test:
            depth += ln.count("{") - ln.count("}")
            if depth <= 0 and "}" in ln:
                in_test = False
            continue
        pending_test = False
        if s and not s.startswith("//"):
            n += 1
    return n


def section(lines: list[str], start: str, end: str) -> list[str]:
    i = next(k for k, l in enumerate(lines) if l.startswith(start))
    j = next(k for k, l in enumerate(lines) if l.startswith(end))
    return lines[i:j]


def main():
    files = {f: (SRC / f).read_text().splitlines() for f in ("mapper.rs", "linux.rs", "openbsd.rs")}
    assert not any("/*" in l for ls in files.values() for l in ls), "block comments present: rule needs extending"
    per_file = {f: code_lines(ls) for f, ls in files.items()}
    linux_plan = code_lines(section(files["linux.rs"], "pub struct LandlockPathRule", "pub struct LinuxBackend"))
    out = {
        "rule": "non-empty lines not starting with //, excluding #[cfg(test)] modules (no block comments in these files)",
        "tool": "evaluation/p209/mapper_loc.py (tokei/cloc not available on this host)",
        "source_commit": subprocess.check_output(["git", "-C", str(REPO), "rev-parse", "HEAD"], text=True).strip(),
        "files_sha256": {f: hashlib.sha256((SRC / f).read_bytes()).hexdigest() for f in files},
        "per_file_non_test": per_file,
        "boundaries": {
            "translation": {"lines": per_file["mapper.rs"] + linux_plan,
                            "parts": {"mapper.rs": per_file["mapper.rs"], "linux.rs plan section": linux_plan}},
            "with_install": {"lines": sum(per_file.values()), "parts": per_file},
        },
        "total_lines_all_files": {f: len(ls) for f, ls in files.items()},
    }
    pathlib.Path(sys.argv[1]).write_text(json.dumps(out, indent=1) + "\n")
    print(json.dumps(out["boundaries"], indent=1))


if __name__ == "__main__":
    main()
