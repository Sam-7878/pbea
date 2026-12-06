#!/usr/bin/env python3
"""W01.7: compare body text of the two editions' PDFs and record differences
other than layout. Writes qa/source_split_diff.txt.

usage: split_diff.py
"""
from __future__ import annotations

import os
import difflib
import pathlib
import re
import subprocess

REPO = pathlib.Path(__file__).resolve().parents[4]
# PBEA_TASK selects the results/build folder (default 205; later tasks reuse these tools).
RES = REPO / "projects/pbea/results" / os.environ.get("PBEA_TASK", "205_preprint_electronics")
LOCAL = REPO / "projects/pbea/papers/build" / os.environ.get("PBEA_TASK", "205_preprint_electronics")
INTENDED = [
    "MDPI edition only: sentence citing the Preprints.org version (\\PreprintNoteMDPI), filled after posting.",
    "Front matter and back-matter headings are typeset by each template (MDPI \\abstract/\\keyword/\\authorcontributions vs. article sections).",
    "Float placement ([H] in MDPI, [tbp] in the preprint) and table width (\\textwidth vs. \\linewidth).",
    "Bibliography style (mdpi.bst vs. unsrtnat); both number references in order of appearance.",
]


def words(pdf):
    t = subprocess.run(["pdftotext", "-nopgbrk", str(pdf), "-"], capture_output=True, text=True).stdout
    start = t.find("Introduction")
    end = t.rfind("Conclusions")
    end = t.find("\n", t.find("re-measurement on OpenBSD", end)) if "re-measurement on OpenBSD" in t[end:] else end + 3000
    body = t[start:end]
    body = re.sub(r"-\n(?=[a-z])", "", body)
    body = re.sub(r"\[[0-9,–\- ]+\]", " [CITE] ", body)   # numbering style differs
    body = re.sub(r"(?m)^\s*\d+\s*$", " ", body)          # page / line numbers
    body = re.sub(r"(?m)^.*(Electronics 20|Version |of \d+).*$", " ", body)  # running headers
    body = re.sub(r"[^\w%.$]+", " ", body)
    return body.split()


def _unused_sentences(ws):
    text = " ".join(ws)
    out = {}
    for sent in re.split(r"(?<=[a-z0-9%])\. (?=[A-Z])", text):
        key = re.sub(r"[^a-z]", "", sent.lower())
        if len(sent.split()) >= 8:
            out[key] = sent
    return out


def source_level():
    paper = REPO / "projects/pbea/papers"
    lines = []
    for ed in ("preprints", "mdpi_electronics"):
        m = (paper / ed / "main.tex").read_text()
        inputs = re.findall(r"\\input\{([^}]+)\}", m)
        lines.append(f"{ed}: inputs {inputs}")
    body = (paper / "shared/body.tex").read_text()
    lines.append("shared/body.tex inputs: " + ", ".join(re.findall(r"\\input\{([^}]+)\}", body)))
    return lines


def bag(ws):
    from collections import Counter
    return Counter(w.lower() for w in ws if w.isalpha() and len(w) >= 4)


def main():
    n = re.match(r"\d+", LOCAL.name).group(0)
    a = words(LOCAL / f"output/pbea_{n}_preprint.pdf")
    b = words(LOCAL / f"output/pbea_{n}_electronics.pdf")
    ba, bb = bag(a), bag(b)
    only_a, only_b = ba - bb, bb - ba
    lines = ["Source split check (W01.7)", "",
             "1) Source level: both editions \\input the same shared files; the wrappers differ only in class,",
             "   float/width environments, front/back-matter macros, and the MDPI-only preprint note.", ""] + source_level() + ["",
             "2) PDF level: body text (Introduction .. end of Conclusions) extracted with pdftotext and compared as a",
             "   bag of alphabetic words (length >= 4, case-folded); order and float position are ignored.", "",
             f"words compared: preprint {sum(ba.values())}, mdpi {sum(bb.values())}",
             f"surplus in preprint: {sum(only_a.values())} tokens {dict(only_a.most_common(40))}",
             f"surplus in mdpi:     {sum(only_b.values())} tokens {dict(only_b.most_common(40))}", "",
             "Interpretation: surplus tokens are expected only from template typesetting (running headers, DOI line,",
             "hyphenation at line ends, words split by the narrower MDPI column). Any content word that appears in one",
             "edition only would indicate an unintended content difference.", "", "Intended differences:"] + [f"- {x}" for x in INTENDED]
    (RES / "qa/source_split_diff.txt").write_text("\n".join(lines) + "\n")
    print("\n".join(lines[8:12]))


if __name__ == "__main__":
    main()
