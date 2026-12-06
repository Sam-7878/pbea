#!/usr/bin/env python3
"""Task 208 W01.1: lint BibTeX files used by the manuscript.

Checks per entry:
  - required fields: title, year, and author or institution/organization;
    booktitle (inproceedings), journal (article), institution (techreport),
    howpublished or url (misc/online)
  - booktitle starting with "Proceedings" (MDPI's style prints "Proceedings of the"
    before it -> "Proceedings of the Proceedings ...")
  - unprotected proper nouns in titles (Linux, Unix, OpenBSD, NIST, ...): a title
    word that BibTeX would lowercase because it is not inside braces
  - DOI format (10.x/...), URL format (http/https), "Accessed" note for url-only entries
  - only entries cited in the manuscript are errors (others are reported as unused)

usage: bib_lint.py BIB [--cited-from DIR ...] [--json OUT]   (exit 1 on errors)
"""
from __future__ import annotations

import argparse
import json
import pathlib
import re
import sys

PROPER = ["Linux", "Unix", "OpenBSD", "FreeBSD", "NIST", "LLM", "LLMs", "AI", "TLA", "OPA", "Rego", "Landlock", "seccomp",
          "eBPF", "BPF", "SELinux", "AppArmor", "GitOps", "Kubernetes", "Capsicum", "Cedar", "STRIDE", "ISO", "IEC",
          "CSF", "OLIR", "ZTA", "TLC", "Falco", "Tetragon", "Progent", "AgentDojo", "Android", "Java", "Rust", "Windows",
          "Microsoft", "OSCAL", "MAC", "LSM", "API", "APIs", "JSON", "SQL", "OS", "CPU", "GPU", "IoT", "UCON", "TxBox",
          "Git", "Argo", "Flux", "Ansible", "Puppet", "Chef", "Terraform", "pledge", "unveil"]
REQUIRED = {"inproceedings": ["booktitle"], "article": ["journal"], "techreport": ["institution"],
            "misc": [], "online": [], "book": ["publisher"], "incollection": ["booktitle"], "phdthesis": ["school"]}


def parse(text):
    entries = []
    i = 0
    while True:
        m = re.compile(r"@(\w+)\s*\{\s*([^,\s]+)\s*,", re.S).search(text, i)
        if not m:
            break
        typ, key = m.group(1).lower(), m.group(2)
        depth, j = 1, m.end()
        while depth and j < len(text):
            depth += {"{": 1, "}": -1}.get(text[j], 0)
            j += 1
        body = text[m.end(): j - 1]
        fields, k = {}, 0
        while True:
            fm = re.compile(r"\s*(\w+)\s*=\s*", re.S).match(body, k)
            if not fm:
                break
            name, k = fm.group(1).lower(), fm.end()
            if body[k] == "{":
                d, s = 1, k + 1
                k += 1
                while d:
                    d += {"{": 1, "}": -1}.get(body[k], 0)
                    k += 1
                val = body[s:k - 1]
            elif body[k] == '"':
                e = body.index('"', k + 1)
                val, k = body[k + 1:e], e + 1
            else:
                e = re.compile(r"[,\n]").search(body, k)
                e = e.start() if e else len(body)
                val, k = body[k:e].strip(), e
            fields[name] = val
            c = re.compile(r"\s*,").match(body, k)
            if c:
                k = c.end()
        entries.append({"type": typ, "key": key, "fields": fields, "line": text.count("\n", 0, m.start()) + 1})
        i = j
    return entries


def unprotected(title):
    """Proper nouns appearing at brace depth 0 of the (outer-brace-stripped) title."""
    t = title
    if t.startswith("{") and t.endswith("}"):
        d, ok = 0, True
        for n, ch in enumerate(t):
            d += {"{": 1, "}": -1}.get(ch, 0)
            if d == 0 and n < len(t) - 1:
                ok = False
                break
        if ok:
            return []  # fully protected title
    out, depth, word = [], 0, ""
    for ch in t + " ":
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
        if re.match(r"[A-Za-z0-9+]", ch):
            word += ch
            continue
        if word and depth == 0 and (word in PROPER or word.lower() in [p.lower() for p in PROPER if p[0].isupper()]):
            if word in PROPER or word.lower() != word or True:
                out.append(word)
        word = ""
    return sorted(set(out))


def cited_keys(dirs):
    keys = set()
    for d in dirs:
        for f in pathlib.Path(d).rglob("*.tex"):
            if "snapshots" in f.parts or "build" in f.parts:
                continue
            for m in re.finditer(r"\\(?:no)?cite[a-z]*\*?(?:\[[^\]]*\])*\{([^}]+)\}", f.read_text(errors="replace")):
                keys |= {k.strip() for k in m.group(1).split(",")}
    return keys


def lint(entries, cited):
    errors, warnings = [], []
    seen = {}
    for e in entries:
        f, key, typ = e["fields"], e["key"], e["type"]
        bucket = errors if (cited is None or key in cited) else warnings
        loc = f"{key} (line {e['line']}, @{typ})"
        if key in seen:
            bucket.append(f"{loc}: duplicate key")
        seen[key] = 1
        for need in ["title", "year"]:
            if not f.get(need, "").strip():
                bucket.append(f"{loc}: missing {need}")
        if not (f.get("author") or f.get("organization") or f.get("editor")):
            # institution alone is not printed as an author by the MDPI and plain styles
            bucket.append(f"{loc}: missing author/organization")
        for need in REQUIRED.get(typ, []):
            if not f.get(need, "").strip():
                bucket.append(f"{loc}: missing {need}")
        if typ in ("misc", "online") and not (f.get("howpublished") or f.get("url") or f.get("doi")):
            bucket.append(f"{loc}: misc without howpublished/url/doi")
        bt = f.get("booktitle", "").strip("{} ")
        if re.match(r"(?i)proceedings\b", bt):
            bucket.append(f"{loc}: booktitle starts with 'Proceedings' (MDPI prints 'Proceedings of the' before it)")
        bad = unprotected(f.get("title", ""))
        if bad:
            bucket.append(f"{loc}: unprotected proper noun(s) in title: {', '.join(bad)}")
        low = sorted({w for w in re.findall(r"[A-Za-z]+", f.get("title", "")) for pn in PROPER
                      if pn[0].isupper() and w.lower() == pn.lower() and w != pn and w.islower()})
        if low:
            bucket.append(f"{loc}: proper noun written in lower case in title: {', '.join(low)}")
        if f.get("doi") and not re.match(r"^10\.\d{4,9}/\S+$", f["doi"].strip()):
            bucket.append(f"{loc}: malformed DOI {f['doi']!r}")
        if f.get("url") and not re.match(r"^https?://", f["url"].strip()):
            bucket.append(f"{loc}: malformed URL {f['url']!r}")
        if f.get("url") and not f.get("doi") and not re.search(r"(?i)accessed", f.get("note", "") + f.get("urldate", "")):
            bucket.append(f"{loc}: URL without access date")
    return errors, warnings


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("bib", type=pathlib.Path)
    ap.add_argument("--cited-from", nargs="*", default=None)
    ap.add_argument("--json", type=pathlib.Path)
    a = ap.parse_args()
    entries = parse(a.bib.read_text())
    cited = cited_keys(a.cited_from) if a.cited_from else None
    errors, warnings = lint(entries, cited)
    missing = sorted(cited - {e["key"] for e in entries}) if cited else []
    errors += [f"{k}: cited but not in {a.bib.name}" for k in missing]
    res = {"bib": str(a.bib), "entries": len(entries), "cited": len(cited) if cited else None,
           "errors": errors, "unused_entry_warnings": warnings}
    if a.json:
        a.json.parent.mkdir(parents=True, exist_ok=True)
        a.json.write_text(json.dumps(res, indent=1) + "\n")
    print(json.dumps({k: (v if k != "unused_entry_warnings" else len(v)) for k, v in res.items()}, indent=1))
    sys.exit(1 if errors else 0)


if __name__ == "__main__":
    main()
