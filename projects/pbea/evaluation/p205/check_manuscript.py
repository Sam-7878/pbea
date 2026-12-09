#!/usr/bin/env python3
"""W02/W11 manuscript checks for both editions.

usage: check_manuscript.py   -> writes results/.../qa/manuscript_checks.json
"""
from __future__ import annotations

import os
import json
import pathlib
import re

HERE = pathlib.Path(__file__).resolve().parent
REPO = HERE.parents[3]
PAPER = REPO / "projects/pbea/papers"
# PBEA_TASK selects the results/build folder (default 205; later tasks reuse these tools).
RES = REPO / "projects/pbea/results" / os.environ.get("PBEA_TASK", "205_preprint_electronics")
OLD = PAPER / "mdpi_revision/main.tex"

INTERNAL = ["Round 1.1", "Astra", "revision source", "Task 204", "Task 205", "Task 206", "Task 207", "Task 208", "Task 209", "work order", "W03", "W04", "afe94eb"]
HEDGES = [r"\bnot\b", r"\bno\b", r"\bdoes not\b", r"\bcannot\b", r"\bnever\b"]
LIMIT_PHRASES = {"identity is not attestation": r"not (?:an )?attest|does not attest|not attestation",
                 "evidence not tamper-evident": r"not tamper-evident",
                 "single serial worker": r"single serial worker|serial in-memory|single worker",
                 "trusted mapper": r"trusted mapper|faulty (?:trusted )?mapper",
                 "no external rollback": r"not rolled back|not a system transaction"}


def macros():
    vals = {}
    for f in ("numbers.tex", "agent_numbers.tex", "numbers_206.tex", "numbers_207.tex", "numbers_208.tex", "numbers_209.tex"):
        p = RES / "generated/tex" / f
        if p.exists():
            for k, v in re.findall(r"\\csname pbea@([^\\]+)\\endcsname\{(.*)\}$", p.read_text(), re.M):
                vals[k] = v
            m = re.search(r"\\providecommand\{\\AgentAbstractSentence\}\{(.*)\}$", p.read_text(), re.M)
            if m:
                vals["__agent_sentence"] = m.group(1)
    return vals


def plain(tex: str, vals) -> str:
    tex = tex.replace(r"\AgentAbstractSentence{}", vals.get("__agent_sentence", ""))
    tex = re.sub(r"\\V\{([^}]+)\}", lambda m: vals.get(m.group(1), "??"), tex)
    tex = re.sub(r"\\[a-zA-Z]+\*?(\[[^\]]*\])?", " ", tex)
    tex = re.sub(r"[{}$~\\]", " ", tex)
    return re.sub(r"\s+", " ", tex).strip()


GUIDE = re.compile(r"better|should be|Read |read as|Example|means |mean |Counts are", re.S)
FORBIDDEN_CLAIMS = [r"no false positives?", r"zero false positives?", r"\bno FPs?\b", r"오탐이 없"]
TABLE_ENVS = ("PBEAtable", "PBEAwidetable")


def included(main_body: pathlib.Path, dirs: dict) -> list[pathlib.Path]:
    """Files reached from a body.tex through \\input{\\SectionDir/...} or \\input{\\SharedDir/...}."""
    out, todo = [], [main_body]
    while todo:
        f = todo.pop(0)
        if not f.exists() or f in out:
            continue
        out.append(f)
        for macro, name in re.findall(r"\\input\{\\(SectionDir|SharedDir)/([^}]+)\}", re.sub(r"(?m)%.*$", "", f.read_text())):
            todo.append(dirs[macro] / (name if name.endswith(".tex") else name + ".tex"))
    return out


def table_guides(files) -> dict:
    """W04: every table float needs a reading guide (direction, example, or how to read a row)."""
    seen, missing = 0, []
    for f in files:
        t = f.read_text()
        for env in TABLE_ENVS:
            for m in re.finditer(r"\\begin\{" + env + r"\}(.*?)\\end\{" + env + r"\}", t, re.S):
                seen += 1
                lab = re.search(r"\\label\{([^}]+)\}", m.group(1))
                if not GUIDE.search(m.group(1)):
                    missing.append(f"{f.name}:{lab.group(1) if lab else '?'}")
    return {"tables": seen, "missing": missing}


def body_text(files):
    out = []
    for f in files:
        t = f.read_text()
        t = re.sub(r"(?m)%.*$", "", t)
        out.append(t)
    return "\n".join(out)


NUM_EN = {"two": 2, "three": 3, "four": 4, "five": 5, "six": 6, "seven": 7}
NUM_KO = {"두": 2, "세": 3, "네": 4, "다섯": 5, "여섯": 6, "일곱": 7}


def rq_count_check() -> dict:
    """Declared count ('We ask five research questions' / '연구 질문은 다섯 가지') vs. distinct RQn defined after it."""
    out = {}
    for ed, path, pat, words in (("en", PAPER / "shared/sections/introduction.tex", r"We ask (\w+) research questions", NUM_EN),
                                 ("ko", PAPER / "korean/sections/introduction.tex", r"연구 질문은 (\S+?) 가지", NUM_KO)):
        t = path.read_text()
        m = re.search(pat, t)
        declared = words.get(m.group(1).lower() if ed == "en" else m.group(1)) if m else None
        listed = len(set(re.findall(r"RQ(\d+):", t[m.end():] if m else t)))
        out[ed] = {"declared": declared, "listed": listed, "ok": declared is not None and declared == listed}
    return out


def main():
    vals = macros()
    front = (PAPER / "shared/frontmatter.tex").read_text()
    abstract = re.search(r"\\newcommand\{\\PBEAAbstract\}\{(.*)\}\s*$", front, re.M).group(1)
    abs_plain = plain(abstract, vals)
    keywords = re.search(r"\\newcommand\{\\PBEAKeywords\}\{(.*)\}", front).group(1).split(";")
    secs = sorted((PAPER / "shared/sections").glob("*.tex"))
    body = body_text(secs)
    shared_all = body + front + (PAPER / "shared/backmatter.tex").read_text()
    stripped = re.sub(r"\\V\{[^}]+\}|\\(?:ref|label|cite|eqref)\{[^}]+\}|\\begin\{[^}]+\}(\{[^}]*\})?|\\end\{[^}]+\}", " ", body)
    literals = []
    for m in re.finditer(r"(?<![\w.\-])\d[\d,{}]*(?:\.\d+)?", stripped):
        ctx = stripped[max(0, m.start() - 40): m.end() + 25].replace("\n", " ")
        literals.append({"value": m.group(0), "context": ctx})
    old = OLD.read_text() if OLD.exists() else ""
    old_body = old[old.find(r"\begin{document}"):]
    hedge = lambda t: {h: len(re.findall(h, plain(t, vals), re.I)) for h in HEDGES}
    rep = {k: len(re.findall(p, plain(body, vals), re.I)) for k, p in LIMIT_PHRASES.items()}
    sh = PAPER / "shared"
    en_files = included(sh / "body.tex", {"SectionDir": sh / "sections", "SharedDir": sh})
    sup_files = included(sh / "supplement/body.tex", {"SectionDir": sh / "sections", "SharedDir": sh})
    ko_files = included(PAPER / "korean/body.tex", {"SectionDir": PAPER / "korean/sections", "SharedDir": sh})
    guides = table_guides(en_files + sup_files)
    all_editions = body_text(en_files + sup_files + ko_files) + front + (PAPER / "korean/frontmatter_ko.tex").read_text()
    forbidden = [p for p in FORBIDDEN_CLAIMS if re.search(p, plain(all_editions, vals), re.I)]
    build = json.loads((RES / "logs/build_summary.json").read_text()) if (RES / "logs/build_summary.json").exists() else {}
    words_new, words_old = len(plain(body, vals).split()), len(plain(old_body, {}).split())
    hn, ho = hedge(body), hedge(old_body)
    res = {
        "abstract_words": len(abs_plain.split()), "abstract_limit": 200, "abstract_ok": len(abs_plain.split()) <= 200,
        "abstract_text": abs_plain,
        "keywords": [k.strip() for k in keywords], "keywords_ok": 3 <= len(keywords) <= 10,
        "internal_terms_found": [t for t in INTERNAL if t.lower() in shared_all.lower()],
        "author_todo_count": len(re.findall(r"\\AuthorTODO\{", shared_all + (PAPER / "preprints/main.tex").read_text()
                                            + (PAPER / "mdpi_electronics/main.tex").read_text() + (PAPER / "shared/edition_flags.tex").read_text())),
        "missing_value_macros": sorted({k for k in re.findall(r"\\V\{([^}]+)\}", shared_all) if k not in vals}),
        "hedges_new": hn, "hedges_new_per_1000_words": round(1000 * sum(hn.values()) / max(words_new, 1), 1),
        "hedges_204": ho, "hedges_204_per_1000_words": round(1000 * sum(ho.values()) / max(words_old, 1), 1),
        "words_body_new": words_new, "words_body_204": words_old,
        "limitation_phrase_repeats": rep, "limitation_repeats_ok": all(v <= 3 for v in rep.values()),
        "table_guides": guides, "table_guides_ok": not guides["missing"],
        "forbidden_claims_found": forbidden,
        "missing_value_macros_all_editions": sorted({k for k in re.findall(r"\\V\{([^}]+)\}", all_editions) if k not in vals}),
        "numeric_literals_for_review": literals,
        "build": build,
    }
    # Task 208 W01.2: build hygiene and bibliography lint are failures, not notes
    fails = []
    for ed, s in (build or {}).items():
        if not isinstance(s, dict):
            continue
        if s.get("rerun_needed"):
            fails.append(f"{ed}: LaTeX rerun still needed")
        if s.get("bibtex_warnings"):
            fails.append(f"{ed}: {s['bibtex_warnings']} BibTeX warning(s)")
        if "pdf_title" in s and not s["pdf_title"]:
            fails.append(f"{ed}: PDF Title empty")
        for k in ("undefined_references", "undefined_citations", "overfull_hbox"):
            if s.get(k):
                fails.append(f"{ed}: {k} = {s[k]}")
        if s.get("missing_values"):
            fails.append(f"{ed}: missing values {s['missing_values']}")
    lint = RES / "qa/bib_lint.json"
    if lint.exists():
        le = json.loads(lint.read_text()).get("errors", [])
        if le:
            fails.append(f"bib_lint: {len(le)} error(s)")
    res["bib_lint_errors"] = len(json.loads(lint.read_text()).get("errors", [])) if lint.exists() else None
    if not res["abstract_ok"]:
        fails.append("abstract over 200 words")
    if not res["table_guides_ok"]:
        fails.append(f"tables without reading guide: {res['table_guides']['missing']}")
    if res["forbidden_claims_found"]:
        fails.append(f"forbidden claims: {res['forbidden_claims_found']}")
    if res["internal_terms_found"]:
        fails.append(f"internal terms: {res['internal_terms_found']}")
    # Task 209 W01.1: the declared number of research questions must match the RQs listed (EN and KO)
    rq = rq_count_check()
    res["rq_count"] = rq
    for ed, r in rq.items():
        if not r["ok"]:
            fails.append(f"{ed}: research questions declared {r['declared']} but listed {r['listed']}")
    res["failures"] = fails
    res["ok"] = not fails
    (RES / "qa").mkdir(parents=True, exist_ok=True)
    (RES / "qa/manuscript_checks.json").write_text(json.dumps(res, indent=1, ensure_ascii=False) + "\n")
    print(json.dumps({k: v for k, v in res.items() if k not in ("numeric_literals_for_review", "build", "abstract_text")}, indent=1))
    print("numeric literals to review:", len(literals))
    print("FAILURES:" if res["failures"] else "all checks passed", *res["failures"], sep="\n  ")


if __name__ == "__main__":
    main()
