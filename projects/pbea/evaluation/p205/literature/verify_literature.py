#!/usr/bin/env python3
"""W09: verify candidate references against primary metadata sources and
emit BibTeX only from what the sources returned.

Sources: Crossref works API (DOI), arXiv export API (arXiv id), and for
URL-only items the official page title. Nothing is filled from memory: if a
source does not confirm the expected title words, the item is marked
unverified and is not written to the .bib file.

usage: verify_literature.py candidates.json OUT_DIR
"""
from __future__ import annotations

import html
import json
import pathlib
import re
import sys
import time
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET

UA = {"User-Agent": "pbea-literature-check/1.0 (research tooling)"}


def get(url: str, accept: str | None = None) -> bytes:
    headers = dict(UA)
    if accept:
        headers["Accept"] = accept
    req = urllib.request.Request(url, headers=headers)
    with urllib.request.urlopen(req, timeout=40) as r:
        return r.read()


def norm(s: str) -> str:
    s = re.sub(r"<[^>]+>", "", s)
    return re.sub(r"[^a-z0-9]+", " ", s.lower()).strip()


def words_ok(found: str, expect: str) -> bool:
    f = set(norm(found).split())
    e = [w for w in norm(expect).split() if len(w) > 3]
    return bool(e) and sum(w in f for w in e) / len(e) >= 0.8


def crossref(doi: str) -> dict:
    d = json.loads(get("https://api.crossref.org/works/" + urllib.parse.quote(doi)))["message"]
    issued = d.get("issued", {}).get("date-parts", [[None]])[0]
    if not issued or issued[0] is None:
        # Task 208 W01.1: some old proceedings records have an empty 'issued' date; the
        # year is then taken from the event or container name ('created' is the deposit
        # date and is never used). to_bib() refuses entries that still have no year.
        names = [(d.get("event") or {}).get("name", "")] + list(d.get("container-title", []))
        years = [int(y) for n in names for y in re.findall(r"\b(19\d\d|20\d\d)\b", n or "")]
        issued = [years[0]] if years else None
    return {
        "title": " ".join(re.sub(r"<[^>]+>", "", " ".join(d.get("title", [""]))).split()).rstrip(" :")
        + (": " + " ".join(d["subtitle"]) if d.get("subtitle") else ""),
        "authors": [f"{a.get('family', '')}, {a.get('given', '')}".strip(", ") for a in d.get("author", [])]
        or [a.get("name", "") for a in d.get("editor", [])],
        "year": issued[0] if issued else None,
        "container": " ".join(d.get("container-title", [""])) or d.get("publisher", ""),
        "volume": d.get("volume"), "issue": d.get("issue"), "pages": d.get("page"),
        "publisher": d.get("publisher"), "type": d.get("type"), "doi": d.get("DOI"),
        "url": f"https://doi.org/{d.get('DOI')}",
    }


def arxiv(aid: str) -> dict:
    x = get("http://export.arxiv.org/api/query?id_list=" + aid)
    ns = {"a": "http://www.w3.org/2005/Atom"}
    e = ET.fromstring(x).find("a:entry", ns)
    title = " ".join(e.find("a:title", ns).text.split())
    authors = []
    for a in e.findall("a:author", ns):
        n = a.find("a:name", ns).text.strip().split()
        authors.append(f"{n[-1]}, {' '.join(n[:-1])}" if len(n) > 1 else n[0])
    return {"title": title, "authors": authors, "year": int(e.find("a:published", ns).text[:4]),
            "container": "arXiv", "eprint": aid, "url": f"https://arxiv.org/abs/{aid}", "type": "preprint"}


def page(url: str) -> dict:
    raw = get(url).decode("utf-8", "replace")
    m = re.search(r"<title[^>]*>(.*?)</title>", raw, re.S | re.I)
    h1 = re.search(r"<h1[^>]*>(.*?)</h1>", raw, re.S | re.I)
    title = html.unescape(re.sub(r"<[^>]+>", "", m.group(1))).strip() if m else ""
    head = html.unescape(re.sub(r"<[^>]+>", "", h1.group(1))).strip() if h1 else ""
    meta = {}
    for name, content in re.findall(r'<meta\s+name="(citation_[a-z_]+)"\s+content="([^"]*)"', raw, re.I):
        meta.setdefault(name.lower(), []).append(html.unescape(content).strip())
    out = {"title": title, "h1": head, "url": url, "body_has": raw[:400000]}
    if meta.get("citation_title"):
        out["citation_title"] = meta["citation_title"][0]
        out["authors"] = [a if "," in a else (f"{a.split()[-1]}, {' '.join(a.split()[:-1])}" if len(a.split()) > 1 else a)
                          for a in meta.get("citation_author", [])]
        date = (meta.get("citation_publication_date") or meta.get("citation_date") or [""])[0]
        if re.match(r"\d{4}", date):
            out["year"] = int(date[:4])
        out["container"] = (meta.get("citation_conference_title") or meta.get("citation_journal_title") or [""])[0]
    return out


LATEX_CHARS = {"’": "'", "‘": "`", "“": "``", "”": "''", "–": "--", "—": "---", "Ú": "{\\'U}", "č": "{\\v{c}}",
               "ć": "{\\'c}", "è": "{\\`e}", "é": "{\\'e}", "á": "{\\'a}", "ţ": "{\\c{t}}", "ș": "{\\c{s}}",
               "ö": "{\\\"o}", "ü": "{\\\"u}", "ä": "{\\\"a}", "ñ": "{\\~n}", "í": "{\\'i}", "ó": "{\\'o}"}


def to_ascii(s: str) -> str:
    out = "".join(LATEX_CHARS.get(ch, ch) for ch in s)
    bad = [ch for ch in out if ord(ch) > 127]
    if bad:
        raise ValueError(f"unmapped non-ASCII characters {bad!r} in {s!r}")
    return out


def bib_escape(s: str) -> str:
    s = s.replace("&", r"\&").replace("%", r"\%").replace("#", r"\#").replace("_", r"\_")
    return s


def to_bib(key: str, c: dict, m: dict) -> str:
    authors = c.get("authors_override") or m.get("authors") or []
    title = c.get("title_override") or bib_escape(m.get("citation_title") or m["title"])
    year = c.get("year_override") or m.get("year")
    if not year:
        raise SystemExit(f"{key}: no publication year in the metadata; set year_override from an official page")
    fields = {"title": "{{" + title + "}}", "year": str(year)}
    if authors:
        fields["author"] = " and ".join(authors)
    kind = c.get("bibtype")
    if m.get("doi"):
        fields["doi"] = m["doi"]
    if c["source"] == "arxiv":
        kind = kind or "misc"
        fields["howpublished"] = f"arXiv:{m['eprint']}"
        fields["url"] = m["url"]
    elif c["source"] == "page" and m.get("citation_title"):
        kind = kind or "inproceedings"
        fields["booktitle"] = "{" + bib_escape(c.get("container_override") or m.get("container", "")) + "}"
        fields["url"] = c["url"]
    elif c["source"] == "page":
        kind = kind or "misc"
        fields["howpublished"] = "{" + bib_escape(c.get("howpublished", "")) + "}"
        fields["url"] = c["url"]
        fields["note"] = f"Accessed: {c['accessed']}"
    else:
        t = m.get("type")
        if kind is None:
            kind = {"journal-article": "article", "proceedings-article": "inproceedings",
                    "report": "techreport", "standard": "techreport", "book-chapter": "incollection"}.get(t, "misc")
        cont = c.get("container_override") or m.get("container") or ""
        if kind == "article":
            fields["journal"] = "{" + bib_escape(cont) + "}"
        elif kind in ("inproceedings", "incollection"):
            fields["booktitle"] = "{" + bib_escape(cont) + "}"
        elif kind == "techreport":
            fields["institution"] = "{" + bib_escape(c.get("institution") or m.get("publisher") or cont) + "}"
            if c.get("number"):
                fields["number"] = c["number"]
        if m.get("volume"):
            fields["volume"] = str(m["volume"])
        pages = str(m.get("pages") or "")
        a, _, b = pages.partition("-")
        if pages and (not b or a != b):
            fields["pages"] = pages.replace("-", "--")
        if m.get("issue"):
            fields["number"] = fields.get("number") or str(m["issue"])
    body = ",\n".join(f"  {k} = {{{v}}}" if not v.startswith("{") else f"  {k} = {v}" for k, v in fields.items() if v)
    return to_ascii(f"@{kind}{{{key},\n{body}\n}}\n")


def main():
    cands = json.loads(pathlib.Path(sys.argv[1]).read_text())
    out = pathlib.Path(sys.argv[2])
    out.mkdir(parents=True, exist_ok=True)
    results, bib = [], []
    for c in cands:
        key = c["key"]
        try:
            if c["source"] == "doi":
                m = crossref(c["doi"])
                ok = words_ok(m["title"], c["expect"])
            elif c["source"] == "arxiv":
                m = arxiv(c["arxiv"])
                ok = words_ok(m["title"], c["expect"])
            else:
                m = page(c["url"])
                ok = words_ok(m.get("citation_title", "") + " " + m["title"] + " " + m["h1"], c["expect"]) or norm(c["expect"]) in norm(m["body_has"])
                m = {k: v for k, v in m.items() if k != "body_has"}
            status = "verified" if ok else "title_mismatch"
        except Exception as e:  # noqa: BLE001 - record and continue
            m, status = {"error": f"{type(e).__name__}: {e}"}, "fetch_failed"
        results.append({"key": key, "status": status, "source": c["source"], "expect": c["expect"],
                        "category": c.get("category"), "metadata": m, "checked": time.strftime("%Y-%m-%d")})
        if status == "verified":
            bib.append(to_bib(key, c, m))
        print(f"{status:15s} {key}: {m.get('title', m.get('error', ''))[:90]}", flush=True)
        time.sleep(0.4)
    (out / "literature_check.json").write_text(json.dumps(results, indent=1, ensure_ascii=False) + "\n")
    (out / "references_205_verified.bib").write_text("".join(bib))


if __name__ == "__main__":
    main()
