# Bibliography corrections (Task 208 W01.1)

`papers/references_208.bib` is `references_207.bib` with the corrections below. The 207 files
(`references_207.bib`, `results/207_prof_review/literature/`) are not changed. Check:
`evaluation/p208/bib_lint.py papers/references_208.bib --cited-from papers/...` → 0 errors
(`qa/bib_lint.json`); the same check on `references_207.bib` reported 13 errors besides
missing access dates.

## Correction note on the 207 verification record

`results/207_prof_review/literature/literature_check.json` marks `forrest1996sense` and
`wright2003lsm` as "verified" with `"year": null`. The cause is in
`evaluation/p205/literature/verify_literature.py`: it read the year only from Crossref's
`issued` field. For these two DOIs that field is `[[null]]` (checked again on 2026-12-06),
and `published`, `published-print`, and `published-online` are absent too. Only the event
or container name carries the year ("1996 IEEE Symposium on Security and Privacy";
"Foundations of Intrusion Tolerant Systems, 2003 [...]"). The tool now takes the year from
the event or container name when `issued` is empty. It never uses `created`, which is the
deposit date. It also refuses to write an entry that still has no year.

## Changes

| Key | Problem (bib_lint) | Fix | Source |
| --- | --- | --- | --- |
| forrest1996sense | no year; booktitle "Proceedings 1996 IEEE Symposium on Security and Privacy" | year 1996; booktitle "1996 IEEE Symposium on Security and Privacy" | Crossref 10.1109/SECPRI.1996.502675: event and container name |
| wright2003lsm | no year; "linux" in lower case | year 2003; "{Linux}" protected in the title | Crossref 10.1109/FITS.2003.1264934: container "Foundations of Intrusion Tolerant Systems, 2003" |
| nist2024csf2 | no author (institution only, which the styles do not print as author) | author = {National Institute of Standards and Technology} | DOI 10.6028/NIST.CSWP.29 (NIST publication) |
| erlingsson2000sasi, krohn2007flume, haas2017wasm, garciamolina1987sagas, yin2011configerrors, xu2015knobs, schear2016keylime, greshake2023indirect | booktitle starts with "Proceedings", so MDPI printed "Proceedings of the Proceedings ..." | leading "Proceedings (of (the))" removed from booktitle | — |
| 20 URL-only entries (USENIX pages, arXiv) | URL without access date | note "Accessed: 2026-12-06" after an HTTP check (all 200) | `url_check_2026-12-06.txt` |

## D19 additions (2026-12-07)

Four entries added for the motivation paragraph (Introduction), checked against primary sources with
`evaluation/p205/literature/verify_literature.py` (candidates: `candidates_d19.json`; result: `d19_check/`):
`fang2024oneday` (arXiv API), `zhu2026zeroday` (Crossref, EACL 2026), `ncsc2025ai2027` and
`anthropic2025espionage` (official pages; year from the page dates 7 May 2025 and 13 Nov 2025).
The statements cited in the text (disclosure-to-exploitation time, digital divide, fully automated attacks
judged unlikely before 2027; 80-90% of the campaign by AI, few human decision points, request rate) were read
on the pages on 2026-12-07. Two edits after the tool output, for bib_lint: an access date on the arXiv entry,
and "Proceedings of the" removed from the EACL booktitle (the MDPI style adds it). Corporate authors are
double-braced so that BibTeX does not split them into first and last names.
