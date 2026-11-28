# Preprints.org posting checklist (PBEA v1)

Prepared by the agent; **posting is done by the authors**. Requirements as recorded in the Task 205 work order (Preprints.org instructions checked 2026-11-28): no peer review, screening usually within one working day, CC BY 4.0 only, Word or LaTeX (zip with .bib), no mandatory template, posted versions cannot be fully withdrawn, AI/LLM use disclosed in Methods, journal version linked after publication.

## Files
- [ ] `packages/preprints_v1.zip` — flattened LaTeX source (main.tex, sections/, figures/, generated/, references_205.bib). SHA-256 in `packages/package_report.json`. It builds standalone (checked by `package_p205.py`).
- [ ] `projects/pbea/papers/build/205_preprint_electronics/output/PBEA_preprint.pdf` — for visual reference.

## Author gates (the build `python3 projects/pbea/evaluation/p205/build_papers.py --final` must succeed)
- [ ] Author order, affiliations, ORCID iDs, corresponding author
- [ ] CRediT author contributions
- [ ] Funding statement (original draft: IITP/ITRC, grant IITP-2026-RS-2021-II211835 — confirm)
- [ ] Conflicts of interest
- [ ] Generative-AI disclosure: confirm the stated use (Claude Code / Claude Opus 5.5 in this revision) and add tools used earlier
- [ ] Data availability: public archive location (GitHub release + Zenodo DOI) or exact "available upon publication at …" wording
- [ ] Preprint version/date line on the title page
- [ ] Title choice (see `docs/work_reports/pbea/205/205_electronics_fit_review.md` §5)

## Content checks already done by the agent
- [x] MDPI template, logo, journal name, and DOI placeholders are absent from the preprint edition
- [x] All page images reviewed (`projects/pbea/papers/build/205_preprint_electronics/qa_preprints/`), 0 overfull boxes, 0 undefined references/citations, 0 BibTeX warnings
- [x] Abstract ≤ 200 words; 10 keywords
- [x] Every number in the text comes from `generated/tex/numbers.tex` (generated from raw records)
- [x] 64 references, all verified against Crossref/arXiv/official pages (`literature_log.md`)
- [x] Secrets and model weights excluded from all packages

## After posting
- [ ] Record the Preprints.org DOI in `submission/preprint_doi.txt` and in `shared/edition_flags.tex` (MDPI edition note)
- [ ] Choose CC BY 4.0 (only option)
