# Exact-file PBEA 206 Preprint v1 Author Approval — Unsigned (Pending Advisor Meeting)

Candidate ID: `PBEA_206_PREPRINT_V1`

Preprint v1 is the frozen snapshot `projects/pbea/papers/snapshots/preprint_v1/` (G1/G5 of the
206 work order applied to the 205 manuscript; no 206 experiments). Format follows
`exact_file_approval_205.md`. Files live in git-ignored local folders
(`projects/pbea/papers/build/`, `results/.../packages/`).

| Venue | Artifact | SHA-256 | Bytes |
| --- | --- | --- | --- |
| preprints | `PBEA_preprint_v1.pdf` (28 pp, `--final` build) | `9f5660ebe1ae03f3dfd4c16eaec73882ac45fc46dc4609a88b67134a3b9b1c7d` | 237,641 |
| preprints | `preprint_v1.zip` (LaTeX source, 50 files) | `c5dde07a6f766fe0e337221ad24aa96b0327a38e5b36f0afd192f116c037d33d` | 158,662 |

Checks (2026-11-28, commit `79efdc5`): `--final` build with no `\AuthorTODO`, 0 undefined
references or citations, 0 overfull boxes, 0 missing values; the zip builds standalone after
extraction (28 pp); the PDF text has no internal task labels; all pages rendered for visual QA.
Details: `results/206_electronics_hardening/packages/package_preprint_v1.json`.

pdfTeX embeds the build time, so every rebuild changes the PDF hash: regenerate this record
after any rebuild.

Author Signoff Status:
- Seong-Su Park (First Author): **PENDING_MEETING_SIGNOFF**
- Ki-Hyung Kim (Corresponding Author): **PENDING_MEETING_SIGNOFF**

Confirmation Scope:
1. Exact hash approval of the PDF and source zip above.
2. The author decisions D1–D9 of the 206 work order, to be settled at the advisor meeting
   (week of 2026-11-30); apply them before posting if any affects preprint v1.
3. Publication sequence, license, and funding statement as in `exact_file_approval_205.md`.

Regenerate and re-approve after any change.
