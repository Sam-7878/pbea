# Task 209 W01.1 — number words checked against the source (2026-12-09)

Scanned the English shared sources (sections, supplement, front matter) and the Korean sources for phrases such as
"N planes / crates / classes / scenarios" (EN: number word + plural noun; KO: 수사 + 가지/개/평면). Only one mismatch was found:
the declared number of research questions (four → five, EN and KO; now checked by `check_manuscript.py`, `rq_count`).

| Phrase (EN / KO) | Checked against | Result |
| --- | --- | --- |
| "We ask four research questions" / "연구 질문은 네 가지" | RQ1–RQ5 listed right after | **mismatch → fixed to five / 다섯** |
| four crates / 네 개의 crate | `Cargo.toml` members: poa-core, poa-protocol, poa-sandbox, poa-verifier-example | match |
| three planes / 세 평면 | transition, runtime, evidence | match |
| four identities | h_q, h_PI, h_PR, h_e | match |
| four rights / 네 가지 권한 (v1 vs v2) | cancel, customer records, partner endpoint, catalog (method 7.4) | match |
| seven drift scenarios / 일곱 개 drift 시나리오 (binding campaign) | macro `binding.drift.scenarios` = 7 | match |
| nine requests (drift mix), seven requests (time-based cycle), 요청 네 개 묶음 (O1–O4) | method text and harness | match (as documented in the method) |
| eight classes (K1–K8) | Section 2 positioning list | match |
| 32 injection tasks in eight categories; three prompt variants; three seeds for two models, one seed for a third | agent study design (Supplement) | match |
| six manipulations / 여섯 가지 조작 (T1–T6) | chain tables | match |
| eight workers / 여덟 개 (shared ledger) | W14 race table | match |
| two slots, three versions (model) | `mc.slots` = 2; model constants | match |
| six modes (OpenBSD subset) | `campaign_spec_openbsd.json` | match |
| three baselines (B5–B7) | method 7.7 | match |
