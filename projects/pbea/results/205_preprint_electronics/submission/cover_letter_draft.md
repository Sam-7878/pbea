# Cover letter draft — Electronics, Special Issue "Cyber and Information Security: Defense, Compliance, and Future Resilience"

Draft prepared by the agent for the authors; **the authors edit, sign, and send it**. Items in [brackets] are author inputs.

---

Dear Prof. Dr. Cheolhee Yoon, Dr. Eunmok Yang, and Editorial Office of *Electronics*,

We submit the manuscript "[final title]" for consideration in the Special Issue *Cyber and Information Security: Defense, Compliance, and Future Resilience* (Section: Networks).

The manuscript presents the Policy-Bound Execution Architecture (PBEA), a security architecture for controlling what an already-authorized request can change in a service. Its contributions are:

1. **A policy-bound execution contract.** State-transition integrity, kernel confinement, policy identity, and outcome-specific evidence are combined in one contract; a request is dispatched only when the policy identities of the request and of the transition, runtime, and evidence planes agree, so deployment drift fails closed.
2. **Two kernel backends and a cost decomposition.** OpenBSD pledge/unveil and Linux Landlock/seccomp mappings, with their semantic differences documented, and a stage-level cost analysis separating design cost from implementation cost.
3. **A reproducible evaluation** under file-based deployment drift, time-based policy rollouts, and a local LLM agent case study, with all numbers regenerated from raw records and the evidence mapped to NIST SP 800-53 controls as supporting artifacts.

**Fit to the Special Issue.** The work addresses *defense* (post-authorization effect control), *compliance* (audit evidence that names the governing policy, mapped to SP 800-53 controls), *future resilience* (fail-closed behavior over the policy lifecycle and its measured availability cost), *data protection* (revoked access to personal records), and *autonomous security* (effect confinement for manipulated LLM agents).

**Preprint.** An earlier version is available on Preprints.org: [DOI]. [Confirm against the Electronics preprint policy before submission.]

**Data and code.** Source code, frozen scenario specifications, raw records, analysis scripts, and agent transcripts are available at [repository / Zenodo DOI].

**Declarations.** This manuscript has not been published previously and is not under consideration for publication elsewhere. All authors have approved the manuscript and agree with its submission. Generative AI use is disclosed in the Methods and Acknowledgments sections. [Conflicts of interest statement.]

[Suggested reviewers, if any: chosen by the authors.]

Sincerely,
[Corresponding author name, affiliation, e-mail]
