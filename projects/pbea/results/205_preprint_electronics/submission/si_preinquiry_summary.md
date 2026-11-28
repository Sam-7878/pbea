# Draft pre-inquiry to the Electronics Editorial Office (title + ~250-word abstract)

Draft prepared by the agent; **sending is done by the authors**. The Special Issue page states that "for planned papers, a title and short abstract (about 250 words) can be sent to the Editorial Office for assessment."

**Special Issue:** Cyber and Information Security: Defense, Compliance, and Future Resilience (Section: Networks)

**Proposed title:** Policy-Bound Execution: Fail-Closed Composition of State-Transition Integrity and Runtime Confinement for Post-Authorization Security

**Short abstract (≈250 words):**

Zero-trust and access-control systems decide whether a request may enter a service; what the admitted execution may change is governed by business-rule checks, operating-system confinement, and audit, which are configured separately and drift apart during rollouts, reloads, and inherited policy changes. We propose the Policy-Bound Execution Architecture (PBEA), a security architecture that composes candidate-state integrity checks with kernel confinement and makes the effective policy identity part of the execution contract: a worker dispatches a request only if the identities of the request and of the transition, runtime, and evidence planes agree, so that deployment drift fails closed and every outcome is recorded with the policy that governed it. We implement PBEA in Rust with OpenBSD pledge/unveil and Linux Landlock/seccomp backends and evaluate it with frozen, reproducible scenarios. With independently managed policy files, unbound composition produced 150 security failures—including continued reads of revoked customer records through a stale runtime—and 1,020 evidence records naming a policy that did not govern the effect; the bound contract produced neither, at a measured availability cost of 870 rejected benign requests. Time-based rollout experiments quantify the resulting resilience trade-off. After removing an inherited per-request schema compilation, the bound path costs 2.7 µs and the identity check is below measurement resolution. In a case study with local large-language-model agents under indirect prompt injection, all 40 policy-violating tool calls of the primary model took effect under direct execution and none of 32 under PBEA, with no loss of benign task completion. We map the evidence to NIST SP 800-53 controls as supporting artifacts for compliance and state the limits of the approach (trusted mapper, no attestation, single serial worker).

**Fit:** defense (post-authorization effect control), compliance (audit evidence mapped to SP 800-53 controls), future resilience (fail-closed policy lifecycle, autonomous agents), data protection (revocation of personal-data access).

(Numbers are from the Linux campaigns of Task 205.)
