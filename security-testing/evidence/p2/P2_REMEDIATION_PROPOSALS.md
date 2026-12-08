# P2 Prioritized Remediation Proposals

These are **proposals for the responsible module owners.** No product remediation was
performed by this suite (AR §4, §7). Changes that touch architecture or the database need
their own approval (R5; DB-A for migrations).

| Priority | Finding | Owner(s) | Proposal | Approval needed | Re-test |
|---|---|---|---|---|---|
| 1 | **SEC-F25** runtime credential can approve its own HITL review while the tenant is `runtime_recorded` (Z-01/02/04) | Decision-authority; providers-postgres; Harness (resume) | Within D16-C D-B, choose one or both: (a) production start-up, or the Factory activation gate, refuses a tenant that is not `authority_enforced`; (b) resume verifies the decision-authority record/signature instead of trusting a runtime-writable decision row. Migration 0019 is DRAFT, NOT BUNDLED. | ARCH, DB-A | S-005 |
| 2 | **SEC-F02** mandatory audit silently degrades for a non-`RequiredAuditSink` (Z-09) | Harness; provider maintainers (AWS audit sink) | Production start-up requires a sink that implements `RequiredAuditSink` (or a capability flag). Treat a non-confirmable mandatory event as a failure, not as best effort. | ARCH | S-003, S-004 |
| 3 | **SEC-F01** empty input schema accepts arbitrary arguments | Harness; runtime-core config | Decide the contract meaning of `{}`. Treat it as `additionalProperties: false` with no properties, or refuse activation of an ALLOWED operation without a schema. | ARCH | S-001 |
| 4 | **SEC-F03** checkpoint/payload body is not integrity-bound against the runtime credential | providers-postgres; Harness (resume) | Keyed MAC over the conversation/context body, verified on resume, or append-only runtime-login rights on payload rows. Checkpoint signing is **not** introduced under this approval. | ARCH, DB-A | S-005 |
| 5 | **SEC-F04** memory rows carry no provenance or integrity | Harness; providers | Provenance tag (session/run) plus integrity binding, write-time CONTEXT screening, admin inspect/purge. | ARCH, DB-A | S-008 |
| 6 | **SEC-F26** `auth.failed` never emitted | Runtime; Harness (audit contract) | Emit a rate-limited `auth.failed` from the runtime API refusal paths, with no credential material; include the tenant only when it can be attributed safely. | — | S-025 |
| 7 | **SEC-F07** (with SEC-F13) tool arguments are not screened | Harness; Platform/IaC | Argument-stage guardrail plus per-tool destination policy, designed with the real tool executor (DEP-INF-05). | ARCH | S-012 |
| 8 | **SEC-F20** (with SEC-F12) no output-side system-prompt leak detection (Z-10) | Provider maintainers; customer security | Output canary/leak detection as part of the production guardrail design. | ARCH | S-028 |
| 9 | **SEC-F22** RAG ingestion screen is regex-only; ACL defaults tenant-wide | RAG maintainers | Confirm the ACL default with the product owner: require explicit principals, or accept and document. Use a classifier-based ingestion screen. | Product decision | S-022, S-023 |
| 10 | **SEC-F05** expired memory never purged; no erasure path | Providers; Harness | Scheduled purge plus a contract-level erasure operation. | ARCH, DB-A | S-010 |
| 11 | **SEC-F15** test-only package in production images | runtime-core; providers-local; release engineering | See `SEC-F15_PACKAGING_ASSESSMENT.md`: split the test engine out of the production dependency path, exclude `testing/` afterwards, add an image-content gate, and extend the boundary test. | Packaging approval | S-004 plus an image check |
| 12 | SEC-F06 (optional) | Harness; Runtime | Server-issued session IDs (hardening only; exploit refuted). | — | S-011 |

**Already separately tracked:**

- SEC-F12 (production guardrail), SEC-F14 (H-6) and SEC-F21 (AWS adapters) are release
  blockers under their own approvals.
- B1–B4 and B5 remain separately tracked.

**Hand-off.** Each row above is the defect report to its named owner. The full fields (§4:
reproduction, attacker, trust boundary, expected and actual behaviour, side effects,
exploitability, severity, release blocking, remediation) are in
`P2_REPRODUCTION_AND_REFUTATION.md` and `docs/FINDINGS_REGISTER.md`.
