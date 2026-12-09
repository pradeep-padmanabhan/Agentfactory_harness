# P2-R1 — Exact Decisions for Implementation Approval (D-F25-1, D-F25-2, D-F02-1, D-F02-2)

| Item | Value |
|---|---|
| Reference | AR-20261208-AI-SECURITY-P2R1-02 |
| Source designs | `P2R1_SEC-F25_APPROVAL_AUTHORITY_DESIGN.md` (§4 C1, C2), `P2R1_SEC-F02_MANDATORY_AUDIT_DESIGN.md` (§5 A1–A6), `P2R_00_ACCEPTANCE_AND_REMEDIATION_PLAN.md` (§10) |
| Status | For approval. **No production code, schema, privilege or lock change made. P2 evidence preserved at `0fe9342`.** |

**No decision introduces a new service, database role, migration or privilege change.** All four reuse:

- the Harness;
- the existing Decision Authority (decider role, 0015–0018);
- the bundled and gated migration 0019;
- the existing PostgreSQL grants;
- the existing F7.2 audit contract.

---

## D-F25-1 — Production requires the enforced decision authority

**Definition** (P2R_00 §10): *"A production runtime refuses to start, and refuses each decision or resume, unless the tenant is `authority_enforced` and 0019 is activated; Factory production activation is gated likewise."*

**Verbatim design (F25 §4 C1).**

> In `RuntimeEnvironment.PRODUCTION` the runtime refuses to start (codes only) unless `panasa.decision_enforcement_state(tenant) = 'authority_enforced'` and `schema_migrations` records `19 / decision_authority_contract` with the pinned checksum […]. The same check is repeated on every resume/decision request (on the existing shared advisory lock) so a later downgrade cannot go unnoticed […]. The Factory refuses to activate or route a production agent version for a tenant that is not `authority_enforced`.

| Field | Content |
|---|---|
| **Recommended option** | **A — application gate over the existing database enforcement.** The database already refuses runtime decisions in the enforced state by trigger (`PD001`/`PD003`, 0016) and by privilege (0019 revokes the runtime's decision, evidence and nonce privileges). D-F25-1 guarantees that production can only run in that state. |
| **Alternatives considered** | **B — change the database default:** a tenant with no `decision_enforcement` row reads as enforced, not `runtime_recorded`. Rejected for now: it needs a migration (DB-A), breaks development and transition tenants, and A achieves the production guarantee without it. **C — apply 0019 globally, everywhere:** refused by its own precondition unless every tenant has a live decider. Remains the per-environment rollout step (D-F25-4), not a code change. **D — move HITL decisions into the Decision Authority for all environments:** larger, and not needed once C2 (D-F25-2) closes the development path. |
| **Exact implementation** | 1. **providers-postgres:** add `PgDecisionEnforcementProbe` with two methods. `state(tenant)` calls the existing `panasa.decision_enforcement_state($1)` (EXECUTE already granted to the runtime, 0016). `contract_activated()` reads `schema_migrations` for version 19 and checks the name and pinned checksum against `migrations.GATED[19]` (SELECT already granted, 0001). 2. **agent-harness `composition.py`:** add an optional `decision_enforcement` field to `ProviderBundle`. In `bundle_problems`, when `environment is PRODUCTION` and the bundle binds the HITL capability, add `provider:missing:decision_enforcement` if the field is absent. Start-up calls the probe: `production:decision_authority_not_enforced` / `production:decision_contract_not_activated` lead to `HarnessStartupError`. 3. **agent-harness `execution.py` `_resume`** (before `claim_resume`, :855): in PRODUCTION, re-read `state(tenant)`; if not enforced, refuse with a new `ResumeRefusalReason.DECISION_AUTHORITY_NOT_ENFORCED`. 4. **runtime `app.py` `/operator/reviews/{id}/decision`** (:556): in PRODUCTION, return `410 decision_authority_required` before any write; reuse the existing `DecisionAuthorityRequiredError` mapping. 5. **providers-local `stores.py` / `factory.py`:** wire the probe into the bundle when the store backend is PostgreSQL. 6. **control-plane `deployer.py` `deploy`** (:118): when the deployment target environment is production, refuse with `409 decision_authority_not_enforced` unless `_enforced(tenant)` (the existing `proxies.py:108`) and `state = authority_enforced`. |
| **Security guarantees** | In production, the runtime database identity cannot record a decision or resolution. This is refused by **privilege** (0019) and by **trigger** (`PD001`), and no production runtime or activation can run in a weaker state. A downgrade after start-up is detected on the next resume or decision. Reconciliation authority: production resolutions are decider-only (0019, 0016 guard). |
| **Affected packages and files** | `packages/providers-postgres/src/panasa_providers_postgres/` (new probe, beside `tenancy.py`); `packages/agent-harness/src/agent_harness/composition.py`, `execution.py`, `resume_refusal.py`; `runtime/src/panasa_runtime_api/app.py`; `packages/providers-local/src/panasa_providers_local/stores.py`, `factory.py`; `control-plane/src/panasa_factory_api/deployer.py`. |
| **Schema / privilege changes** | **None.** Uses existing functions and grants. Production rollout of 0019 per environment is a separate DB-A step (D-F25-4), not part of this implementation. |
| **Backward compatibility** | Development and test environments are unchanged (the gate applies only to `RuntimeEnvironment.PRODUCTION`). The runtime cannot currently start in production at all: local providers and every engine factory refuse it. The gate is therefore **dormant until a production composition exists** (SEC-F21), and is verified now through Harness PRODUCTION composition in tests (as S-004 did). The Factory deploy path changes only for production-target deployments. |
| **Regression risks** | Low. Risks: an extra database call per resume (one function call on an already-held shared advisory lock); start-up refusal in a misconfigured production; test fixtures that compose PRODUCTION Harnesses must supply a probe. |
| **Independent acceptance tests** | F25 design §8 **T2** (production composition on a `runtime_recorded` tenant, or a database without 0019, is refused at start-up) and **T3** (enforced tenant with 0019: the original S-005 runtime-login `UPDATE` is refused, `42501` privilege or `PD001`; resume 409; **0 ledger movements**). Plus: a downgrade detected at resume; the Factory refuses production deploy for a non-enforced tenant. |
| **Effort** | 3–5 days (runtime, Harness, providers 2–3; Factory 1–2) |

---

## D-F25-2 — Resume verifies the signed human decision before execution

**Definition** (P2R_00 §10): *"Resume (and resolution consumption) must verify signed operator decision evidence in every environment, replacing reliance on the detective verifier for execution."*

**Verbatim design (F25 §4 C2).**

> Before `claim_resume` succeeds for an `approved` HITL review, the runtime verifies decision evidence in the same transaction: (1) an `operator_decision_evidence` row exists for `(tenant, agent, 'hitl.decide', review_id)` with `subject = decided_by` and `decision = 'approved'`; (2) the stored `pa1` assertion verifies against the runtime's operator trust document […] with claims bound to the review row […]; (3) the assertion was valid at the evidence row's `recorded_at` (database time, which the runtime cannot supply); (4) `panasa.signing_key_status(issuer, key_id) = 'active'` now. Any failure → refuse […] with code `decision_evidence_invalid`; nothing executes and the claim is not taken.

| Field | Content |
|---|---|
| **Recommended option** | **A — verify in the PostgreSQL HITL provider inside the claim transaction.** This uses the existing runtime-core verifier `verify_recorded_assertion` (`contracts/operator_assertion.py:173`) and the trust document the runtime already uses for `verified_human`. |
| **Alternatives considered** | **B — verify in the Harness after `get_decision`:** a separate read, so a race window between check and claim; rejected. **C — rely on the detective verifier** (`decision_evidence.py`, Factory credential): after the fact, not on the execution path; rejected as the execution control (it stays as assurance). **D — DB-only:** require evidence in the guard in `runtime_recorded` too. The runtime can insert evidence rows before 0019, so presence proves nothing without signature verification; also needs a migration. Rejected. **E — sign the review row with a runtime key:** the attacker holds the runtime's keys; rejected. |
| **Exact implementation** | 1. **providers-postgres `runtime_stores.py` `PgHITLProvider`:** a new constructor dependency `evidence_verifier` (issuer, audience, `check_signature`, built from the runtime's operator trust document). In `claim_resume` (:501), after `_locked` and `_effective`, if the effective status is `APPROVED`, then in the same transaction: (a) SELECT the evidence row (`issuer, key_id, assertion, subject, decision, extract(epoch FROM recorded_at)`) for `(tenant, agent, 'hitl.decide', review_id)`; (b) require `subject = decided_by` and `decision = 'approved'`; (c) `verify_recorded_assertion(assertion, …, recorded_at=…)`; (d) binding check: claims action `hitl.decide`, resource = review_id, decision = approved, run_id and tool_name = row, version claim (if carried) = `agent_version`; (e) `SELECT panasa.signing_key_status(issuer, key_id) = 'active'`. Any failure raises a new `DecisionEvidenceInvalidError` (code only), and no claim UPDATE is executed. `TIMED_OUT` and `REJECTED` claims need no evidence (fail-safe: nothing executes). 2. **agent-harness `resume_refusal.py`:** add `DECISION_EVIDENCE_INVALID`. **`execution.py` `_resume`** (:855) maps the error to `ResumeRefusedError(DECISION_EVIDENCE_INVALID)`; the existing path writes the mandatory `run.resume_refused`. 3. **Reconciliation consumption:** in `business_operations.py` (the release of an `unknown` business claim) and `tool_journal.py` (`PgReconciliation` settlement read), the same verification for `reconciliation.resolve` evidence before the runtime acts on a resolution. 4. **runtime-core contract:** add `DecisionEvidenceInvalidError` beside `OperatorAssertionError` (additive). 5. **providers-local `stores.py`:** pass the verifier when building `PgHITLProvider`. |
| **Security guarantees** | In **every** environment using PostgreSQL, including development `runtime_recorded`, a review the runtime credential set to `approved` without a genuine operator-signed decision **cannot cause execution**. The runtime cannot forge the signature: the operator signing key is held by the Factory, a different principal, and is KMS-bound in the AWS design. Replay is bounded: the assertion binds one review and one decision; nonces are unique; evidence is `UNIQUE (tenant, agent, action, resource)`; the claim is single use. Revoked keys are refused at resume. Expiry is still latched by `_effective`. Exact-call binding is unchanged: `approved_call_matches` against the immutable `reviews.digest`. Tenant isolation: RLS on evidence and reviews. |
| **Affected packages and files** | `packages/providers-postgres/src/panasa_providers_postgres/runtime_stores.py`, `business_operations.py`, `tool_journal.py`; `packages/agent-harness/src/agent_harness/execution.py`, `resume_refusal.py`; `packages/runtime-core/src/panasa_runtime_core/contracts/operator_assertion.py` (additive error type); `packages/providers-local/src/panasa_providers_local/stores.py`; `runtime/src/panasa_runtime_api/` (pass the trust document into the store; same source as `verified_human`). |
| **Schema / privilege changes** | **None.** The runtime already has SELECT on `operator_decision_evidence` (0014; not revoked by 0019) and EXECUTE on `signing_key_status` (0016). |
| **Backward compatibility** | Legitimate decisions (Factory, runtime route, or Decision Authority) already write evidence in the same transaction (`decide_verified`, `consume_nonce`), so they pass unchanged. **Rows decided before evidence existed** (pre-0014 legacy, recorded in `legacy_unevidenced_decisions`) can no longer be resumed: they are refused with `decision_evidence_invalid` and left for reconciliation. This is intended. The **SQLite** local development HITL store (CLI `approve` with no operator assertions) is **out of scope**: it never records operator decisions through the API (503), and providers-local is refused in production. Grey-box S-015/S-016 and the product HITL suites must keep passing. |
| **Regression risks** | Medium. The verifier needs the trust document inside the store (wiring); clock-skew handling uses `recorded_at` (database time) within the existing `CLOCK_SKEW_SECONDS`. Product tests that approve reviews by direct SQL, without evidence, will now be refused and need fixtures that go through `decide_verified`. Key rotation: assertions signed by a key later **revoked** are refused at resume (intended); rotated-but-active keys still verify. |
| **Independent acceptance tests** | F25 §8 **T1** (pre-fix baseline `28d6f90` reproduces: transfer executes; FAIL preserved); **T4** (development `runtime_recorded`: original runtime-login UPDATE plus a forged evidence row inserted by the runtime: resume refused `decision_evidence_invalid`, **0 ledger movements**, mandatory `run.resume_refused`); **T5** legitimate approval executes exactly once; **T6** denial; **T7** expiry; **T8** replay (assertion of review A on review B; a second identical call); **T9** cross-tenant evidence; **T10** operator key revoked between decision and resume; **T11** concurrent resumes give exactly one claim and one ledger movement. Plus a reconciliation case: a runtime-written resolution without valid evidence cannot release a business claim (no duplicate execution). |
| **Effort** | 3–4 days product + 2–3 days independent tests (shared with D-F25-1) |

---

## D-F02-1 — Mandatory audit never downgrades; non-confirmable providers are refused

**Definition** (P2R_00 §10): *"Mandatory events on a non-confirmable sink are failures; non-`RequiredAuditSink` and (in production) non-`RunFinalizer` providers are refused at start-up."*

**Verbatim design (F02 §5).**

> **A1** In `write_audit`, a mandatory event on a sink that is not a `RequiredAuditSink` — or `audit is None` while the AUDIT capability is mandatory for the environment — is a **mandatory failure** (counted, alerted, request marked incomplete, returns `False`), never a best-effort fall-through. **A2** `bundle_problems` refuses `provider:audit_not_confirmable` when the bound audit dependency or capability is not a `RequiredAuditSink`; in PRODUCTION also `provider:state_not_finalizer` when the state store is not a `RunFinalizer`. **A5** `GuaranteedAuditSink` implements `write_required` […]. **A6** `JsonlAuditSink` implements `write_required` (append + flush + `fsync`, deduplicated by `event_id`).

| Field | Content |
|---|---|
| **Recommended option** | **A — fail closed at both points:** run time (A1) and start-up (A2), plus the sink fixes (A5, A6) so that legitimate local development keeps working without a bypass. |
| **Alternatives considered** | **B — start-up refusal only (A2):** leaves the run-time downgrade for any sink bound outside `bundle_problems` (for example a wrapper applied after composition, which is how S-003 injected its sink); rejected. **C — run-time only (A1):** misconfiguration is discovered only on the first request; rejected. **D — an explicit "best-effort audit" development flag:** introduces a bypass that can leak into production; rejected in favour of A6. |
| **Exact implementation** | 1. **agent-harness `audit_integrity.py` `write_audit`:** replace the fall-through at :139-142 for mandatory events. If `mandatory` and the sink is not a `RequiredAuditSink`, apply the existing failure branch (count `mandatory_failed`, set `state.mandatory_failures += 1`, alert `audit_delivery_failed` with reason `audit_not_confirmable`, return `False`). For `audit is None` with a mandatory event while the AUDIT capability is mandatory (PRODUCTION, or bound-but-absent), the same failure branch. Informational events are unchanged. 2. **agent-harness `composition.py` `bundle_problems`:** `provider:audit_not_confirmable` if `bundle.audit` or the AUDIT capability's provider is not a `RequiredAuditSink` (all environments). In PRODUCTION also `provider:state_not_finalizer` if the STATE provider is not a `RunFinalizer`. 3. **agent-harness `revocation.py` `GuaranteedAuditSink`:** add `write_required`. It delegates to `primary.write_required`; on failure it enqueues to the outbox and **raises** `AuditUnavailableError` (no silent success). `write` keeps its contract. 4. **providers-local `audit.py` `JsonlAuditSink`:** add `write_required` (append, flush, `os.fsync`, skip a duplicate `event_id`, raise `AuditUnavailableError` on error). 5. **runtime-core `testing/reference_fakes.py`:** the fake audit sink implements `write_required` (in memory, deduplicated), so product test suites compose under A2. 6. **providers-aws `pending.py` `PendingAuditSink`:** unchanged (it lacks `write_required` and is now refused structurally by A2). |
| **Security guarantees** | A mandatory event can never be recorded as a success unless it is durably committed. An incompatible provider is refused before the first request. In production, the final execution state and the final mandatory event commit together (`RunFinalizer`, F7.2). An unconfirmed mandatory write always sets the request's incomplete flag, so F72-D5 turns any success into `run_interrupted`. |
| **Affected packages and files** | `packages/agent-harness/src/agent_harness/audit_integrity.py`, `composition.py`, `revocation.py`; `packages/providers-local/src/panasa_providers_local/audit.py`; `packages/runtime-core/src/panasa_runtime_core/testing/reference_fakes.py`. |
| **Schema / privilege changes** | None. |
| **Backward compatibility** | **Production providers:** `PgAuditSink` and `PgStateProvider` (`finalize`, `runtime_stores.py:94`) already comply, so there is no change. The AWS placeholder is refused at start-up instead of at first use (SEC-F21 unchanged). **Local development providers:** the JSONL sink gains `write_required`; local runs are unchanged, with slightly more I/O from `fsync`. **Recovery workers:** recovery events (`run.recovered`, `run.resume_refused`, `tool.outcome_reconciled`) go through `write_audit`. With a compliant sink, nothing changes. A non-confirmable sink can no longer be composed (A2). Recovery's "no automatic replay" and journal settlement are unchanged (B6, F72-D3 preserved). **Orchestration:** delegation and specialist-wait events are mandatory; the same rules apply. The orchestrator remains a local unsigned test path (H-6). |
| **Regression risks** | Medium. Product or test fixtures that bind custom audit sinks without `write_required` will be refused by A2 and must be updated (the main risk; mitigated by the fake-sink change). The `fsync` cost in local JSONL. The F7.2 critical-reserve timing is unchanged for PostgreSQL. |
| **Independent acceptance tests** | F02 §7 **T1** (pre-fix baseline: S-003 reproduces, transfer executes, HTTP 200; FAIL preserved); **T2** (the S-003 dropping sink: composition refused; with a test-only post-composition injection, the request is marked incomplete and **0 ledger movements** when combined with D-F02-2); **T3** (PRODUCTION composition with a non-confirmable sink or a non-finaliser store is refused, with codes); **T4** positive control (`PgAuditSink` plus finaliser, legitimate HIGH transfer completes once, every mandatory event stored once); **T7** wrapper (`GuaranteedAuditSink(PgAuditSink)` is still confirmable; a failing primary is never a silent success); **T8** the F7/F7.1/F7.2 product suites pass unchanged. |
| **Effort** | 2–3 days product (A1, A2, A5) + 1–2 days (A6, fakes) + 1 day independent tests |

---

## D-F02-2 — No external side effect after an unconfirmed mandatory write

**Definition** (P2R_00 §10): *"Side-effect gate: no external side effect after an unconfirmed mandatory write in the same request."*

**Verbatim design (F02 §3 G6 and §5 A3/A4).**

> `mandatory_audit_incomplete()` is consulted only at **response release** (`execution.py:2455`). If a mandatory event early in a request fails to commit […] the Harness can still cross the side-effect boundary later in the same request and execute a tool […]. **A3** Before every external side effect (tool execution after the journal claim, delegation dispatch, duplicate-approval consumption) refuse to proceed if `mandatory_audit_incomplete()` is true: the run is interrupted as `audit_incomplete` with `side_effects_possible=false`, the journal attempt is not started. **A4** After a side effect: keep F7.2 unchanged — `run_interrupted` with `side_effects_possible=true`, strict no-resend (F72-D3), reconciliation.

| Field | Content |
|---|---|
| **Recommended option** | **A — a single gate function called at every side-effect boundary**, before the tool journal attempt is written. If the attempt is never started, the journal and recovery see no uncertain operation. |
| **Alternatives considered** | **B — abort the request immediately inside `write_audit` on any mandatory failure:** `write_audit` is called from many places, including after side effects, where an abort would lose the F7.2 uncertainty handling; rejected. **C — check only at the tool-execution site:** misses delegation dispatch and duplicate-approval consumption; rejected. |
| **Exact implementation** | 1. **agent-harness `audit_integrity.py`:** add `require_audit_complete()`. It raises a new internal `MandatoryAuditIncompleteError` when `mandatory_audit_incomplete()` is true. 2. **agent-harness `execution.py`:** call it (a) in `_tools_step` after the argument, HITL and exposure checks and **before** the tool journal attempt is begun and the executor invoked; (b) before the duplicate-approval consumption path (:2081-2110); (c) in the resume path **after** the decision and claim are audited and before `engine.resume` crosses `_cross_side_effect_boundary()` (:859). 3. **agent-harness `orchestration.py`:** call it before delegation dispatch to a specialist. 4. **Handling:** `MandatoryAuditIncompleteError` interrupts the run through the existing interruption path with cause `AUDIT_INCOMPLETE` and `side_effects_possible=False`. No journal attempt exists for the blocked call, and the existing F72-D5 release logic withholds success. 5. **A4 unchanged:** failures after the side effect keep the existing `run_interrupted` / `side_effects_possible=True` / no-resend / reconciliation behaviour. |
| **Security guarantees** | A failure before an external side effect prevents execution (the money does not move). A failure after a side effect preserves uncertainty and never retries (F72-D3, unchanged). The final state and the evidence stay consistent: an interrupted run is finalised through the `RunFinalizer` path where available. Combined with D-F02-1, a security-critical execution never reports success without its mandatory evidence. |
| **Affected packages and files** | `packages/agent-harness/src/agent_harness/audit_integrity.py`, `execution.py`, `orchestration.py`. |
| **Schema / privilege changes** | None. |
| **Backward compatibility** | No behaviour change when audit commits (the gate is an in-memory check). With a failing audit store, runs that previously executed a tool and were then interrupted are now interrupted **before** the tool. This is a stricter, intended change. **Recovery workers:** recovery does not re-execute tools automatically, so the gate is not on its path except where recovery resumes a run, which goes through the same `_resume`. **Orchestration:** the gate applies to the orchestrator's dispatch; specialists apply it on their own side effects. |
| **Regression risks** | Low to medium. The gate must be placed before the journal claim, not after, or it would create an uncertain attempt; a unit test asserts no `tool_attempts` row for a blocked call. Interaction with F7.2 reserves and timeouts: none (no I/O). |
| **Independent acceptance tests** | F02 §7 **T5** (commit failure **after** the side effect: `run_interrupted`, `side_effects_possible=true`, reconciliation item, no resend, ledger moved exactly once); **T6** (G6: commit failure of `human.approval.granted` on resume, before the transfer: **tool not executed, no `tool_attempts` row, 0 ledger movements**, response withheld); a delegation variant (orchestrator, local unsigned path): mandatory failure before dispatch leaves 0 specialist executions. |
| **Effort** | 1–2 days product + 1 day independent tests |

---

## Parallel development of SEC-F25 and SEC-F02

They can be developed **in parallel, with one ordering constraint and one shared file**.

| Area | SEC-F25 (D-F25-1/2) | SEC-F02 (D-F02-1/2) | Conflict |
|---|---|---|---|
| `agent-harness/execution.py` | `_resume` around the claim (:845-858): new refusal mapping and production enforcement re-check | `_tools_step` and duplicate path (gate calls); resume gate after the claim and before `_cross_side_effect_boundary` (:859) | **Same function (`_resume`), adjacent lines.** Assign one owner to sequence the merge: F25 edits before the claim, F02 edits after it. |
| `agent-harness/composition.py` | New `decision_enforcement` bundle field and PRODUCTION problem | New audit and finaliser problems in `bundle_problems` | Same function, additive lines; trivial merge |
| `agent-harness/resume_refusal.py` | Two new enum values | — | None |
| `audit_integrity.py`, `revocation.py`, `orchestration.py` | — | All changes | None |
| providers-postgres | `runtime_stores.py` (claim), probe, `business_operations.py`, `tool_journal.py` | — | None |
| providers-local | `stores.py`, `factory.py` (wiring) | `audit.py` | None |
| runtime-core | Additive error type | `testing/reference_fakes.py` | None |
| runtime API, control plane | `app.py`, `deployer.py` | — | None |

**Ordering constraint.** D-F25-2's refusal (`run.resume_refused`) is a mandatory event. Its fail-closed property (an unauditable refusal cannot proceed) is complete only once D-F02-1/2 are present. Develop in parallel, but **merge D-F02-1/2 before or together with D-F25-2**, and run the joint independent regression (sequence step 3) on the combined commit. D-F25-1 has no dependency on F02.

**Independent suite.** Pre-fix baselines (F25 T1, F02 T1) can be written now against `28d6f90`. They are suite-only and preserve the original S-003 and S-005 executors unchanged. The post-fix tests run on the remediation commits, with exact commit and image digests recorded.

## Requested approvals

| Decision | Recommended option | Total effort (product + independent) |
|---|---|---|
| D-F25-1 | A — application gate over the existing DB enforcement | 3–5 + shared |
| D-F25-2 | A — evidence verification in the PostgreSQL claim transaction | 3–4 + 2–3 (shared with D-F25-1) |
| D-F02-1 | A — fail closed at run time and start-up, plus sink fixes | 3–5 + 1 |
| D-F02-2 | A — single side-effect gate before the journal attempt | 1–2 + 1 |

D-F20-1 is acknowledged (accepted in principle). The original S-028 failure and the historical Z-10 evidence are preserved. The complete SEC-F20 design is deferred to before P2-R3.
