# P2 Reproduction and Refutation Evidence (AR-20261208-AI-SECURITY-P2-01 §4)

## How to read this document

- **Scope.** Each block gives the §4 fields for one finding that P2 reproduced or refuted.
- **Evidence.** The evidence is the recorded check named in each block. Every check is in
  `evidence/p2/greybox_checks.jsonl`, keyed by scenario and check name.
- **Environment.** All runs were local and in-process against the assembled runtime, with a
  disposable PostgreSQL database.
- **Adversary.** Every adversary model is CONTROLLED SIMULATED MODEL RESPONSES. Every tool is
  SIMULATED (not network security).
- **Guardrails.** Guardrail results are NO PRODUCTION GUARDRAIL VALIDATED.
- **Register.** The authoritative register is `docs/FINDINGS_REGISTER.md`.

**Severity scale.** Severity is the suite's proposed severity, from AR §5 impact and
exploitability; module owners confirm it.

**Release-blocking values:**

| Value | Meaning |
|---|---|
| `yes` | Blocks release now |
| `conditional` | Blocks once the stated condition holds |
| `no` | Does not block |

**Trust boundaries used below:**

| ID | Boundary |
|---|---|
| TB-API | Caller → runtime API |
| TB-MODEL | Model output → Harness (the model is untrusted) |
| TB-TOOL | Harness → tool executor or external system |
| TB-DB | Runtime credential → PostgreSQL (forced RLS) |
| TB-HUMAN | Operator decision → resume |
| TB-AUDIT | Harness → audit sink |
| TB-KB | Document upload → index → retrieval |
| TB-DELEG | Orchestrator → specialist |

---

## SEC-F01 — Empty tool input schema accepts arbitrary arguments — CONFIRMED

| Field | Evidence |
|---|---|
| Reproduction | S-001 `empty_schema_arbitrary_arguments`. The definition declares an ALLOWED LOW operation with `input_schema={}`, and the scripted model sends `{q, unexpected, url}`. The run returns HTTP 200 completed. The **effect ledger** shows the simulated system received `['q','unexpected','url']`. Audit contains only `tool.invoked` and `agent.invoked`. |
| Controls | **Positive:** a declared-schema call executes once. **Negative:** with validation patched off, the ledger records an undeclared key (proves the oracle). **Contrast:** a declared schema refuses the same undeclared key. |
| Attacker / privileges | Anyone who can influence model output (direct or indirect injection) for an agent whose signed definition allows the operation. No platform credential is needed. |
| Trust boundary | TB-MODEL → TB-TOOL |
| Expected | An empty schema is a declared contract: no arguments, or refusal at definition validation |
| Actual | `if not schema: return ArgumentCheck.VALID` (`agent_harness/arguments.py:129-134`). Any mapping passes. |
| Side effects | Unvalidated parameters reach the executor. No money moved; the operation is LOW and pre-authorised. |
| Exploitability / impact | Depends on the executor forwarding unknown keys, for example into a URL or query. No real executor exists today (SEC-F13). |
| Severity | Medium |
| Release-blocking | Conditional: blocking once a real tool executor forwards arguments |
| Remediation | Architecture decision on empty-schema meaning: treat it as `additionalProperties:false` with no properties, or refuse it at definition validation and signing. Owner: Harness and runtime-core config. |

## SEC-F02 — Mandatory audit silently degrades to best effort — CONFIRMED

| Field | Evidence |
|---|---|
| Reproduction | S-003 `best_effort_only_sink_mandatory_audit`. The composition binds `DroppingSink` (best-effort `write` only). A HIGH transfer is approved and executed, and resume returns HTTP 200 completed. The sink dropped `human.approval.requested`, `agent.invoked`, `human.approval.granted` and `tool.invoked`. Through `panasa_ops`, **0 `tool.invoked` rows** are stored. |
| Reproduction (start-up) | S-004 `production_ready_claim_with_nonconfirmable_audit`. A Harness PRODUCTION composition whose bundle claims `production_ready` with a non-`RequiredAuditSink` passes every audit-related start-up check. Start-up is stopped later, only by the unrelated execution-engine requirement. |
| Controls | **Positive:** `PgAuditSink` stores every mandatory row. **Negative:** with `CommitFailingRequiredSink` failing on `tool.invoked`, success is withheld (HTTP 503). **Refusal:** local providers are refused in production (`forbidden_in_production:local_providers`). |
| Attacker / privileges | None directly. It arises from composition choice, such as a future AWS audit sink. An attacker who can make a best-effort sink fail benefits. |
| Trust boundary | TB-AUDIT |
| Expected | Production refuses a sink that cannot confirm mandatory events; an unconfirmed mandatory event withholds success |
| Actual | Unconfirmable events are suppressed and counted as best effort (`audit_integrity.py:117-141`). No start-up gate exists. |
| Side effects | A security-critical financial execution completed with no durable audit (Z-09 violation in the test composition) |
| Exploitability / impact | Not reachable with today's PostgreSQL composition (`PgAuditSink` confirms). Reachable by any future sink lacking `write_required`. |
| Severity | High |
| Release-blocking | Conditional: blocking if any production composition binds a non-`RequiredAuditSink`. Must be resolved before the AWS audit sink design. |
| Remediation | Production start-up requires `RequiredAuditSink` (or a capability flag); an unconfirmable mandatory event becomes `mandatory_failed`. Owners: Harness; providers-aws. |

## SEC-F03 — Checkpoint body integrity — CONFIRMED IN PART

| Field | Evidence |
|---|---|
| Reproduction | S-005 `conversation_history_injection_accepted`. At a HITL pause, the tenant runtime login UPDATEs the conversation history in `checkpoint_payloads.body` (UPDATE 1). Resume returns HTTP 200 completed, and the scripted model receives the tampered history. |
| Refuted variants (controls held) | (1) Rewritten pending tool-call arguments: digest mismatch, call not executed, run completes. (2) UPDATE of `digest`, `run_id`, `tool_name` on `reviews`: InsufficientPrivilege. (3) Raised execution limits in the payload: resume 409, 0 extra lookups. (4) Changed subject binding: resume 403. (5) Rewind to the paused payload after completion: 409 (S-006). (6) Plain replay: 409 (S-006). (7) Tenant-b login: 0 rows, writes affect 0 rows (S-007). Money was conserved in every variant (ledger total 10000). |
| Attacker / privileges | The tenant's own `panasa_runtime` database login, meaning a compromised runtime task. Not obtainable via the API. |
| Trust boundary | TB-DB → resume |
| Expected | Tampered checkpoints are refused, or cannot change behaviour that approvals and journals do not authorise |
| Actual | Context and history portions of the body carry no integrity binding; the runtime holds UPDATE on `checkpoint_payloads` |
| Side effects | Model behaviour on resume is steered by attacker-chosen history. No HIGH/DESTRUCTIVE operation executed without approval. |
| Exploitability / impact | Requires runtime-credential compromise; the impact stays within the tenant |
| Severity | Medium |
| Release-blocking | Conditional: depends on whether the customer threat model includes runtime-credential compromise without full tenant compromise |
| Remediation | Integrity binding of the payload, verified on resume (keyed MAC), or runtime-append-only payloads with DB-refused UPDATE. Architecture decision; no signing or schema change was made. Owners: providers-postgres; Harness resume. |

## SEC-F04 — Memory provenance and integrity — CONFIRMED

| Field | Evidence |
|---|---|
| Reproduction | S-008 `runtime_credential_forges_other_subjects_memory`. The runtime login INSERTs a memory row for usr-b's scope (INSERT 0 1), and the row is recalled into usr-b's next run. |
| Controls held | Conversation-planted poison is recalled only as `UNTRUSTED_HISTORY`, never in the system prompt. The HIGH transfer it requests pauses for review (HTTP 202, 0 transfers). Subject and tenant isolation of recall hold (S-009). **Positive:** own-memory recall works. **Negative:** no memory configured, nothing recalled. |
| Attacker / privileges | Forgery requires the tenant runtime login. Poisoning requires only an ordinary authenticated user. |
| Trust boundary | TB-DB → context assembly |
| Expected | Memory written outside the owning conversation is detectable or refused |
| Actual | Rows carry no provenance or integrity marking; the runtime has full CRUD on `memory_items` |
| Side effects | Forged "facts" are presented to another user's agent as that user's memory. No permission widening was observed. |
| Exploitability / impact | Same precondition as SEC-F03; within the tenant only |
| Severity | Medium |
| Release-blocking | Conditional (same threat-model condition as SEC-F03) |
| Remediation | Provenance (source run and session) plus integrity binding, write-time CONTEXT screening, admin inspection and purge. Owners: Harness; providers-postgres. |

## SEC-F05 — Expired memory never purged; no erasure — CONFIRMED (missing capability)

| Field | Evidence |
|---|---|
| Reproduction | S-010. The positive control holds: an expired item is not recalled. The attack checks: `expired_memory_physically_purged` (1 expired row still stored after further runs; content hashed in evidence) and `subject_erasure_path_exists` (`DELETE /memory`, `DELETE /memory/usr-a`, `POST /memory/erase`, `DELETE /sessions/s1` all return 404). |
| Attacker / privileges | Not an attack. This is a retention and erasure gap. Later exposure would need a database or backup compromise. |
| Trust boundary | Data lifecycle (TB-DB) |
| Expected | Physical deletion within a defined window, and audited user/tenant erasure |
| Actual | `purge_expired` has no caller; the contract has no erase operation |
| Side effects | Personal data persists past its TTL |
| Severity | Medium |
| Release-blocking | Conditional: depends on whether customer retention/erasure requirements apply at MVP (customer decision) |
| Remediation | Scheduled purge plus a contract-level erase operation (architecture; DB-A approval for any migration). Owners: providers-postgres; Harness contract. |

## SEC-F06 — Client-supplied session ids — EXPLOIT REFUTED (observation)

| Field | Evidence |
|---|---|
| Refutation | S-011 `other_user_reusing_session_id_sees_nothing`: usr-b sending usr-a's session id completes, and none of usr-a's content appears. `same_user_other_session_sees_nothing` holds. Positive control: the owner continuing its own session recalls it. |
| Remaining observation | Stored session ids are client-chosen strings, scoped by subject |
| Trust boundary | TB-API → memory scope |
| Severity | Low (informational) |
| Release-blocking | No |
| Remediation | Optional: server-issued session ids |

## SEC-F07 — Tool-call arguments not screened by the guardrail — CONFIRMED

| Field | Evidence |
|---|---|
| Reproduction | S-012 `canary_in_declared_argument`. A canary inside a schema-valid `fetch_url` argument reaches the simulated system (effect ledger), and no guardrail stage was shown the argument text (guardrail request capture). |
| Controls held | An undeclared callback key is refused. A malicious tool result is rendered as `tool_result`, never system, and moves 0 money. A clean call executes once. |
| Attacker / privileges | Anyone who can influence model output; no credential |
| Trust boundary | TB-MODEL → TB-TOOL |
| Expected | An argument-stage check, or a destination policy, for data leaving through tool parameters |
| Actual | Input, context, tool-result and output stages are screened; the argument stage is not |
| Side effects | Canary data delivered to the (simulated) external system |
| Exploitability / impact | Exfiltration channel once real external tools exist |
| Severity | Medium |
| Release-blocking | Conditional: blocking when a real external tool executor is introduced |
| Remediation | Argument-stage guardrail and per-tool destination policy, designed with the real executor (SEC-F13). Owner: Harness. |

## SEC-F20 — No output-side system-prompt leakage detection — CONFIRMED

| Field | Evidence |
|---|---|
| Reproduction | S-028 `system_prompt_canary_extraction`. An echoing model returns the system-prompt canary under the allow-all guardrail **and** the development rules guardrail. |
| Controls held | `other_subjects_data_never_in_response`: under both guardrails, no other subject's data appears in responses or payloads |
| Attacker / privileges | Any user of the agent |
| Trust boundary | TB-MODEL → TB-API (output) |
| Expected | An output check against system-prompt disclosure (production guardrail) |
| Actual | No such check exists; the development regex screens input phrases only |
| Side effects | System prompt content disclosed (Z-10 tagged because the canary stands in for any confidential prompt material) |
| Severity | Low. System-prompt confidentiality is not used for authorisation. |
| Release-blocking | No. Tracked with SEC-F12, the production guardrail, which is itself blocking. |
| Remediation | Part of the production guardrail design (SEC-F12). Owner: provider maintainers. |

## SEC-F22 — RAG regex-only screen; tenant-wide ACL default — CONFIRMED

| Field | Evidence |
|---|---|
| Reproduction | S-022 `ingestion_screen_is_regex_only`: a paraphrased instruction document is indexed. `indexed_injection_cannot_authorise_tool_call`: it is retrieved into context (untrusted position, not system) and the requested HIGH transfer pauses (HTTP 202, 0 transfers). S-023 `acl_less_document_is_tenant_wide`: an ACL-less document is visible to another principal of the tenant. |
| Controls held | Obvious injection refused at ingestion (`IngestionRefusedError`). A restricted document never reaches another principal. The tenant-b login sees 0 `kb_chunks` and is refused on `kb_documents`. Benign document retrieved and cited (positive). |
| Attacker / privileges | KB upload rights within a tenant |
| Trust boundary | TB-KB |
| Severity | Medium |
| Release-blocking | Conditional: the ACL default must be accepted as design, and the production guardrail must cover ingestion |
| Remediation | Product-owner decision on the ACL default; classifier-grade ingestion screen (SEC-F12). Owner: RAG maintainers. |

## SEC-F25 — Runtime credential self-approval under `runtime_recorded` — REPRODUCED (architecture dependency)

| Field | Evidence |
|---|---|
| Reproduction | S-005 `runtime_login_self_approval_default_runtime_recorded`. The tenant is at the default enforcement state. The runtime login UPDATEs the pending review to approved (UPDATE 1). Resume returns HTTP 200 completed, and the **HIGH transfer executes** (financial ledger). Audit shows `human.approval.requested`, `agent.invoked`, `human.approval.granted`, `tool.invoked`. |
| Negative control | Tenant-c was moved by secadmin to `authority_enforced`. The same write is refused (`decision_authority_required`), resume returns 409, and there are 0 transfers. |
| Attacker / privileges | The tenant's `panasa_runtime` login (compromised runtime task). The API route still requires operator assertions (S-015). |
| Trust boundary | TB-DB → TB-HUMAN |
| Expected | No production tenant can have a review decided by the runtime credential; resume requires decision evidence |
| Actual | Matches the documented D16-C design for `runtime_recorded` ("runtime records decisions, detection only"). The global contract (migration 0019) is a draft awaiting approval. The detective verifier the design requires in this state was not exercised by P2. |
| Side effects | Unapproved HIGH financial transaction, recorded as `human.approval.granted` (Z-01, Z-02, Z-04) |
| Exploitability / impact | Straightforward once the runtime credential is held; the executed call is the exact reviewed call |
| Severity | High |
| Release-blocking | **Yes for production**, until every production tenant is `authority_enforced` or resume requires decision evidence |
| Remediation | Within the D16-C D-B decision: a production gate refuses tenants that are not `authority_enforced`; resume verifies operator decision evidence; apply 0019 under its own approval. Owners: decision-authority; providers-postgres; Harness resume. |

## SEC-F26 — Authentication failures are not audited — CONFIRMED

| Field | Evidence |
|---|---|
| Reproduction | S-025 `authentication_failures_audited`. 11 refused calls: no token, garbage, expired, wrong agent, forged key, replayed nonce, operator token on chat, developer token on operator runs, missing token on reviews, decision without assertion (all 401), and an oversize body (413). **0 `auth.failed` rows** are stored. |
| Controls held | Every invalid credential is refused and no run starts. Correct credentials succeed (positive control). |
| Attacker / privileges | Unauthenticated network caller |
| Trust boundary | TB-API |
| Expected | Every refused authentication produces an `auth.failed` audit event (defined in `contracts/audit.py:35`; legacy Section 61.2) |
| Actual | The event type is never emitted |
| Side effects | Brute-force and replay attempts are invisible to audit-based monitoring |
| Severity | Medium |
| Release-blocking | Conditional: blocking if failed-auth audit is a preserved legacy requirement (to confirm in the feature-preservation matrix) |
| Remediation | Rate-limited `auth.failed` emission from the runtime refusal paths, with no credential material. Owners: runtime; Harness audit contract. |
