# D16-C Tool Idempotency: Evidence for Final Architecture Review

> **Renamed 2026-11-11:** this document's finding "F-3" (crashed standard runs are not continued automatically) is now **F-3T**, to separate it from the unrelated deploy-diagnostics finding F-3 (`D16C_DB_0019_DEV_ACTIVATION.md` §7). Recovery policy: `D16C_F3T_STANDARD_RUN_RECOVERY_POLICY.md`.

**Baseline:** commit `8a2b070` (implementation P1-P6 on top of plan revision 3, `c85cd4a`), branch `p0/runtime-delegation-slice`. Local only: not pushed, merged or deployed.

**Status:** Revision 3 implementation is provisionally accepted at the local production-equivalent testing (PET) level. F-1 and F-10 are recorded as **locally fixed with passing tests**. They are **not production-validated**.

**Still open:** F-3T, production adapter validation and real-VPC production validation.

**Method:**

1. Read the code paths listed below.
2. Ran two temporary probe tests, then deleted them. They were not committed and they changed no production code.
3. Reran the full gate on `8a2b070` with a clean working tree (§7).

**Result:**

- Items 1, 3, 6 and 7 are confirmed.
- Items 2, 4 and 5 are **not fully confirmed**. They contain three defects, D-1 to D-3 (§8). Each needs separate approval before it is fixed.
- No production code was changed.

| # | Review item | Verdict |
|---|---|---|
| 1 | Capability record bound into the signed definition; activation checked before every retry | **Confirmed.** The takeover-resend gap is reported under D-2. |
| 2 | `decided_by` derived from authenticated identity; cannot be forged | **Not confirmed (D-1).** On the supported Factory path it is derived from the authenticated user. The runtime, however, accepts any value from a holder of the operator token. |
| 3 | `business_reference` cannot replace tenant identity, authorization or ownership | **Confirmed.** |
| 4 | The sweep recovers incomplete attempts without duplicate effects or duplicate records | **Duplicate records: confirmed.** **Duplicate effects: not confirmed (D-3).** A stalled owner can still record and resend a keyed attempt after the sweep has opened its item. |
| 5 | Takeover never resends without an approved provider guarantee | **Confirmed as worded.** **D-2:** when the guarantee is present, the resend skips the 80 % retention-window rule and the capability expiry re-check. |
| 6 | The three modified existing tests are not weakened | **Confirmed.** |
| 7 | S1-S30 evidence and full gate results are reproducible | **Confirmed** (§7). |

All paths below are relative to the repository root. `pg/` stands for `packages/providers-postgres/src/panasa_providers_postgres/`. `harness/` stands for `packages/agent-harness/src/agent_harness/`.

## 1. Signed definitions bind the complete capability record; activation before every retry

**Binding**

- **Embedded record.** The complete approved record is embedded in the definition (`ToolSettings.idempotency_capabilities`, `packages/runtime-core/src/panasa_runtime_core/config/agent_definition.py:556`).
  - The definition hash covers it, so the customer-signed activation over that hash covers it too.
  - Test: `test_new_fields_change_the_hash` (`packages/runtime-core/tests/unit/test_tool_idempotency.py:285`).
  - Existing hashes are unchanged when no record is present: `test_existing_definition_hashes_are_unchanged` (`:272`).
- **Operation reference.** An operation refers to the record by id, version and `capability_digest` (`agent_definition.py:441`, SHA-256 over canonical JSON).
- **Validator** (`agent_definition.py:562-580`). It refuses a definition when:
  - the referenced record is missing;
  - the digest differs;
  - the record is not `approved`;
  - the record does not match the binding's `executor_ref`, the tool or the operation.
  - Tests: `test_definition_refuses_an_unmatched_capability` (`test_tool_idempotency.py:239`, parametrised) and `test_capability_digest_changes_with_content` (`:200`).
- **Factory embedding.** The Factory embeds only records that are approved and current, and it re-verifies the digest (`control-plane/src/panasa_factory_api/agents.py:123-152`).
- **Runtime use.** The runtime uses the full embedded record (`ExposedOperation.idempotency_capability`, `agent_definition.py:647`, filled at `:667-690`). It never fetches a record at run time.

**Activation and capability checks**

- **Before every tool call:** the RV-1 activation check, `_verify_before_tool` (`harness/execution.py:1191`, `:1340`).
- **Before every retry** (`harness/tool_execution.py`):
  - capability currency and adapter match, `_may_retry` → `capability_usable` (`:317`);
  - then a fresh database-time lease renewal (`:289`);
  - then the window rule and the activation re-check (`:291`, `_activation_ok`, `:337`). The check is wired to the same RV-1 call (`execution.py:1370`).
- **Before a takeover resend:** activation is checked (`tool_execution.py:247`). Capability currency is **not** re-checked after the wait (see D-2).
- **Tests** (`packages/agent-harness/tests/security/test_tool_idempotency.py`):
  - `test_a_revoked_activation_between_attempts_stops_the_retry` (`:230`);
  - `test_s23_expiry_between_attempts_stops_the_retry_and_keeps_the_journal` (`:187`);
  - `test_s22_an_in_flight_attempt_is_not_cancelled_and_finishes_normally` (`:206`);
  - `test_s17_an_expired_capability_at_call_time_runs_as_none` (`:221`).

## 2. `decided_by` and operator identity (D-1)

**The supported path is sound.**

1. The Factory authenticates the user.
2. It applies the review-grant refusal rules (`_refusal`, 0008) and audits refusals (`control-plane/src/panasa_factory_api/proxies.py:290-305`).
3. It sends `reviewer_id = principal.user_id` (`proxies.py:321`), so the value reaching the runtime comes from the authenticated user.

**The runtime boundary does not enforce it.**

- `POST /operator/reviews/{id}/decision` takes `reviewer_id` from the request body. It writes that value to `reviews.decided_by` (`runtime/src/panasa_runtime_api/app.py:64`, `:398`; `pg/runtime_stores.py:427-437`).
- The runtime authenticates the operator token (`app.py:211`). That token is one service credential per runtime, held by the Factory (`control-plane/src/panasa_factory_api/supervisor.py:143`). It does not identify a human, and the runtime does not compare `reviewer_id` with the authenticated principal.
- **Consequence 1:** any holder of the operator token can attribute a decision to any name.
  - Since draft.16 this value becomes the durable duplicate approval's `approved_by` (`pg/business_operations.py:130`, `:138-148`).
  - Plan §6.1 requires that value to be "a reviewer holding a grant for this agent" (plan line 469).
- **Consequence 2:** the same applies to reconciliation resolution.
  - `POST /operator/reconciliations/{id}/resolution` records `body.reviewer_id` as `resolved_by` and as the audit event's `principal_id` (`app.py:72`, `:448-450`; `pg/tool_journal.py:710`).
  - There is no Factory proxy for resolution, so on this path the name is entirely caller-asserted.
- **Prior state:** `reviewer_id` in both bodies predates draft.16 (`9d4be89e`, `c71ba86f`). Implementation record C-8 states that `decided_by` is "set ... from the bound `reviewer_id`". That statement is accurate, but it is not the "authenticated identity" guarantee this review item asks for.
- **Exposure:** only a holder of the per-runtime operator token can do this. The operator scope (`hitl:decide`), tenant, agent and resource checks still apply (`app.py:369-378`, `:428-438`). There is no cross-tenant path.

## 3. `business_reference` does not replace identity, authorization or ownership

The reference cannot be reached until every existing gate has passed. Gates, in order:

1. **Agent authentication.** `/chat` authenticates the agent bearer token before anything else (`runtime/src/panasa_runtime_api/app.py:262-265`). The reference is a separate, pattern-validated optional field (`app.py:47-51`). The caller cannot supply a user, tenant or run id (`test_callers_cannot_supply_a_user_identity`, §6).
2. **Exposure (default-deny).** An operation that is not exposed or not executable is denied (`harness/execution.py:1049-1056`).
3. **Argument validation.** Arguments are checked against the binding's schema (`execution.py:1058`).
4. **HITL approval.** It is required where configured (`execution.py:1070-1130`).
5. **Activation.** The RV-1 check runs (`execution.py:1191`).

Only then is the reference resolved (`execution.py:1199`).

How the reference is formed and used:

- It is a `br1-` digest that always includes `security_context.tenant_id` and the scope agent from the authenticated context (`packages/runtime-core/src/panasa_runtime_core/contracts/tool_idempotency.py:149-161`; `harness/business_dedupe.py:56-83`).
- The caller's value is one hashed input. It is never an identity.
- Store access is by the authenticated tenant under forced row-level security (`tenant_tx(self._pools, tenant)`, `pg/business_operations.py:56`, `:115`, `:228`).
- The reference is never placed in a prompt: it is held in run data, not in messages (`execution.py:468`).

What the reference can do:

- It can only **add** a denial, or a pause for a duplicate approval.
- It can never authorise or execute a call that the checks above would refuse.

Tests:

- `test_tenant_b_cannot_read_take_over_mark_or_settle_tenant_a_rows` (`packages/providers-postgres/tests/test_tool_idempotency.py:608`);
- `test_s19_*` and `test_a_missing_business_field_is_denied_not_executed` (agent-harness);
- the isolation catalogue (`evidence/d16c_idempotency/isolation_catalogue.json`), which shows forced RLS on `business_operations` and `duplicate_approvals`.

**Observation (not a defect, design as approved in N7):** caller references share one namespace per tenant and scope. A caller of the same agent can pre-claim a reference and so deny another caller's operation. This is an in-tenant denial, never an execution and never cross-tenant.

## 4. Reconciliation sweep: no duplicate records; duplicate effects (D-3)

**No duplicate records (confirmed)**

- **Deterministic ids.** Item ids are derived from kind, run and call, or kind, run and review (`pg/tool_journal.py:71`). Insertion is `ON CONFLICT DO NOTHING` (`:150`).
- **One audit event per item.** The `reconciliation.opened` event is written only by the transaction that inserted the item, in that same transaction (`:173`). `mark_unknown` (T5, `:449`) and the sweep (`detect`, `:525`) compute the same id, so the first writer wins and the second does nothing.
- **No double item for an approved resume.** The approved-resume query excludes reviews whose call has already reached an attempt (`:544`).
- **The sweep never executes.** It inserts items (`detect`) and records lookups (`runtime/src/panasa_runtime_api/composition.py:128-200`). The lookup is side-effect-free and keyed, and it never closes an item, sends an operation or resumes a run (N1).
- **Tests:**
  - `test_unknown_outcome_item_and_audit_commit_together` (`packages/providers-postgres/tests/test_tool_idempotency.py:228`);
  - `test_a_failed_unknown_transaction_leaves_the_attempt_for_the_sweep` (`:266`);
  - `test_the_sweep_waits_for_an_active_lease` (`:292`);
  - `test_lookup_is_recorded_and_audited_but_never_closes_the_item` (`:315`);
  - real processes: `test_s6_*` and `test_s7_*` (`runtime/tests/test_processes_tool_idempotency.py`), with exactly one `reconciliation.resolved` and a verified audit chain.

**Duplicate effects (D-3, defect)**

- **The gap:**
  - `detect` opens an item once the owner's lease has expired (`:536`). It does not change the attempt's state or its owner token.
  - `record_attempt` (T2, `:340-383`) checks the owner token, `state = 'started'` and the attempt count. It does **not** check the lease or whether an open item exists. Takeover does refuse in that case (`:404`).
  - So a stalled original owner (process alive, lease expired) can still renew its lease and record attempt n+1, and then resend.
- **Probe on real PostgreSQL** (temporary, deleted):
  1. `begin_operation` with a 1 s lease;
  2. wait 1.5 s;
  3. `detect` → the item opens;
  4. the stale owner's `record_attempt(attempt=1)` → **succeeds** (returns a lease); attempt 2 was then also recordable.
- **Effect:**
  - For a `NONE` operation nothing can be resent: T2 refuses a send unless the operation is keyed or natural.
  - For a keyed or natural operation the resend reuses the key, so the external system deduplicates it while the key is retained.
  - However, an operator can resolve the open item while the stale owner is still retrying. A `not_executed` resolution then settles the business operation as `not_executed`, which releases the business claim (`:685-696`). A new claim for the same business reference could then run while the stale owner's keyed resend also takes effect. That is a possible duplicate business effect.
- **Why the tests passed:** this was not covered. S16/S26 covers the stalled owner after a **takeover**, where the token changed (`test_s24_*`). It does not cover the stalled owner after a **sweep without takeover**.

## 5. Lease takeover and resend (D-2)

**Confirmed: no resend without a guarantee**

- The journal permits a takeover only for keyed or natural operations, only after the lease has expired in database time, and only if no reconciliation item exists. It changes ownership only and never increments the attempt (`pg/tool_journal.py:384-417`, condition at `:402-404`).
- The executor attempts a takeover only for a non-`NONE` effective idempotency (`harness/tool_execution.py:213-215`).
- Without `takeover_resend` in the record, or if the stale-request bound cannot be waited out within 60 s or before the run deadline, the attempt is marked `unknown` (T5), an alert is raised and the run stops. Nothing is sent (`:234-244`; `_unknown` is `NoReturn`, `:411-431`).
- Tests:
  - `test_s24_takeover_without_a_resend_guarantee_sends_nothing` (`test_tool_idempotency.py:286`);
  - `test_s25_takeover_with_the_guarantee_resends_once_the_bound_has_passed` (`:299`);
  - `test_takeover_transfers_ownership_only_after_expiry_and_never_increments` and `test_takeover_is_refused_once_a_reconciliation_item_is_open` (providers-postgres `:138`, `:190`);
  - 6-process takeover race (`test_tool_idempotency_processes.py`): exactly one winner.

**D-2 (defect): when the guarantee is present, the resend path skips two rules**

`_after_takeover` (`tool_execution.py:245-251`) records attempt n+1 and resends without:

1. **The D3 window rule.** "No keyed attempt after 80 % of `retention_window_s`, measured from the first attempt in database time" (`_inside_window`, `:326`) is enforced on in-step retries (`:291`) but not on the takeover resend.
2. **A capability re-check** (`capability_usable`) after the wait of up to 60 s. The N2 rule "expiry or revocation stops new attempts" is therefore not applied to this one attempt. Activation **is** re-checked (`:247`).

- **Probe** (temporary, deleted), using `test_s25`'s setup with `retention_window_s=100`. The first attempt was 120 s earlier, which is beyond 80 s. Result: a second request **was sent** (`received` = 2). Past the window, the external system may no longer hold the key, so the resend could produce a second external effect.
- **Production reachability:** none today. Implementation record §6.1: takeover is not reachable in production (no tool-step re-entry, F-3T). The defect is still in the code that a future re-entry path would use.

## 6. The three modified existing tests

`git diff c85cd4a..8a2b070` (agent-harness `tests/security/`):

| Test | Before | After | Assessment |
|---|---|---|---|
| `test_execution_loop.py`: `test_tool_exception_becomes_a_tool_error_result` → `test_f1_a_tool_exception_is_an_unknown_outcome_never_shown_to_the_model` | A `RuntimeError` gives `COMPLETED`, the model sees `tool_failed`, and `tool.failed` is audited | `FAILED` with `tool_error`; the model is called once only (it never sees the outcome); `tool.failed` is audited; a `tool_outcome_unknown` alert is raised; **new:** no `"SECRET"` in any audit event | The old assertion encoded the behaviour that F-1 removes (D2, approved). The audit assertion is kept, and two assertions are added. Two companion tests keep the definite paths (`tool_not_executed`, `tool_rejected`) returning to the model. **Not weakened.** |
| `test_tool_journal.py`: `test_a_failing_tool_finishes_its_attempt_with_the_error_outcome` → split in two | A `RuntimeError` gives an attempt `finished:error` | A `RuntimeError` gives `FAILED` and an attempt left `started` for the sweep. A `ToolRejectedError` (definite) still gives `finished:error` | The old assertion is kept for the definite case. The unknown case asserts the safer outcome. **Not weakened.** |
| `test_a43_decisions.py`: `test_callers_cannot_supply_a_user_identity` | The `LoopRequest` fields equal exactly `{session_id, message}` | Exactly `{session_id, message, business_reference}` (N7) | The exact-set check is kept, as are the refusals of `user_id` and `run_id` (H-5). The one added field is not an identity (§3). **Not weakened.** |

## 7. Reproducibility of S1-S30 and the full gate

- **Coverage:** the scenario-to-test map is in `D16C_TOOL_IDEMPOTENCY_IMPLEMENTATION.md` §5. Every S1-S30 test is part of the package suites below.
- **Rerun:** the full gate (ruff, format, mypy and pytest per package; the Harness on LangGraph under `panasa_lg_guard`; tracing-on classification) was rerun on 2026-10-28 on `8a2b070` with a clean tree. Output: `evidence/d16c_idempotency/gate_rerun_review.txt`.

| Gate | Recorded (`gate_run.txt`) | Rerun |
|---|---|---|
| runtime-core | 1561 passed | 1561 passed |
| rag-engine | 65 | 65 |
| agent-harness | 555 (+3 skipped) | 555 (+3 skipped) |
| model-gateway | 109 | 109 |
| providers-local | 96 | 96 |
| providers-aws | 170 (+3 skipped) | 170 (+3 skipped) |
| langgraph-adapter | 42 | 42 |
| runtime (real processes, PostgreSQL) | 61 | 61 |
| control-plane | 158 (+1 skipped) | 158 (+1 skipped) |
| providers-postgres (real PostgreSQL) | 243 | 243 |
| Harness on LangGraph | 558, 0 outbound attempts | 558, 0 outbound attempts |
| Tracing-on classification | 275 failed, 275 explained, 0 unexplained | 275 failed, 275 explained, 0 unexplained |

The ruff, format and mypy steps passed in every package. The results are identical to the recorded run. The rerun's tracing-on report was written outside the repository, so the committed `tracing_on_classification.json` is unchanged.

## 8. Defects requiring separate approval (not fixed)

| Id | Severity | Defect | Proposed fix (needs approval) | Proposed tests |
|---|---|---|---|---|
| D-1 | Medium | The runtime records a caller-asserted `reviewer_id` as `decided_by`, as duplicate-approval `approved_by` and as the resolution audit principal. It is not tied to an authenticated human identity. | **Option A (no public-contract change):** record the authenticated operator principal (`ctx.principal_id`) as the audit `principal_id`, and keep `reviewer_id` only as an attributed field. Then document that human identity is asserted by the Factory, which is the only holder of the operator token. **Option B (contract change):** the Factory passes a signed, short-lived user assertion that the runtime verifies. Also add a Factory proxy for resolution with the same grant checks. | Body `reviewer_id` ≠ token principal; the resolution audit records the token principal; the duplicate approval records the Factory-verified approver |
| D-2 | Medium (not reachable in production today) | The takeover resend skips the 80 % window rule and the capability currency re-check. | In `_after_takeover`, after the T2 renewal and before the resend, require `_inside_window` and `capability_usable`. Otherwise run T5 (unknown) and stop. | Takeover past 80 % of the window sends nothing; capability expiry during the wait sends nothing |
| D-3 | Medium | After the sweep opens an item (lease expired, no takeover), the stale owner can still renew and resend. A `not_executed` resolution can then release the business claim. | In T2 (`record_attempt`) add `lease_until > clock_timestamp()` and the same `NOT EXISTS` reconciliation-item condition that takeover uses, so a stale owner gets `None` and stops. Alternatively, have `detect` move the attempt to `unknown` in the same transaction. | Real PostgreSQL: renewing or sending after `detect` is refused; real process: a stalled owner after the sweep sends nothing; a resolution racing a stale owner |

F-1 and F-10 are not affected:

- F-1 classification is unchanged.
- F-10 resolution-audit atomicity is unchanged: one transaction, refused with 503 when the audit cannot be written.

D-1 to D-3 block final architecture sign-off but not the provisional PET acceptance.
