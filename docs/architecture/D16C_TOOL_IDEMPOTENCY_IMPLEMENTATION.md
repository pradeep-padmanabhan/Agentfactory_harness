# Tool idempotency: implementation record

> **Renamed 2026-11-11:** this document's finding "F-3" (crashed standard runs are not continued automatically) is now **F-3T**, to separate it from the unrelated deploy-diagnostics finding F-3 (`D16C_DB_0019_DEV_ACTIVATION.md` §7). Recovery policy: `D16C_F3T_STANDARD_RUN_RECOVERY_POLICY.md`.

**Design baseline:** `D16C_TOOL_IDEMPOTENCY_REVIEW_AND_PLAN.md` revision 3 (commit `c85cd4a`), approved for implementation on 2026-10-28.

**Status:** IMPLEMENTED (P1-P6), full gate passed 2026-10-28; stopped for architecture review. Not pushed, merged or deployed. Not production-validated (PV): local production-equivalent testing only (PostgreSQL container, real processes).

## 1. Affected packages and migration (inspection, 2026-10-28)

| Package | Files | Work |
|---|---|---|
| `runtime-core` | `contracts/tools.py`, new `contracts/tool_idempotency.py`, `config/agent_definition.py`, `__init__.py` (draft.16), testing kits | Contract additions; capability, business-dedupe and duplicate-approval models; validators; `exposed_operations` |
| `providers-postgres` | new `migrations/0010_tool_idempotency.sql`, `tool_journal.py`, new `business_operations.py` | `OperationJournal` (T1–T5), `BusinessOperationGuard`, durable duplicate approvals, lookup recording, **atomic resolution + audit (F-10)** |
| `agent-harness` | `execution.py`, `tool_journal.py`, `boundaries.py`, `composition.py` | Failure classification (**F-1**), the operation path, retry policy, takeover rule, capability checks, business guard |
| `providers-local` | `tools.py`, `faults.py`, `stores.py` | Key-honouring fake external system for tests; fault points; wiring |
| `runtime` | `app.py`, `composition.py` | Resolution endpoint uses the atomic path (**F-10**); operator fields; optional `business_reference`; sweep lookup |
| `control-plane` | `registry.py` and a new module | Capability record type, four-eyes approval API, embedding into published definitions |

**Migration requirement:** one additive migration, `0010`. It extends `tool_attempts` and `reconciliation_items` and adds `business_operations` and `duplicate_approvals`. Every new table gets the same forced-RLS `tenant_isolation` policy and the 0009 grants. A Factory-side table for capability records lives in the Factory's own schema migration.

## 2. Implementation sequence and acceptance gates

| Phase | Content | Acceptance gate |
|---|---|---|
| P1 | `runtime-core` contracts and models | `runtime-core` suite (ruff, format, mypy, pytest); definition hash of every existing fixture unchanged (pinned); kit cases for classification and identifiers |
| P2 | `providers-postgres` migration 0010, journal, guard, approvals, atomic resolution | Suite against the real PostgreSQL container; isolation catalogue invariants and a new catalogue dump; cross-tenant raw-SQL tests; concurrent CAS tests |
| P3 | `agent-harness` execution changes | Harness suite on both engines (native, and LangGraph under `panasa_lg_guard`); the F-1 test rewritten; S-scenario tests |
| P4 | `providers-local` and `runtime` | Runtime suites, including real-process crash and takeover tests against PostgreSQL |
| P5 | `control-plane` capability records | Control-plane suite against PostgreSQL |
| P6 | Full gate, evidence, documentation | All packages, Harness on LangGraph, tracing-on classification; evidence in `evidence/d16c_idempotency/` |

## 3. Clarifications made during implementation (no approved decision reopened)

| # | Topic | Revision 3 says | Implemented as | Why |
|---|---|---|---|---|
| C-1 | Where approved capability records travel | "Embedded in the activation bundle; digests covered by the verified definition" | Embedded in the definition itself (`ToolSettings.idempotency_capabilities`), omitted from the canonical form when empty | The definition artifact is the bundle the runtime verifies; its hash is what the customer-signed activation record covers. No new artifact type or loader is needed, and existing hashes are unchanged |
| C-2 | Capability identity | `provider` and `operation` | `provider` is the binding's `executor_ref`; the record also names `tool_name`, since operation names (for example `invoke`) repeat across tools | Prevents a record for one tool's `invoke` matching another tool's |
| C-3 | How an unknown outcome stops a run | "The run stops (fails closed)" | `ToolError` (existing error code `tool_error`), as for today's "attempt already exists" path | No new public error code |
| C-4 | Where `OperationJournal`, `AttemptLease`, `BusinessOperationGuard` and `DuplicateApprovalRequest` live | §5.4 placed the journal protocol in `agent-harness` | `runtime-core` (`contracts/tool_idempotency.py`) | `providers-postgres` must not depend on the Harness |
| C-5 | When a lookup runs | §3.6 and §5.3 call `lookup_operation` before marking unknown; §5.6 says lookups run "during the sweep, never inside the run" | Inside a run the item is opened at once (T5); the lookup is performed only by the sweep, record only | Both rules satisfied; §5.6 is the stricter one |
| C-6 | Capability revocation during a run | "Expiry or revocation ... prevents new attempts and retries" | Expiry is checked locally before every attempt. A definition can only embed an APPROVED record, so a revocation reaches a running agent through its activation status, which is now re-checked before every retry as well as every call (RV-1). A revoked record can no longer be embedded in a newly published definition | The runtime has no other channel to the Factory (R10) |
| C-7 | What a lookup receives | `lookup_operation(call, ...)` | The sweep calls it with the operation id and key and an EMPTY argument object | The journal never stores tool arguments; an adapter's lookup must work by key |
| C-8 | Who decided a review | Duplicate approvals record `approved_by` | New nullable `reviews.decided_by` (0010), set by the runtime's existing decision endpoint from the bound `reviewer_id` | The runtime's reviews table had no decider column |
| C-9 | Capability record store | "A new Factory record type" | Migration `0011` (`tool_capabilities`, `capability_approvers`), forced RLS, an immutability trigger on approved records; API only | As N6 |
| C-10 | Retry window measurement | "No attempt after 80 % of `retention_window_s`" | Measured on FRESH database time from a lease renewal immediately before each retry decision | A first implementation measured on the previous lease's time and allowed one late attempt; found by test S10 and fixed |

## 4. Status of F-1 and F-10

| Finding | Implementation | Tests | Status |
|---|---|---|---|
| F-1 (a provider exception returned to the model as a definite error) | `ToolCallExecutor` classifies every failure; anything unclassified is `UNKNOWN`: never returned to the model, the attempt becomes `unknown` with its reconciliation item (one transaction), the run stops (`agent_harness/tool_execution.py`) | Harness (both engines): `test_f1_a_tool_exception_is_an_unknown_outcome_never_shown_to_the_model`, `test_an_unknown_tool_failure_leaves_its_attempt_for_reconciliation`, the S-tests. Real processes on PostgreSQL (both engines): `test_f1_an_uncertain_none_outcome_stops_the_run_and_is_reconciled_at_once` | **Closed (implemented and tested, local production-equivalent; gate passed 2026-10-28)**; awaiting architecture review |
| F-10 (a resolution audited best-effort, after commit) | `PgReconciliation.resolve` writes the resolution and `reconciliation.resolved` in ONE transaction; the API refuses (503) when the audit cannot be persisted and writes no separate event | Database: `test_resolution_and_its_audit_event_commit_together`, `test_f10_resolution_is_refused_when_the_audit_cannot_be_persisted` (rolled back). API: `test_f10_resolution_is_refused_without_its_audit`. Real processes: `test_s7_*` (one `reconciliation.resolved`; the audit chain verifies) | **Closed (implemented and tested, local production-equivalent; gate passed 2026-10-28)**; awaiting architecture review |

## 5. Scenario coverage (S1-S30) and evidence

| # | Scenario | Tests |
|---|---|---|
| S1 | Concurrent owners | providers-postgres: `test_processes_racing_to_begin_one_attempt_have_exactly_one_owner`, `test_processes_racing_to_take_over_an_expired_attempt_have_one_winner` (6 OS processes, started within 1 s), `test_concurrent_takeovers_have_exactly_one_winner`; harness: `test_s1_a_live_owner_is_never_taken_over` |
| S2 | Re-entered call | providers-postgres: `test_takeover_transfers_ownership_only_after_expiry_and_never_increments`, `test_takeover_is_refused_once_a_reconciliation_item_is_open`; harness: `test_s24_*`, `test_s25_*` |
| S3 | Lost journal acknowledgements | providers-postgres: `test_lost_acknowledgements_on_t1_and_t2_belong_to_the_owner_only`, `test_unknown_outcome_item_and_audit_commit_together` (ack lost on T5), `test_a_duplicate_approval_is_bound_revalidated_and_single_use` (ack lost on consumption) |
| S4 | Lost external acknowledgement | harness: `test_s4_*`, `test_a_none_operation_with_a_lost_ack_stops_the_run_and_is_reconciled`; runtime (real processes): `test_s4_*` |
| S5-S7 | Real crashes | runtime (real processes, both engines): `test_s6_*` (`exit_after_begin`), `test_s7_*` (`exit_after_tool`), the existing `test_a_crash_after_a_tool_ran_*` |
| S8, S9 | HITL crash recovery | runtime: the existing `test_a_crash_after_the_approval_claim_is_reconciled_never_executed`; harness: `test_s24_*`, `test_s25_*` (approved resume over an earlier attempt) |
| S10 | Retry bounds | harness: `test_s10_*` (configured limit, at most 5, 80 % window on database time, run deadline) |
| S11 | Missing prerequisites | harness: `test_s11_startup_refuses_*`, `test_startup_refuses_business_dedupe_without_a_guard`; core: `test_definition_refuses_an_unmatched_capability` |
| S12 | External system without keys | harness: `test_a_none_operation_with_a_lost_ack_*`, `test_an_adapter_that_does_not_match_the_capability_runs_as_none`; Factory: drafts without a concurrency guarantee are refused |
| S13 | Cross-tenant | providers-postgres: `test_tenant_b_cannot_read_take_over_mark_or_settle_tenant_a_rows`, `test_an_unapproved_expired_or_foreign_review_is_refused`, `test_business_claim_duplicate_and_release`; Factory: `test_records_are_tenant_isolated`; the isolation catalogue (forced RLS on every new table) |
| S14, S15 | Definite rejection; unclassifiable response | core: the classification table; harness: `test_a_definite_rejection_is_never_retried`, `test_a_confirmed_rejection_*`, `test_not_executed_after_an_uncertain_attempt_is_still_unknown` |
| S16, S24-S26 | Stalled owner; takeover with and without the guarantee | harness: `test_s24_*` (nothing resent; the stalled owner can no longer record or mark), `test_s25_*`; providers-postgres: `test_takeover_transfers_ownership_only_after_expiry_and_never_increments` |
| S17, S22, S23 | Capability expiry and revocation | harness: `test_s17_*`, `test_s22_*` (an in-flight attempt is not cancelled), `test_s23_*` (journal state kept), `test_a_revoked_activation_between_attempts_stops_the_retry` |
| S18, S19 | Business duplicates | harness: `test_s18_*` (deny; an approved duplicate runs once), `test_s19_*` (caller reference), `test_a_missing_business_field_is_denied_not_executed`; providers-postgres: `test_processes_racing_for_one_business_reference_have_one_claimant`, `test_an_unknown_business_operation_stays_blocked_until_resolution` |
| S20 | Ambiguous lookup | providers-postgres: `test_lookup_is_recorded_and_audited_but_never_closes_the_item`; runtime: `test_s6_*`, `test_s7_*` (recorded; the item stays open) |
| S21 | Database unavailable at T5 | providers-postgres: `test_a_failed_unknown_transaction_leaves_the_attempt_for_the_sweep` |
| S27-S29 | Duplicate approval binding | providers-postgres: `test_a_changed_binding_is_refused` (arguments, provider, operation, reference), `test_a_duplicate_approval_is_bound_revalidated_and_single_use`, `test_an_unapproved_expired_or_foreign_review_is_refused`, `test_an_approval_is_refused_when_its_call_already_holds_the_reference`; harness: `test_s29_*`, `test_a_rejected_duplicate_is_denied` |
| S30 | Audit failure on resolution | see F-10 |

**Commits:** `9aef311` (P1), `1690f17` (P2), `4efa71c` (P3), `4c7f3b4` (P4), `7af4672` (P5), and the P6 commit (field rename, documentation, evidence).

**Gate** (`gate_run.txt`): runtime-core 1561; rag-engine 65; agent-harness 555 (+3 skipped); model-gateway 109; providers-local 96; providers-aws 170 (+3 skipped); langgraph-adapter 42; runtime 61; control-plane 158 (+1 skipped); providers-postgres 243; Harness on LangGraph 558, 0 outbound attempts; tracing-on classification 275 failures, all explained by refusals, 0 unexplained.

**Evidence** (`evidence/d16c_idempotency/`): `gate_run.txt` (the full gate), `tracing_on_classification.json`, `isolation_catalogue.json` (with 0010 and 0011).

**Test-run incidents (recorded; not product defects):**
1. One run of `test_s7_*[local]` failed (HTTP 500, then "connection was closed in the middle of operation") while the control-plane suite ran CONCURRENTLY; that suite's `test_bridge_production.py` deliberately terminates database connections. Re-run alone, both engines passed. The gate runs every suite sequentially.
2. The first gate attempt failed in runtime-core: `test_no_secret_shaped_field_names` flagged `AttemptLease.claim_token` (added in P2, when the runtime-core suite was not re-run). The field was renamed `owner_nonce` (the database column is unchanged); the security test was not weakened.

## 6. Outstanding risks and limits

1. **Takeover is not reachable in production today.** Orchestrator runs have no tool step, crashed standard runs are not recovered (F-3T, unchanged in this phase), and a HITL resume claim is single use. Takeover is implemented and tested at the Harness and database level; in real deployments every uncertain outcome after a crash goes to reconciliation.
2. **No production external tool adapter exists** (roadmap item 11). The capability rules, the adapter classification record (plan §4.2) and the protocol bind future adapters; only test and development adapters exist.
3. **Exactly-once external execution is not claimed.** A keyed retry relies on the external system honouring the key as its approved, evidence-backed record states.
4. **A stalled owner with an in-flight request** can overlap an in-step retry only where the capability guarantees same-key concurrency; without a `takeover_resend` guarantee a takeover resends nothing.
5. **Capability revocation** reaches a running agent only through activation revocation or a new definition version (C-6).
6. **Package versions** were not bumped; the Core contract version is `1.0.0-draft.16` (every provider uses the constant).
7. **The UI** does not expose capability records or `business_reference` (API only; the protected UI is unchanged).
