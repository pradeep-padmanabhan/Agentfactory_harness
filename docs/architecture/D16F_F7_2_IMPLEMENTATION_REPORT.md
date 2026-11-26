# D16F F7.2 — Run integrity under resource pressure: implementation report

> **Basis:** AR-1124-11 (F7.2 plan `D16F_F7_2_PLAN.md` approved 2026-11-26, decisions
> F72-D1 to F72-D7 and the mandatory conditions). Local implementation only.
>
> **Not done, by design:** no push or merge, no network download, no CI/CD activation, no AWS
> credentials or live calls, no Terraform apply, no persistent migration (0028 prepared and
> tested on disposable databases only), no customer signing or activation, no vulnerability
> exception, no DAST, no H-6 production activation, no deployment. Gates K-1, K-2, C-1,
> PV-K1, O1, DB-A, H-6 and TS-1 remain open and separately tracked.
>
> **Emulator and mocks:** results on the AWS emulator and mocked Terraform providers do not
> validate real AWS IAM, KMS boundaries, Object Lock compliance or VPC isolation. Local
> performance numbers decide nothing about sizing.

## 1. Architecture decisions implemented

| Decision | Implemented as | Where |
|---|---|---|
| **F72-D1** security-evidence stack | 11th stack `environments/nonprod/security-evidence` (logging account; applied only by the customer security-bootstrap role): the revocation ledger (moved from the logging stack, resolving the F7.1 coupling item), new `modules/evidence_monitoring` (per-tenant export-lag, export-failure and reconciliation alarms; missing lag data breaches), and per-tenant exporter identity policies as outputs (write-once and read-back under the tenant's own prefix, customer key with tenant encryption context, deny other tenants, deny every deletion or retention change). Security-bootstrap may manage only `panasa-<env>-evidence-*` alarms and may never delete or disable them; the logging pipeline is denied them; the workload pipeline cannot reach the logging account. The evidence verifier may publish only its own metric namespace | `deploy/aws/environments/nonprod/security-evidence/`, `deploy/aws/modules/evidence_monitoring/`, `modules/cicd_roles/policies/*.json.tpl`, `modules/audit_bucket/main.tf` |
| **F72-D2** outbox deferred | `GuaranteedAuditSink` keeps its name for compatibility but claims no persistence; it now uses the primary's confirming path (`write_required`), so its fallback can actually trigger (F7.1 defect); the outbox is a customer-provided protocol only. The F7.1 plan line claiming a guaranteed outbox is annotated as superseded | `packages/agent-harness/src/agent_harness/revocation.py`; `docs/architecture/D16F_F7_1_PLAN.md` |
| **F72-D3** strict no-resend | `may_resend` (single rule): a failed attempt is sent again only after a definite `NOT_EXECUTED` with no earlier uncertainty; never after `UNKNOWN`, never on takeover, whatever the tool advertises (`takeover_resend`, keyed capabilities). Takeover now settles the attempt `unknown` with one reconciliation item and stops | `packages/agent-harness/src/agent_harness/tool_execution.py` |
| **F72-D4** migration 0028 | Gated `0028_audit_evidence_export` (pinned checksum `5a0cad7b…981f`): exporter tenant workload kind, read-only `panasa_audit_exporter` group (SELECT on its own tenant's `audit_events` and `audit_chain_heads` under RLS; nothing else), index `checkpoints_saved_at`. Tested on disposable databases only | `packages/providers-postgres/src/panasa_providers_postgres/migrations/0028_audit_evidence_export.sql`, `migrations.py`; `deploy/local/postgres/add_audit_exporter_role.sql`, `provision_audit_exporter_database.sql`, `initdb/10_roles.sh` |
| **F72-D5** `run_interrupted` instead of an unaudited success | A response is released only after the final activation check and the confirmed commit of the run's final state with its mandatory final audit event; an uncommitted mandatory event of the request (`audit_incomplete`) or an unconfirmed final commit (`audit_unavailable`) raises `RunInterruptedError` (retry-safe only before the side-effect boundary) | `packages/agent-harness/src/agent_harness/execution.py` (`_finish`, `_commit_final`) |
| **F72-D6** admission timeout | Default 2 s, accepted [0.5, 10] s; critical acquire 5 s in [1, 15] s and ≥ admission; reserve default `min(2, budget/2)`, accepted [1, budget/2]; out-of-range values refuse start-up (`tenant_host_db_budget_invalid`) | `runtime/src/panasa_runtime_api/tenant_host.py`; `deploy/local/load/local_tenant.py` |
| **F72-D7** acceptance criteria | AC-1..AC-11 exact (§4); the load driver measures AC-6, AC-9, AC-10, AC-11 with a read-only census | `docs/architecture/D16F_PERFORMANCE_TEST_PLAN.md` §6; `deploy/local/load/run_load.py` |

### 1.1 Mandatory conditions — how each is met

| Condition | Implementation | Evidence (tests) |
|---|---|---|
| Mandatory execution audit separate from best-effort telemetry | `AuditDurability`, `MANDATORY_AUDIT_EVENTS`, `RequiredAuditSink.write_required` (runtime-core, additive); `write_audit` in the Harness routes by class; delegation issuer/receiver use it too | `AH/test_f72_run_integrity.py`; `PP/test_f72_reserve_and_finalize.py` |
| Durable run identity before external side effects | The engine's first checkpoint (run, tenant, agent, definition hash, subject binding) is saved before any step; a failure there is retry-safe and nothing is sent | `AH/test_f72_run_integrity.py::test_no_tool_is_sent_before_the_run_identity_is_durable` |
| Final state and mandatory audit in one PostgreSQL transaction | `RunFinalizer.finalize` (runtime-core, additive); `PgStateProvider.finalize`: payload, compare-and-set checkpoint and `append_audit_event` in one transaction on the critical reserve | `PP/test_f72_reserve_and_finalize.py` (atomic, conflict commits neither, backend terminated before COMMIT leaves neither, concurrent finalizers one winner) |
| Release only after confirmed commit and final authorization | `_finish`: release check → commit → return; withheld responses are committed as `failed`/`response_withheld` | `AH/test_f72_run_integrity.py`, `RT/test_f72_runtime_integrity.py` |
| Reconcile uncertain transaction outcomes before repeating finalization | Per-call write token: a lost COMMIT acknowledgement is recognised as this call's own committed write before anything is repeated; events deduplicated by `event_id` | `PP/test_f72_reserve_and_finalize.py::test_a_lost_commit_acknowledgement_is_reconciled_not_repeated` |
| Interruption events: mandatory after the boundary, best effort before it | After the side-effect boundary the interruption event goes through the mandatory path (an uncommitted event is counted in `audit_mandatory_failed`); before it, nothing executed and the refusal is retry-safe, so the event is best effort and the refusal stays fast (gate-attempt-2 fix) | `AH/test_f72_run_integrity.py::test_a_refusal_before_the_boundary_is_recorded_best_effort`, `RT/test_runtime_connections_pg.py::test_exhausting_the_tenant_budget_fails_fast_and_recovers` |
| Interrupted and unresolved runs visible to operators | `run_states` (codes only) merged into the operator run view (`state_status`, `finalized`, `unresolved`, `audited`) | `RT/test_f72_runtime_integrity.py::test_an_unaudited_run_stays_visible_and_is_settled_by_the_terminal_sweep` |
| Correlation ids validated; no sensitive data in audit | `X-Correlation-ID` accepted only if `^[A-Za-z0-9._-]{8,64}$`, else generated; set as `request_id`; echoed; never derived from content; audit attribute keys still pass the content/secret denylist | `AH/test_f72_run_integrity.py`, `RT/test_f72_runtime_integrity.py` |
| Critical-write reserve inside the bounded budget; no extra pools; normal execution never consumes it | `_BudgetedPool(reserved=…)`: a semaphore limits normal admissions to `max − reserved`; critical acquires use the same asyncpg pool | `PP/test_f72_reserve_and_finalize.py` (normal admissions refused while a critical write succeeds; server sessions never exceed the budget; a critical release never grows the normal share) |
| Pool, cluster-wide and complete outage tested separately; no persistence claimed in an outage | Budget exhaustion, cluster refusal (critical counters) and an unreachable database each tested; `write_required` raises `AuditUnavailableError` | `PP/test_f72_reserve_and_finalize.py`, `PP/test_pool_cluster_exhaustion.py` |
| Journal before send; never resend uncertain; resolution only by read-only lookup or human | Unchanged write-ahead; `may_resend`; takeover never resends; the sweep's lookup remains record-only | `AH/test_tool_idempotency.py`, `AH/test_f72_run_integrity.py`, `RT/test_processes_tool_idempotency.py` |
| Review hidden retries | §6 | — |
| Lease renewal and fencing | `_LeaseRenewal` renews every `LEASE_MARGIN/2` during a send (claim-token conditional); a refused renewal = ownership lost: the result is never used, nothing finished, the run stops | `AH/test_f72_run_integrity.py::test_a_fenced_worker_never_uses_its_result` |
| Journal reconciliation only on saved evidence of the exact attempt | Evidence `{operation_id, attempt, claim_digest, outcome, failure_class}` saved in the run checkpoint (`tool_attempts`, never in model context); `stale_started`/`settle_from_evidence` match all three keys in SQL (the token never leaves the database) | `PP/test_f72_journal_settlement.py`, `RT/test_f72_runtime_integrity.py` |
| Standard and orchestrator consistency | Interruption handling wraps start, resume, standard recover, specialist resume (boundary: first STATUS request or the wait claim), cancellation (first CANCEL) and orchestrator recover (the recovery claim); the API classifies OSError (never 500) | `AH/test_f72_run_integrity.py` (orchestrator), `RT/test_f72_runtime_integrity.py` |
| Core Contract v1 and API compatibility | Only additive runtime-core items (two optional protocols, a durability enum, one event type `tool.outcome_reconciled` added to the approved-additions list); no signature changes; API: optional response header and optional operator-view fields | `RC/tests/legacy_parity/test_audit_event_types.py` |
| Never `retry_safe=true` after a boundary unless established | `_interruption` unchanged rule now applied to every entry point; the resume endpoint's `DependencyUnavailableError` after the boundary is `run_interrupted` | `AH/test_f72_run_integrity.py::test_a_dependency_refusal_after_the_status_poll_is_an_interruption` |

## 2. P0 and P1 completion status

| Item | Status |
|---|---|
| P0-1 mandatory audit, atomic final commit | **Complete** |
| P0-2 journal lease, recovery, terminal-state reconciliation | **Complete**, except: paused runs whose wait or review expired stay paused until a resume, expiry evaluation or cancellation (they are visible as paused; the plan's optional materialisation of expired waits was not implemented — §8) |
| P0-3 orchestrator resume / recovery / cancellation | **Complete** |
| P0-4 no automatic re-execution | **Complete** |
| P1-5 timeout and reserve | **Complete** (values provisional until approved-environment baselines) |
| P1-6 attribution | **Complete** |
| P1-7 security-evidence boundary | **Complete locally** (prepared, mocked; audit bucket kept in the logging stack — §8) |
| P1-8 acceptance criteria and tests | **Complete** (§4, §5) |

## 3. Changed files and migration details

**runtime-core** (additive only; contract version string unchanged)
- `contracts/audit.py`: `AuditDurability`, `MANDATORY_AUDIT_EVENTS`, `audit_durability`, `AuditUnavailableError`, `RequiredAuditSink`; event type `tool.outcome_reconciled` (approved F7.2 plan P0-2).
- `contracts/state.py`: `RunFinalizer` protocol.
- `tests/legacy_parity/test_audit_event_types.py`: the new event type added to the approved-additions list.

**agent-harness**
- `audit_integrity.py` (new): mandatory/best-effort routing, request correlation scope, process counters.
- `execution.py`: durability-aware `_write`; `_finish`/`_commit_final` (release check → atomic finalisation → release); `_release_refusal`; deterministic `final_event_id`; tool-event attribution; evidence recording (`tool_attempts`); interruption handling for standard `recover`; `attempt_evidence`, `settle_run` (recovery principal only).
- `orchestration.py`: `resume_specialists`, `cancel`, `recover` wrapped; boundaries at the first STATUS/CANCEL request, the wait claim and the recovery claim; orchestrator steps run through `_run_steps`.
- `tool_execution.py`: `may_resend`, strict takeover, `_LeaseRenewal`, evidence, `claim_digest`.
- `delegation_issuer.py`, `delegation_receiver.py`: delegation events through the mandatory path.
- `revocation.py`: F72-D2 (§1).

**providers-postgres**
- `pools.py`: critical reserve, `_CriticalView`, `tenant_tx(critical=True)`, `retry_exhausted`, new counters.
- `audit_stores.py`: `audit_document`, `write_required`.
- `runtime_stores.py`: `PgStateProvider.finalize` (payload + checkpoint + audit in one transaction), `run_states`.
- `tool_journal.py`: finish / renewal / mark-unknown on the critical reserve with bounded retry; `stale_started`, `settle_from_evidence`.
- `migrations.py` + `migrations/0028_audit_evidence_export.sql` (gated).

**providers-local**: `stores.py` (reserve parameters, `runtime_version` for finalisation, `Stores.run_states`).

**runtime**: `app.py` (correlation middleware, OSError classification for chat/resume/cancel, operator view with durable state, terminal sweep in the lifespan loop); `composition.py` (per-run sweep isolation, `_settle_from_evidence`, `terminal_sweep`); `tenant_host.py` (new settings and ranges, terminal sweep, audit counters in `/control/resources`).

**deploy**: `aws/environments/nonprod/security-evidence/` (new), `aws/modules/evidence_monitoring/` (new, with tests), `logging/main.tf` and tfvars (ledger moved out), `platform/activation.tf` (comment), `modules/audit_bucket/main.tf` (verifier metrics), `modules/cicd_roles/policies/apply_security_bootstrap.json.tpl` and `apply_logging.json.tpl`; `local/postgres/initdb/10_roles.sh`, `add_audit_exporter_role.sql`, `provision_audit_exporter_database.sql`; `local/load/run_load.py` (integrity census, `--integrity-lease`, self-test), `local/load/local_tenant.py` (2 s default, `--db-reserved`, `--db-critical-timeout`).

**docs**: this report; `D16F_F7_2_PLAN.md`; `D16F_PERFORMANCE_TEST_PLAN.md` §6; `D16F_F7_1_PLAN.md` (superseded line annotated); `DECISIONS_AND_CONFLICTS.md` (AR-1124-11, AR-1124-12); `security/AI_SECURITY_COVERAGE_MATRIX.md` §10; `security/DEPLOYMENT_ENFORCEMENT_MAP.md`; evidence under `evidence/d16f/f72*/`.

**New tests**: `AH/tests/security/test_f72_run_integrity.py`; `PP/tests/test_f72_reserve_and_finalize.py`, `test_f72_journal_settlement.py`, `test_f72_migration_0028.py`; `RT/tests/test_f72_runtime_integrity.py`; `deploy/aws/modules/evidence_monitoring/tests/evidence_monitoring.tftest.hcl`; `PA/tests/test_iac_nonprod.py` (two new tests).

### 3.1 Migration 0028 (gated; disposable databases only)

- **Name / checksum:** `audit_evidence_export`, `5a0cad7b796bb07b4e16b8cc3f8a2e988d8b199e4cb69623fa023c409e34981f` (pinned in `GATED`). A routine run never applies it; this release's services accept the schema with and without it; a release that does not know 0028 refuses a database that has it (fail closed, as for every later migration).
- **Grants review:** `panasa_audit_exporter` (NOLOGIN, cluster bootstrap) gets USAGE on the schema, SELECT on `schema_migrations`, EXECUTE on `session_tenant()`, and SELECT on `audit_events` and `audit_chain_heads` under RLS policies `exporter_read` (session tenant AND `app.tenant_id`). Tested: own tenant's chain only; another tenant's rows invisible even when claimed in `app.tenant_id`; DELETE, UPDATE, INSERT, TRUNCATE, `append_audit_event`, `checkpoints` and `tool_attempts` all refused; a login holding any other workload group cannot be bound as an exporter; the runtime's audit privileges are unchanged (SELECT only; appends through the definer function). Database CONNECT for the group is a per-database provisioning step (`provision_audit_exporter_database.sql`), kept out of `20_provision_database.sql` so clusters without the group are unaffected.
- **Index review:** `checkpoints_saved_at (tenant_id, agent_id, created_at)` — measured in §5.3.
- **Cluster note:** the shared local cluster received the NOLOGIN group `panasa_audit_exporter` (idempotent bootstrap script, as `panasa_record_relay` before it). No persistent database's schema or data was touched (fingerprints §7).

### 3.2 Earlier tests changed (intended behaviour changes; no assertion weakened)

| Test | Change | Reason |
|---|---|---|
| `AH/test_tool_idempotency.py` S4, S10, S23, S25, D3, D2 family (15 tests) | Expectations of a resend after an uncertain outcome or a takeover replaced by assertions of exactly one send, the attempt `unknown` and one keyed item; the retry-limit, 80 %-window and capability-expiry checks are kept, now driven by definite `NOT_EXECUTED` failures (the only retries left); new strict variants added | F72-D3 |
| `RT/test_processes_tool_idempotency.py` S4 | Same, in real processes on PostgreSQL | F72-D3 |
| `PP/test_pool_budget.py`, `test_pool_cluster_exhaustion.py` | Exact stats dictionaries extended with `critical_exhausted` and `reserved` (equality kept) | P1-5 counters |
| `PP/test_migrations.py` | Gated set now `[19, 24, 25, 26, 27, 28]` | F72-D4 |
| `RC/test_audit_event_types.py` | `tool.outcome_reconciled` in the approved additions | P0-2 |
| `PA/test_iac_nonprod.py` | The ledger is asserted in `security-evidence` (and absent from `logging`) | F72-D1 |
| `PA/test_f6_live_refusals.py::test_cleanup_applies_the_same_gate` | The last call uses an approval valid today (2099 expiry) | Pre-existing date defect: the fixture approval expired 2026-11-25 and the cleanup reads the real clock, so the call failed on the expiry check before reaching the profile check under test |

## 4. Acceptance criteria AC-1 to AC-11 (exact) and evidence

The exact criteria are in `D16F_PERFORMANCE_TEST_PLAN.md` §6 and reproduced here with the local
evidence. "Local" = disposable PostgreSQL, real tenant-host processes, synthetic tools and model.

| # | Criterion (exact) | Local evidence | Status |
|---|---|---|---|
| AC-1 | **0 unexpected 5xx** in every scenario, including the resume and recovery paths (S2, S7, S11, S12). Intended controlled refusals (`runtime_busy`, `agent_initializing`, `run_interrupted`, `trust_revocation_stale`, `dependency_unavailable`) are reported separately and are not failures by themselves | 0 in all 10 runs on the final tree (§5.3); resume/cancel/recovery never 500: `RT/test_f72_runtime_integrity.py`, `AH/test_f72_run_integrity.py` | **Met locally** |
| AC-2 | **0 identity mismatches**: session echo, run id present, and every 200/202 run id resolvable in its OWN tenant's operator run view within one sweep interval; citations only from the own knowledge base | 0 mismatches; every sampled run id resolved in its own view (final tree: S11 543/543, S8 378/378, S6 339/339, S13 237/237, S12 79/79) | **Met locally** |
| AC-3 | **0 cross-tenant leaks**, including correlation ids and operator-view entries: no foreign canary, no foreign run id in any tenant's view, every negative probe refused | 0 leaks, all probes refused; correlation ids are per request and never cross a tenant boundary (one scope per request) | **Met locally** |
| AC-4 | **Every pre-boundary backpressure refusal carries `Retry-After`** (`runtime_busy`, `agent_initializing`, `trust_revocation_stale`); `dependency_unavailable` is retry-safe and deliberately has none. **Every post-boundary refusal, including from resume, specialist resume, cancellation and recovery, carries `retry_safe=false` and its run id and no `Retry-After`**; `dependency_unavailable` is pre-boundary only | `retry_safe_without_retry_after` = 0 and `post_side_effect_with_retry_after` = 0 in every run; orchestrator paths: `AH/test_f72_run_integrity.py` (resume after the claim / after STATUS, cancel), `RT/test_api_run_interruption.py`, `RT/test_f72_runtime_integrity.py` | **Met locally** |
| AC-5 | **0 operations sent more than once per `operation_id`** and **0 sends of an operation in an uncertain state**, across interruption, replicas, restart and lease expiry | `duplicate_run_tool_rows` = 0, `rows_with_more_than_one_attempt` = 0, `runs_with_duplicate_tool_invoked` = 0 (S12, S13, S6, AC-6); strict no-resend tests (lost ack, timeout, takeover with guarantee, fenced worker) in `AH/test_tool_idempotency.py`, `AH/test_f72_run_integrity.py`, `RT/test_processes_tool_idempotency.py` (both engines, real processes) | **Met locally** |
| AC-6 | After saturation or restart: the first success within the sweep interval plus 30 s with no manual step; **0 `started` attempts past their lease plus 30 s**; **0 non-final runs past their lease** that are neither recoverable nor paused on an unexpired wait | first success 0.06–0.21 s after the window, outage 3.7–8.0 s; `open_started_past_lease` = 0; `nonterminal_abandoned` = 0 after the lease (AC-6 session; see the census note in the evidence README) | **Met locally** |
| AC-7 | Error-rate target (excluding intended controlled refusals): **baseline-gated** (approved environment only) | — | Baseline-gated |
| AC-8 | p50/p95/p99 latency per scenario and the restart outage window: **baseline-gated** (approved environment only, never local numbers) | local figures recorded for information only (§5.3) | Baseline-gated |
| AC-9 | **Mandatory audit:** every 200/202 run has exactly one final audit event (`agent-invoked-final-*`), committed with its final state; every `run_interrupted` reply names a run with an interruption event or is counted in `audit_mandatory_failed` (no persistence is claimed while the database is down) | `terminal_audit_missing` = 0, `final_event_duplicates` = 0 in every run; S12 returned 6 `run_interrupted` replies and all 6 named a run with an interruption event (`interrupted_without_event` = 0); F7.1 had 8–27 unresolved OK runs | **Met locally** |
| AC-10 | **No false reconciliation:** 0 `tool_outcome_unknown*` items for runs whose saved execution evidence proves the exact attempt and outcome (completed runs) | `false_unknown_items` = 0 in every run; a lost finish write settled from evidence without an item: `RT/test_f72_runtime_integrity.py`, `PP/test_f72_journal_settlement.py` | **Met locally** |
| AC-11 | **Attribution:** 100 % of tool audit events carry `run_id`, `tool_call_id`, `request_id` (the correlation id) and `tenant_id` | `unattributed_tool_events` = 0 of 72–648 tool events per run (final tree) | **Met locally** |

## 5. Test results

### 5.1 Standard and orchestrator (Harness and runtime)

| Suite | Result |
|---|---|
| agent-harness (reference engine), gate | 724 passed, 3 skipped |
| agent-harness on the LangGraph engine (`panasa_lg_guard`), gate | 726 passed, 1 skipped, 0 outbound attempts; tracing-on: 361 failures, all explained by the guard's refusal, 0 unexplained |
| New Harness tests `test_f72_run_integrity.py` | 33 passed: unaudited success refused (with and without a tool), audit-incomplete, atomic finalisation, finalizer failure and conflict, withheld response finalised as failed, attribution and correlation, `may_resend` table (6 cases), fenced worker, durable run identity before any send, orchestrator specialist resume before/after the boundary, dependency refusal after STATUS, cancellation after a specialist cancel, outbox fallback (F72-D2) |
| New runtime tests `test_f72_runtime_integrity.py` | 12 passed: correlation (valid / 4 invalid forms), resume lookup failure (budget, outage) never 500, raw store failure inside resume, atomic finalisation on PostgreSQL, unaudited abandoned run visible then settled exactly once, lost finish write settled from evidence, mismatched evidence fenced |
| New providers-postgres tests (`test_f72_reserve_and_finalize.py`, `test_f72_journal_settlement.py`, `test_f72_migration_0028.py`) | 31 passed (real PostgreSQL, disposable databases) |
| runtime full suite, gate | 382 passed, 1 skipped (earlier runs: §5.4) |

### 5.2 Failure-injection and recovery evidence (real PostgreSQL)

| Fault | Where injected | Expected | Result |
|---|---|---|---|
| Tenant budget exhausted (normal share held) | real connections held | normal admissions refused; critical write (audit, finalisation) succeeds through the reserve; server sessions never above the budget | Pass |
| Reserve also full | real connections held | `critical_connections_exhausted`; `write_required` raises; nothing committed | Pass |
| Cluster-wide refusal (`TooManyConnections`) | refusing pool (unit) | `cluster_connections_exhausted`, critical and cluster counters | Pass |
| Complete database outage | unreachable port | `AuditUnavailableError`; best effort counts; no persistence claimed | Pass |
| Backend terminated after the checkpoint UPDATE, before COMMIT | `pg_terminate_backend` | neither checkpoint nor audit committed | Pass |
| Commit acknowledgement lost | connection ended after COMMIT | own write recognised; no second checkpoint or chain link; chain verifies | Pass |
| Concurrent finalisers (4) | `asyncio.gather` | exactly one winner, one event | Pass |
| Finish write lost after a successful tool | `finish_operation` raising | run completes; sweep settles from evidence; no item; `tool.outcome_reconciled` audited | Pass |
| Evidence of another owner / attempt / operation | altered claim token, attempt, operation | never settled; fenced `unknown` with one item | Pass |
| Live lease / already fenced attempt / other tenant | real journal | never settled | Pass |
| Crashed RUNNING run without audit | checkpoint aged past the lease | visible as unresolved; settled once `run_abandoned`; second sweep settles nothing | Pass |
| Mandatory audit failure mid-run (tool event) | sink refusing `tool.invoked` | `run_interrupted` (`audit_incomplete`), final event records it | Pass |
| Store failure before / after the specialist-wait claim | wait store raising | retry-safe before; never retry-safe after; claim never taken twice; specialist tool executed once | Pass |
| Lease renewal refused during an in-flight request | journal refusing renewal | result never used, nothing finished, run stops | Pass |
| Lost ack / timeout under a keyed capability; takeover with `takeover_resend` | key-honouring fake (Harness and real processes) | one send, attempt `unknown`, one keyed item | Pass |

### 5.3 Performance measurements (local, informational; AC-7/AC-8 baseline-gated)

Final-tree session: `evidence/d16f/f72_performance/README.md` (full table and method). The
earlier session on the pre-fix tree is kept in `evidence/d16f/f72_performance_prefinal_tree/`.
Successful requests only, ms.

| Scenario | OK/s | p50 | p95 | p99 | Unexpected 5xx | Controlled refusals |
|---|---|---|---|---|---|---|
| S11 full-cluster saturation, admission 0.5 s | 16.8 | 366 | 520 | 864 | 0 | 472 |
| … admission 1 s | 14.6 | 411 | 639 | 1320 | 0 | 360 |
| … admission **2 s (default)** | 13.4 | 418 | 782 | 1577 | 0 | 236 |
| … admission 5 s | 15.0 | 387 | 615 | 1233 | 0 | 302 |
| … admission 0.25 s | refused at start-up (`tenant_host_db_budget_invalid`) | | | | | |
| S12 interrupt, budget 2 / reserve 1 / 0.5 s | 3.2 | 4463 | 5547 | 6976 | 0 | 4366 busy (all with `Retry-After`), 6 `run_interrupted`, 1 `dependency_unavailable` |
| S6 tool, 3 tenants | 14.8 | 773 | 1013 | 1061 | 0 | 0 |
| S13 two replicas, budget 4 | 10.1 | 727 | 1019 | 1082 | 0 | 0 |
| S8 audit, 3 tenants | 19.2 | 614 | 854 | 932 | 0 | 0 (20.5 audit events/s, 1.0 final event per request) |

**Throughput caveat:** the final-tree session ran while the offline Terraform module tests used
the same workstation, so its OK/s and latency are lower than the pre-final session on an idle
machine (for example S8 32.6 OK/s / p50 350 ms, S11 at 2 s 19.0 OK/s). The integrity counters
(§4) do not depend on machine load. On the idle pre-final session the mandatory path cost no
measurable throughput against F7.1's S8 (31.0 OK/s, p50 371 ms). Peak client backends stayed at
the saturation fill level (97–98) and at 3 for the budget-2 host.

### 5.4 Failures found and how they were resolved (no assertion weakened)

| Failure | Cause | Resolution |
|---|---|---|
| 29 runtime process-test errors (first run) | My mid-run edit: the 0028 file existed before it was registered as gated, so it was applied as a routine migration and failed its precondition | 0028 registered as gated before the next run; not a product defect |
| `RT/test_processes_tool_idempotency.py` S4 | Encoded the pre-F72-D3 resend | Rewritten to the strict behaviour (§3.2) |
| `RT/test_runtime_connections_pg.py` budget test | Used a 0.3 s admission timeout, now refused (F72-D6) | Uses 0.5 s; assertions unchanged |
| `RT/test_tenant_reconcile_pg.py` (10) | Windows MAX_PATH: pytest's temp counter reached two digits and the artifact path became 263 characters | Environmental: passes with a short base temp; pytest temp folders cleared before the gate |
| `RT/test_processes_standard_recovery.py::test_a_revoked_principal_is_refused[local]` | Failed once under full-suite load | Passed on isolated rerun; recorded (re-checked in the gate, §7) |
| `PP/test_isolation_catalog.py` | A login left behind by my 0028 test (cluster-wide scan) | The 0028 test now drops every exporter login it creates; leftovers removed |
| `PP/test_isolation_lifecycle.py` watchdog test | Failed once under full-suite load | Passed on isolated rerun; recorded (re-checked in the gate) |
| `PA/test_f6_live_refusals.py::test_cleanup_applies_the_same_gate` | Pre-existing date defect (fixture approval expired 2026-11-25) | Valid-today approval for that call (§3.2) |
| `PA/test_secret_files.py::test_main_with_moto_never_prints_the_value` | Known environmental (F7.1 §7): fails outside the gate's temp settings | Unchanged; re-checked in the gate |
| Gate attempt 1 | `PA/test_secret_files.py` failed: the gate's temporary directory was on another drive than the repository | Environmental; rerun with `TMP=TEMP=E:\pgt` (evidence `gate_f72_attempt1_tmp_on_other_drive/`) |
| Gate attempt 2 | **Product defect** (`RT/test_runtime_connections_pg.py::test_exhausting_the_tenant_budget_fails_fast_and_recovers`, `< 10 s` assertion): with a one-connection budget (no reserve) a refusal before the side-effect boundary took 16.3 s, because its interruption event went through the mandatory path (5 s critical timeout) and `retry_exhausted` retried that timeout twice | Fixed: `retry_exhausted` retries only a cluster-wide refusal; the interruption audit is best-effort when no side effect was possible (the refusal is retry-safe, no run state to protect) and stays mandatory after the boundary. New tests added; evidence and root cause in `gate_f72_attempt2_failed/` |
| Gate attempt 3 | — | ALL GATES PASSED including tracing-on (§7) |
| First performance census: 8–22 "non-final" runs | Census threshold 90 s below the runtime lease (150 s) | Dedicated AC-6 session past the lease: 0 (evidence README) |

## 6. Hidden-retry review (HTTP clients, provider SDKs, tool executors)

| Path | Retries? | Can it repeat an external operation? | Result |
|---|---|---|---|
| Harness tool executor (`tool_execution.py`) | In-run retry only through `may_resend` (definite `NOT_EXECUTED`, same key); takeover never sends | No | Strict rule enforced and tested (F72-D3) |
| Tool providers in the repository | `LocalToolProvider` and the keyed local fake (synthetic, no network); no real HTTP/Lambda tool executor exists yet (legacy DEP-INF-05) | — | Nothing to fix; a future executor must not add client-level retries (recorded as a requirement in §8) |
| LangGraph adapter | Nodes compiled without `retry_policy`, cache or error handler (`engine.py` `compile_spec`) | No | Unchanged |
| Delegation transport (`providers-local/http_delegation.py`) | One `urllib` POST per call, no retry; specialist side deduplicates by deterministic `delegation_key` | No | Unchanged |
| AWS SDK clients (`providers-aws/_sdk.py`) | botocore `standard` mode, `max_attempts=2` for trust/activation/ledger/state reads and the customer tools; Bedrock `total_max_attempts=1` | Only read or idempotent conditional writes (write-once ledger with If-None-Match, conditional activation writes); no agent tool runs through these clients | Acceptable; noted |
| Model gateway | Retries model calls (≤ 2, retryable errors only) | A model call has no external side effect (cost only) | Unchanged |
| asyncpg `begin` | One reconnect before the transaction starts | No (nothing executed) | Unchanged |
| `retry_ambiguous` / `retry_exhausted` | Only idempotent store operations: write-token or claim-token conditional, or deduplicated by event id | No | `retry_exhausted` new; retries only an immediate cluster-wide refusal before any transaction, never a budget or reserve timeout that already waited its full acquire time (gate-attempt-2 fix) |

## 7. Verification

All runs on the final tree (code digest below). Evidence under `docs/architecture/evidence/d16f/`.

| Check | Result | Evidence |
|---|---|---|
| Complete gate (attempt 3) | **ALL GATES PASSED (including tracing-on)**: runtime-core 1615; rag-engine 65; agent-harness 724 + 3 skipped; model-gateway 109; providers-local 108; providers-aws 715 + 42 skipped; langgraph-adapter 42; runtime 382 + 1 skipped; decision-authority 312; control-plane 362 + 1 skipped; providers-postgres 695; Harness on LangGraph 726 + 1 skipped (626 graph invocations, 0 outbound attempts) | `gate_f72/`, `gate_f72_console.txt` |
| Tracing-on | 361 failures, all 361 explained by the guard's refusal of outbound tracing, 0 unexplained (376 refusals observed) | `gate_f72/tracing_on_classification.json` |
| Earlier gate attempts (preserved) | 1: environmental (temp on another drive); 2: product defect, fixed (§5.4) | `gate_f72_attempt1_tmp_on_other_drive/`, `gate_f72_attempt2_failed/ROOT_CAUSE.md` |
| AWS emulator suite | 733 passed, 24 skipped; runtime F5 suite 23 passed | `emulator_f72/`, `emulator_f72_console.txt` |
| Terraform (offline, `-plugin-dir`, `-lockfile=readonly`) | 11/11 stacks valid (incl. new `security-evidence`); 12 module test suites, 101 tests passed (incl. new `evidence_monitoring` 4); `fmt -check` clean; no existing lockfile changed | `terraform_f72.txt` |
| Real PostgreSQL failure injection, standard and orchestrator recovery, concurrent lease and fencing, mandatory audit failure, duplicate external-operation prevention | All pass (§5.2); covered by the gate's providers-postgres, runtime and Harness suites | §5.2 |
| Admission-timeout sweep | 0.5 / 1 / 2 / 5 s serve with 0 unexpected 5xx; 0.25 s refused at start-up | `f72_performance/` |
| Tenant isolation | 0 identity mismatches, 0 cross-tenant leaks, every negative probe refused; isolation catalog and lifecycle suites pass in the gate | `f72_performance/`, gate |
| Dependency locks (`uv lock --check --offline`, 11 projects) | all consistent | `lock_check_f72.txt` |
| Secret pattern scan (163 changed/added files) | 0 matches (pattern scan only; gitleaks/trufflehog unavailable offline, N-4); evidence folders checked for credentials, host credential directories kept out of the tree | `secret_scan_f72.txt` |
| Persistent databases | unchanged: `panasa` empty (fingerprint `e3b0c442…b855`); `panasa_devact_0019` 23 migrations, 55 tables, 89 rows, `5cead44c…2052` — identical before and after; no disposable database left behind. (The "before" scan aborted on a disposable database dropped by a concurrent test mid-scan; both persistent entries were recorded before that point.) | `f72/db_fingerprint_before.txt`, `f72/db_fingerprint_after.txt` |

## 8. Remaining risks and blockers

**Remaining F7.2 limitations (recorded, not hidden):**

1. **Paused runs past their wait or review expiry** stay `paused` until a resume, the lazy expiry
   evaluation, or a cancellation; they are visible to operators but not settled by the terminal
   sweep (the plan's materialisation of expired waits was not implemented).
2. **A complete database outage** loses the interruption event (counted and alerted only); the
   run stays visible from its durable checkpoint once the database returns. No durable outbox
   exists (F72-D2, deferred).
3. **Evidence-based settlement requires the step's checkpoint to have been saved.** If the
   process dies after the tool returned and before the step's checkpoint, the attempt is fenced
   `unknown` (safe side, a human item) — exactly as before F7.2.
4. **The audit evidence bucket stays in the logging stack** (deviation from the plan's
   recommendation, which F72-D1 did not mandate): its bucket policy already forbids every
   principal except the named retention admin any deletion or retention/policy change. Moving it
   would have left the logging stack empty. The ledger, alarms and exporter policies are in the
   security-evidence stack.
5. **Exporter roles are not created by Terraform**: the security-bootstrap role has no IAM
   permission by design, so the per-tenant exporter policies are outputs for the customer's IAM
   administrator. The exporter process for run audit to S3 reuses the existing trust-audit
   exporter design (write-once, re-read verification, verifier); no new exporter service was
   built.
6. **Migration 0028** is prepared and tested on disposable databases only; tenant provisioning
   for the `exporter` workload is not added to `tenancy.py` (the test provisions the login
   directly), so production provisioning needs a follow-up when 0028 is approved for use.
7. **No real tool executor exists** (DEP-INF-05). Any future HTTP/Lambda executor must not add
   client-level retries, and must carry the `ik1-` key; the no-resend rule is in the Harness.
8. **Timeout values are provisional** (F72-D6) until approved-environment baselines.
9. **Single correlation id per request**: delegated specialists keep their own request scope;
   cross-runtime correlation uses the existing lineage `correlation_id` attribute.
10. The local shared cluster now holds the NOLOGIN group `panasa_audit_exporter` (idempotent
    bootstrap, as for the relay group).

**Unchanged blockers:** container gate FAIL (N-1 base refresh), release image to be rebuilt from
the clean final tree, F7 evaluation image never promoted; CI inactive (`@PIN_REQUIRED`);
N-1..N-4 awaiting authorisation; no real-AWS validation (EventBridge patterns, `events:TargetArn`,
KMS create path, Identity Center ARNs, ledger conditional-write ambiguity, alarm namespaces);
SCP not attached and not claimed. **Gates still open:** K-1, K-2, C-1, PV-K1, O1, DB-A, H-6, TS-1.

## 9. Committed tree vs tested tree

Digest method (`evidence/d16f/f72/tree_digest.py`): sha256 over the sorted `(path, git blob id)`
of every file outside `docs/` — working tree (`work`, tracked plus untracked-not-ignored, blob ids
via `git hash-object` with the repository's filters) or the committed tree (`head`, `git ls-tree`).

- Tested tree (recorded after gate attempt 3; no code edited during the gate, only documentation):
  `598a64cfb1b88d723e2b1c99b41b6770b8cf0d4fd136abc948dbf1af3c4673a5`, 1399 files. Unchanged after
  the performance session, emulator suite and Terraform runs.
- Committed tree (`tree_digest.py head` on `138d549`): `598a64cfb1b88d723e2b1c99b41b6770b8cf0d4fd136abc948dbf1af3c4673a5`, 1399 files — **identical to the tested tree**.
- Implementation commit: `138d5491944dcc851a0e4bbe370df7c1c21a560b` on `p0/runtime-delegation-slice` (parent `bc83777`). This report section was then filled in by a documentation-only follow-up commit (no file outside `docs/` changed, so the code digest is unchanged); its SHA is given in the hand-over message. Not pushed.

The pre-attempt-2 digest in `f72/code_tree_digest_before_gate.txt` used an earlier ad-hoc method
and predates the gate fix; it is not comparable and is kept only as a record.

