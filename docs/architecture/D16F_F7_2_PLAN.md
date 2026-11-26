# D16F F7.2 — Run integrity under resource pressure: corrective plan

> **Status:** PROPOSED — for architecture review. Nothing in this plan is implemented or
> committed. No code changes until approval.
>
> **Basis:** the open findings in F7.1 (commit `bc83777`, AR-1124-10) — load-test findings 3, 4,
> 6 and 7, the unwrapped orchestrator `resume_specialists` / `recover()`, and the open
> security-bootstrap coupling decision.
>
> **Scope:** local only. Nothing here authorises push or merge, network downloads, CI/CD
> activation, AWS credentials or live calls, Terraform apply, persistent migrations,
> customer signing or activation, vulnerability exceptions, DAST, H-6 activation or any
> deployment. Open gates are unchanged: K-1, K-2, C-1, PV-K1, O1, DB-A, H-6, TS-1.
>
> **Method.** Every finding was checked by reading the code at `bc83777`. File references are
> to that tree. Nothing was confirmed against real AWS.

---

## 1. Confirmed root causes

### R-1 Audit writes on the run path are best-effort, so events are lost when the pool is exhausted (Priority 0, item 1)

- The contract says the write is best-effort and must never raise:
  `runtime-core/.../contracts/audit.py:185-188` ("Best-effort durable write; must never raise
  into the request path").
- The Postgres sink swallows every error, including `PoolExhaustedError`, and only increments
  a counter that nothing reads: `providers-postgres/.../audit_stores.py:49-52`.
- The harness suppresses errors a second time: `agent-harness/.../execution.py:2016-2020`
  (`contextlib.suppress(Exception)`).
- A normal run without a review emits exactly one event that carries `run_id`: the
  end-of-run `agent.invoked` (`execution.py:2147-2163`). It is written after the response is
  built. If the pool acquire times out, the event is lost and the run still returns 200.
- The operator run view reads only the audit chain (`runtime/.../app.py:641-660` →
  `audit_stores.py:65-71`), so the run disappears from the view. This is finding 3.
- The "guaranteed outbox" (`GuaranteedAuditSink`, `agent-harness/.../revocation.py:45-77`) has
  three problems:
  - no concrete `AuditOutbox` implementation and no drain job exist;
  - it is wired only to `revoke_subject_key_version`;
  - it relies on the primary sink raising, but `PgAuditSink` never raises, so the fallback can
    never trigger.
- Documentation conflict: `D16F_F7_1_PLAN.md:214` says the interruption audit falls back to
  the guaranteed outbox. F71-D8 (`:344`) and the code (`execution.py:594-595`) say no fallback
  is claimed.
- The rule "missing audit refuses the operation" (`D16F_PERFORMANCE_TEST_PLAN.md:191-192`) is
  implemented only for operator HITL decisions and reconciliation resolution
  (`app.py:556-557`, `:635-636`). It is not implemented on the agent request path.

### R-2 Journal writes and terminal state are not reconciled (Priority 0, item 2)

- A failed tool "finish" write is swallowed and only raises an alert:
  - keyed path: `tool_execution.py:486-492`;
  - legacy path: `tool_execution.py:571-572`.
  - The run continues and returns 200.
- `PoolExhaustedError` is not retried: `retry_ambiguous` (`pools.py:249-257`) retries only
  `ENDED_BY_SERVER`.
- The sweep then marks the row `unknown` and opens a human reconciliation item
  (`tool_journal.py:604-700`), even though the run's own committed checkpoint proves the
  outcome. Finding 4 is therefore safe (no re-execution) but produces false human work items.
- Leases already exist: `tool_attempts.lease_until` and `claim_token` (migration 0010).
  - There is no lease renewal for long calls.
  - Legacy-path rows have `lease_until = NULL` and are judged by age only.
- There is no runs table; run status lives in `checkpoints.body`. Nothing ever moves an
  abandoned run to a terminal state:
  - crashed standard runs stay `RUNNING` unless `PANASA_RECOVER_STANDARD_RUNS` is on (cases B
    and D always stay);
  - an expired specialist wait is computed only lazily (`effective_status`).
- The sweeps run only periodically, and only when `recovery_interval` is set
  (`app.py:250-266`, `tenant_host.py:774-786`). Every exception is suppressed.
  - `composition.py:148-152` catches only domain errors, so one `OSError` aborts the rest of
    the pass silently.

### R-3 Orchestrator resume and recovery are outside the F7.1 interruption handling (Priority 0, item 3)

- The F7.1 boundary wrapper (`_interruptible`, `execution.py:568-590`) covers only `_start`
  (:558-566) and `resume` (:710-717).
- The following are not covered:
  - standard `recover` (`execution.py:785`);
  - orchestrator `resume_specialists` (`orchestration.py:1155-1211`);
  - orchestrator `cancel` (:1213) and `recover` (:1276-1327).
  - These catch only `CheckpointError` and `AuthorizationError`.
- The resume endpoint (`app.py:407-427`) catches only `PanasaRuntimeError` and `LookupError`.
  This causes two defects:
  - **R-3a:** a raw `PoolExhaustedError` or `OSError` from `resume_specialists` becomes an
    unhandled **500**.
  - **R-3b:** a `DependencyUnavailableError` raised after `claim_wait` or `settle_wait` is
    mapped by `_refused` (:344-352) to `runtime_busy` with Retry-After. That tells the client
    to retry when retrying is **not safe**.

### R-4 Paths that could resend an uncertain external action automatically (Priority 0, item 4)

- **(a) In-run keyed retry** (`tool_execution.py:334-345`). It reuses the same
  `operation_id` / `ik1-` key, at most `min(retry_count, 5)` times, for keyed/natural
  capabilities only. The retry also runs when the failure class is `unknown` (for example a
  timeout), which means an uncertain action can be resent.
- **(b) Takeover after the lease expires** (`tool_execution.py:233-279`). When the
  capability declares `takeover_resend` and the stale bound has passed, a re-entry resends
  with the same key. This is fenced once `detect` has marked the row `unknown`, but it is
  open in the window before that.
- **(c) LangGraph recovery** (`langgraph-adapter/.../engine.py:416-455`) re-drives the
  in-flight node.
  - Calls with no idempotency key are refused (`TOOL_OUTCOME_UNKNOWN`).
  - A re-run model step produces new digests and therefore new operation ids. This is a
    *different* action, not a resend.
  - The safety of this path depends on (a) and (b).
- No path resends a row that is already `unknown`. No path resends on standard recovery
  case D.

### R-5 Acquire timeout (Priority 1, item 5)

- Configuration: `PANASA_TENANT_DB_ACQUIRE_TIMEOUT_SECONDS`, default 5.0 s, accepted range
  (0, 60] (`tenant_host.py:116-120, 209-217`).
- `tenant_pools` in providers-local defaults to `acquire_timeout=None`, an unbounded wait
  (`providers-local/.../stores.py:67-94`).
- One budgeted pool per tenant host is shared by admission, state, journal and audit
  (`pools.py:206-236`). There is no reserved capacity for the writes that must not be lost.
- Finding 6: very short timeouts starve the pool.

### R-6 Missing audit attribution (Priority 1, item 6)

- Tool events (`execution.py:2044-2060`, `tool_execution.py:227-547`) carry `tool_name` and
  `call_id`, but no `run_id`.
- `AuditEvent.request_id` is never set, and there is no correlation id anywhere.
- The operator view (`app.py:212-217`) drops events that have no `run_id`. This is finding 7.
- `tenant_id` is present, taken from the SecurityContext, and enforced by the database
  (`append_audit_event` touches only the session tenant's chain).

### R-7 Audit infrastructure ownership (Priority 1, item 7)

The existing controls are already good:
- runtime task roles have no IAM on the audit bucket or its key;
- the Postgres audit tables are append-only through a SECURITY DEFINER function, with no
  UPDATE or DELETE for any role;
- row-level security enforces tenant isolation (`0004_runtime_stores.sql:244-286`).

The gaps:
- `exporter_role_arn` is only a variable (`logging/main.tf:68`); no Terraform in the
  repository creates it.
- The audit bucket is applied by the logging pipeline role. The security-bootstrap role
  (`cicd_roles/main.tf:215-234`) does not cover it.
- The revocation ledger in the same stack already needs the security-bootstrap role. This is
  the F7.1 open coupling decision.
- The runtime database role reads audit events with plain SELECT (row-level security
  applies). No separate exporter database role exists.

---

## 2. Proposed technical changes

### P0-1 Mandatory audit on the run path (fixes R-1, finding 3)

1. **Classify audit events (runtime-core, additive).**
   - Add `AuditDurability = MANDATORY | INFORMATIONAL`.
   - Add a static `MANDATORY_EVENTS` set:
     - run terminal `agent.invoked`;
     - run interrupted;
     - response withheld;
     - `tool.invoked`, `tool.failed` and the tool-outcome events;
     - HITL request, decide and resume;
     - delegation dispatch and settle;
     - revocation and withholding events.
   - The existing `AuditEvent` model and `AuditSink.write` signature are **unchanged**.
2. **Add an optional `RequiredAuditSink` protocol (runtime-core, additive).**
   - It has one method, `write_required(event)`. It raises
     `AuditUnavailableError(retryable: bool)` and never swallows.
   - `PgAuditSink` implements it by sharing the existing `append_once`. It uses the reserved
     lane (P1-5) and retries a bounded number of times (see below).
   - `write()` keeps its best-effort behaviour, so every existing caller is unaffected.
   - The providers-local sink implements it too, so local and AWS composition behave the same.
3. **Make the terminal checkpoint and the terminal audit event atomic (providers-postgres).**
   - Add an optional `CheckpointStore.save_with_audit(checkpoint, expected_sequence, events)`
     capability. The Harness detects it with `isinstance` against a new runtime-core
     protocol.
   - `PgCheckpointStore` calls `panasa.append_audit_event($1)` in the **same `tenant_tx`** as
     the final checkpoint save. `panasa_runtime` already holds EXECUTE on that function, so
     no grant change is needed.
   - The terminal audit can then be lost only when the final checkpoint itself fails, which
     already fails the run.
   - This removes the independent connection acquire that caused finding 3.
   - Deduplication by `event_id` (`0009_ambiguous_commit.sql:20-46`) keeps `retry_ambiguous`
     safe.
4. **Gate response release on mandatory audit (agent-harness).** The response is released
   only after the mandatory terminal event has committed, through `save_with_audit` or
   `write_required`. If that fails:
   - before the side-effect boundary: 503 `runtime_busy`, retry-safe, with Retry-After;
   - after the boundary: 503 `run_interrupted`, `retry_safe=false`, `run_id`, no Retry-After
     (the existing F7.1 semantics).
   - The checkpoint is never reported as saved unless it was.
5. **Fail loudly instead of silently.**
   - Mandatory writes that still fail raise the alert `audit_delivery_failed` with codes only,
     and increment a counter exposed in `/control/resources` (`audit_mandatory_failed`).
   - `failed_writes` is published there too.
   - Informational events keep their best-effort behaviour.
6. **Correct the "guaranteed outbox".**
   - `GuaranteedAuditSink` must call `write_required`, so its fallback can actually trigger.
   - There is still no durable outbox, so the claim "guaranteed" is withdrawn in code comments
     and documents, and `D16F_F7_1_PLAN.md:214` is annotated as superseded by F71-D8.
   - A durable cross-store outbox is decision **F72-D2**.

### P0-2 Journal lease, recovery and terminal-state reconciliation (fixes R-2, finding 4)

1. **Finish on the reserved lane.** `finish` and `finish_operation` acquire from the reserved
   lane (P1-5). They retry `PoolExhaustedError` a bounded number of times (default 3, with
   jittered backoff, capped by the run deadline). This is safe because the finish is
   claim-token conditional and idempotent.
2. **Reconcile from checkpoint evidence instead of opening a false human item.** Extend
   `PgReconciliation.detect` (`tool_journal.py:604-700`). Before fencing a stale `started`
   row as `unknown`, it looks up the run's committed checkpoint. If that checkpoint records a
   finished result for the same `call_id`, with matching `call_digest` and `claim_token`,
   then:
   - the row is settled `finished` with the recorded outcome;
   - an `tool.outcome_reconciled` event is audited, MANDATORY and written in the same
     transaction;
   - no item is opened.

   Anything else keeps today's behaviour: the row is fenced `unknown` and an item is opened.
   The checkpoint is written only after the tool returned, so it is positive evidence. The
   absence of evidence never settles anything.
3. **Lease renewal.**
   - A long-running tool call renews `lease_until` at half the lease interval through a
     claim-token conditional UPDATE.
   - If a renewal fails, it is only logged. The lease then expires and the sweep fences the
     row: the safe side.
   - The legacy `begin` (`tool_journal.py`) now sets `lease_until` too (the column exists
     from 0010). New legacy rows stop being judged by age alone.
4. **Run terminal-state reconciliation sweep (new, runtime composition).** For each
   checkpoint whose lease has expired:
   - `RUNNING` and not recoverable (cases B and D, or standard recovery disabled): mark it
     `FAILED` with `reason_code=run_abandoned` by compare-and-set save, through
     `save_with_audit` with a mandatory event. Any open tool rows are left to the
     reconciliation item.
   - `PAUSED` on a specialist wait that has passed `expires_at`: materialise `EXPIRED` and
     resolve the parent run the same way an expiry already does, through the existing code
     path.
   - Terminal: skipped, using an indexed status filter on the JSON body instead of re-loading
     every checkpoint.
   - Compare-and-set saves and `CheckpointConflictError` make the sweep safe across replicas.
     The existing `test_concurrent_resumes_single_winner` pattern is reused.
5. **Make the sweeps robust.**
   - Errors are isolated per run in `composition.py`: `OSError` and `PoolExhaustedError` skip
     that run only.
   - The first sweep pass runs at startup.
   - Pass, skip and error counters go to `/control/resources`.
   - The sweep is skipped (and counted) when the reserved lane is busy, so recovery never
     competes with mandatory writes.

### P0-3 Orchestrator resume and recovery inside the interruption handling (fixes R-3)

1. Wrap `resume_specialists`, orchestrator `recover`, orchestrator `cancel` and standard
   `recover` with the existing `_interruptible` and `_PHASE` machinery. Do not duplicate it.
2. Side-effect boundaries for these entry points:
   - `claim_wait` succeeded (equivalent to the existing resume claim, `execution.py:767`);
   - a delegation was dispatched or re-dispatched;
   - the recovery checkpoint claim succeeded.

   `settle_wait` is a state write only, so it does not cross the boundary.
3. Resume endpoint (`app.py:407-427`): classify every exception through the same mapper as
   `/chat`. Specifically:
   - `RunInterruptedError` returns 503 `run_interrupted`;
   - `DependencyUnavailableError` returns `runtime_busy` **only before the boundary**; after
     the claim it is converted to `run_interrupted` (fixes R-3b);
   - an unclassified error returns a classified 503, never a 500 (fixes R-3a).
4. The recovery sweep's calls to `recover` take the same classification. A
   `run_interrupted` raised inside the sweep is audited as MANDATORY and leaves the run for
   the terminal reconciliation in P0-2.

### P0-4 No automatic re-execution of an uncertain external action (fixes R-4)

Invariant: **once an external action's outcome is uncertain, nothing resends it
automatically.** Uncertain means the row is `started` with an expired lease, the row is
`unknown`, or the failure class is `unknown`. An action leaves uncertainty only through:
- a side-effect-free lookup that proves it was or was not executed (the existing lookup
  capability); or
- human reconciliation (existing).

1. **In-run retry** (`tool_execution.py:334-345`) is allowed only when
   `failure_class == not_executed`. When the failure class is `unknown`, the action is fenced
   (lookup if the capability declares one, otherwise an item) and is never resent.
2. **Takeover** (`tool_execution.py:233-279`): `takeover_resend` no longer resends blindly.
   Takeover performs a lookup first.
   - Lookup proves `not_executed`: the call may be sent once with the same key.
   - Lookup proves `executed`: the outcome is adopted.
   - Otherwise, or with no lookup: the row is fenced `unknown`.

   This closes the window before `detect` in which a resend was possible.
3. **Decision F72-D3:** whether `takeover_resend` and keyed in-run retry on `unknown` should
   stay available for capabilities with **provider-verified** idempotency. My recommendation
   is no in F7.2, because strict is the default and nothing has been verified live.
4. **Orchestrator re-dispatch** keeps deterministic `delegation_key`s. A test proves the
   specialist side deduplicates by key through `delegation_ledger` after an interruption
   between dispatch and settle.
5. **Enforcement as code:** one `may_send(attempt_state, failure_class, lookup_result)`
   decision function in agent-harness, used by every send site. Tests cover it
   exhaustively, so a new path cannot bypass the decision.

### P1-5 Acquire timeout and reserved capacity (fixes R-5, finding 6)

1. **Add a reserved lane to `_BudgetedPool`.** Of `max_size` connections, `reserved`
   connections are usable only by `acquire(critical=True)`. Defaults: 2, and at least 1 when
   `max_size >= 4`.
   - Critical uses: mandatory audit, journal finish, lease renewal, the terminal checkpoint
     save, and the sweeps.
   - Normal admission sees `max_size - reserved`.
   - Implemented with an `asyncio.Semaphore` for normal admissions. The asyncpg pool is
     unchanged.
   - A new counter, `critical_exhausted`, is added.
2. **New timeout defaults and ranges** (the configuration names are unchanged; new names are
   added for the critical lane):

   | Setting | Current | Proposed default | Accepted range |
   |---|---|---|---|
   | `PANASA_TENANT_DB_ACQUIRE_TIMEOUT_SECONDS` (admission) | 5.0 s, (0, 60] | **2.0 s** | **[0.5, 10]** |
   | `PANASA_TENANT_DB_CRITICAL_ACQUIRE_TIMEOUT_SECONDS` (new) | — | 5.0 s | [1, 15], and at least the admission timeout |
   | `PANASA_TENANT_DB_RESERVED_CONNECTIONS` (new) | — | 2 | [1, max/2] |

   - The lower bound of 0.5 s comes from finding 6.
   - The upper bound of 10 s: a longer wait only delays a refusal and holds the request.
   - The final values are confirmed by a timeout sweep in the load harness (S4/S11 at 0.25,
     0.5, 1, 2 and 5 s). They are not set from a single local run.
   - Narrowing the range is a configuration compatibility change. It is recorded in
     `DECISIONS_AND_CONFLICTS.md`. A value outside the range is refused at start-up with
     `tenant_host_db_budget_invalid`, as it is today.
3. In AWS mode, `tenant_pools(acquire_timeout=None)` is refused at composition. Local and
   test runs keep the unbounded default.

### P1-6 Audit attribution (fixes R-6, finding 7)

1. Tool audit events add the attributes `run_id`, `tool_call_id` and `operation_id` (when
   keyed). `call_id` is kept for compatibility. This is done in `_audit_tool` and the
   `tool_execution.py` audit sites.
2. **Correlation id:**
   - The runtime API accepts `X-Correlation-ID`, validated against `^[A-Za-z0-9._-]{8,64}$`,
     or generates one if it is absent or invalid.
   - It is carried in the run context, set as `AuditEvent.request_id` (an existing field, so
     no model change) and as the attribute `correlation_id`.
   - It is echoed in the response header.
   - It is never derived from payload content.
3. Delegation events carry `parent_run_id` and the specialist events carry the parent's
   correlation id.
4. Tenant identity: `tenant_id` stays sourced from the SecurityContext only and is enforced
   by `append_audit_event`. A test asserts that an event whose `tenant_id` differs from the
   session tenant is refused by the database.
5. Operator view: `_summaries` attributes tool events to runs. The response schema gains
   only optional fields.

### P1-7 Separate security-owned audit infrastructure from runtime permissions (fixes R-7)

1. **Decision F72-D1** (also resolves the F7.1 coupling decision). My recommendation is a
   new `security-evidence` stack in the logging account holding `audit_bucket`,
   `revocation_ledger` and a new `audit_exporter` role. It is applied **only** by the
   security-bootstrap role.
   - The logging pipeline role loses its write access to both.
   - This adds an 11th stack, which needs approval.
   - Alternative: keep one logging stack and apply it entirely with the security-bootstrap
     role.
2. **Extend `apply_security_bootstrap.json.tpl`.**
   - Allow: audit-bucket creation, policy and Object Lock configuration; KMS keys tagged
     `purpose=audit-evidence`.
   - Keep the existing denials: no deletion, no retention weakening, no object read or write.
3. **Create `audit_exporter` in the security-owned stack.**
   - Its trust is scoped to the exporter task.
   - It may only `PutObject` and `PutObjectRetention` with if-none-match on its prefix,
     using the audit key.
4. **Negative Terraform tests (mocked providers):**
   - the tenant and agent runtime roles have no `s3:*` or `kms:*` on audit resources;
   - the logging pipeline role cannot change the audit bucket's policy, lock or retention;
   - the exporter cannot delete or read back.
5. **Postgres.** No change to runtime grants. RLS and the append-only function already
   apply. A dedicated `panasa_audit_exporter` database role (SELECT on `audit_events` only,
   no RLS bypass, one session per tenant) needs a **new migration 0028**. It is gated and
   applied only to disposable databases under the existing `--activate` mechanism (decision
   **F72-D4**). Without approval it stays a documented gap, and the exporter keeps today's
   behaviour.

### P1-8 Acceptance criteria and new tests

**Proposed finalisation of AC-1 to AC-8.** Absolute criteria are final now. Rate and latency
criteria stay baseline-gated:

| AC | Proposed final form |
|---|---|
| AC-1 | **0** unexpected 5xx in every scenario, including S2/S7/S11/S12 resume and recovery paths. Classified refusals reported separately |
| AC-2 | **0** identity mismatches. Every 200 response's `run_id` resolves in the tenant's own run view within the sweep interval |
| AC-3 | **0** cross-tenant leaks, including correlation ids and operator-view entries |
| AC-4 | Every pre-boundary refusal has `Retry-After`. **Every** post-boundary refusal, including from resume and recovery, has `retry_safe=false`, `run_id` and no `Retry-After`. `dependency_unavailable` is pre-boundary only |
| AC-5 | **0** operations sent more than once per `operation_id` (and no tool row duplicated), and **0** sends of an action in an uncertain state (P0-4), across interruption, replicas, restart and lease expiry |
| AC-6 | After saturation or restart: the first success within the sweep interval plus 30 s with no manual step. **0** `started` rows past lease plus margin. **0** non-terminal runs past their lease that are neither recoverable nor waiting on an unexpired wait |
| AC-7 | Error-rate target: baseline-gated (an approved environment, not local) |
| AC-8 | p50/p95/p99 and the restart window: baseline-gated (an approved environment, not local) |

Proposed additions (to be numbered AC-9 to AC-11 if approved):
- **AC-9 mandatory audit:** every 200 has exactly one terminal audit event. Every
  `run_interrupted` has an interruption event or a counted `audit_mandatory_failed` alert.
  The tool-event count equals the journal-row count.
- **AC-10 no false reconciliation:** **0** `tool_outcome_unknown` items for calls whose
  committed checkpoint proves the outcome.
- **AC-11 attribution:** 100 % of tool events carry `run_id`, `tool_call_id`,
  `correlation_id` and `tenant_id`.

**New tests.** All use real Postgres on disposable databases and the real asyncpg pool.
Faults come from real resource exhaustion, `pg_terminate_backend` and process kill. No
production component is replaced by a mock.

| Area | Tests (package) |
|---|---|
| Mandatory audit | Terminal event and checkpoint are atomic: kill the backend between checkpoint and commit, and both are absent or both present (providers-postgres). Pool held by saturating clients: the run still records its terminal event through the reserved lane (providers-postgres + runtime). Audit unavailable after the boundary gives `run_interrupted` with no response released; before the boundary it gives `runtime_busy` (agent-harness, runtime). `GuaranteedAuditSink` fallback triggers behind `PgAuditSink` (agent-harness) |
| Journal | Finish under exhaustion retried on the reserved lane (providers-postgres). The sweep settles from checkpoint evidence; a mismatched digest or claim token still opens an item (providers-postgres). Lease renewal keeps a long call out of the sweep, and a lost renewal is fenced (providers-postgres processes). Legacy `begin` sets a lease |
| Terminal state | Abandoned `RUNNING` goes to `FAILED` `run_abandoned` exactly once with two replicas sweeping (runtime processes). Expired specialist wait is materialised (agent-harness). Sweep survives `OSError` on one run (runtime) |
| Orchestrator | `resume_specialists` with exhaustion before the claim gives `runtime_busy`; after the claim gives `run_interrupted` with no 500 (runtime `test_api_run_interruption`). `DependencyUnavailableError` after the claim is never retry-safe. Recovery interrupted after a re-dispatch: the specialist executes once (runtime processes). Orchestrator `cancel` under exhaustion |
| No resend | Exhaustive `may_send` table (agent-harness). Keyed retry after an `unknown` failure is refused. Takeover without lookup is fenced; takeover with a not-executed lookup sends once. A two-replica takeover race against `detect` never double-sends (extends `test_tool_idempotency_processes.py:203`) |
| Pool | Reserved lane: normal admissions cannot take reserved connections. Critical acquire succeeds while admissions are refused. Config bounds are enforced. AWS composition refuses an unbounded acquire |
| Attribution | Tool events carry `run_id`, `tool_call_id` and `correlation_id`. Invalid or oversized correlation header is replaced. Operator view lists tool events under their run. Database refuses a foreign `tenant_id` |
| Terraform | Negative IAM tests (P1-7). Security-bootstrap policy covers the audit bucket. Exporter scope |
| Load | `run_load.py`: new metrics `terminal_audit_missing`, `false_unknown_items`, `open_started_after_window`, `nonterminal_abandoned`, `unattributed_tool_events`. Acquire-timeout sweep mode. A `resume` scenario under saturation |

---

## 3. Database and security implications

- **No migration is required for P0-1 to P0-4, P1-5 or P1-6.** They use existing columns
  (`lease_until`, `claim_token`, `outcome`, `state='finished'`), existing grants (EXECUTE on
  `append_audit_event` for `panasa_runtime`) and existing JSON bodies (checkpoint status and
  audit attributes).
- **An index on the checkpoint status may be useful** for the terminal sweep: an expression
  index on `body->'execution'->>'status'`. Adding it needs a migration, so it is folded into
  F72-D4 or deferred. Without it the sweep still works and filters in SQL.
- **Migration 0019 and the gated migrations 0024 to 0027 are untouched.** The persistent
  databases `panasa` and `panasa_devact_0019` are never connected to. A 0028 exists only if
  F72-D4 is approved, and is gated.
- **Security effects:**
  - **Positive:**
    - no silent audit loss on the run path;
    - no 500 or wrongly retry-safe refusal on resume;
    - a strict no-resend invariant;
    - audit evidence owned by the security role.
  - **Availability trade-off:** under severe pressure, a run that completed but cannot record
    its terminal audit is refused with `run_interrupted` instead of returning 200. This
    implements the existing "missing audit refuses" rule. The reserved lane and the atomic
    commit should make it rare. Decision **F72-D5** confirms this trade-off.
  - Correlation ids are client-supplied identifiers. They are validated and length-bounded,
    are not secrets, never carry payload, and stay within customer logs (R30 unchanged).
  - Telemetry: no new fields leave the VPC. `correlation_id` is **not** added to
    `ALLOWED_TELEMETRY_FIELDS`.

## 4. Impact on standard-agent and orchestrator flows

| Flow | Change visible to clients | Internal change |
|---|---|---|
| Standard `/chat` | None on success. Under pressure, a rare `run_interrupted` instead of a silent unaudited 200. New response header `X-Correlation-ID` | Atomic terminal audit, reserved lane, finish retry |
| Standard HITL resume | 500s become classified 503s | Wrapped. The boundary is the existing resume claim |
| Standard recovery (`PANASA_RECOVER_STANDARD_RUNS`) | None | Wrapped. Unrecoverable cases now reach `FAILED` `run_abandoned` instead of staying `RUNNING` |
| Orchestrator start and delegation | None. Delegation keys are unchanged | Delegation events gain `parent_run_id` and correlation |
| Orchestrator `resume_specialists` | 500 and wrongly retry-safe 503 become correct `runtime_busy` / `run_interrupted` | Wrapped. The boundary is `claim_wait` |
| Orchestrator recover and cancel | None on success | Wrapped. Expired waits are materialised |
| Tool calls (keyed, natural, none) | None on success | Strict `may_send`. Retry only after `not_executed`. Takeover performs a lookup first |
| Operator run view | Runs no longer vanish under pressure. Tool events appear under their run (optional fields only) | Reads the same audit chain |
| Reconciliation queue | Fewer false `tool_outcome_unknown` items | Checkpoint-evidence settlement |
| Configuration | Narrower admission-timeout range. Two new optional settings | Recorded as a compatibility change |

Public API contracts, the frontend and Core Contract v1 models are preserved. Every
runtime-core addition is a new optional protocol or enum, and nothing existing changes
signature. H-6 stays open: orchestrator behaviour is tested locally only.

## 5. Files expected to change (after approval)

- **runtime-core:**
  - `contracts/audit.py`: `AuditDurability`, `MANDATORY_EVENTS`, `RequiredAuditSink`,
    `AuditUnavailableError`;
  - `contracts/checkpoint*.py`: optional `AtomicRunCommit` protocol;
  - `contracts/execution.py`: the reason code `run_abandoned` (the `ExecutionStatus` enum is
    unchanged).
- **agent-harness:**
  - `execution.py`: release gate, `_write_required`, tool attribution, wrapping standard
    `recover`;
  - `orchestration.py`: wrap `resume_specialists`, `recover` and `cancel`; delegation
    attribution;
  - `tool_execution.py`: `may_send`, retry and takeover rules, lease renewal, finish retry;
  - `revocation.py`: `GuaranteedAuditSink` uses `write_required`;
  - `errors.py`: reuse `RunInterruptedError`; possibly a new reason code.
- **providers-postgres:**
  - `pools.py`: reserved lane, critical acquire, counters;
  - `audit_stores.py`: `write_required`;
  - `runtime_stores.py`: `save_with_audit`, status-filtered `run_ids`;
  - `tool_journal.py`: finish on the critical lane, legacy lease, renewal, evidence-based
    `detect`.
- **providers-local:** `audit.py` and `stores.py`: matching `write_required` and
  `save_with_audit`; AWS-mode bounded acquire.
- **langgraph-adapter:** `engine.py`, only if recovery needs the phase context to be
  propagated (to be confirmed during implementation).
- **runtime:**
  - `app.py`: resume classification, correlation header, `/control/resources` counters,
    operator attribution;
  - `composition.py`: per-run error isolation, terminal-state sweep, startup pass;
  - `tenant_host.py`: new settings and bounds;
  - `orchestration.py`: margin reuse.
- **deploy/aws:**
  - `modules/cicd_roles/policies/apply_security_bootstrap.json.tpl`;
  - a new `modules/audit_exporter` module;
  - `environments/nonprod/logging`, or a new `environments/nonprod/security-evidence` (per
    F72-D1);
  - Terraform tests.
- **deploy/local/load/run_load.py:** new metrics and modes.
- **docs:**
  - `D16F_PERFORMANCE_TEST_PLAN.md`: final AC-1 to AC-8, and AC-9 to AC-11 if approved;
  - annotation of `D16F_F7_1_PLAN.md:214`;
  - `DECISIONS_AND_CONFLICTS.md`;
  - `AI_SECURITY_COVERAGE_MATRIX.md` rows for audit integrity and no-resend;
  - `DEPLOYMENT_ENFORCEMENT_MAP.md`;
  - the F7.2 implementation report.

## 6. Decisions requiring architecture approval

| ID | Decision | Recommendation |
|---|---|---|
| F72-D1 | Audit and ledger ownership: a new `security-evidence` stack applied only by the security-bootstrap role, vs one logging stack applied by that role | New stack (11th) |
| F72-D2 | Durable audit outbox independent of Postgres | Defer. Withdraw the "guaranteed" claim. The reserved lane and atomic commit cover the run path |
| F72-D3 | Allow resend on `unknown` for provider-verified idempotent capabilities | No in F7.2 (strict) |
| F72-D4 | Gated migration 0028: `panasa_audit_exporter` database role and checkpoint-status index (disposable databases only) | Approve as gated, or defer |
| F72-D5 | Refuse with `run_interrupted` when a completed run's mandatory audit cannot be committed | Approve (implements the existing rule) |
| F72-D6 | Timeout defaults and ranges in P1-5, and the reserved-connection default | Approve as provisional; final values come from the sweep |
| F72-D7 | AC-1 to AC-6 final as written, AC-7 and AC-8 baseline-gated, new AC-9 to AC-11 | Approve |

## 7. Order of work after approval

1. P1-5 pool reserved lane. This is a prerequisite for P0-1 and P0-2.
2. P0-1 mandatory audit and atomic terminal commit.
3. P0-2 journal settlement, leases and terminal sweep.
4. P0-4 `may_send` invariant.
5. P0-3 orchestrator wrapping and endpoint classification.
6. P1-6 attribution.
7. P1-7 Terraform separation, per F72-D1.
8. P1-8 load metrics and the timeout sweep, then the full gate, emulator suite, the
   committed-tree digest check, and the report. Stop for review.
