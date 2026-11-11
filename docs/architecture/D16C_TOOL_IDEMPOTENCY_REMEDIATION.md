# D16-C Tool Idempotency: Remediation of D-1, D-2 and D-3

> **Renamed 2026-11-11:** this document's finding "F-3" (crashed standard runs are not continued automatically) is now **F-3T**, to separate it from the unrelated deploy-diagnostics finding F-3 (`D16C_DB_0019_DEV_ACTIVATION.md` §7). Recovery policy: `D16C_F3T_STANDARD_RUN_RECOVERY_POLICY.md`.

**Dates:** D-2 and D-3 2026-10-28 (`d5a3c66`); D-1 2026-10-29. **Branch:** `p0/runtime-delegation-slice` (local commits only; not pushed,
merged or deployed). **Basis:** the architecture review
(`D16C_TOOL_IDEMPOTENCY_ARCHITECTURE_REVIEW.md`, §8) and the approval to remediate D-1, D-2 and
D-3, then the approval of the D-1 architecture (Option B, decisions 1–10, §4.2).

**Status:** D-1, D-2 and D-3 are implemented and tested at local production-equivalent level
(PET: PostgreSQL container, real OS processes, both engines). They are **not**
production-validated. Ready for architecture review; not pushed, merged or deployed.

Paths below use these prefixes:

| Prefix | Path |
|---|---|
| `pg/` | `packages/providers-postgres/src/panasa_providers_postgres/` |
| `harness/` | `packages/agent-harness/src/agent_harness/` |
| `core/` | `packages/runtime-core/src/panasa_runtime_core/` |
| `runtime/` | `runtime/src/panasa_runtime_api/` |

## 1. D-3: fencing execution once reconciliation is open

**Invariant:** once a reconciliation item exists for a call, no attempt of that call can be
recorded as sent, renewed, taken over or finished, and a business claim is released only
when no attempt can still be initiated. A request already sent is not cancelled; its outcome
stays UNKNOWN.

| Layer | Change | Where |
|---|---|---|
| Sweep fences atomically | `detect` is now a conditional `UPDATE ... SET state = 'unknown'` (`last_failure = reconciliation_opened`) on attempts that are `started` with an expired lease. The item and its audit event are opened in the same transaction, and the business claim moves to `unknown` (as T5 does). The row lock serialises the sweep with the owner's T2: whichever commits first wins, and the loser's predicate fails on the new row. | `pg/tool_journal.py:542`, `:557` |
| T2 requires live authority | `record_attempt` (renew or send) requires `lease_until > clock_timestamp()` and no open item (`_NO_ITEM`, shared with takeover). An expired lease is lost authority: the owner may still finish or mark unknown, never renew or send. | `pg/tool_journal.py:72`, `:383` |
| T2 read-back | Found during this work: the ambiguous-acknowledgement read-back returned the caller's row for a *renewal* even when the renewal was refused, handing back a stale lease. It now also requires a live lease. | `pg/tool_journal.py:397` |
| T3 | Unchanged predicate (`state = 'started'`, expired lease, no item), now using `_NO_ITEM`. | `pg/tool_journal.py:404` |
| Resolution | `resolve` first locks the item's attempt (lock order: attempt, then item, as T2 and the sweep). A live lease means the request may be in flight: `ReconciliationAttemptActiveError` (runtime: `409 attempt_in_progress`), and nothing is recorded. An attempt still `started` with an expired lease (an item opened before the fence existed) is fenced in the same transaction. F-10 is unchanged: resolution and its audit event commit together. | `pg/tool_journal.py:698`, `:743`; `core/contracts/tool_idempotency.py:80`; `runtime/app.py:454` |
| In-memory journal (tests) | The same T2 rule and a `sweep()` stand-in with the same fence. | `harness/tool_journal.py:181`, `:258` |

### Behaviour changes

1. An attempt that outlives its lease is no longer retried by its owner. The run stops (`tool_attempt_ownership_lost`) and the sweep opens the item. With `wait_for(timeout)`, a real attempt cannot outlive `timeout + 30 s` unless the process stalls.
2. After the sweep, the stalled owner's late `finish` does not overwrite UNKNOWN; its `mark_unknown` is idempotent (no second item).
3. The sweep marks the business claim `unknown` instead of leaving it `claimed`. Both states block duplicates; `unknown` is what T5 already records.
4. A resolution can be refused with `409 attempt_in_progress`; the operator retries after the lease.

### Tests

| Test | Engine/DB | Proves |
|---|---|---|
| `test_d3_the_sweep_fences_a_stalled_owner_and_resolution_is_then_safe` (`packages/providers-postgres/tests/test_tool_idempotency.py:326`) | PostgreSQL | The review's D-3 sequence. After the sweep: renew, send and takeover are refused; a late finish leaves UNKNOWN; one item, one `reconciliation.opened` event; the business claim is `unknown`. Resolution then releases it, and the stalled owner still cannot send. |
| `test_d3_an_expired_lease_is_never_renewed_before_the_sweep` (`:380`) | PostgreSQL | An expired lease cannot be renewed or used to send (this caught the read-back defect); the owner can still record its definite outcome. |
| `test_d3_a_resolution_is_refused_while_the_attempt_holds_a_live_lease` (`:397`) | PostgreSQL | Item next to a live lease: the owner cannot send. The resolution is refused, with nothing recorded, no audit event and the claim not released; after expiry it succeeds and fences the attempt. |
| `test_d3_a_stalled_owner_racing_the_sweep_and_takeovers_never_double_sends` (`packages/providers-postgres/tests/test_tool_idempotency_processes.py:191`) | 5 OS processes | Four rounds, each starting at the lease-expiry instant (±0.2 s and ±0.05 s): the owner's send, two sweeps and two takeovers. At most one wins, and the database matches the winner. Observed winners: `['detect', 'detect', 'renew_send', 'renew_send']`, so both orderings occurred. |
| `test_d3_resolution_racing_the_stalled_owner_and_takeovers` (`:227`) | 5 OS processes | Two operators resolve while the stalled owner sends and two processes take over: exactly one resolution, no attempt, the claim released once. |
| `test_d3_*` (4 tests, `packages/agent-harness/tests/security/test_tool_idempotency.py:337-409`) | Native and LangGraph | Through the loop: an attempt that outlives its lease is not retried; the sweep during an in-flight request fences the owner (one item, one effect); a swept attempt cannot be renewed, retried, taken over or finished; an open item stops T2 even with a live lease. |
| `runtime/tests/test_api_tool_idempotency.py:73` | runtime | `ReconciliationAttemptActiveError` → `409 attempt_in_progress`, store called once, no API-side audit event. |

**Mutation check:** with the sweep's state change disabled and the T2 guards removed, all three
PostgreSQL D-3 tests fail; with the fix restored they pass.

## 2. D-2: a takeover resend goes through the retry policy

`_after_takeover` (`harness/tool_execution.py:239`) now treats a resend as a retry:

1. The durable attempt count is the retry count (`retries = lease.attempt - 1`, `:252`): earlier owners' attempts count against `min(retry_count, 5)`.
2. No approved `takeover_resend` guarantee: no resend (`takeover_without_resend`). A stale bound more than 60 s away: no resend (`takeover_bound_too_far`).
3. `_may_retry` (`:351`) with the wait as the delay checks the retry limit, the current capability, and that the wait plus one attempt fit before the run deadline (`takeover_retry_policy`, `:259`).
4. `_wait_holding_lease` (`:276`) waits in chunks of at most 15 s, renewing the lease after each chunk, because T2 now refuses an expired lease. It always ends with a renewal, which gives fresh database time.
5. On that fresh time, the stale-request bound is measured again (`takeover_bound_not_passed`, `:268`).
6. `_send_refusal` (`:376`) runs the same pre-send checks as every normal retry (`:337`): key consistency, current capability, the 80 % window, the deadline, then RV-1 activation. Each has its own reason code.

Any refusal: nothing is sent, the attempt becomes UNKNOWN with its item (T5), and the alert `tool_takeover_without_resend` carries the reason. Normal retries now also re-check capability and deadline after the backoff (previously only window and activation); this is stricter.

| Test (`packages/agent-harness/tests/security/test_tool_idempotency.py`) | Line |
|---|---|
| Earlier attempts count against the retry limit | 448 |
| 80 % window boundary: window 150 s refused, 151 s resent (first attempt 120 s earlier) | 458 |
| Capability expiry during the wait: refused | 474 |
| Activation revoked during the wait: refused | 489 |
| Stale bound measured again on database time: not passed, refused | 502 |
| A 4 s wait longer than the 2.5 s lease: renewed each second, then resent once | 521 |
| A resend that cannot finish before the run deadline: refused | 545 |
| A key that does not match its operation is never sent | 553 |

All run on both engines: native (`agent-harness`) and LangGraph (`panasa_lg_guard`, 0 outbound
attempts).

**Mutation check:** with `_may_retry` and `_send_refusal` removed from the takeover path, five of
these tests fail (retry limit, window 150, expiry, revocation, deadline).

## 3. Validation

**One existing test was modified:**
`test_s10_no_keyed_attempt_after_80_percent_of_the_window` (`:162`).

- Each attempt took 50 s of database time against a 31 s lease, which is impossible under `wait_for(timeout)`. Under D-3 that owner correctly loses authority.
- The test now uses 20 s per attempt and an 80 s window. The assertion is the same: no attempt after 80 % of the window; 4 attempts.
- The removed case (an attempt longer than its lease) is now asserted to stop: `test_d3_an_attempt_that_outlives_its_lease_is_not_retried`.

No other existing assertion was changed. F-1 classification and F-10 atomicity are unchanged.
S1–S30 still pass.

**Full gate:** see §5.

## 4. D-1: verified human operator identity (Option B, implemented)

**Approved 2026-10-29** (decisions 1–10 below). The runtime never takes a human's identity
from a request body. Every review decision and reconciliation resolution needs two
credentials:

- the operator service token, which proves the calling service (unchanged);
- a `pa1` assertion in the `Panasa-Operator-Assertion` header, which proves the human.

There is no legacy fallback. Additional prefixes: `local/` =
`packages/providers-local/src/panasa_providers_local/`, `factory/` =
`control-plane/src/panasa_factory_api/`.

### 4.1 Design

| Layer | What it does | Where |
|---|---|---|
| Core contract (draft.17) | The `pa1` format: `pa1.<base64url canonical JSON claims>.<base64url Ed25519 signature>`. `verify_assertion` checks structure, the signature (injected check), canonical encoding, issuer, audience, `iat` ≤ now + 5 s, `exp` > now, lifetime ≤ 60 s. `check_binding` compares tenant, agent, version, action, resource, decision, run and tool. Refusal codes are in `AssertionRefusal`. Core stays pydantic-only. | `core/contracts/operator_assertion.py:54`, `:138`, `:184` |
| Factory signing | `FileKeyRing`: one Ed25519 key ring per Factory deployment, with its own issuer (`panasa-factory:<random id>`). It is a separate trust boundary from the tenant delegation key and the `fp1` key. `rotate` adds a current key and keeps the previous ones accepted (at most 4); `retire` removes a non-current key and deletes its private file. The `Signer` protocol is the seam for a production KMS/HSM signer. `mint` is called only after authentication, the grant check and the separation-of-duties check. | `factory/operator_assertion.py:50`, `:71`, `:160`, `:170`, `:182` |
| Trust distribution | The supervisor writes the trust document (issuer and **public** keys) into each runtime's data directory, and republishes it to every managed runtime on rotation or retirement. | `factory/supervisor.py:200`, `:226`, `:278` |
| Runtime verifier | `FileOperatorAssertionVerifier`: public keys only (at most 8, Ed25519 only). It re-reads the trust document on every verification, so a retired key fails at once without a restart. A missing or unusable document refuses (`503 identity_trust_unavailable`). | `local/operator_assertion.py:68`, `:76` |
| Runtime routes | Order of checks: operator token → assertion (401) → bindings against path and body (403) → a retained `reviewer_id` must equal `sub` (403) → stored record and binding (404/409) → one store transaction. The verified subject, never the body, goes to the store. | `runtime/app.py:242`, `:425`, `:510`; refusal statuses `:90` |
| Store transaction (PostgreSQL) | One transaction holds all of these, in order: own-commit or replay check; **nonce consumed**; D-3 fence (resolution only); record still pending; separation of duties against the recorded initiator; reviewer's **current** grant for this agent and version; the decision with `decided_by`/`resolved_by` = verified subject; business claim (resolution); audit event with principal = verified subject. Any refusal (`OperatorAssertionError`) or no-op (`NotRecordedError`) rolls back, nonce included. | `pg/operator_identity.py:32-87`; `pg/runtime_stores.py:457`; `pg/tool_journal.py:742`, `:761` |
| Recorded initiator | Migration 0012 adds `reviews.requested_by` and `tool_attempts.initiated_by`, written from the authenticated `SecurityContext.principal_id` at write time. | `pg/runtime_stores.py:336`; `pg/tool_journal.py:270`, `:357` |
| Two-person duplicate approvals | A durable duplicate approval is refused if `decided_by` = `requested_by`, or if either is unknown. | `pg/business_operations.py:131` |
| Migration 0012 | New columns; `operator_assertion_nonces` (FORCE RLS, runtime `SELECT, INSERT` only); a **read-only, column-limited** runtime policy and grant on `review_grants` (`tenant_id, user_id, agent_id, version`; not `granted_by` or `granted_at`), tenant-bound by the same FORCE'd RLS. | `pg/migrations/0012_operator_identity.sql` |
| Factory proxies | The decision proxy mints after its existing grant and self-approval checks and sends no `reviewer_id`. New resolution proxy and route `POST /api/v1/agents/{agent_id}/reconciliations/{item_id}/resolution` (API only; the protected UI is unchanged) with the same checks. The runtime's independent refusals are audited by the Factory and returned as 403/409. | `factory/proxies.py:55`, `:334`; `factory/app.py:557` |
| Development stores | The SQLite store cannot commit nonce, decision and audit atomically (its audit is a JSONL file), so the route refuses with `503 operator_decisions_unavailable`. The developer CLI's unverified decision refuses on PostgreSQL. | `runtime/app.py:450`; `local/runner.py:264` |

### 4.2 Approved decisions → implementation

| # | Decision | Implemented as |
|---|---|---|
| 1 | `Panasa-Operator-Assertion` header | `HEADER` in Core; both routes |
| 2 | Required on both routes, no legacy fallback | Missing → `401 identity_assertion_required`; `reviewer_id` is optional and only checked |
| 3 | Factory authenticates and checks grants before signing | Existing `_refusal` (grant, self-approval) runs before `mint`, for both proxies |
| 4 | Runtime validates signature, issuer, audience, expiry, nonce, tenant, resource, action, decision, current authorization | `verify_assertion` + `check_binding` + store (`require_current_grant` in the decision transaction) |
| 5 | Migration 0012, least privilege, read-only, tenant isolation, FORCE RLS | See §4.1; tested by `test_the_runtime_role_reads_only_the_grant_columns_it_needs` and `test_grants_and_nonces_are_tenant_isolated` |
| 6 | No IdP token validation by default | Not implemented; `jwt_*` settings stay unused |
| 7 | Verified subject is authoritative; retained `reviewer_id` must match | `decided_by`, `resolved_by`, `approved_by` (via `decided_by`) and audit `principal_id` = `sub`; mismatch → `403 reviewer_mismatch` |
| 8 | Separation of duties against the recorded run initiator and other rules | `require_separation` (decision and resolution) and the duplicate-approval two-person rule; unknown initiator → refused |
| 9 | Nonce consumed atomically; retry-safe; no replay after commit | Same transaction; rollback leaves the nonce unused (same assertion retryable); own lost acknowledgement recognised by a per-request token; a later request → `401 identity_assertion_replayed` |
| 10 | Secure key storage, rotation, distinct trust boundaries | Owner-only key files (local), `Signer` seam for KMS/HSM, `rotate`/`retire` with republishing, one issuer per deployment, separate from the delegation and `fp1` keys |

### 4.3 Contract and compatibility

- **Requests.** Both routes require the header. In both bodies `reviewer_id` is now optional; if present it must equal `sub`, and it is never recorded.
- **New responses:**
  - `401`: `identity_assertion_required`, `identity_assertion_invalid` or `identity_assertion_replayed`.
  - `403`: `identity_binding_mismatch`, `reviewer_mismatch`, `reviewer_not_authorised` or `self_approval_refused`.
  - `503`: `identity_trust_unavailable` or `operator_decisions_unavailable`.
  - `409 attempt_in_progress` (from D-3).
- **Store API.** The decision route uses `decide_verified`. `PgReconciliation.resolve` now takes a `VerifiedOperator` and a keyword-only `version`; the `resolved_by` string is gone. The unverified `decide` remains for in-process Harness use and is not reachable over HTTP.
- **Callers changed together:** the Factory decision proxy, the new resolution proxy, and the runtime test cluster and tests. Nothing is deployed, so there is no compatibility window.
- **Rows written before 0012** have no recorded initiator and cannot prove separation of duties: they are refused (fail closed).

### 4.4 Security tests

| Requirement | Tests (file:line) | Level |
|---|---|---|
| Forgery (foreign key, tampered payload, unknown key id, garbage) | `runtime/tests/test_api_operator_identity.py:159`; `packages/providers-local/tests/test_operator_assertion_verifier.py`; `packages/runtime-core/tests/unit/test_operator_assertion.py` | route, verifier (real Ed25519), Core |
| Missing assertion; the operator token still required | `runtime/tests/test_api_operator_identity.py:116`, `:124`; `runtime/tests/test_processes_pg_stores.py:83` (missing assertion with a body `reviewer_id`) | route, real process |
| Expired, future-dated, over-long | `runtime/tests/test_api_operator_identity.py:159`; Core boundary table (`exp == now`, 60/61 s, skew 5/6 s) | route, Core |
| Replay after commit | `packages/providers-postgres/tests/test_operator_identity.py:115`, `:250`; `runtime/tests/test_processes_pg_stores.py:83` (`401 identity_assertion_replayed`) | PostgreSQL, real process |
| Concurrent nonce consumption | `packages/providers-postgres/tests/test_tool_idempotency_processes.py:295` (resolution), `:315` (decision): 6 OS processes, one assertion; exactly 1 recorded, 5 × `identity_assertion_replayed`, 1 audit event | real processes, PostgreSQL |
| Tenant mismatch | Audience of another tenant (401), claim `t` of another tenant (403): `runtime/tests/test_api_operator_identity.py:159`, `:197`; a grant in another tenant: `packages/providers-postgres/tests/test_operator_identity.py:158`; isolation of grants and nonces: `:334` | route, PostgreSQL |
| Unauthorised reviewers (no grant, other agent, other version) | `packages/providers-postgres/tests/test_operator_identity.py:132`; `runtime/tests/test_processes_pg_stores.py:83` | PostgreSQL, real process |
| Revoked grants | `packages/providers-postgres/tests/test_operator_identity.py:132` (`revoked`); `runtime/tests/test_processes_pg_stores.py:83` | PostgreSQL, real process |
| Self-approval | `packages/providers-postgres/tests/test_operator_identity.py:171`, `:250` (resolution); the duplicate-approval two-person rule: `:290`; real process with an `fp1` user: `runtime/tests/test_processes_pg_stores.py:83`; Factory resolution proxy: `control-plane/tests/test_operator_assertion.py` | all |
| Wrong resource, action, decision (and tenant, agent, version, run, tool) | `runtime/tests/test_api_operator_identity.py:197` (8 cases); Core binding table | route, Core |
| Audit-write failure | `packages/providers-postgres/tests/test_operator_identity.py:203` (decision: nothing recorded, nonce unused, the same assertion then succeeds); F-10 resolution: `packages/providers-postgres/tests/test_tool_idempotency.py` (retry with the same assertion); route `503`: `runtime/tests/test_api_operator_identity.py:242` | PostgreSQL, route |
| Rotation and retirement | `runtime/tests/test_api_operator_identity.py:263`; verifier and key-ring tests | route, verifier, Factory |
| Least privilege of 0012 | `packages/providers-postgres/tests/test_operator_identity.py:309` (`granted_by` unreadable; no INSERT/UPDATE/DELETE on grants; no UPDATE/DELETE on nonces) | PostgreSQL |
| End to end through the Factory | `control-plane/tests/test_e2e_processes.py`: real Factory and runtimes; the runtime records `decided_by = usr-reviewer`, `requested_by = usr-dev` | real processes |

**Native and LangGraph engines:** the decision path is engine-independent: route, store and
resume. The real-process tests (`test_processes_pg_stores.py`, `test_processes.py`,
`test_processes_recovery.py`) run with both engines; the Harness suite runs on both in the
gate.

**Modified existing tests (no assertion weakened):**

1. Callers of `PgReconciliation.resolve` now pass a verified operator and seed a grant. The F-10 retry now retries **the same assertion**, which is stronger: it proves the rolled-back nonce stays usable.
2. `test_api_standard.py`: decisions send signed assertions. A version-mismatch case is now refused earlier, by the assertion binding (403), and the other binding cases still return `409 approval_binding_mismatch`.
3. `test_api_tool_idempotency.py`: the store double records the verified subject.
4. `test_processes.py` and `test_processes_recovery.py` (SQLite): the decision is now asserted to be **refused** (`503`). The approval is then set up directly in the development store so the crash-recovery assertions those tests exist for are unchanged; the verified path is proven by their PostgreSQL twins.
5. `test_e2e_processes.py`: one added assertion on the runtime's record.

### 4.5 Residual risks and open items

- **Production signer and trust distribution: open (PV); designed in `D16C_D1_FOLLOWUP_DESIGNS.md` §1.** The local key ring stores private keys as owner-only files. The `Signer` protocol is the seam for the customer's KMS/HSM. The runtime reads its trust document from its data directory; production needs the customer configuration store.
- **The runtime's database credential (reviewed in `D16C_D1_FOLLOWUP_DESIGNS.md` §2).** Whoever holds the runtime role's credential can still update `reviews` directly; the runtime needs that to claim reviews. The trust boundary for that credential is the runtime itself. Unchanged by D-1.
- **The Factory's word on authentication.** The runtime verifies that the Factory signed for this human and independently re-checks the grant and separation of duties. It does not re-authenticate the human (decision 6: no IdP token validation by default).
- **Separation of duties uses the authenticated principal (`D16C_D1_FOLLOWUP_DESIGNS.md` §3)** (the Factory user for playground runs, the calling application for API-key calls). A subject delegated by an application is not verified and is not used.
- **Nonce table growth:** closed by the follow-up (§8.2, migration 0013).
- **Clock skew.** Lifetime checks use each host's wall clock with ±5 s tolerance.

## 5. Gate for D-2 and D-3

Full gate on the working tree (`evidence/d16c_idempotency/gate_run_d2_d3.txt`): **all gates passed**.

| Package | Result (before → after) |
|---|---|
| runtime-core | 1561 → 1561 |
| rag-engine | 65 → 65 |
| agent-harness | 555 → **568** (+3 skipped) |
| model-gateway | 109 → 109 |
| providers-local | 96 → 96 |
| providers-aws | 170 → 170 (+3 skipped) |
| langgraph-adapter | 42 → 42 |
| runtime | 61 → **62** |
| control-plane | 158 → 158 (+1 skipped) |
| providers-postgres | 243 → **248** |
| Harness on LangGraph | 558 → **571**, 0 outbound attempts |
| Tracing-on classification | 285 failed, 285 explained by refusals, 0 unexplained |

**First attempt failed and is kept** (`gate_run_d2_d3_attempt1.txt`): agent-harness reported one
failure, `tests/security/test_recovery_principal.py::test_the_recovery_principal_never_starts_or_resumes_a_run`,
with the package taking 420 s instead of about 10 s. The test covers orchestrator recovery and
uses no code changed here. It passed alone (8/8 in that file), in a full package run with the
gate's exact command (568 passed in 10.2 s), and in the complete rerun above. The failure
output was not captured by the first run (the gate script now saves it); the cause is not
proven. Recorded as an unexplained, non-reproducing failure under heavy machine load, not as
a pass.

## 6. Investigation: the 420-second agent-harness run

**Evidence kept unchanged:** `evidence/d16c_idempotency/gate_run_d2_d3_attempt1.txt`. The
experiments below are in `evidence/d16c_idempotency/investigation_420s.txt`.

**What the first attempt shows:**

- The packages before agent-harness ran at normal speed (runtime-core 7 s, rag-engine 17 s).
- agent-harness took 420 s instead of about 10 s, with one failure: `test_recovery_principal.py::test_the_recovery_principal_never_starts_or_resumes_a_run`.
- The failure text was **not captured**; the gate script only printed `FAILED` lines. It now saves the full output of any failing package.

**What the test depends on:**

- Its orchestrated run is bounded by a **real-clock** deadline: `ExecutionSettings(timeout_seconds=10.0)` in `tests/orchestration_fixtures.py:55`, measured from `started_at`.
- The test expects the simulated parent crash (`_Crash`) during that run.
- At baseline the test takes 0.07 s.

**Experiments:**

| # | Experiment | Result |
|---|---|---|
| 1 | Uniform CPU contention: 32 busy processes on 8 cores while the recovery file ran 30 times | 30/30 passed. Some runs took 25–31 s, spent in process start-up and imports, not in the deadline-bound run |
| 2 | A stall beyond the run deadline: the fixture's run timeout shrunk so the run always overruns it (temporary probe, deleted) | This exact test fails with `DID NOT RAISE _Crash` |

**Conclusion:**

- **Established:** a stall of 10 s or more inside that test's orchestrated run produces this failure; uniform CPU load at the levels tried does not.
- **Not established:** that a stall is what happened, or what slowed the package about 40-fold. Possible sources include the host or container runtime, the ClamAV container's signature reloads and Windows file scanning; none was observed or proven.
- **The cause remains unexplained.** The successful reruns do not establish it.
- **Proposed follow-up (not applied; test code only):** give the orchestration fixtures an injectable run clock, so a test's own deadline cannot be consumed by host stalls; keep capturing full failure output in the gate.

## 7. Gate for D-1

Full gate on the working tree, first run (`evidence/d16c_idempotency/gate_run_d1.txt`):
**all gates passed**. Every package passed ruff, format and mypy. Docker Desktop was restarted
before this work because the PostgreSQL container was down after the date change.

| Package | After D-2/D-3 → after D-1 |
|---|---|
| runtime-core | 1561 → **1593** |
| rag-engine | 65 → 65 |
| agent-harness | 568 → 568 (+3 skipped) |
| model-gateway | 109 → 109 |
| providers-local | 96 → **107** |
| providers-aws | 170 → 170 (+3 skipped) |
| langgraph-adapter | 42 → 42 |
| runtime | 62 → **94** |
| control-plane | 158 → **171** (+1 skipped) |
| providers-postgres | 248 → **265** |
| Harness on LangGraph | 571 → 571, 0 outbound attempts |
| Tracing-on classification | 285 failed, 285 explained by refusals, 0 unexplained |

D-2, D-3, F-1, F-10 and S1–S30 tests are all included and passing. The agent-harness package
took 11.2 s in this run.

## 8. Follow-up after conditional acceptance (2026-10-29)

D-1 was conditionally accepted at the development and PostgreSQL integration-test level.
There were five follow-up items:

- items 1 and 2 are implemented (§8.1, §8.2);
- items 3–5 are designs and reviews only, in `D16C_D1_FOLLOWUP_DESIGNS.md`, with the decisions that need approval in its §4.

### 8.1 Injectable test clocks for crash-recovery tests (item 1; test code only)

**Two mechanisms make crash-recovery tests fail during a host stall.** Both are closed here,
in test-support code only. No engine, Harness or production code changed.

| # | Mechanism | Fix |
|---|---|---|
| A | Both engines bound a run with `asyncio.timeout(settings.timeout_seconds)` on the event loop's clock. A host stall consumes the 10 s run deadline, and the test fails with `DID NOT RAISE _Crash` (§6, experiment 2). | `VirtualTimeLoop` |
| B | Checkpoint timestamps are written with Core's real `utc_now()` (deferred C4A-5), while lease and staleness decisions use the fixture's deployment clock, which was **frozen** at setup and only moved by the test. A stall long enough lets real timestamps overtake "frozen now + advances", so a checkpoint the test aged past its lease looks fresh and `recover` refuses (`NOT_RECOVERABLE`). | `AnchoredClock` |

**Mechanism B occurred during this follow-up's first gate run.** Evidence:
`evidence/d16c_idempotency/gate_run_followup_attempt1.txt`, with the full failure output in
`gate_run_followup_attempt1_failure.txt`:

- langgraph-adapter took **987 s** instead of about 8 s;
- `test_finished_result_collected_after_tree_deadline_on_langgraph` failed at `recover` with `NOT_RECOVERABLE`, after the test had advanced its frozen clock by 400 s;
- the package passed on an immediate rerun (42 in 8.1 s; that test 0.66 s);
- host CPU load at the time of the check was 9 %.

As in §6, the cause of the 100-fold slowdown itself is **not established**. That run was not
modified by any change in this follow-up: the failing test was not yet on the new clocks.

**Fixes** (both in `panasa_runtime_core.testing`, Core's shared test-support package, which
production code never imports):

- **`virtual_time.VirtualTimeLoop` (mechanism A).** Virtual time advances only while the loop is idle waiting for a timer, and jumps to it. Computation and host stalls take no virtual time; real waiting takes its full duration.
  - **Worker threads** (the LangGraph engine runs nodes in the executor; local SQLite uses `to_thread`): while executor work is in flight the loop waits for it in real time, and advances virtual time if the thread genuinely takes that long, so a hung thread still meets the deadline.
  - **Shutdown:** the executor is joined without a virtual-time timeout.
  - **Selection:** tests marked `virtual_time` get the loop through pytest-asyncio's `pytest_asyncio_loop_factories` hook (`packages/agent-harness/tests/conftest.py`, `packages/langgraph-adapter/tests/conftest.py`). Every other test keeps the default loop.
- **`clocks.AnchoredClock` (mechanism B).** Real time plus the test's accumulated advances, still assignable (`clock.now += delta`). `advance(400)` still means 400 s later, but no stall can make a real timestamp newer than the fixture's "now".
  - It is used by the Harness `Orchestra` fixture for the orchestrator and every specialist (`Deployment` gained an optional `clock`).
  - It is also used by `SharedClock` in the providers-local `LocalOrchestra` test kit, which langgraph-adapter and providers-local use.

**Scope.**

- Virtual loop: the 8 tests in `test_recovery_principal.py`, the 5 crash tests in `test_orchestrator_graph.py` (every test that raises `_Crash`), and the 2 crash tests in langgraph-adapter's `test_orchestrator_local_mock.py`.
- Anchored clock: every test built on `Orchestra` or `LocalOrchestra`.
- **No assertion changed, no deadline changed** (`ORCH_SETTINGS.timeout_seconds == 10.0`), **no test skipped**.

**Proof tests:**

| Test | Proves |
|---|---|
| `packages/agent-harness/tests/security/test_virtual_time_deadlines.py:45`, `:50` | Marked tests run on the virtual loop; unmarked tests keep the default loop |
| `:55` | A 0.3 s blocking host stall against a 0.2 s deadline: the crash still surfaces on the virtual loop |
| `:61` | The same stall on the default loop times the run out (mechanism A reproduced) |
| `:72` | A delegation that really **waits** 11 s still trips the unchanged 10 s deadline, in virtual time, with no wall-clock wait (virtual ≥ 10 s, wall < 5 s) |
| `packages/runtime-core/tests/unit/test_testing_clocks.py` | The anchored clock follows real time plus advances; a timestamp written after a stall is never newer than the fixture's now (mechanism B) |

All pass on both engines (native, and LangGraph under `panasa_lg_guard`).

**What this does and does not establish.** It removes both identified failure mechanisms
for these tests. It does not explain the host slowdowns (§6). Tests outside these fixtures
that combine a frozen clock with real timestamps may share mechanism B; none has been
observed failing.

### 8.2 Retention of expired operator-assertion nonces (item 2)

**Migration 0013** (`pg/migrations/0013_operator_nonce_retention.sql`):

- Grants the runtime `DELETE` on `operator_assertion_nonces`, but only through a **restrictive** policy (AND-ed with the existing tenant policy): rows whose assertion expired more than **one hour** ago (database time).
- The grace is far beyond the 60 s lifetime and ±5 s skew, so a deleted nonce's assertion is always refused by verification first.
- Even a direct `DELETE` with no age condition cannot remove a nonce that might still verify, or another tenant's row.
- Adds an index on `(tenant_id, agent_id, expires_at)`.

**The sweep.** `prune_expired_nonces` (`pg/operator_identity.py:99`) deletes the runtime's own
(tenant, agent) rows:

- in short transactions of at most 500 rows;
- at most 20 batches per sweep;
- stopping when a batch finds fewer candidates than its size.

**Concurrency.** The runtime has no `UPDATE` privilege, so `FOR UPDATE SKIP LOCKED` is not
available. Instead, concurrent sweepers serialise on row locks, and `RETURNING` counts only real
deletions: nothing is counted or deleted twice.

**Wiring.** The runtime's periodic reconciliation sweep calls it through
`PgReconciliation.prune_operator_nonces` (`pg/tool_journal.py:659`; `runtime/composition.py:160`).
A cleanup failure never blocks the sweep.

**Tests** (real PostgreSQL unless noted):

| Test | Proves |
|---|---|
| `packages/providers-postgres/tests/test_operator_identity.py:400` | Only rows older than the grace are deleted (rows 30 min old and live rows kept); batching and the per-sweep bound (1000, then 200, then 0) |
| `:414` | Tenant and agent scoping; tenant A's role deletes nothing of tenant B's, even directly |
| `:430` | A direct `DELETE` with no age condition removes only the long-expired rows (the policy decides) |
| `:447` | A replay is still refused after pruning |
| `:464` | Six concurrent pruners (2000 rows, batch 100) delete each row exactly once while four verified decisions commit concurrently |
| `packages/providers-postgres/tests/test_tool_idempotency_processes.py:356` | Six **OS processes** prune concurrently: no double deletion, young rows kept; follow-up sweeps remove the remainder (each sweep is bounded) |
| `runtime/tests/test_api_tool_idempotency.py:145` | The runtime sweep calls the retention and is never failed by it |

**One D-1 assertion moved, not weakened.** `test_the_runtime_role_reads_only_the_grant_columns_it_needs`
asserted that the runtime cannot `DELETE` nonces at all. 0013 deliberately grants a restricted
`DELETE`, so that line was replaced by the stronger property: a live nonce can never be deleted
(`:430`).

### 8.3 Gate for the follow-up

**First attempt failed and is kept** (`gate_run_followup_attempt1.txt`): the langgraph-adapter
mechanism B failure described in §8.1, which led to extending the fix to that package.

**Rerun on the final tree** (`evidence/d16c_idempotency/gate_run_followup.txt`): **all gates
passed**, including ruff, format and mypy for every package.

| Package | After D-1 → after follow-up |
|---|---|
| runtime-core | 1593 → **1595** |
| rag-engine | 65 → 65 |
| agent-harness | 568 → **573** (+3 skipped) |
| model-gateway | 109 → 109 |
| providers-local | 107 → 107 |
| providers-aws | 170 → 170 (+3 skipped) |
| langgraph-adapter | 42 → 42 (6.6 s) |
| runtime | 94 → **96** |
| control-plane | 171 → 171 (+1 skipped) |
| providers-postgres | 265 → **271** |
| Harness on LangGraph | 571 → **576**, 0 outbound attempts |
| Tracing-on classification | 285 failed, 285 explained by refusals, 0 unexplained |

D-1, D-2, D-3, F-1, F-10 and S1–S30 tests are all included and passing.

### 8.4 Remaining risks

- Production keys and trust distribution; the runtime database credential (detection and prevention options); application API-key identity. Designs and decisions are in `D16C_D1_FOLLOWUP_DESIGNS.md`.
- The cause of the 420 s run is unexplained (§6).
- F-3T, production adapter validation and real-VPC production validation remain open.

F-3T, production adapter validation and real-VPC production validation remain open. No
production readiness is claimed.

---

## 9. Follow-up architecture decisions (2026-10-29): D-A (P1) and E-1 implemented

Decisions K-1, K-2, D-A, D-B, E-1 and E-2 were taken. What was done with each is recorded in
`D16C_D1_FOLLOWUP_DESIGNS.md` §5:

- **Implemented:** D-A (P1) and E-1.
- **Not implemented:** K-1 (needs the target AWS account), K-2 (its emergency-revocation mechanism, K-2a, is proposed for approval) and E-2 (changes the signed definition contract).
- **Design only:** D-B, in `D16C_DB_DECISION_AUTHORITY_DESIGN.md` (decisions DB-1 to DB-5).

### 9.1 Migration 0014: what the database now refuses for the runtime role

| Change | Effect |
|---|---|
| `REVOKE DELETE` on `reviews` | Unused privilege removed |
| Column-level `UPDATE` on `reviews`, `tool_attempts`, `reconciliation_items`, `duplicate_approvals`, `business_operations` | Exactly the columns the runtime's code writes. Who asked or initiated, what was approved (digest, run, tool, kind, version), the approval window, a duplicate approval's business binding and an operation's reference are fixed at insert |
| `reviews_decision_guard` (trigger, every role) | Status only `pending → approved \| rejected` (with a new decision token) or `pending \| approved (unclaimed) → timed_out`. A recorded decision, decider, decision time or claim is final: a rejected review can never become approved |
| `reviews_insert_guard`, `reconciliation_insert_guard` | Rows are born pending and unclaimed, or unresolved. Without these, an INSERT bypassed every UPDATE guard; found while writing the D-B proof |
| `reconciliation_resolution_guard` | A resolution is final and names its resolver |
| `business_unknown_release_guard` | A business claim leaves `unknown` only when its reconciliation item is resolved. Without it, a direct UPDATE freed the business reference with no resolution, so a duplicate could execute, with no decision row for any verifier to see; also found while writing the D-B proof |
| `operator_decision_evidence` (new, append-only) | The verified `pa1` assertion behind every decision and resolution, written in the decision's transaction. The runtime may insert but not update or delete, and may not set `recorded_at` (database time). At most one row per nonce and per decided resource. Kept permanently: nonces are pruned (0013), so they cannot hold evidence |
| E-1 columns | `reviews.requested_subject(_source)` and `tool_attempts.initiated_subject(_source)`: the end-user subject the caller named, with its source |

### 9.2 Code changes

**Core (`operator_assertion`):**

- `VerifiedOperator.assertion`: the verified token, attached by the runtime route and never logged.
- `verify_recorded_assertion`: the same signature, issuer and audience checks, with the lifetime checked against the recording time (database time), so evidence can be re-verified long after expiry.

**Stores (PostgreSQL):**

- `consume_nonce` also writes the evidence and refuses an operator without its assertion (`identity_assertion_required`).
- Separation of duties refuses a reviewer or resolver equal to the recorded principal **or** the named subject (E-1). That name is never treated as verified identity: it only refuses more, and its absence refuses nothing.

**Detective verifier (`decision_evidence.verify_decision_evidence`):**

- Run with the tenant's Factory credential, which the runtime does not hold, and public keys only.
- Re-verifies every recorded decision, resolution and duplicate approval, and reports: `missing_evidence`, `invalid_assertion`, `binding_mismatch`, `separation_violated`, `no_current_grant`, `orphan_evidence`, `approval_without_verified_decision`.
- It is a library function; scheduling it in production is not part of this step.

**Not built:** the `SECURITY DEFINER` decision functions of P1 step 3. D-B's decider principal replaces them, and building them now would have given the runtime role an `EXECUTE` route that D-B must then remove.

### 9.3 Tests

- **`providers-postgres/tests/test_runtime_credential_bypass.py`** (65 tests): adversarial direct SQL with the tenant's own **runtime** login role. The refusal tests assert the specific database error (privilege or check violation).
  - **Refused:**
    - deleting a review;
    - rewriting any of 28 identity, binding or evidence columns;
    - granting itself review authority;
    - deleting or backdating evidence;
    - changing a decision, claim or resolution once recorded (9 transitions);
    - inserting a pre-decided review (5 ways) or a pre-resolved item;
    - recording a resolution without a resolver;
    - releasing an unknown business outcome without a resolution.
  - **Still possible until D-B, asserted to succeed and shown to be reported by the verifier:**
    - a direct approval for a granted non-requester;
    - a direct resolution;
    - a release that follows a direct resolution;
    - a forged evidence row (attacker key) or a misbound one (genuine signature, different decision);
    - a genuine assertion the runtime would refuse (no grant, requester, named end user);
    - a pre-inserted duplicate approval, which consumption also refuses.
  - **Genuine path:** decisions and resolutions verify clean, with evidence timestamped by the database; a decision without its assertion is refused and records nothing.
  - **E-1:** recorded but labelled delegated; a reviewer or resolver equal to the named end user is refused; without a named subject nothing more is refused.
- **Core:** recorded-assertion verification (lifetime at recording time, issuer, audience, unknown key, forged signature): 11 new tests.
- **Existing tests:** all assertions unchanged.
  - Store-level operators now carry real signed assertions: `tests/assertion_signing.py`, one fixed test-only Ed25519 key, using the already-locked `cryptography`; no new dependency.
  - Two existing tests had set up state with the runtime role on columns 0014 now protects (`requested_by`, `expires_at`). Their setup moved to the test database's owner connection; their assertions are unchanged.

### 9.4 Gate

| Package | Before → after |
|---|---|
| runtime-core | 1595 → **1606** |
| rag-engine | 65 → 65 |
| agent-harness | 573 → 573 (+3 skipped) |
| model-gateway | 109 → 109 |
| providers-local | 107 → 107 |
| providers-aws | 170 → 170 (+3 skipped) |
| langgraph-adapter | 42 → 42 |
| runtime | 96 → 96 |
| control-plane | 171 → 171 (+1 skipped) |
| providers-postgres | 271 → **336** |
| Harness on LangGraph | 576, 0 outbound attempts |
| Tracing-on classification | 285 failed, 285 explained by refusals, 0 unexplained |

`evidence/d16c_idempotency/gate_run_followup2.txt`: **all gates passed** on the final tree,
on the third full attempt. The earlier attempts are retained:

- **Two deliberately stopped gates** (code was changed mid-run). The first stop left an empty failure capture, labelled as such.
- **The second "stopped" gate did not stop.** On Windows, stopping the shell left the gate running, and it overlapped the next gate's runtime suite. Both suites provision and drop the same cluster-wide test tenant login roles (`tenant-local`), so each broke the other's role membership:
  - the unstopped gate failed 6 runtime tests (`gate_run_followup2_unstopped_gate.txt`);
  - attempt 1 failed 4 (`gate_run_followup2_attempt1_overlapped*.txt`).

  The runtime's own log (`gate_run_followup2_attempt1_runtime_log.txt`) shows `permission denied for schema panasa` on a plain `SELECT`: membership was missing, which 0014 cannot cause (it changes no schema or role grant). The runtime suite then passed alone (96/96), and the PostgreSQL process-test file alone (18/18). This was a test-environment error of mine, not a product defect. A gate must never run concurrently with another.
- **Attempt 2** (`gate_run_followup2_attempt2_stall*.txt`): agent-harness took **6931 s** (normally about 11 s), and one test failed (`test_specialist_slices_are_enforced_inside_each_specialist[cost]`, an empty orchestration result). This is the same failure class as the 420 s run (§6, mechanism A: a host stall consumes a real-loop deadline); this test is not on the virtual clock. Neither agent-harness nor langgraph-adapter changed in this step, and neither imports the changed Core module. It passed on rerun in 12.8 s. **The cause of the host stall remains unexplained**; a successful rerun does not establish it.

### 9.5 Remaining risks

- **Until D-B, the runtime credential can still record a new decision or resolution directly.** It is detected, not prevented. The verifier is not yet scheduled.
- Decisions recorded before 0014 have no evidence and are reported as `missing_evidence`.
- The verifier cannot re-check a resolution's agent version (items carry none). Its grant check is current, not historical.
- K-1, K-2 (with K-2a) and E-2 are not implemented.
- The cause of the host stalls: explained in §10 (host suspension).
- F-3T, production adapter validation and real-VPC production validation remain open. No production readiness is claimed.

---

## 10. Host slowdowns explained; single active gate runner enforced (2026-10-29)

### 10.1 Cause of the "unexplained host slowdown": the host was suspended

**Method:** each stalled gate run's time window was set against the Windows System log
(`Kernel-Power` events 42, 107, 506, 507 and `Kernel-General` event 1). On wake, the
logged "resumed from sleep" time is stale; the event-1 clock correction gives the true wake
time.

| Stalled run | Window (IST) | Host power state in that window |
|---|---|---|
| agent-harness, 420 s, D-2/D-3 gate attempt 1 (§6) | 28 Oct, ended 19:27:08 | Modern Standby 19:15:18 → 19:27:01 |
| langgraph-adapter, 987 s, follow-up gate attempt 1 (§8.1) | 29 Oct, ended 15:24:49 | Modern Standby 14:50:06 → 15:06:22, then **sleep** 15:06:32 → 15:24:17 (clock corrected by 17 min 45 s) |
| agent-harness, 6931 s, follow-up-2 gate attempt 2 (§9.4) | 29 Oct, about 19:16 → 21:12 | Modern Standby 19:13:52 → 19:29:42, then **sleep** 19:29:49 → 21:11:58 (clock corrected by 1 h 42 min) |

**Mechanism:** on this host, Python's monotonic clock is `GetTickCount64()`
(`time.get_clock_info('monotonic')`), which **keeps counting through standby and sleep**.

- asyncio deadlines (`loop.time()`) therefore expire while the machine is suspended. This is mechanism A of §6: a 10 s run deadline consumed with no work done.
- Real-time checkpoint stamps jump forward on wake. This is mechanism B of §8.1.
- pytest's own duration includes the suspended time, which is why the runs looked hundreds of times slower.

**Conclusion:** the stalls were host suspension during unattended gate runs, not product
behaviour and not resource contention. That is consistent with §6, where contention could
not reproduce them. The §8.1 test-clock mitigations remain correct and are kept.

### 10.2 Single active gate runner on the shared test database

**What went wrong (§9.4):** a gate stopped through its shell kept running, because on Windows
killing the shell does not kill its `uv` and `pytest` grandchildren. It overlapped the next
gate. Both suites provision and drop the same cluster-wide test login roles.

**Enforcement:**

1. **The database lock** (`panasa_providers_postgres.shared_cluster_lock`; test support only).
   - The first time a process touches the shared test cluster, it takes a session-level advisory lock on a dedicated connection and holds it until it exits. PostgreSQL releases it when the connection closes, so a killed runner never leaves it behind.
   - Any other process is refused at once with `SharedClusterBusyError`, naming the holder.
   - Wired into every entry point: providers-postgres `create_database` and role cleanup; runtime `PgWorld.create` and the PostgreSQL RAG test; control-plane `PgWorld.create` and `drop_roles`.
2. **The gate runner** (`deploy/local/run_gate.py`):
   - It holds the lock for the **whole** gate and admits only its own test processes, through `PANASA_SHARED_CLUSTER_LOCK_TOKEN`.
   - Every child runs in a Windows Job Object that is killed when the runner exits, so there are no orphans.
   - It asks Windows to stay awake while it runs (`SetThreadExecutionState`). This does not stop a lid close or a manual sleep.
   - A watchdog records every interval of 30 s or more in which the runner could not run. A gate that fails during a recorded stall is reported as **`GATE INVALID (host stalled)`**, not as a test result.

**Evidence** (`evidence/d16c_idempotency/`):

- `single_runner_demo.txt`: during a live gate, a second gate runner and a stray control-plane PostgreSQL test run were both refused, each naming the holder. The gate's own test processes ran normally.
- `orphan_experiment.txt`: a runner hard-killed with `TerminateProcess` takes its grandchild with it. Control experiment, without the Job Object: the grandchild survives, which is the original orphan.
- `tests/test_shared_cluster_lock.py` (3 tests): a second process is refused and names the holder; only the holder's token admits a child; a second gate is refused.

**A regression this introduced, found by the gate and fixed** (`gate_run_followup3_attempt1_lock_regression.txt`):

- `test_a_failing_migration_leaves_no_partial_state` counted every granted advisory lock in the cluster, so the new runner lock (held in the maintenance database) became one of them.
- The assertion now counts advisory locks in the migrated database only. That is where the migration lock lives, so the test still detects an unreleased migration lock.
- I had run only the new lock tests before starting that gate, not the whole PostgreSQL suite.

### 10.3 Gate

`evidence/d16c_idempotency/gate_run_followup3.txt`, run by `deploy/local/run_gate.py`:
```
runner: token d7ef68dd; started 2026-10-29T17:07:54+00:00
runtime-core: 1606 passed in 7.61s
rag-engine: 65 passed in 15.22s
agent-harness: 573 passed, 3 skipped in 10.42s
model-gateway: 109 passed in 4.16s
providers-local: 107 passed in 12.03s
providers-aws: 170 passed, 3 skipped in 23.25s
langgraph-adapter: 42 passed in 6.39s
runtime: 96 passed in 807.18s (0:13:27)
control-plane: 171 passed, 1 skipped in 323.37s (0:05:23)
providers-postgres: 339 passed in 169.56s (0:02:49)
harness-on-langgraph: panasa_lg_guard: engine=langgraph tracing=off graph_invocations=517 outbound_attempts=0 | 576 passed in 21.02s
harness-on-langgraph TRACING=on: panasa_lg_guard: tracing-on classification failed=285 explained_by_refusal=285 unexplained=0 refusals_observed=300 | 285 failed, 291 passed in 28.20s
ALL GATES PASSED (including tracing-on)
```

**All gates passed** (no host stall recorded). providers-postgres: 336 → **339** (the three
lock tests). Every other package unchanged. D-1, D-2, D-3, F-1, F-10, the follow-up and S1–S30
tests are all included and passing. Not pushed, merged or deployed; not production-validated.
F-3T, production adapter validation and real-VPC validation remain open.

