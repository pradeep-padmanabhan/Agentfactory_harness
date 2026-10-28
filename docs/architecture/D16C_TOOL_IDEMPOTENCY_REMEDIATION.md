# D16-C Tool Idempotency: Remediation of D-2 and D-3; D-1 Options

**Date:** 2026-10-28. **Branch:** `p0/runtime-delegation-slice` (local commits only; not pushed,
merged or deployed). **Basis:** the architecture review
(`D16C_TOOL_IDEMPOTENCY_ARCHITECTURE_REVIEW.md`, §8) and the approval to remediate D-1, D-2 and
D-3 (execution order: D-3, D-2, then stop for the D-1 contract decision).

**Status:** D-3 and D-2 are implemented and tested at local production-equivalent level (PET:
PostgreSQL container, real OS processes). They are **not** production-validated. D-1 is **not
implemented**; §4 compares the options and proposes a contract for approval.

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

## 4. D-1: Option A versus Option B

**Today:** the runtime authenticates one operator token per runtime, a service credential that
the Factory holds (`LocalOperatorAuthenticator`,
`packages/providers-local/src/panasa_providers_local/auth_context.py:198`). It takes
`reviewer_id` from the request body for `decided_by`, the duplicate approval's `approved_by` and
the resolution's `principal_id`.

Constraints found while reviewing:

- **Reviewer grants live only in the Factory.** `panasa.review_grants` is readable only by `panasa_factory` (migration 0008). The runtime cannot check a grant itself today.
- **The runtime already verifies one Factory-minted user token, `fp1`,** for the agent API (`control-plane/src/panasa_factory_api/runtime_principal.py`). It is HMAC with a per-runtime key, lasts 60 s, carries a nonce held in an in-memory cache, and is explicitly LOCAL_MOCK only: "Production deployments use the customer's identity provider instead (deferred)".
- **Customer-IdP JWT settings exist but are unused.** `jwt_issuer`, `jwt_audience` and `jwt_jwks_url` are in `core/config/operational_state.py:28`; no authenticator reads them.

| Criterion | Option A (audit the token principal; `reviewer_id` attributed only) | Option B (verified, operation-bound identity assertion) |
|---|---|---|
| Verified human subject in `decided_by`, `approved_by` and audit | **No.** The audit gets the service principal (`local-factory`); the human name stays caller-asserted. | **Yes**, from a signature the runtime verifies. |
| Operator-token holder can impersonate a reviewer | Yes, under `reviewer_id` (only the audit principal is honest). | **No:** forging needs the assertion signing key, which is separate from the operator token. |
| Separation of duties and two-person approval at the runtime | No (Factory only). | **Yes:** the runtime refuses `sub` equal to the run's checkpointed initiator; the grant is carried in the signed assertion (see the open decision on an independent grant re-check). |
| Resolution (no Factory proxy today) | Name still caller-asserted. | Same assertion required; a Factory resolution proxy with grant checks is added. |
| Replay and cross-tenant | Not addressed. | Bound to tenant, agent, version, action, resource and decision; single-use durable nonce; ≤ 60 s. |
| Public contract change | None. | Yes: one request header, and `reviewer_id` must match during the transition (below). |

**Recommendation: Option B,** as an operation-bound, asymmetrically signed assertion. Option A
is the smaller change but does not meet the decision's requirements:

- it records no verified human;
- it cannot stop impersonation;
- it cannot enforce separation of duties at the runtime.

Option A's rule (the audit principal is the authenticated principal, never a body field) becomes
part of Option B. The smallest *safe* contract change is a header plus a must-match rule, not a
new body schema.

Not assumed trusted because it came through the Factory:

- The Factory must **sign** the specific decision for the specific subject, and the runtime verifies the signature itself.
- The runtime holds only the **public** key, so neither the runtime nor an operator-token holder can mint assertions.
- The runtime **independently** enforces the bindings, expiry, replay, tenant and self-approval.
- What the runtime still accepts on the Factory's word is the grant itself, unless the independent grant re-check (open decision 3) is approved.

### 4.1 Proposed contract (for approval; not implemented)

**Assertion** (`pa1`, Panasa operator assertion):

```
pa1.<base64url(JSON claims)>.<base64url(Ed25519 signature over "pa1." + payload)>
```

| Claim | Meaning | Runtime check |
|---|---|---|
| `kid` | Signing key id | Must be a pinned public key for this runtime |
| `iss` | Authentication boundary (customer-hosted Factory in enterprise mode) | Must equal the configured issuer |
| `aud` | `runtime:<tenant>/<agent>` | Must equal this runtime |
| `t`, `a`, `v` | Tenant, agent, agent version | Must equal the runtime's definition |
| `sub` | Verified user id (from the Factory session or the customer IdP) | Becomes `decided_by`, `approved_by`, `resolved_by` and the audit `principal_id` |
| `idp` | Optional `{iss, sub}` of the upstream IdP | Recorded as an audit attribute |
| `act` | `hitl.decide` or `reconciliation.resolve` | Must match the route |
| `res` | `review_id` or `item_id` | Must match the path |
| `dec` | The decision or resolution | Must equal the body |
| `bind` | `hitl.decide` only: `run_id`, `tool_name` | Must equal the body binding |
| `grant` | The grant that authorised it: agent and version | Recorded; re-checked only under open decision 3 |
| `iat`, `exp` | Lifetime of at most 60 s, ±5 s skew | Enforced |
| `n` | Nonce | First use only, in a durable tenant-scoped store (the existing PostgreSQL nonce store); replay → 401 |

**Request changes:**

- `POST /operator/reviews/{id}/decision` and `POST /operator/reconciliations/{id}/resolution` keep `Authorization: Bearer <operator token>`, with scopes unchanged.
- Both add a required header `Panasa-Operator-Assertion: pa1....`.
- Body schemas are unchanged. During the transition, `reviewer_id` must equal `sub` (otherwise `403 reviewer_mismatch`); it is removed in the next contract version.

**New refusals** (nothing recorded on any of them):

| Response | Cause |
|---|---|
| `401 identity_assertion_required` | Header missing |
| `401 identity_assertion_invalid` | Signature, issuer, audience, expiry or nonce check failed |
| `403 identity_binding_mismatch` | Tenant, agent, version, action, resource, decision or binding differs |
| `403 self_approval_refused` | `sub` equals the run's initiator subject |

**Factory:**

- The decision proxy (`control-plane/src/panasa_factory_api/proxies.py:290-341`) mints the assertion after its existing grant and self-approval checks.
- A new resolution proxy applies the same grant checks and mints the same assertion.
- The protected React UI is not changed. Resolution is available through the Factory API.

**Keys:**

- Local: the supervisor generates the Ed25519 key pair and writes only the public key into the runtime's data directory. This follows the existing `factory_principal_key` and tenant delegation-key pattern.
- Enterprise: the key pair is customer-owned, provisioned by bootstrap (private key in the customer's Secrets Manager, readable only by the Factory role; public key in the runtime configuration). This is a production adapter: open, PV.

### 4.2 Compatibility and migration

- **Who is affected:**
  - the Factory decision proxy;
  - the runtime tests and the real-process tests that call these two routes directly with `reviewer_id` (`runtime/tests/test_api_tool_idempotency.py`, `runtime/tests/test_processes_pg_stores.py`);
  - any operator tooling that resolves reconciliation items directly. There is none in this repository.
- **Nothing is deployed,** so no backward-compatible window is needed. The Factory and the runtime change together (Core contract draft.17), and the runtime refuses a missing assertion in **every** environment, including LOCAL_MOCK.
- **Order:**
  1. Core contract and verifier.
  2. Runtime enforcement.
  3. Factory minting and the resolution proxy.
  4. Test updates and the new tests.
  5. Full gate.
- **Rollback** is a code revert. No data migration is needed: existing `decided_by` and `resolved_by` values stay as recorded, and records made before draft.17 are marked by the absence of an `idp`/`sub` attribute in their audit events.

### 4.3 Tests to add with D-1

Each is on the native and the LangGraph engine where a run is involved, and on real PostgreSQL
and real processes for the runtime routes:

- **Spoofing:** the operator token with no assertion; a forged signature; an assertion signed with the runtime's own key material; a body `reviewer_id` different from `sub`.
- **Cross-tenant and cross-agent:** an assertion for tenant B or agent B presented to tenant A's runtime.
- **Replay:** the same assertion twice, including after a runtime restart (durable nonce); an expired assertion; an assertion for a different review, item or decision.
- **Separation of duties:** the run's initiator approving their own review; two-person approval for a duplicate approval (`approved_by` ≠ requester).
- **Audit:** `decided_by`, `approved_by` and the `reconciliation.resolved` `principal_id` equal `sub`; with the audit unavailable the request is still refused with 503 (F-10).

### 4.4 Decisions needed

1. **Option B** as specified in §4.1, or changes to it.
2. **Header** (`Panasa-Operator-Assertion`) versus a body field.
3. **Independent grant re-check:** grant the runtime role `SELECT` on `panasa.review_grants` under tenant RLS (migration 0012), so the runtime re-checks the grant itself instead of relying on the signed `grant` claim.
4. **Upstream IdP:** whether production must also pass through and verify the customer IdP token (`jwt_jwks_url`), in addition to the Factory-signed assertion. That would make the runtime independent of the Factory for authentication as well.

## 5. Gate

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

F-3, production adapter validation and real-VPC production validation remain open. No
production readiness is claimed.
