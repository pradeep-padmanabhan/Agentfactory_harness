# K2-E2 closure and external acceptance preparation

**Date:** 2026-11-13. **Base:** `e95613a`. **Branch:** `p0/runtime-delegation-slice` (local commits only).

**Instruction:** "K2-E2 Closure and External Acceptance Preparation", priorities 1–6.

**Not done, as instructed:**
- 0024 and 0025 were applied only to **disposable** databases; no persistent activation;
- automatic recovery stays disabled outside disposable test environments;
- no AWS access, no external upload, no customer integration;
- no push, merge, release, AWS apply, production migration or protected UI change.

**Still open:** K-1, K-2, C-1, PV-K1, H-6, O1, DB-A and real-VPC validation. **Not claimed:** production readiness.

**Migration 0025 was revised in place again and re-pinned** (`migrations.GATED`, sha256 `8697d061e881…`). This follows the precedent recorded in `D16C_F3T_K2_FINAL_LOCAL_HARDENING.md`: 0025 is gated, and has never been applied outside disposable test databases. 0024 is unchanged.

---

## 1. K2E2-F1 — reset cancellation

**`panasa.cancel_trust_floor_reset(request_id, reason)`:**
- **Who:** an individually registered security administrator in the request's tenant and environment (F4). The requester may cancel their own request.
- **When:** only while the request is `pending`. An approved request raises `an executed reset can never be cancelled or reversed`.
- **Recorded:** on the request, `status=cancelled`, `cancelled_by` (login), `cancelled_by_person`, `cancelled_at` and `cancel_reason` (10 to 500 characters). The history row `reset_cancelled` is chained into the outbox, with login, person, client address and server process id.
- **Race:** cancel and approve both lock the request row (`FOR UPDATE`), so they serialise. The loser sees `no pending reset request` or `never be cancelled`.
- **Immutability:** a trigger refuses any change to a finished request, and any change to request fields while it is pending. Only the lifecycle columns move, once.

**Tests** (`test_trust_reset_governance.py`):
- cancellation with actor, person, reason and time;
- the requester cancels;
- an executed reset is never cancelled, and its record is immutable;
- out-of-scope tenant and environment refused;
- **cancel racing approve,** four rounds: exactly one outcome each time, with history consistent with the final status.

## 2. K2E2-F2 — at most one active reset

- **The constraint.** A partial unique index (`trust_floor_one_active_reset`) on `(tenant_id, environment) WHERE status = 'pending'`.
- **Serialisation.** Requests take a transaction-scoped advisory lock per tenant and environment.
- **Stale requests.** A pending request older than 24 hours is marked `expired` (history `reset_expired`) inside the new request's own transaction.
- **On conflict.** A second request raises `an active reset already exists for this tenant and environment`.

**Tests:**
- a second request refused, while another environment stays independent;
- allowed again after cancellation and after approval;
- expiry releases the slot, and the stale request becomes `expired`;
- **simultaneous requests,** four rounds: exactly one winner, exactly one pending row.

## 3. K2E2-F3 — external immutable audit

**Outbox (database, gated 0025):**
- every history row is written, in the same transaction, to `trust_audit_outbox`;
- each row is chained per tenant and environment: `digest = sha256(prev_digest || row JSON)`;
- the outbox is append-only except a single acknowledgement (`acknowledged_at`, `receipt`, `acknowledged_by`), which can never be undone.

**Exporter principal.**
- A plain login registered by customer provisioning (`register_trust_audit_exporter`).
- It can only read pending rows (`trust_audit_pending`) and acknowledge one with its exact digest (`acknowledge_trust_audit`).
- Acknowledgement is idempotent: a retry returns `false`.
- No table access. It cannot be a trust updater or an administrator.

**Exporter** (`panasa_providers_postgres.trust_audit_export.TrustAuditExporter`):
1. **Chain check.** Re-verifies the chain before writing; a mismatch gives `chain_broken`, so a row rewritten by a superuser is detected.
2. **Write once.** One object per row under a deterministic key, in compliance mode with a retain-until date.
3. **Read back.** Checks the digest and retention.
4. **Acknowledge.**
5. **Stop at the first failure,** so nothing is acknowledged out of order.

On a rerun after an interruption, it finds the object with the same digest and acknowledges it, with no duplicate. A different object under the key gives `destination_conflict`: never overwritten, never acknowledged.

**Destination ownership.**
- **Contract:** `ImmutableAuditStore`. Production target: S3 Object Lock, compliance mode, in a separate customer logging account.
- **Local stand-in:** `LocalObjectLockStore`, filesystem only. It refuses overwrite, and refuses deletion before the retention date.
- **No S3 adapter exists yet,** and nothing was uploaded.

**Failure policy (database-enforced):**
- **Approval** is refused (`evidence_not_exported`) until the request's outbox row is acknowledged.
- **Leaving `awaiting_new_document`** (`raise_trust_floor`) returns `evidence_not_exported` while request, approval or revocation rows are unacknowledged.
- **An exporter or destination outage therefore stops a security reset;** it never lets an unverified one proceed.

**Tests** (`test_trust_audit_export.py`, 7; governance tests; `decision-authority` K2-E1, 12):
- delivery, read-back, acknowledgement, then the approval unblocked;
- idempotent rerun;
- an interruption between write and acknowledgement, resumed without duplicates;
- destination down: the reset blocked, then unblocked after recovery;
- a conflicting object never overwritten or acknowledged, and its deletion under retention refused;
- a superuser-tampered row gives `chain_broken`, and that row is never delivered;
- governance-mode or short retention refused;
- outbox down reported;
- every history row chained (digests recomputed in the test);
- acknowledgement exact, idempotent and exporter-only.

## 4. K2E2-F4 — individual administrator identity

**Registry:**
- `trust_security_admins`: login, person, IdP issuer and subject, MFA method, MFA verification time, registered-by, deregistered-at;
- `trust_security_admin_scopes`: tenant and environment.

**Registration rules** (`panasa_provisioner` only, never security administration itself):

| Rule | Effect |
|---|---|
| Plain login, member of `panasa_secadmin` | Required |
| Workload or operations membership; trust updater; exporter | Refused |
| Shared bootstrap login (`panasa_secadmin_login`) | Never registrable |
| One login per person | Partial unique index on active registrations |
| A login re-bound to another person | Refused (`shared login refused`) |
| A deregistered login | Never reused |
| MFA verification time missing or in the future | Refused |

**Enforcement:**
- request, approve, cancel and updater registration all go through `_secadmin_person(tenant, environment)`: an individual registered login, active, in scope;
- approval refuses the requester's **person**, not just the login, so a deregistered person's new login is still the requester;
- every history row records the login, person, client address and server process id.

**Authentication auditing.**
- **Session start time:** not visible to the SECURITY DEFINER trigger (finding below), so the row records the server process id instead. That links to the server's own connection log (`log_connections`).
- **Customer controls:** MFA and IdP federation.

**Tests:**
- the shared bootstrap login can no longer reset, and is never registrable;
- one login per person and one person per login;
- registration only by provisioning, and never self-service by administrators;
- non-member login and missing or future MFA refused;
- a workload member refused;
- deregistration and a new login never let a person approve their own request;
- the deregistered login refused;
- authentication evidence on history rows;
- trust-updater registration needs an in-scope individual.

**Privilege inventory** (`evidence/d16c_k2e2_closure/privilege_inventory_0025_k2e2.json`):
- the provisioner can only register or deregister administrators and exporters;
- the exporter can only read pending rows and acknowledge;
- individual administrators can request, approve, cancel and register updaters;
- the shared bootstrap login still holds EXECUTE through its group, but every function refuses it at runtime;
- workloads unchanged; the migrator holds every privilege as owner.

## 5. P5 — the unexplained revoked-principal failure

**What the evidence shows.** The preserved output of the first F3T-E1 run (`d16c_final_local_integration/failed_attempts/f3t_e1_process_run1_tail.txt`) contains only the last 60 lines.
- Pytest prints failure sections in execution order, and the summary lists `test_a_revoked_principal_is_refused[local]` second, immediately before `test_a_terminal_run_is_never_recovered[local]`.
- The section immediately before that test's header is therefore the revoked-principal failure.
- Its error: `RuntimeError: agent-local never became ready: refused: standard_run_recovery_store_not_disposable`.

**Explanation.**
- The failure was a **start-up refusal**: the runtime never became ready, so it never ran a recovery and could not send a tool call.
- The cause was the old start-up check, which mapped **any** exception from its database query to "not disposable". The same misreport appears in that run for the missing-principal-status test (LangGraph engine).
- **Already fixed** (`e95613a`): retries, then a distinct `store_unverifiable:<exception class>` code.

**Remains unexplained (kept OPEN).** The class of the transient database exception itself. The old code discarded it and the log was truncated, so it cannot be recovered.

**Deterministic tests added:**
- **`revoke_principal_after:1`** revokes immediately after the recovery check. The tool-time revalidation (F3T-D3) refuses, the external system receives **nothing**, and the denial is audited.
- **`fail_recovery_precheck:2`** proves start-up retries; **`fail_recovery_precheck:3`** proves the refusal names `ConnectionError` and never says "not disposable".
- **Full process logs** of every test are kept with `PANASA_TEST_EVIDENCE_DIR`.

**New defect found and fixed.**
- **Symptom:** the first run of the deterministic revocation test (`failed_attempts/p5_run1_*`) showed `run.recovered` phase `completed` audited as **success** for a recovered run that had failed closed on revocation. The external system received nothing.
- **Fix:** `completed` now carries `run_status` and `run_error`, and is `error`, not `success`, when the recovered run failed. The phase and the deterministic event id (F3T-A1) are unchanged.

**Repeated runs.** See §7.2: both revocation tests, five times on both engines, full logs in `evidence/d16c_k2e2_closure/p5_logs/`.

## 6. P6 — customer acceptance packages

`D16C_CUSTOMER_ACCEPTANCE_PACKAGES.md` covers seven packages: PV-K1 real KMS, D-1 non-production Terraform apply, K-2 trust distribution and emergency reset, C-1 checkpoint delivery, F-3T customer identity integration, T12 backup and restore, and real-VPC validation. Each package has:
- owners;
- prerequisites;
- execution steps, with negative checks;
- rollback;
- required evidence.

There are common rules (non-production first, no Panasa access, stop on the unexpected, sanitised evidence) and a status table separating local, customer acceptance and production readiness.

## 7. Validation

### 7.1 Failures preserved (`evidence/d16c_k2e2_closure/failed_attempts/`)

1. **P5 run 1 (`p5_run1_*`).** The recovered run that failed closed was audited as a successful recovery. Fixed (§5).
1. **Gate attempts 1 and 2 (`gate_attempt1_*`, `gate_attempt2_*`).** Invalid because of host stalls (§7.3).
2. **Development-time failures, fixed before evidence runs** (the commands above):
   - the shared login refused by the tests' old helpers (expected after F4);
   - the session start time not visible to the trigger (replaced by the process id);
   - my tamper test first targeted a row without the replaced text;
   - fixture-alias and lint fixes.

### 7.2 Repeated P5 runs

`evidence/d16c_k2e2_closure/p5_repeats_summary.txt` and `p5_logs/repeat_1..5/`. Each repeat ran `test_a_revoked_principal_is_refused` and the deterministic `test_a_revocation_after_the_recovery_check_stops_the_tool_call`, on both engines, with every runtime process log kept in full.

**Result: 5 of 5 repeats passed, 4 of 4 tests each (20 executions).**
- no start-up refusal or traceback in any log;
- the external system received nothing in every revocation case.

The original failure did not recur. Its cause is explained (§5); the class of the underlying transient exception stays open (P5-R1).

### 7.3 Gate

`deploy/local/run_gate.py`, attempt 3: **ALL GATES PASSED (including tracing-on)**. Evidence: `evidence/d16c_k2e2_closure/gate/` and `gate_console.txt`. Started 2026-11-13T16:45:53Z; cleanup before and after dropped nothing.

| Package | Result |
|---|---|
| runtime-core | 1608 passed |
| rag-engine | 65 passed |
| agent-harness | 638 passed, 3 skipped |
| model-gateway | 109 passed |
| providers-local | 107 passed |
| providers-aws | 299 passed, 5 skipped |
| langgraph-adapter | 42 passed |
| runtime | 144 passed (30 min) |
| decision-authority | 311 passed |
| control-plane | 200 passed, 1 skipped |
| providers-postgres | 559 passed |
| harness-on-LangGraph, tracing off | 641 passed; 585 graph invocations, 0 outbound attempts |
| harness-on-LangGraph, tracing on | 332 failed, all explained by refusal (0 unexplained); 309 passed |

Static checks (ruff check, ruff format --check, mypy) passed for every package.

**Attempts 1 and 2 were declared INVALID by the runner** (host stalls of 767 s + 3642 s, and 1091 s, during the runtime package). Their only failures were tool-idempotency process tests timing out inside the stall windows, in code this round did not touch. Both are preserved under `failed_attempts/gate_attempt1_*` and `gate_attempt2_*`.

## 8. Remaining customer approvals and dependencies

1. **DB-A:** 0024/0025 on persistent databases (non-production first).
2. **F3:**
   - the customer logging account and S3 Object Lock bucket (compliance mode);
   - the S3 adapter for `ImmutableAuditStore`;
   - the scheduled verifier;
   - retention.
3. **F4:**
   - IdP-federated individual logins, with MFA enforced at the IdP;
   - registration by customer provisioning;
   - server connection logging retained.
4. **The K-2 acceptance rehearsal** (package 3).
5. **F-3T:** the customer `CurrentAuthorizationSource` adapter (package 5). Persistent enablement is not requested.
6. **Unchanged:**
   - PV-K1 target account;
   - D-1 apply approval;
   - C-1 transport and cadence;
   - T12 KMS and retention;
   - a real-VPC account;
   - O1 UI owner authorisation.

## 9. Findings still open

| Id | Finding |
|---|---|
| P5-R1 | Class of the transient start-up database exception in the first F3T-E1 run: not recoverable from the truncated log. Now retried and classified, so any recurrence names the class |
| K2E2-F3a | No S3 Object Lock adapter or verifier yet (customer infrastructure) |
| K2E2-F4a | MFA and the person behind a login are attested at registration, not verifiable by the database |
| K2E2-N1 | The shared bootstrap login keeps EXECUTE through `panasa_secadmin`; it is refused at runtime by every reset function. Removing the grant needs a change to `initdb/10_roles.sh` (local bootstrap), not made |
