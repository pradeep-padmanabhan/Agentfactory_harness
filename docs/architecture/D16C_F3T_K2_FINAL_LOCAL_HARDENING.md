# F-3T and K-2 final local hardening gate

**Date:** 2026-11-13. **Base:** `38f2c6d`. **Branch:** `p0/runtime-delegation-slice` (local commits only).

**Instruction:** "F-3T and K-2 Final Local Hardening Gate", priorities 1–4.

**Not done, as instructed:**
- 0024/0025 were activated only on **disposable** databases; no persistent activation;
- automatic recovery is still refused at start-up;
- trust v2 and the floor are connected to no service;
- no push, merge, release, AWS apply, production migration, protected UI change or customer integration.

**Still open:** PV-K1, K-1, K-2, C-1, H-6, O1 and real-VPC validation. **Not claimed:** production readiness.

**Migrations 0024 and 0025 were revised in place, and their gated checksums re-pinned.**
- **Why that is allowed:** both are gated, and neither was ever applied outside disposable test databases. That is checked: a routine run never applies them, and the persistent development database is still at schema 23.
- **Why not new migrations:** a gated migration may not depend on a later one, so revising them in place is cleaner than stacking dependent ones.
- **Before any persistent activation:** the pins in `migrations.GATED` are the reviewed checksums.

---

## 1. Priority 1 — F-3T authorisation correctness

### 1.1 Rule

```
effective recovery permissions  =  ORIGINAL authorisation  ∩  CURRENT authorisation
```

- **Original:** reconstructed from the recovery identity record. It now stores the initiator's verified scopes, which are authorisation identifiers, never credentials.
  - The **database** refuses a record whose scopes do not hash to the given digest, and refuses non-identifier values.
  - The **Harness** independently recomputes the digest and re-derives the delegable risk from the scopes (D11-2). Any mismatch refuses: `original_authorization_unverifiable`.
- **Current:** obtained at recovery time from the customer through `CurrentAuthorizationSource` (IdP, credential registry, grants). It returns `active`, `may_invoke` (this agent version) and the current scopes. A missing source, an error, inactivity or a lost right to invoke refuses.
- **Effective:** the scope intersection and the delegable risk derived from it.
  - The Core rebuilds the recovered context with **no scopes** (draft.14), a subset of the intersection, so a recovered run can never exceed either authorisation.
  - **Limitation:** an operation that needs a scope in the intersection is still denied after recovery (conservative). Passing the intersection through would need a Core change; this is decision request F3T-D3.
- **Terminal runs and version changes are refused first:** `run_not_running` (paused, completed, failed, cancelled) and `agent_version_changed` (the agent's active definition differs from the run's).

### 1.2 Tests

`packages/agent-harness/tests/security/test_standard_recovery.py`, 56 tests (12 new):

| Required case | Test → result |
|---|---|
| Original permission removed after crash | `test_a_permission_removed_after_the_crash_is_not_regained`: continues with original ∩ current (1 scope, not 2) |
| Principal deactivated | `test_a_deactivated_principal_refuses`: `principal_inactive` |
| Right to invoke removed | `test_losing_the_right_to_invoke_this_agent_refuses`: `permission_removed` |
| Agent version changed | `test_a_changed_agent_version_refuses`: `agent_version_changed` |
| Tenant mismatch | `test_a_recovery_principal_of_another_tenant_is_refused`; identities invisible across tenants and agents |
| Expired identity | `test_a_missing_or_expired_identity_refuses` |
| Cancelled / paused / completed run | `test_a_paused_run_is_never_recovered` (`run_not_running`); `test_a_completed_run_is_never_recovered_and_cannot_be_rerecorded` (tombstone) |
| Conflicting recovery attempts | `test_conflicting_recovery_attempts_have_exactly_one_winner`: one completion, one refusal, one continuation |
| No privilege escalation | `test_a_wider_current_authorisation_never_widens_the_run` (never more than the original); `test_an_original_authorisation_that_cannot_be_verified_refuses[scopes/risk]` (tampered record) |
| Original not reconstructable | `original_authorization_unverifiable` (above), `identity_missing_or_expired`, `current_authorization_unverifiable` |

## 2. Priority 2 — F-3T lifecycle cleanup

Gated migration 0024, revised:

| Requirement | Implementation | Test (real disposable database) |
|---|---|---|
| Cannot remove active valid records | `prune_recovery_identities(limit)` deletes only `expires_at <= clock_timestamp()`, re-checked in the delete itself | `test_cleanup_removes_only_expired_rows_in_audited_batches` |
| Crashes and interrupted workers | Bounded batches; each batch commits with its audit events; a worker that dies before COMMIT leaves rows and events untouched; a rerun finishes exactly once; concurrent workers use `FOR UPDATE SKIP LOCKED` | `test_an_interrupted_cleanup_loses_nothing_and_a_rerun_finishes`, `test_concurrent_cleanup_workers_never_double_delete` |
| Preserves audit evidence | Every retirement and every pruned row appends `run.recovery_identity.retired` or `.expired` to the tenant's hash-chained audit **in the same transaction** as the delete. Ids, version and expiry only; never the subject or scopes; deterministic event ids | `test_retirement_is_audited_…`, the cleanup tests |
| Never permits recovery of terminal runs | Retirement writes a **tombstone**; no identity can ever be recorded again for that run, by any credential. The Harness also refuses non-running runs | `test_retirement_is_audited_and_the_run_can_never_be_recovered_again` |
| Tenant isolated | Every function is bound to the login's tenant; another tenant's cleanup removes nothing | `test_cleanup_and_records_are_tenant_isolated` |

## 3. Priority 3 — K-2 floor privilege separation

Gated migration 0025, revised:

- **Workloads can only read.** The runtime and Decision Authority logins can execute `trust_floor_state` only: floor, digest, state and revoked roots of their own tenant. `raise_trust_floor` is revoked from them.
- **The trust-update principal** is any plain login that security administration registers for **one** tenant and environment (`register_trust_updater`).
  - **Registration refuses:** superuser, BYPASSRLS, CREATEROLE, CREATEDB or replication roles; members of any workload or administrative group (inheritance checked with `pg_has_role`); tenant workload logins.
  - **What registration grants:** `USAGE` on the schema (name lookup only) and `EXECUTE` on `raise_trust_floor` and `trust_updater_view`. Nothing else.
  - **Provisioning:** `CONNECT` on the customer database is granted by infrastructure. It is its only database-level privilege; E-1 removed `CONNECT` from `PUBLIC`, and this was **found during testing**.
- **What the principal can do:** verify the signed document itself (`TrustFloorUpdater`), then raise the floor:
  - only within its scope;
  - only upwards;
  - never with a revoked root (`root_revoked`);
  - never at or below a reset value while recovery is pending (`not_above_reset`).
- **What it cannot do:** lower or reset the floor, or touch signing keys, trust anchors or any table.

**Privilege evidence:** `evidence/d16c_f3t_k2_hardening/privilege_inventory_0024_0025.json`. Generated by `deploy/local/privilege_inventory_0024_0025.py` on a disposable database (dropped afterwards), with effective privileges, so inherited grants count:

| Principal | Can execute (new objects) | Table privileges (new tables) |
|---|---|---|
| runtime login | record / read / retire / prune recovery identity, `trust_floor_state` | none |
| decider login | `trust_floor_state` | none |
| factory login | none | none |
| trust-update login | `raise_trust_floor`, `trust_updater_view` | none |
| security administration | `register_trust_updater`, `request_trust_floor_reset`, `approve_trust_floor_reset` | SELECT on the floor, history, updaters, revocations and requests |
| operations (`panasa_ops`) | none | SELECT on all new tables (see below) |

**Backup role, recorded here:** `panasa_ops` is the existing read-only **backup** role (`BYPASSRLS` plus `pg_read_all_data`, so logical backups are complete). That is threat T12 in `D16C_TENANT_ISOLATION.md`, out of scope for RLS by design.
- It can read recovery identities, including subject ids and scopes, like all other data.
- It can never write, retire, raise, reset or delete evidence (tested).
- **My first test assumed** RLS hid the rows from it. The test failed and was corrected to the documented design.

**Tests:** `providers-postgres/tests/test_recovery_identity_and_floor.py`, 20 tests on a disposable database:
- workloads read only;
- the updater is narrow (effective function set; no table, signing-key or audit function);
- registration refusals, including an inherited workload group;
- cross-tenant and cross-environment refusal;
- the backup role is read-only.

Workload and updater behaviour: `decision-authority/tests/test_trust_floor.py`, 12 tests.

## 4. Priority 4 — K-2 emergency reset procedure

### 4.1 Procedure (migration 0025; `trust_floor`)

1. **Detect and contain.** A compromised trust root is suspected, for example an unexpected floor raise in `trust_version_floor_history`, or a key-custody incident.
2. **Request (security administrator 1):**
   ```
   panasa.request_trust_floor_reset(tenant, environment, target_version,
       'root_compromise', ARRAY['<compromised root key id>', ...], '<reason, 10-500 chars>')
   ```
   - A `root_compromise` request must name the compromised roots; an `operational` one revokes none.
   - Appends `reset_requested` to the append-only history and returns the request id.
3. **Approve independently (security administrator 2, a different login, within 24 hours):**
   ```
   panasa.approve_trust_floor_reset(request_id)
   ```
   - **Refused** when the approver is the requester, when the request has expired, or when it was already approved.
   - **Revokes** the named roots, irreversibly for every application and administrative role (`trust_root_revocations`; append-only triggers refuse update and delete). **Correction (2026-11-13):** this originally said "even for the superuser". That is wrong: a PostgreSQL superuser can disable or drop the triggers. The test proves that the trigger refuses a superuser's plain `UPDATE`/`DELETE`, not that a superuser cannot remove it. Tamper evidence against a superuser needs the external immutable copy designed in `D16C_K2_E2_EMERGENCY_RESET_RUNBOOK.md` §5.
   - **Refuses a target below** the highest version raised by any root that stays trusted. That guarantees no silent reactivation of older trust.
   - **Sets the floor** to the target, with state `awaiting_new_document`, and appends `root_revoked` and `reset_approved`.
4. **Recovery is incomplete until a new document arrives: fail closed.**
   - Every workload refuses every document (`trust_recovery_incomplete`).
   - The updater refuses anything at or below the target (`not_above_reset`) and anything signed by a revoked root.
5. **Complete recovery:**
   - the customer removes the compromised key from the bootstrap file (redeploy with the new pinned digest);
   - the customer signs a new document with a remaining or replacement root, above the target;
   - the trust-update principal verifies it and raises the floor; the state returns to `normal`.
6. **No silent reactivation.**
   - Workloads refuse documents signed by a revoked root **even when an old bootstrap file still lists that key** (`root_revoked`).
   - Revocations can never be removed.

### 4.2 Evidence

- **Real database** (`test_recovery_identity_and_floor.py`):
  - two-person approval;
  - category, reason and freshness rules;
  - the reactivation refusal;
  - the awaiting state;
  - root revocation;
  - append-only history and revocations: plain `UPDATE`/`DELETE` refused for every role, including a superuser's plain statement (**corrected 2026-11-13:** not superuser-proof; a superuser can disable the triggers; see the K2-E2 runbook §5);
  - the exact history sequence: `updater_registered, raised, reset_requested, root_revoked, reset_approved`.
- **Workloads and updater** (`test_trust_floor.py`): the end-to-end root-compromise drill, including an old bootstrap redeploy that is refused.

## 5. Validation

**Focused** (all pass; `ruff` and `mypy` clean on every changed package):
- agent-harness: full suite, 629 passed, 3 skipped;
- decision-authority: full suite, 299 passed;
- providers-postgres: new and affected files, 75 passed (gated-migration tests 20, migration and contract tests).

**Failures during development (preserved; none committed):**
1. My revised 0024 used `SELECT DISTINCT … ORDER BY … COLLATE "C"`, which PostgreSQL refuses. Fixed with a subquery.
2. **Provisioning gap:** the trust-update login could not connect, because E-1 revoked `CONNECT` from `PUBLIC`. Its procedure now includes a provisioning grant.
3. **Provisioning gap:** it then lacked `USAGE` on the schema. Registration now grants it.
4. Reviewing my own tests exposed a meaningless assertion that is always true. The real gap behind it: a retired run could be recorded again. Fixed with tombstones, and the assertion is now meaningful.
5. A trigger function was executable by `PUBLIC` (harmless, since it cannot be called directly). Revoked.
6. My wrong assumption about the backup role (§3). Corrected to the documented T12 design.
7. Patch scripts and two file writes failed on stale reads or shell quoting. Rewritten; no code impact.

**Full gate:** passed on the first attempt (`evidence/d16c_f3t_k2_hardening/gate/gate_run.txt`, `tracing_on_classification.json`). It ran under the cluster lock, with no host stall; the cleanup sweeps before and after dropped nothing.

| Package | Result | Change vs `38f2c6d` |
|---|---|---|
| runtime-core | 1606 passed | = |
| rag-engine | 65 passed | = |
| agent-harness | 629 passed, 3 skipped | +12 (authorisation correctness) |
| model-gateway | 109 passed | = |
| providers-local | 107 passed | = |
| providers-aws | 299 passed, 5 skipped | = |
| langgraph-adapter | 42 passed | = |
| runtime | 105 passed | = |
| decision-authority | 299 passed | +3 (privilege separation, reset) |
| control-plane | 200 passed, 1 skipped | = |
| providers-postgres | 531 passed | +1 (backup role); the 0024/0025 tests rewritten |
| Harness on LangGraph | 632 passed, 0 outbound attempts | +12 |
| Tracing on | 323 failed, all explained by the tracing refusal; 0 unexplained | +12 explained |

## 6. Remaining approval requests

| Id | Request |
|---|---|
| F3T-D3 | Core change to pass the effective scope intersection into the recovered context (today: no scopes, conservative) |
| F3T-E1 | Compose F-3T in a runtime (identity store, a customer `CurrentAuthorizationSource`, the cleanup worker) and enable it beyond disposable environments |
| K2-E1 | Provision and register a trust-update login per tenant and environment (`CONNECT` by infrastructure; registration by security administration), and run `TrustFloorUpdater` |
| K2-E2 | Adopt the two-person reset procedure (§4) as the customer runbook; designate at least two security administrators |
| DB-A | Activate 0024/0025 on a persistent database (backup, rehearsal, allowlist, as for 0023) |
| T12 | Confirm that the backup role's read access to recovery identities is acceptable, or exclude the table from logical backups |
| Unchanged | PV-K1, D-1, SCP, bootstrap distribution, trust-signer role, C-1 mirror and publication, H-6/O1, real-VPC validation |
