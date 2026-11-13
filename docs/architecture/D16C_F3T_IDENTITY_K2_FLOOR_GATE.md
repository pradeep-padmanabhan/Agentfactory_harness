# F-3T identity and K-2 rollback security gate

**Date:** 2026-11-12. **Base:** `19c5c80`. **Branch:** `p0/runtime-delegation-slice` (local commits only).

**Instruction:** "F-3T Identity and K-2 Rollback Security Gate", decisions 1–3.

**Not done, as instructed:**
- no push, merge, release, AWS deployment or production migration;
- no protected UI change and no customer-system integration;
- both new migrations are **gated** and were applied only to **disposable** test databases;
- automatic recovery stays refused at start-up everywhere;
- trust v2 and the floor stay disconnected from every service.

**Still open:** PV-K1, K-1, K-2, C-1, H-6, O1 and real-VPC validation. **Not claimed:** production readiness.

---

## 1. Decision 1 — F3T-D2: recovery identity record

### 1.1 Storage: gated migration 0024 `run_recovery_identities`

- **Gated:** pinned in `migrations.GATED` and applied only with `panasa-db migrate --activate run_recovery_identities`. A routine run never applies it, so persistent databases stay at schema 23, and services still accept them (test: `test_a_routine_database_is_unchanged_and_still_accepted`).
- **One row per (tenant, agent, run).** It holds:
  - the agent version and definition hash;
  - the principal type (`api_key` | `jwt` | `service`; never `operator`) and principal id;
  - the subject id and source;
  - the delegable risk;
  - the SHA-256 of the verified scopes;
  - `created_at` and `expires_at` (at most 1 day after creation; default 6 h).
- **No application role has any table privilege.** The runtime uses only four SECURITY DEFINER functions, each bound to its login's tenant (`session_tenant()` and `app.tenant_id`):

  | Function | Behaviour |
  |---|---|
  | `record_recovery_identity` | Write once. Returns true if recorded or identical, false if a **different** record exists; nothing is overwritten |
  | `recovery_identity` | Returns only **unexpired** rows (expiry at read time) |
  | `retire_recovery_identity` | Deletes on termination; idempotent |
  | `prune_recovery_identities` | Removes expired rows |

### 1.2 Harness

`agent_harness.standard_recovery` and `execution.py`:
- **At run start** (standard, undelegated runs, store configured): the identity is recorded before the first step. A failure never blocks the run; the run just cannot be recovered.
- **At every terminal status:** the record is retired. A paused (HITL) run keeps it.
- **`recover`:**
  1. Classify from durable evidence.
  2. Read the identity (missing or expired: refused).
  3. Check it binds this run's version and definition hash (otherwise refused).
  4. Revalidate the principal through `PrincipalStatusCheck`. Not configured, failing, or inactive: refused.
  5. Rebuild the initiator context with **no scopes**; the subject binding is verified again.
  6. Continue (cases A/C only) under the engine's compare-and-set claim after the lease.

### 1.3 Privilege evidence

**Real database:** `providers-postgres/tests/test_recovery_identity_and_floor.py`, 19 tests, on a disposable database with 0024/0025 activated.

| Property | Test |
|---|---|
| Runtime has no table privilege (SELECT, DELETE, UPDATE, INSERT, on both tables) | `test_the_runtime_has_no_table_privilege_at_all` |
| Written once; no change of principal, no risk escalation, no version change | `test_written_once_never_modified` |
| Expiry enforced at read, then pruned | `test_expiry_is_enforced_at_read_time_and_pruned` |
| Retired at termination, idempotently | `test_retired_when_the_run_terminates` |
| Another tenant can neither read nor retire; its own row is separate | `test_another_tenant_never_sees_or_retires_a_record` |
| Another agent of the same tenant cannot read | `test_another_agent_of_the_same_tenant_never_sees_the_record` |
| Values that are not identifiers, such as a token-shaped scope digest, are refused | `test_values_that_are_not_identifiers_are_refused` |
| No column named for a credential | `test_no_column_can_hold_a_credential` |

**Harness:** `test_standard_recovery.py`, 44 tests (13 new). It covers:
- recorded at start, retired at completion, kept while paused;
- refused when the identity is missing or expired, or bound to another version;
- written once, and invisible to another tenant or agent;
- revalidation: unverifiable, inactive and failing checks all refuse;
- the recovered context never widens authority;
- a record altered at rest fails the subject binding.

## 2. Decision 2 — F3T-A1: `run.recovered`

| Requirement | Implementation | Test |
|---|---|---|
| Immutable event identity | `event_id = run-recovered-<phase>-<sha256(tenant, agent, run, checkpoint sequence, phase)>` | `test_attempted_then_completed_with_immutable_ids` |
| Idempotent emission | The same phase of the same checkpoint always has the same id. The PostgreSQL audit chain deduplicates by `event_id` (existing, 0009) | `test_a_crash_during_audit_emission_executes_nothing_and_a_retry_is_idempotent` |
| Attempted vs completed | `attempted` (PENDING, written **before** the claim), `completed` (SUCCESS), `refused` (DENIED) | same, plus `test_a_repeated_recovery_emits_no_second_completion` |
| No credentials or tool payloads | Attributes are codes only: run id, phase, case, reason, replayed count, checkpoint sequence, recovered_by, definition version | `test_attempted_then_completed_with_immutable_ids` (attribute allowlist) |
| Repeated recovery | A second recovery of a completed run is refused (case D) and emits no second completion | `test_a_repeated_recovery_emits_no_second_completion` |
| Crash during emission | The process dies right after persisting `attempted`, before the claim: nothing executed. The next sweep re-emits `attempted` with the **same id** (deduplicated) and completes | `test_a_crash_during_audit_emission_…` |

Recorded as approved in `DECISIONS_AND_CONFLICTS.md` (F3T-A1). The runtime-core approved-additions list already holds the type (`19c5c80`).

## 3. Decision 3 — K2-F1: customer-controlled monotonic version floor

### 3.1 Design

```
deployment-pinned floor (kept)  ─┐
                                 ├─ effective floor = max(pinned, durable)
durable floor (customer DB) ─────┘        │
   gated migration 0025                    ▼
   raise-only for workloads   verify envelope (root keys) → parse → version ≥ floor?
   reset: security admin only        → RAISE durable floor (version, digest) → accept
```

- **Where:** `panasa.trust_version_floors` plus history, in the customer's own database, per (tenant, environment).
- **Raising:** workloads (runtime and Decision Authority logins) call `raise_trust_floor`:
  - a lower version: `below_floor`;
  - the same version with another digest: `conflict`;
  - the same version and digest: `unchanged`;
  - higher: `raised`, with a history row.
- **Lowering:** `reset_trust_floor`, executable only by security administration. It requires a reason (10–500 characters) and writes a history row.
- **Order matters:** a document is verified **before** the floor is raised (a forgery never raises it), and the floor is raised **before** the cache accepts it (nothing accepted unrecorded).
- **Fail closed:**
  - if the durable floor cannot be read at start, the workload never starts on the pinned floor alone;
  - if it cannot be raised, the new document is not accepted, and the last good document serves only until its staleness.
- **Bounds:** versions are limited to bigint. Anything beyond can never be recorded or accepted.
- **Residual risk:** a workload credential can raise the floor too high. That affects availability only, never authorisation; security administration resets it.

### 3.2 Coverage

`decision-authority/tests/test_trust_floor.py` (9) plus the database rules in providers-postgres.

| Scenario | Result |
|---|---|
| Redeployment with an older configuration (pinned 2, durable 7, old document v5 back in SSM) | Refused (`version_below_floor`); start fails closed |
| Restored SSM history after a restart (no pinned floor) | Refused; the floor stays 6 |
| Trust-root compromise with an artificially high version (1,000,000) | **Exposure:** accepted, and the floor is raised while the stolen root is still trusted. **After root replacement:** v5 refused. **Recovery:** sign 1,000,001 with the new root, or a security-administration reset to 5 (with a reason), then v6 |
| Version beyond the floor's range | Never accepted, floor unchanged |
| Floor unverifiable at start / on refresh | Start refused; the new document not accepted; the last good document serves until staleness, then fail closed |
| Same version, another document | `version_conflict` |
| Forged document claiming 10^9 | Refused; the floor is **not** raised |
| Database rules: raise-only, conflict, unchanged, per environment, tenant isolation, bigint, secadmin-only reset with history, Decision Authority login can read and raise | providers-postgres tests |

## 4. Validation

**Focused** (all pass; `ruff` and `mypy` clean on every changed package):
- agent-harness: full suite, 617 passed, 3 skipped;
- providers-postgres: the 19 new tests, plus the updated migration tests (14);
- decision-authority: full suite, 296 passed;
- runtime: the setting tests, 9.

**Failures during development (preserved; none committed):**
1. The existing migration tests assumed 0019 was the only gated migration (4 failures). Their constants were redefined as "routine versions plus 0019" and a `GATED == [19, 24, 25]` assertion was added. No assertion was weakened.
2. A lint finding (unused loop variable) became an extra assertion.
3. A patch script failed against a reformatted import block. A clean script re-applied only the remaining half.
4. One new Harness test read an attribute that unrelated audit events lack. Fixed.
5. A shell edit introduced a typo into a test assertion. Fixed.
6. The two existing "not wired" guards tripped on the new `trust_floor.py`. Extended.

**Gate attempt 1: INVALID (host stall). Preserved as** `evidence/d16c_f3t_identity_k2_floor/gate/attempt1_host_stall_*`.
- Every package passed until providers-postgres, which reported 3 failures.
- The runner recorded host stalls of 1014 s and **58120 s** (about 16 hours; the machine was asleep) and declared the gate invalid.
- Classification, from isolated reruns:
  - `test_decision_enforcement.py::test_a_runtime_login_cannot_escalate_or_disable_a_guard[DROP TRIGGER …]` and `test_isolation_catalog.py::test_rotation_unbinding_and_deprovisioning`: connection **timeouts during the stall**. Both pass in isolation.
  - `test_decision_authority_contract.py::test_the_ordinary_rollback_is_an_application_rollback_that_keeps_privileges`: a **real defect caught by the gate**, failing in isolation too. Like the four migration tests in item 1, it expected the schema version to equal the highest bundled migration (25). With 0024/0025 gated and not activated, the correct expectation is the highest routine version (23). Fixed (one assertion); the whole file passes (41).

**Full gate (attempt 2):** passed (`evidence/d16c_f3t_identity_k2_floor/gate/gate_run.txt`, `tracing_on_classification.json`). It ran under the cluster lock, with no host stall; the cleanup sweeps before and after dropped nothing.

| Package | Result | Change vs `19c5c80` |
|---|---|---|
| runtime-core | 1606 passed | = |
| rag-engine | 65 passed | = |
| agent-harness | 617 passed, 3 skipped | +13 (identity, revalidation, audit contract) |
| model-gateway | 109 passed | = |
| providers-local | 107 passed | = |
| providers-aws | 299 passed, 5 skipped | = |
| langgraph-adapter | 42 passed | = |
| runtime | 105 passed | = (reason code renamed) |
| decision-authority | 296 passed | +9 (durable floor) |
| control-plane | 200 passed, 1 skipped | = |
| providers-postgres | 530 passed | +19 (0024/0025 on a disposable database) |
| Harness on LangGraph | 620 passed, 0 outbound attempts | +13 |
| Tracing on | 311 failed, all explained by the tracing refusal; 0 unexplained | +13 explained |

## 5. Remaining approvals

| Item | Needed from |
|---|---|
| Composing F-3T in a runtime (identity store, a customer `PrincipalStatusCheck`, the sweep) and enabling it beyond disposable environments | Separate approval; the start-up refusal stays until then |
| Activating 0024/0025 on any persistent database | Separate approval (backup, rehearsal, allowlist, as for 0023) |
| Composing the trust floor and trust v2 into services | Separate approval, after PV-K1 and D-1 |
| A customer `PrincipalStatusCheck` (IdP or credential-registry check) | Customer integration |
| PV-K1 (target account), D-1, SCP, bootstrap distribution, trust-signer role, C-1 mirror, checkpoint publication | Unchanged |
| H-6 / O1, real-VPC validation | Unchanged |
