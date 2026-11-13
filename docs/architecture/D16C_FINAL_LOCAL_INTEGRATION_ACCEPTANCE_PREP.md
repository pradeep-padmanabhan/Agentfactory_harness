# Final local integration and acceptance preparation

**Date:** 2026-11-13. **Base:** `7ac5be8`. **Branch:** `p0/runtime-delegation-slice` (local commits only).

**Instruction:** "Panasa Agent Factory — Final Local Integration and Acceptance Preparation", P1–P6.

**Not done, as instructed:**
- 0024 and 0025 were applied only to **disposable** databases (marked, dropped afterwards); no persistent activation;
- automatic recovery is not enabled in any persistent environment; it is refused there at start-up;
- trust v2 and the floor are connected to no service; nothing connects to customer SSM or AWS;
- no push, merge, release, AWS apply, production migration, protected UI change or customer integration.

**Still open:** PV-K1, K-1, K-2, C-1, H-6, O1, DB-A and real-VPC validation. **Not claimed:** production readiness.

---

## 1. P1 — F3T-D3 Core authorisation

**Rule:** effective = original caller scopes ∩ current caller scopes, used at recovery **and** for the rest of the recovered run.

**Core change (approved).**
- `recovered_initiator_context(..., scopes=())` now takes the effective scopes.
- **Default unchanged:** no scopes, so orchestrator recovery behaves exactly as before.
- **Always stripped,** whatever the caller passes: the delegation scope and every operator scope, `run:recover` included. Recovery can narrow authority, never turn an initiator into a delegate or an operator.

**Harness.**
- **The context.** The recovered context carries exactly the intersection. Tenant, run, principal, agent version and definition binding are verified as before (identity record, subject binding, version check).
- **The grant.** A per-run `RecoveryGrant` (recovery principal, original initiator, version, effective scopes) is held only while the recovered run executes.
- **Revalidation.** The current authorisation is read again before **every** external tool operation of that run. That is a superset of the privileged ones: HIGH and DESTRUCTIVE operations reach that point only after approval, and every operation is an external effect.
- **Fail closed.** A missing source, error, inactive principal, lost right to invoke, or narrowed scopes deny the call *before* it is journalled or sent. The denial is audited as `tool.denied` with `reason_code=recovery_*`, and the run fails closed (`authorization_error`, terminal; never retried).
- **Never widened.** A wider current authorisation changes nothing.
- **Ordinary runs** are never revalidated.

**Design choice to review.** The instruction says "privileged external operations". I revalidate before all external operations of a recovered run. A risk-filtered check would almost never fire: in this platform, HIGH-risk tools always pass through HITL first, and a recovered run that reaches HITL pauses, which ends the recovery grant.

**Tests** (`test_standard_recovery.py`, now 65; runtime-core `test_recovery_principal.py`, 8):
- effective scopes in the context of the actually executed tool;
- delegation and operator scopes never carried;
- authorisation changes during execution (inactive, permission removed, source failure, narrowed scopes, source disappearing): nothing sent, nothing journalled;
- a wider authorisation is harmless;
- ordinary runs untouched;
- no grant left behind;
- the failed run is never recovered again.

Already covered, and still passing:
- cross-tenant recovery principal;
- concurrent recovery (exactly one winner);
- revoked permissions at recovery time.

## 2. P2 — F3T-E1 local runtime wiring

**`PANASA_RECOVER_STANDARD_RUNS`: default off.** When on, start-up refuses unless **all** of these hold, checked before anything is composed (`panasa_providers_local.standard_recovery`):

| Condition | Refusal code |
|---|---|
| `RUNTIME_ENVIRONMENT` is development or test | `standard_run_recovery_not_approved` |
| PostgreSQL store (SQLite has nowhere durable for the identity) | `standard_run_recovery_store_not_disposable` |
| The database carries the disposable test-harness marker; a persistent database never does | `standard_run_recovery_store_not_disposable` |
| The database answers that check (retried 3 times) | `standard_run_recovery_store_unverifiable:<exception class>` |
| Gated 0024 is activated | `standard_run_recovery_schema_not_activated` |
| A standard agent (orchestrators have their own recovery) | `standard_run_recovery_not_applicable` |
| A recognised value | `standard_run_recovery_setting_invalid` |

**Defence in depth.** The Harness refuses a bundle carrying the recovery pieces in PRODUCTION (`provider:standard_recovery:not_approved`), and refuses a half-supplied pair anywhere (`provider:standard_recovery:incomplete`).

**Components.**
- **`LocalPrincipalStatus`:** reads `principal_status.json` fresh on every check and stands in for the customer IdP. Missing or malformed means the principal-status service is unavailable, so recovery is refused.
- **The runtime sweep:**
  - considers standard runs only while they still hold a recovery identity;
  - calls `loop.recover` as the recovery principal;
  - then prunes expired identities.
- **New fault:** `exit_after_finish`, a crash right after a definite outcome is journalled.

**Real-process tests** (`runtime/tests/test_processes_standard_recovery.py`; both engines; PostgreSQL; the external system's state is a file that survives the crash):

| Case | Result |
|---|---|
| Crash before the external effect (A) | Recovered as the original initiator; applied exactly once; identity retired |
| Confirmed success (B) | Refused (case B); never re-executed |
| Confirmed failure (C) | The recorded rejection replayed; never resent |
| Unknown outcome (D) | Refused; reconciliation item; never resent |
| Missing principal-status service | Refused (`principal_inactive`); nothing sent |
| Revoked principal | Refused; nothing sent |
| Crash during recovery | The recovering process dies before the write-ahead record; a later process recovers; applied once; one completion |
| Duplicate recovery by two runtimes | Exactly one completion; applied once |
| Terminal run | Never touched by the sweep |
| Persistent (unmarked) database | Start-up refused |
| Database without 0024 | Start-up refused |

**"No external effect may execute twice":** asserted in every case against what the external system actually received and applied.

## 3. P3 — K2-E1 local trust updater

`trust_updater_local.local_trust_updater`:
- refused outside development and test;
- the parameter comes from a local file (`LocalParameterFile`, read-only) or a test double;
- an AWS client type is refused, and the module creates none;
- it composes the existing verify-then-raise `TrustFloorUpdater` with the updater's own login (`PgTrustUpdater`);
- it is not wired into any service; the wiring test now also proves nothing imports the job.

**Real disposable database with 0025** (`decision-authority/tests/test_trust_updater_pg.py`, 12):
- **Verification first:** a verified document raises the floor, and the workload's floored fetcher reads it. A forged document never moves it.
- **Exact scope:** an updater registered for another environment or tenant achieves nothing, and the database refuses its direct attempt.
- **No workload or operations raise:** runtime, decider, Factory and relay logins cannot raise or register. The inventory finds no role able to raise except the schema owner (below).
- **Fail closed:** a database failure (wrong credential) gives `version_floor_unverifiable`; an unavailable parameter store or missing file gives `store_unavailable`. The floor is unchanged in both cases.
- **Rotation:** monotonic. A retired root is refused (`unknown_root_key`), and an older version is refused (`below_floor`).
- **Compromised root:**
  - the requester cannot approve; a second security administrator approves;
  - the root is revoked and the state is `awaiting_new_document`; workloads refuse everything;
  - the revoked root is refused (`root_revoked`);
  - a replacement-root document above the target completes recovery.

**Privilege inventory across every database role** (`evidence/.../privilege_inventory_0024_0025_all_roles.json`): runtime, decider, Factory and relay tenant logins; another tenant's runtime; the trust-update login; two security administrators; migrator; provisioner; operations.
- **Only the registered trust-update login can raise.**
- **The schema owner `panasa_migrator`** has every privilege on the objects it owns, as any PostgreSQL owner does. It is the deploy-time migration login and never runs as a workload. Recorded here, and excluded explicitly (with this reason) from the "nobody else can" assertions.
- **The provisioner's group memberships** carry no effective privilege on these objects.

## 4. P4 — K2-E2 runbook

`D16C_K2_E2_EMERGENCY_RESET_RUNBOOK.md` covers:
- containment before any database change;
- independent two-person authorisation, and why it rests on the login-to-person mapping;
- request, approval and completion;
- choosing the target version;
- protected audit evidence and the **external immutable copy** (S3 Object Lock compliance mode in a separate account, a hash-chained exporter, a verifier);
- all roots compromised;
- recovery from every partial or failed operation.

**Correction:**
- the earlier report claimed the history was immutable "even for the superuser";
- that is wrong: a superuser can disable the triggers;
- corrected in `D16C_F3T_K2_FINAL_LOCAL_HARDENING.md` §4 with a dated note;
- the runbook does not claim superuser-proof immutability.

**New findings** (database changes not made; approval needed):

| Id | Finding |
|---|---|
| K2E2-F1 | A pending reset request cannot be withdrawn |
| K2E2-F2 | Concurrent pending requests are possible |
| K2E2-F3 | Evidence is not superuser-proof (external copy designed, not provisioned) |
| K2E2-F4 | The two-person rule depends on the login-to-person mapping |

## 5. P5 — T12 backup security

`D16C_T12_BACKUP_SECURITY.md`: complete backups, with ten controls marked as local evidence or customer control.

**Tests** (`test_t12_backup_security.py`, 3; plus the existing backup-role test):
- only the backup role (and the schema owner) can read the identity table directly;
- the backup role cannot write, truncate, create or record, even after turning off read-only;
- **real `pg_dump` (backup role) and `pg_restore` (superuser) into a new database.** Afterwards:
  - the schema with gates verifies (25);
  - the audit event count matches;
  - tenant isolation holds;
  - direct table access is still refused to tenant logins;
  - a run retired before the backup cannot be re-recorded;
  - expiry is enforced at read;
  - pruning still deletes with an audit event.

**Customer controls, not testable locally:**
- encryption at rest and in transit;
- retention and GDPR deletion via backup expiry;
- superuser custody;
- isolated restore with a floor comparison;
- the external audit store.

## 6. P6 — Acceptance matrix

Three separate columns:
- **Local implementation:** done here, with local or emulated evidence.
- **Customer acceptance:** needs the customer's environment, decision or approval.
- **Production readiness:** what still blocks production after acceptance.

Nothing is "done" without evidence from the environment it targets.

| Req. | Local implementation | Customer acceptance (dependency) | Production readiness | Status |
|---|---|---|---|---|
| **F3T-D3** effective authorisation | **Done.** Core intersection; revalidation before every external operation of a recovered run; 65 Harness tests + 8 Core tests | The customer's real `CurrentAuthorizationSource` (IdP or credential registry adapter) and its availability SLO | A production `CurrentAuthorizationSource` adapter; review of "revalidate all, not only privileged" | **Local complete; acceptance open** |
| **F3T-E1** local recovery wiring | **Done.** Local-only, default-off, disposable-only; 21 process tests on both engines; production and persistent refused | Approval to enable automatic recovery anywhere persistent (currently refused by design) | DB-A; the production adapter above; a decision on F3T-E1 for persistent environments; an operational runbook for refused recoveries | **Local complete; enabling persistent is not approved** |
| **K2-E1** trust updater | **Done.** Local job; real-database proof of verify-before-raise, scope, role separation, fail-closed, rotation, compromise | Customer SSM parameter and IAM; trust-update login provisioning; KMS root keys | K-2 cut-over (K2-G1, K2-D1); DB-A for 0025; real SSM; wiring behind a flag | **Local complete; acceptance open** |
| **K2-E2** emergency reset | Runbook; database rules proven locally (two-person, revocation, awaiting state, atomic approval) | F4 login-to-person mapping; a rehearsal in a non-production customer environment | F1 and F2 decisions; F3 external immutable store provisioned | **Conditionally approved; open** |
| **DB-A** persistent activation of 0024/0025 | Pinned gated checksums; disposable-only evidence; persistent dev database still at schema 23 | Approval; backup and rehearsal (as for 0023) | Not started | **OPEN** |
| **T12** backup security | Complete-backup model; role inventory; read-only backup role; real dump and restore checks | KMS encryption; retention and GDPR procedure; superuser custody; isolated restore | Customer controls in place and evidenced | **Conditionally approved; open** |
| **PV-K1** target-account validation | Validator and analyser (emulated) | Target account, profiles, key-creation approval | The real run | **OPEN** |
| **D-1** verified operator identity | Implemented (`pa1`, migration 0012); IaC for the trust distribution validated, not applied | Customer Factory authentication boundary; key custody | Real IdP integration; non-production apply | **OPEN** |
| **C-1** customer delivery | Signed manifests, tenant-bound cursor, `pending`, audit (DB-backed) | Transport (C1-D1), cadence (C1-D2), checkpoint publication | A delivery run over the real transport | **OPEN** |
| **H-6** orchestrator refusal | Refusal enforced; orchestrator behind the test activation; LOCAL_MOCK on both engines | O1 (UI owner) | O1–O10 on the production-grade composition; the H-6 lift | **OPEN** (H-6 stays enabled) |
| **O1** orchestrators in the existing UI | API path implemented | The UI owner's authorisation (protected UI) | A recorded UI walkthrough | **OPEN** (blocked) |
| **Real-VPC validation** | Local compose and emulated AWS only | A non-production VPC account; approval | Default-deny egress, VPC endpoints, mTLS, Decision Authority isolation, delivery transport | **OPEN** |

## 7. Validation

- **Focused suites (passing):**
  - runtime-core 1608;
  - agent-harness 638 (+3 skipped);
  - providers-local 107;
  - runtime setting tests 21;
  - standard-recovery process tests 21;
  - K2-E1 + floor 24;
  - T12 + identity/floor 23.
- **Full gate:** `evidence/d16c_final_local_integration/gate/` (results in §7.2).

### 7.1 Failures preserved (`evidence/d16c_final_local_integration/failed_attempts/`)

1. **Process run 1** (`f3t_e1_process_run1_tail.txt`): 4 of 21 failed.
   - **Terminal run, both engines.** The sweep loaded and refused every finished run, on every pass. The audit sink deduplicates, so this was not an audit flood, but the work grew with every run ever made. **Fixed:** the sweep considers only runs that still hold a recovery identity.
   - **Missing principal status, LangGraph.** Start-up was refused as "not disposable" on a disposable database: a transient database error was misreported. **Fixed:** retried, then refused with a distinct `store_unverifiable:<class>` code.
   - **Revoked principal, local engine.** Not reproduced in the rerun. Only the tail of that run was captured, so the cause is **unknown**; recorded as an unreproduced intermittent failure.
   - **Rerun after the fixes:** 6 of 6 passed (`f3t_e1_process_rerun_after_fix.txt`).
2. **K2-E1 run 1** (`k2_e1_run1.txt`): two wrong test expectations, not product defects.
   - The schema owner is a raiser: owner privileges, now documented.
   - A retired root's refusal code is `unknown_root_key`.
3. **T12 run 1** (`t12_run1.txt`): the owner again; and my expiry simulation violated the table's lifetime CHECK (the test now moves `created_at` too).

4. **Gate attempt 1** (`failed_attempts/gate_attempt1_*`): `ruff format --check` failed on one runtime test file I had not formatted; a long line in the T12 test would also have failed `ruff check`. Fixed. No tests ran past langgraph-adapter.
5. **Gate attempt 2** (`failed_attempts/gate_attempt2_*`): `decision-authority` failed 1 of 311. A second wiring test (`test_trust_distribution_is_not_wired_into_the_service`) lists the trust modules and did not list the new local job. It is itself a trust module, and `test_trust_floor` proves nothing imports it; added to that list. Everything before it passed, including runtime 138 (the 21 process tests).

### 7.2 Gate (attempt 3, start 2026-11-13T12:28:20Z, no host stall)

`evidence/d16c_final_local_integration/gate/` and `gate_console.txt`: **ALL GATES PASSED (including tracing-on).**

| Package | Result | Previous (`7ac5be8`) |
|---|---|---|
| runtime-core | 1608 passed | 1606 |
| rag-engine | 65 passed | 65 |
| agent-harness | 638 passed, 3 skipped | 629, 3 skipped |
| model-gateway | 109 passed | 109 |
| providers-local | 107 passed | 107 |
| providers-aws | 299 passed, 5 skipped | 299, 5 skipped |
| langgraph-adapter | 42 passed | 42 |
| runtime | 138 passed | 105 |
| decision-authority | 311 passed | 299 |
| control-plane | 200 passed, 1 skipped | 200, 1 skipped |
| providers-postgres | 534 passed | 531 |
| Harness on LangGraph | 641 passed (tracing off; 0 outbound attempts) | 632 |
| Tracing on | 332 failed, all explained by the tracing refusal (0 unexplained) | 323, all explained |

Migrations 0024/0025 were not changed this round; their pinned checksums are unchanged. Persistent databases were not touched.

## 8. Customer approval dependencies

1. A production `CurrentAuthorizationSource` adapter for the customer IdP or credential registry, and its availability target (F3T-D3).
2. Whether automatic standard-run recovery may ever be enabled in a persistent environment (F3T-E1).
3. DB-A: persistent activation of 0024 and 0025 (backup, rehearsal, allowlist).
4. K-2: SSM parameter, IAM, KMS roots, trust-update login provisioning; K2-G1 and K2-D1.
5. K2-E2:
   - F1 and F2 database changes;
   - the F3 external immutable store;
   - the F4 login mapping;
   - a rehearsal.
6. T12: KMS keys, retention and GDPR procedure, superuser custody, isolated restore.
7. Unchanged: PV-K1 target account, C-1 transport and cadence, O1 UI authorisation, a real-VPC account.
