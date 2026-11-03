# D16-C D-B: Phase 2 Review and the Global Contract (0019) for Approval

**Date:** 2026-11-03. **Status:** FOR REVIEW.

- Phase 2 is committed (`12ac38a`). The review follow-ups in §2 to §5 are made and gated; see §6b for the findings of this step's gates.
- **Migrations 0018 (heartbeat) and 0019 (the global contract) are drafted, unbundled, and NOT applied anywhere.** They live in `packages/providers-postgres/src/panasa_providers_postgres/proposed/`, outside the bundled migrations, so no migration run can apply them. Only tests apply them, to throwaway databases.

Still open: K-1, K-2, production deployment, F-3 and real-VPC validation. No production
readiness is claimed.

---

## 1. Phase 2 gate: complete outcome

`evidence/d16c_db/gate_run_phase2.txt` and `gate_run_phase2_skips.txt`, run by
`deploy/local/run_gate.py` on the committed Phase 2 tree:

| Package | Result |
|---|---|
| runtime-core | 1606 passed |
| rag-engine | 65 passed |
| agent-harness | 573 passed, 3 skipped (LangSmith tracing exists only on the LangGraph engine; covered by the LangGraph run) |
| model-gateway | 109 passed |
| providers-local | 107 passed |
| providers-aws | 170 passed, 3 skipped (live AWS account checks, opt-in) |
| langgraph-adapter | 42 passed |
| runtime | 96 passed |
| decision-authority | 16 passed |
| control-plane | 180 passed, 1 skipped (opt-in benchmark) |
| providers-postgres | 391 passed |
| Harness on LangGraph | 576 passed, 0 outbound attempts |
| Tracing-on classification | 285 failed, all 285 explained by refusals, 0 unexplained |

No host stall was recorded and the cluster lock was never lost. **ALL GATES PASSED.** No
failures.

---

## 2. Isolation of the Decision Authority from the general runtime

| Boundary | How it is isolated | Evidence | Limitation |
|---|---|---|---|
| **Process** | A separate service: its own package, entrypoint, virtual environment and lock (34 packages, none new). It shares no memory with any runtime; the Factory starts runtimes, never the DA. | `decision-authority/`; `tests/test_isolation.py` | — |
| **Credential** | The DA receives only the tenant's **decider** password (a file); runtimes receive only the **runtime** one (`FactoryDatabaseSettings.runtime_env`). No runtime code or configuration references a decider credential. The decider secret is now kept outside the Factory's credentials directory, which runtimes get paths into. | `grep decider` over `runtime/`, `providers-local/`, the supervisor: no reference | **Local only:** every process runs as the same OS user, so file permissions do not separate them, and a runtime process could read any file on the host. Production isolation is separate ECS tasks with separate execution roles and secrets (DA design §2). The same limitation already applies to the Factory's own credential. |
| **Database role** | Per-tenant `pt_<digest>_decider` logins in `panasa_decider` only. `register_tenant_role` refuses any login that is a member of another workload or administrative group. The runtime cannot `SET ROLE` to the decider or to security administration, cannot disable a trigger, and cannot create objects. | `test_decision_enforcement.py`: inventory and escalation tests; `test_isolation_catalog.py` | — |
| **Network** | Mutual TLS: no client certificate from the dedicated CA, no handshake. The Factory is the only holder. | `decision-authority/tests`: no certificate or a rogue-CA certificate is refused at the handshake | **Local only:** CA-only pinning (§3); the Factory's client key is a file the same OS user can read. Production adds security-group isolation (only the Factory's group may reach the DA). |

---

## 3. CA-only mutual TLS: a local-testing limitation, and the production proposal

**Classification:** the DA accepts any client certificate issued by its configured CA,
because uvicorn does not expose the peer certificate to the application, so the subject
cannot be checked in process. This is **local-testing only and not acceptable for
production.** It holds only while the CA issues no other client certificate, and nothing
enforces that.

**Proposal (decision SP-1):** bind the Factory's identity, not just its CA.

| Option | How | Assessment |
|---|---|---|
| **A. SPIFFE identity at a sidecar (recommended)** | An Envoy sidecar in the DA task terminates mutual TLS and admits only the URI SAN `spiffe://<customer-trust-domain>/panasa/<deployment>/factory`. It forwards to the DA over a loopback-only listener, or a Unix socket, that nothing else can reach. Certificates come from SPIRE or ACM Private CA with URI SANs, short-lived and rotated automatically. | Exact identity binding; certificate rotation without restarts; a standard, reviewed component. Adds a sidecar image to review (supply chain). |
| B. SAN check in the DA process | Replace uvicorn's TLS with a server that exposes the peer certificate (for example hypercorn's `tls` scope extension), and check the URI SAN in a middleware. | No sidecar. Changes the HTTP server dependency, which needs review, and couples identity checks to application code. |
| C. Dedicated CA only, as today | Document and audit that the CA issues exactly one client certificate. | Not enforceable by the DA. **Rejected for production.** |

With any option, the assertion remains the authority for the decision itself; mTLS only
authenticates the caller.

---

## 4. The Decision Authority cannot initialise or invoke the Harness, an LLM, RAG or a tool executor

| Check | Result |
|---|---|
| **Installed packages** | No agent harness, model gateway, LangGraph or LangChain, LiteLLM, AWS SDK, `httpx` or `requests`. `tests/test_isolation.py::test_no_harness_model_or_tool_package_is_installed` |
| **Loaded modules, a finding fixed in this step** | Importing the DA loaded `panasa_rag_engine` (5 modules), because providers-postgres' package `__init__` eagerly imported its knowledge index. It was never called, but it was loaded. `PgKnowledgeIndex` is now a **lazy** export, with the public API unchanged. The DA now loads **none** of the excluded modules. `test_the_service_loads_none_of_them` |
| **Start-up refusal** | `preflight` refuses to start (status 3, `forbidden_modules_loaded:<names>`) if any excluded module is loaded, so every DA start proves it. `test_a_loaded_forbidden_module_refuses_start` |
| **Outbound network** | Its code opens only the database connection pool and the TLS listener. It has no HTTP client. |
| **Residual** | `panasa-rag-engine` remains *installed*, as a dependency of providers-postgres: pure Python, depending only on runtime-core, never imported. Removing it from the DA's closure means splitting providers-postgres' knowledge index into an optional extra (proposal PS-1). |

---

## 5. Readiness the database can prove: the heartbeat (migration 0018, PROPOSED, additive)

The contract must not activate until **every** tenant has a valid Decision Authority path
(requirement 7). Most of that is already recorded in the database, but whether a DA is
actually running was not. Migration 0018 adds:

- `panasa.decision_authority_heartbeats`: one row per tenant, FORCE RLS. The Factory reads its own tenant; security administration and the owner read all.
- `panasa.decision_authority_heartbeat()` (`SECURITY DEFINER`, executable only by `panasa_decider`): it records `clock_timestamp()` for the caller's **own** tenant, so a decider can neither forge the time nor beat for another tenant. Runtime and Factory logins can neither call it nor write the table (`test_only_a_decider_login_records_a_heartbeat`).
- The DA beats at start-up and every 30 s (`test_the_running_authority_records_its_heartbeat_with_its_own_login`).

**Status:** 0018 is **unbundled** (`proposed/0018_decision_authority_heartbeat.sql`) until CT-3 is
approved, so no migration run applies it. Until then the DA's heartbeat call fails silently
and serving is unaffected. Tests apply it only to throwaway databases.

**Numbering:** the heartbeat table must exist before the contract runs, so it is 0018, and
the contract is **0019**. The downgrade rule keys on the contract's *name*
(`decision_authority_contract`), so the renumbering has no effect on it.

---

## 6. Migration 0019 (draft): the global contract

### 6.1 Precondition: no activation without a valid path for every tenant

For **every** tenant known to the database (any login in `tenant_roles`):

1. enforcement is `authority_enforced`, a state security administration can only reach through `authority_enabled`, which required a decider login;
2. a decider login exists, can log in, and inherits `panasa_decider`;
3. that login recorded a heartbeat in the last **5 minutes**;

and **at least one operator signing key is active** (K-2a).

Otherwise the migration refuses, and its message names **each** tenant that is not ready
and why. A refused contract changes nothing: every record keeps the same fingerprint and
the ledger stays unchanged.

### 6.2 Exact privilege changes

| Object | Runtime role before (0017, unchanged by 0018) | After 0019 |
|---|---|---|
| `reviews` UPDATE | `status, decided_at, decided_by, decision_token, claimed, claim_token, claimed_at` | `status, decided_at, claimed, claim_token, claimed_at` (no `decided_by`, no `decision_token`) |
| `reconciliation_items` UPDATE | `lookup_*`, `resolution, resolved_by, resolved_at` | `lookup_status, lookup_evidence, lookup_at` only |
| `operator_decision_evidence` | SELECT, INSERT (10 columns) | SELECT only |
| `operator_assertion_nonces` | SELECT, INSERT, DELETE (long-expired, restrictive policy) | SELECT only; policy `prune_only_long_expired` dropped. The decider keeps its own prune policy |
| `review_grants` | SELECT (4 columns) and policy `runtime_read` | none; policy dropped |
| Constraint | — | `reviews_decision_complete`: approved/rejected implies `decided_by` and `decision_token`. Validated when no legacy row violates it; otherwise it stays `NOT VALID`, which still binds every new and updated row. No row is rewritten |

Unchanged: everything else the runtime does (creating reviews, the expiry latch, claims,
items, lookups, tool attempts, business claims), the decider's and the Factory's grants, and
the per-tenant guards.

### 6.3 Why the runtime credential has no route afterwards

The DA design §7 table and Phase 1's escalation inventory still hold. 0019 adds that the
remaining routes are closed by **privilege**, for every tenant, independent of enforcement
state:

- **Writing decision columns** is a missing column privilege.
- **`pending → approved` through `status` alone** is refused by the guard: it requires a new `decision_token`, which the runtime cannot write.
- **Resolutions, evidence, nonces and grants** are refused by missing privileges.
- **A tenant registered after the contract** (still `runtime_recorded`) fails closed. The runtime cannot decide (privilege), and its DA refuses until security administration enables it (`PD002`).
- **Downgrades** are refused while the contract is recorded.

**Tests** (`packages/providers-postgres/tests/test_decision_authority_contract.py`, 22, all passing):

- 6 precondition refusals, each naming the tenant and reason: not enabled, enabled only, enforced without a heartbeat, stale heartbeat, decider login disabled, no active key;
- the successful application;
- 10 adversarial raw-SQL statements with the runtime credential after the contract;
- the runtime still latching expiries and claiming, while its own decision path refuses;
- the DA still deciding;
- a new tenant failing closed, and downgrades being refused;
- the rollback (§6.4);
- the heartbeat privileges.

### 6.4 Rollback strategy (fail-safe)

`rollback/d16c_db_0019_rollback.sql` is reviewed and not bundled. It is applied only with
explicit approval and logged as a security exception.

- **It restores** the runtime's 0018 privileges and policies exactly, and drops the constraint.
- **It deliberately keeps** the contract's ledger entry and every tenant's enforcement state. As a result:
  - every enforced tenant stays protected: the per-tenant guards still refuse a runtime decision (`PD001`), whatever the privileges;
  - downgrades stay refused.
- **Returning a tenant to runtime-recorded decisions** is three separate, separately approved steps: remove the ledger entry, downgrade the tenant, then apply the M1 rollback.

Proven: `test_the_rollback_restores_privileges_but_enforced_tenants_stay_protected`.

### 6.5 Preservation of historical records (requirement 8)

No statement in 0018, 0019 or either rollback updates or deletes a decision, resolution,
evidence row, nonce, enforcement or history row, legacy-snapshot row, key, or audit event.

Proven by an order-independent fingerprint of every row of those ten tables (including
`audit_events` and `audit_chain_heads`), taken:

- before and after a refused contract;
- before and after a successful contract;
- before and after the rollback.

Pre-0014 records are covered by `test_decision_authority_migration.py` (Phase 2).

### 6.6 Prerequisites before 0019 may be applied

1. **Every tenant is ready** as in §6.1. The migration itself enforces this.
2. **Nonce pruning moves to the DA.** After 0019 the runtime can no longer prune nonces; its sweep suppresses the failure, so nothing breaks, but retention would stop. Not yet built.
3. **A stable operational record:** every enforced tenant has passed its observation period with zero verifier findings, as required by the state machine §7.
4. **This document approved** (decisions below).

---

## 6b. Findings in this step's gates, and their fixes

The first gate on this step's tree failed. It is retained in
`evidence/d16c_db/gate_run_review_attempt1*.txt`, with two failures, both now fixed:

**1. My new contract test left a database login disabled (test defect).**
- The precondition test for "decider login disabled" set the tenant's decider role to `NOLOGIN` and never re-enabled it.
- Roles are **cluster-wide**, although grants are per database, so the isolation catalog's check that every tenant login can log in then failed in a later test.
- **Fix:** the test reads the login's **original** state before changing it and makes the change only inside `try`. In `finally` it restores exactly that state and asserts it was restored.
- **Evidence:** a scratch check (outside the repository) forced the test's own assertion to fail, by replacing the migration with a no-op. The login was still restored (`evidence/d16c_db/restore_on_failed_assertion.txt`).

**2. A latent deadlock in nonce retention (product defect, from the D-1 follow-up).**
- In the six-process race test, two concurrent sweepers deleted overlapping long-expired nonces and locked them in different orders: `DeadlockDetectedError`. Earlier gates passed only by timing.
- **Fix** (`operator_identity.prune_expired_nonces`):
  - candidates are taken in one consistent order (`issuer, nonce`);
  - a deadlock victim's batch, which the server rolls back whole, is retried in a **fresh transaction** (a new `tenant_tx` per attempt);
  - each retry comes after a short jittered pause;
  - retries are **bounded** (`DEADLOCK_RETRIES = 3`, so at most 4 attempts per batch), after which the error propagates. The runtime sweep suppresses retention errors, so it never blocks.
- **Limit, stated plainly:** the order is best-effort. Without `FOR UPDATE`, which needs an UPDATE privilege the runtime must not hold, PostgreSQL does not promise to lock a `DELETE … USING` join's rows in candidate order. Correctness rests on the bounded retry and on idempotence (deleting what is still there), not on the order.
- **Reproducibility:** the six-process race test passed **20 of 20** consecutive runs on the corrected code (`evidence/d16c_db/prune_race_20x.txt`).

The gates of this step, in order:

| Attempt | Tree | Result | Evidence |
|---|---|---|---|
| 1 | as first written | **FAILED**: the two defects above | `gate_run_review_attempt1.txt`, `..._failure.txt` |
| 2 | both fixes | passed | `gate_run_review_attempt2.txt` |
| 3 | plus the original-state restore and the jittered retry; 0018 still bundled | passed | `gate_run_review_attempt3_0018_bundled.txt` |
| final | 0018 moved to `proposed/` (CT-3 pending), with its tests applying it explicitly | **passed**: all packages, both engines, tracing-on 285/285 explained, no host stall, lock held | `gate_run_review_final.txt` |

## 7. Decisions requested

| Id | Decision |
|---|---|
| CT-1 | Approve migration 0019 as drafted (§6.1 to §6.3), including the 5-minute heartbeat window |
| CT-2 | Approve the fail-safe rollback strategy (§6.4) |
| CT-3 | Approve the heartbeat design (0018, §5) and bundle it (it is additive and enforcement-neutral); it must be bundled and running before 0019 can pass its precondition |
| SP-1 | The production identity binding for the Factory → DA channel (§3); recommended option A, SPIFFE at a sidecar |
| PS-1 | Split providers-postgres' knowledge index into an optional extra so the RAG engine leaves the DA's closure (§4) |

Migration 0019 is not applied anywhere, and will not be without separate approval.
