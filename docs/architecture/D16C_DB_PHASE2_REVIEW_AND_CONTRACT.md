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

**Status (2026-11-04, CT-3 approved and verified):** 0018 is **bundled**
(`migrations/0018_decision_authority_heartbeat.sql`), after the verification in §8.1. It is
additive and enforcement-neutral, and it is not deployed anywhere.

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

### 6.4 Rollback strategy (fail-safe): SUPERSEDED by CT-2, see §8.3

The script described here is now
`emergency_unapproved/d16c_db_0019_privilege_restore_UNAPPROVED.sql`. It is **not** a rollback
path, and it refuses without an approval reference. The ordinary rollback is an application
rollback that keeps every restrictive privilege (§8.3). The original text follows for the record.

The script is reviewed and not bundled. It is applied only with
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
2. **Nonce pruning moves to the DA.** Done (§8.2).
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


---

## 8. Final architecture decisions: implementation and local validation

The decisions on §7 (2026-11-04):

| Id | Decision |
|---|---|
| CT-1 | 0019 approved for **preparation and validation, not activation**, with six listed prerequisites |
| CT-2 | Rollback redesigned: the ordinary rollback keeps the restrictive privileges; any privilege-restoring script is separate and unapproved |
| CT-3 | Heartbeat design approved, subject to four verified properties, then bundled; isolated local databases only; not deployed |
| SP-1 | SPIFFE identity for the Factory, verified by a trusted sidecar proxy |
| PS-1 | RAG removed from the DA entirely |

Everything below runs on throwaway local databases. **0019 remains unbundled
(`proposed/`), applied nowhere shared, and its activation awaits final approval (§8.7).**

### 8.1 CT-3: heartbeat (0018) verified, then bundled

0018 is now `migrations/0018_decision_authority_heartbeat.sql`. Two changes came from
verification:

- **Tenant-specific.** A heartbeat counts only if the row's `login` is a currently usable decider login **of that tenant**. A fresh row carrying another tenant's decider, or a login that has since lost `LOGIN`, is not ready.
- **The reason text** now gives the window in seconds (`... in the last 300 seconds`).

| Property | How it holds | Test |
|---|---|---|
| Authenticated writes | Only `panasa_decider` may execute the function, which requires `session_workload()='decider'`. Runtime and Factory logins can neither call it nor write the table. | `test_only_a_decider_login_records_a_heartbeat` |
| Database time | The function takes no argument and records `clock_timestamp()`; freshness is computed with `clock_timestamp()` inside the database | `test_a_heartbeat_is_database_time_and_only_for_the_callers_own_tenant` |
| Tenant-specific readiness | One readiness function, `panasa.decision_authority_readiness(window)`, executable only by security administration. It is used both by 0019's precondition and by `panasa-db readiness`. A setting cannot redirect a beat to another tenant. | `test_readiness_counts_only_a_beat_from_the_tenants_own_usable_login`, `test_only_security_administration_reads_readiness`, `test_readiness_reports_each_tenant_and_exits_ready_only_when_all_are` |
| Fail-closed | A tenant with no row, no usable login, no beat, a stale beat or a foreign beat is NOT ready. `panasa-db readiness` exits 4 unless every tenant is ready AND a key is active. The contract refuses and names each tenant. | the 6 precondition refusals and the tests above |

### 8.2 CT-1: prerequisites for activating 0019

| Prerequisite | Status | Evidence |
|---|---|---|
| Used-assertion nonce cleanup moved to the DA | **Done.** Every `PANASA_DA_PRUNE_EVERY_BEATS` heartbeats (default 20 × 30 s), the DA prunes its tenant's long-expired nonces for all agents, through its own login. The runtime sweep now does nothing unless the tenant is `runtime_recorded` **and** the runtime still holds DELETE, so after 0019 it never attempts a delete, even for a tenant registered after the contract. | `test_the_running_authority_prunes_its_tenants_long_expired_nonces` (each DA prunes only its own tenant; a tenant no DA serves keeps its nonces), `test_after_the_contract_the_runtime_never_prunes_even_for_a_late_tenant` |
| The runtime has no decision-writing or privileged cleanup path | **Verified by catalog inventory.** Every table, column and `SECURITY DEFINER` privilege of `panasa_runtime` was read from the ACLs after 0019. None of 21 forbidden privileges is held. The only definer functions it can execute are an allowlist of five: `append_audit_event` (its own audit chain only), `session_tenant`, `session_workload`, `decision_enforcement_state` and `signing_key_status` (all read-only). A new one fails the test until reviewed. | `test_after_the_contract_the_runtime_privilege_inventory_has_no_decision_route` |
| Every tenant's DA readiness validated | **Enforced by the migration itself** (§8.1); reported to security administration by `panasa-db readiness` | §8.1 |
| All decision and reconciliation routes work after revocation | **Proven twice.** (1) The entire DA suite (19 tests: mTLS, decisions, identity rules, tenant scope, K-2a, trust failure, concurrency, restart recovery, resolutions, heartbeat, prune) runs again on a database where 0019 has been applied: TENANT is enforced with a live heartbeat and OFF is registered after the contract. (2) Factory → DA → database end to end, on both engines, after the contract. | `decision-authority/tests/test_decision_authority.py[contracted]`; `control-plane/tests/test_decision_authority_routing.py::test_after_the_contract_the_factory_decides_through_the_authority[local,langgraph]` |
| Raw SQL with runtime credentials cannot approve or resolve | **Proven.** 10 adversarial statements, plus 8 identity-borrowing attempts after the contract: `SET ROLE` to decider, owner or security administration; `SET SESSION AUTHORIZATION`; calling the heartbeat, enforcement, readiness and key functions with `app.workload` set to `decider`. Every one is refused. | `test_after_the_contract_the_runtime_credential_has_no_decision_route`, `test_after_the_contract_the_runtime_cannot_borrow_another_identity` |
| Historical evidence and tenant isolation preserved | **Proven.** The ten-table fingerprint is unchanged by a refused contract, a successful contract, the ordinary rollback, and the refused and the drilled emergency script. | `_fingerprint` assertions throughout the contract tests |

**Concurrency after revocation:** `test_concurrent_decisions_resolutions_and_nonce_retention`
runs in both modes. Six decisions on distinct reviews and three resolutions of distinct items
run at once while the DA prunes 200 expired nonces. Each decision and resolution is recorded
once, and the nonces go. `test_concurrent_decisions_on_one_review_record_exactly_one` also
runs after the contract.

### 8.3 CT-2: rollback redesigned

**Ordinary rollback is an application rollback. It keeps every restrictive privilege.**

- `migrations.FORWARD_COMPATIBLE` pins 0019 by version, name and exact SHA-256. A release that names it starts against a contracted database: `verify_schema` and `migrate` accept exactly that later migration and nothing else.
- This release names it and is the **compatible rollback target**. Redeploying it is the ordinary rollback: its migration job is a no-op, and the schema, every revoked privilege and every record stay as they are.
- A contract differing from the pin by even one byte stops that release (`SchemaVersionError`).
- `test_the_forward_compatibility_pin_matches_the_proposed_contract` ties the pin to the proposed file.

Tests: `test_the_ordinary_rollback_is_an_application_rollback_that_keeps_privileges` (identical privileges and records afterwards, and the runtime still cannot decide), and `test_a_release_refuses_a_contract_that_differs_from_the_pinned_one`.

**Fail-closed service recovery** (an unavailable or unhealthy DA, after the contract):

1. **Nothing to switch.** The Factory answers `503 decision_authority_unavailable` and records nothing. There is no runtime fallback at any privilege level. Pending reviews stay pending, and the runtime's expiry latch times them out as configured.
2. **Restore the DA** (restart the task, or redeploy the previous DA image). It needs only its decider credential, its trust document and its certificates. On start it beats, prunes and serves.
3. **Retries are safe.** The Factory retries with the same `request_id`. A decision committed before the outage is recognised and not recorded twice (`test_a_restarted_authority_recognises_its_committed_decision`).
4. **Check** with `panasa-db readiness` and the DA's `/v1/health`.

Proven end to end on both engines (`test_after_the_contract_an_outage_fails_closed_and_recovery_resumes`): outage gives 503 with the review still pending; restart; the same review is approved with evidence.

**The privilege-restoring script is separate and NOT approved.** It is now
`emergency_unapproved/d16c_db_0019_privilege_restore_UNAPPROVED.sql`, no longer under
`rollback/`, and is not a rollback path.

- It refuses unless the same transaction first sets `panasa.emergency_privilege_restore` to an approval reference (`test_the_emergency_privilege_restore_refuses_without_an_approval_reference`: nothing re-granted, records identical).
- Its effect is known in advance from a drill on a throwaway database: privileges come back, records are preserved, the ledger and enforcement are kept, and enforced tenants are still refused by `PD001` (`test_even_the_emergency_restore_leaves_enforced_tenants_protected`).
- Using it needs its own approval, which has not been requested.

### 8.4 SP-1: SPIFFE identity at a trusted sidecar

`panasa_decision_authority.identity_proxy` (stdlib asyncio and `ssl`, plus the
already-reviewed `cryptography`; **no new dependency**) is the DA task's only ingress.

**The authorised identity:**
- exactly one SPIFFE ID, `PANASA_IDP_AUTHORIZED_SPIFFE_ID`, of the form `spiffe://<trust-domain>/panasa/factory/<deployment>`;
- validated at start: lowercase trust domain, non-empty path, no `.`/`..` segments, query, fragment, port or user info. Otherwise the proxy refuses to start (status 3).

**Certificate validation:**
- **By TLS:** the client certificate chains to the SPIFFE trust bundle (`PANASA_IDP_TRUST_BUNDLE`) and is within its validity period. There is no handshake without one.
- **Then by the proxy, before a byte is forwarded:**
  - it is a leaf: `BasicConstraints` CA false, and no `keyCertSign` or `cRLSign`;
  - if an EKU is present, it includes `clientAuth`;
  - it has **exactly one** URI SAN, **byte-for-byte equal** to the authorised ID (a prefix, another path or another trust domain is refused).
- On refusal the connection is closed and the log gets a reason code (`unauthorised_spiffe_id`, `no_uri_san`, `multiple_uri_sans`, `svid_is_a_ca`, …), never data.

**Proxy-to-service trust:**
- The proxy presents a client certificate from a **task-local CA** that issues only that certificate. The DA pins that CA (`PANASA_DA_CLIENT_CA`).
- The proxy pins the DA's server CA (`PANASA_IDP_UPSTREAM_CA`).
- The proxy relays bytes unchanged and adds no header, so no header can confer identity. The decision itself is still authorised only by the signed operator assertion.

**Bypass prevention:**
- The DA's preflight now refuses any non-loopback listen address (names, even `localhost`, are not trusted), so only containers in the same task reach it.
- The Factory's SVID presented directly to the DA fails the handshake, because it is not from the task-local CA.
- An unreachable DA closes the connection (`upstream_unavailable`).

**Tests:** `decision-authority/tests/test_identity_proxy.py`, 25 tests:
- the authorised SVID reaches the DA and a real decision is recorded through it;
- 9 other identities never reach it: wrong ID, other trust domain, prefix, no URI SAN, two URI SANs, CA certificate, server-only EKU, correct ID from a rogue CA, no certificate;
- direct access with the Factory's SVID is refused;
- the upstream-down case fails closed;
- 4 non-loopback listen addresses are refused;
- 9 invalid configured IDs are refused.

**Still open (local limitation):** SVID issuance and rotation (SPIRE or an equivalent workload-identity provider) are not part of this repository. The proxy reads its files at start, so rotation needs a restart until it watches them. This is production adapter work, kept open with the other production-validation items.

### 8.5 PS-1: RAG removed from the DA

- providers-postgres no longer depends on `panasa-rag-engine`; it is the optional extra `knowledge`.
- Components that use the knowledge index take it explicitly: providers-local's `postgres` extra and the control plane.
- The DA's lock has no RAG engine (33 packages). Its isolation test now asserts that `panasa-rag-engine` is **absent**, in addition to the Harness, model gateway, LangGraph, LiteLLM, boto3 and HTTP clients.
- The start-up refusal on a loaded forbidden module is unchanged.
- No model, Harness or external tool executor is initialised: `test_the_service_loads_none_of_them` starts the real service and inspects its loaded modules.

### 8.6 Clean installation, migration, cut-over and rollback

**Clean installation:**
- Every throwaway database is created from the container's provisioning file plus the bundled migrations 0001–0018.
- The cut-over runs through security administration (`runtime_recorded → authority_enabled → authority_enforced`, with a heartbeat).
- Then the proposed contract.
- Then the ordinary rollback, or the refused and drilled emergency script.

**Pre-0014 and earlier history:** covered by `test_decision_authority_migration.py` (migration, cut-over, downgrade and the M1 rollback preserve every row).

### 8.7 Gate on the final tree

One full gate through `deploy/local/run_gate.py`: the cluster lock was held throughout, no
host stall occurred, and it passed first time (`evidence/d16c_db/gate_run_final_decisions.txt`,
`tracing_on_classification_final_decisions.json`).

| Package | Result | Change vs `eba70de` |
|---|---|---|
| runtime-core | 1606 passed | = |
| rag-engine | 65 passed | = |
| agent-harness | 573 passed, 3 skipped | = |
| model-gateway | 109 passed | = |
| providers-local | 107 passed | = |
| providers-aws | 170 passed, 3 skipped | = |
| langgraph-adapter | 42 passed | = |
| runtime | 96 passed | = |
| decision-authority | 66 passed | +46: the suite again after the contract (19), the concurrency and prune tests, and the identity proxy (25) |
| control-plane | 184 passed, 1 skipped | +4: after the contract, and outage recovery, on both engines |
| providers-postgres | 434 passed | +21: inventory, identity borrowing, late-tenant prune, rollback, emergency script, readiness, CLI |
| harness on LangGraph | 576 passed (517 graph invocations, 0 outbound attempts) | = |
| tracing-on | 285 failed, all 285 explained by the tracing refusal, 0 unexplained | = |

The skips are unchanged and environmental (as listed in earlier gates).

**Migration evidence:**
- 0018 is bundled and applied in every throwaway database of this gate.
- 0019 was applied only to throwaway databases created by the tests, each dropped afterwards. It was never applied to the shared `panasa` database or anything else.

**Environment note:** while preparing this step, an exact `uv sync` of the runtime environment stripped its optional extras (postgres, langgraph). The control-plane tests then failed to start runtimes (`postgres_backend_not_installed`). The environment was restored with `uv sync --offline --all-extras`. This was not a code change; the lock files are the reviewed PS-1 relock.

### 8.8 Open, and the request

Open, unchanged: K-1, K-2, F-3, production adapter validation (including SVID issuance and
rotation), real-VPC validation, H-6 (enabled) and O1. Nothing here claims production
readiness.

**Final approval is requested before activating the global switch:** bundling 0019
unchanged (its checksum is pinned) and applying it anywhere beyond a throwaway local
database. Until then it is applied nowhere shared.


---

## 9. Controlled activation (2026-11-06/07)

Conditional approval was given for isolated integration validation only. 0019 is now **bundled and gated**
(`migrations/0019_decision_authority_contract.sql`, unchanged, checksum
`c251570c…077d`): only `panasa-db migrate --activate decision_authority_contract` applies it.
It was activated only on disposable databases. The full evidence, the privilege diff and finding ACT-1
are in `D16C_DB_0019_ACTIVATION_REPORT.md`. Activation in any persistent environment needs
separate approval.

**ACT-1 (2026-11-07):** fixed with option 2 and the new routine migration 0020, which persists the original agent version on attempts and items. See the activation report, revision 2, §6. The gating rule changed: a non-activated gated migration is now skipped, not a stop. Persistent activation still needs separate approval.
