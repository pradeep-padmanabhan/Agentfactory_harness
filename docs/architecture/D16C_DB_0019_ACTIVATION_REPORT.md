# D16-C D-B — Migration 0019 Controlled Activation Report

**Revision 2 (2026-11-07):** finding ACT-1 is fixed (option 2, conditions as approved), and
every activation test was repeated. New in this revision: §6 (ACT-1), migration 0020, the
amended gating rule (§2), and the rollback consequences of 0020 (§9).

**Scope:** isolated integration validation only. Migrations 0019 and 0020 were applied
**only to disposable databases** that the tests created and then dropped; neither was applied to any
shared, development, staging, customer or production database. The emergency
privilege-restoring script was **not executed**. Nothing was pushed, merged or deployed. The
protected UI is unchanged.

Evidence: `evidence/d16c_db/activation_0019/clean_install.json` and
`populated_activation.json`, written by `packages/providers-postgres/tests/test_contract_activation.py`
(`PANASA_ACTIVATION_EVIDENCE`). The full gates: `evidence/d16c_db/gate_run_act1.txt` (this
revision) and `gate_run_activation.txt` (revision 1).

---

## 1. Exact checksum

| | Value |
|---|---|
| File | `providers-postgres/src/panasa_providers_postgres/migrations/0019_decision_authority_contract.sql` |
| SHA-256, bytes on disk | `c251570c252ee4bfaa30bdcc5c486731f5df68aab2e2a48fe2322f1b6fc9077d` |
| SHA-256, as the runner computes it | `c251570c252ee4bfaa30bdcc5c486731f5df68aab2e2a48fe2322f1b6fc9077d` |
| Reviewed in commit | `b015097` (identical; unchanged again in this revision) |
| Pinned in code | `migrations.GATED[19]` and `FORWARD_COMPATIBLE[19]` |
| Recorded in the ledger after activation | `[19, "decision_authority_contract", c251570c…077d]` |

**The header of 0019 is historical text.** It still reads "0019 DRAFT, NOT BUNDLED … lives outside migrations/". It described the file as it was reviewed (in `proposed/`). It is **not** current: 0019 is now bundled and gated (§2). The file is not edited to correct it, because its checksum is pinned and reviewed.

**Guards:**
- A gated file that differs from the pin is refused before anything is applied (`test_activation_refuses_an_unknown_name_or_an_altered_gated_file`).
- A ledger entry with another checksum stops every release (`test_a_release_refuses_a_contract_that_differs_from_the_pinned_one`).

## 2. Bundling: gated activation

0019 is in the normal sequence, numbered, checksummed and ordered. It is applied **only** by `panasa-db migrate --activate decision_authority_contract`.

**Amended for ACT-1:** a routine run now **skips** a non-activated gated migration and applies the ungated ones after it. Before, it stopped at the gate. Without this change, 0020 could never reach a database where 0019 is not activated.

| Rule | Detail |
|---|---|
| What services accept | The full schema, or the full schema minus not-yet-activated gated migrations |
| What is refused | A gap in ungated migrations, an unknown migration, or a changed checksum. All still stop everything. |
| Constraint on authors | A gated migration must not depend on, or be depended on by, the migrations after it |
| Why 0019 and 0020 are independent | 0020 only adds columns, triggers, a policy and a decider SELECT grant. 0019 only revokes runtime privileges and adds a CHECK. Activation after 0020 is tested on both databases (§3, §4). |
| CLI output | `gated 0019_decision_authority_contract: activated` or `NOT activated`, read from the ledger |

Tests:
- `test_0019_is_bundled_gated_and_pinned_to_the_reviewed_checksum` (the routine set is 0001–0018 plus 0020)
- `test_a_routine_run_never_activates_and_activation_is_explicit`

## 3. Clean disposable database

Every step was run through the real CLI.

| Step | Login | Command | Exit | Output |
|---|---|---|---|---|
| 1 | migrator | `panasa-db migrate` | 0 | `applied=[1..18, 20] schema_version=0020`, `gated 0019…: NOT activated` |
| 2 | migrator | `migrate --activate decision_authority_contract` | **2** | `0019_decision_authority_contract failed: CheckViolationError` (no active key); ledger unchanged |
| 3 | security admin | `register-key` | 0 | `registered …` |
| 4 | security admin | `readiness` | 0 | `tenants=0 not_ready=0`, `contract_precondition=met` |
| 5 | migrator | `migrate --activate decision_authority_contract` | 0 | `applied=[19]`, `gated 0019…: activated` |
| 6 | migrator | `migrate` | 0 | `applied=[]` |

After step 6 the ledger holds 0001–0020, and its 0019 row carries the reviewed checksum.

## 4. Populated disposable database: history and readiness

| Tenant | Records |
|---|---|
| `tenant-mig` | Seeded at schema 0013, before evidence existed: approved, rejected, pending and timed-out reviews; an executed and an open reconciliation item; a nonce; a duplicate approval. Cut over later; its legacy snapshot lists the 3 unevidenced records. |
| `tenant-act-1`, `tenant-act-2` | A runtime-recorded approval and rejection with evidence, and a pending review. **New:** an unknown tool outcome of version 1, opened before activation, with that version's stored definition. Then `authority_enabled`, a Decision Authority approval, and `authority_enforced`. |

**Readiness:**

| Moment | `panasa-db readiness` | `migrate --activate` |
|---|---|---|
| `tenant-mig` has no heartbeat | exit 4: `tenant-mig … NOT READY (no decision-authority heartbeat in the last 300 seconds)` | exit 2; nothing applied |
| After its decider login beat | exit 0: all three tenants ready, `contract_precondition=met` | (activation then proceeds) |

## 5. Runtime privilege diff (unchanged by ACT-1)

**Before activation** the runtime held exactly 21 decision-writing privileges:

| Table | Privileges held |
|---|---|
| `reviews` | UPDATE `decided_by`, `decision_token` |
| `reconciliation_items` | UPDATE `resolution`, `resolved_by`, `resolved_at` |
| `operator_decision_evidence` | INSERT on 10 columns |
| `operator_assertion_nonces` | INSERT, DELETE |
| `review_grants` | SELECT on 4 columns |

**After activation:**

| | Count |
|---|---|
| Forbidden privileges held | **0** |
| Privileges revoked | exactly those **21** (the same set as revision 1) |
| Privileges granted | **none** |

**Runtime `SECURITY DEFINER` functions are unchanged:** `append_audit_event` (it writes only the runtime's own audit chain), `session_tenant`, `session_workload`, `decision_enforcement_state` and `signing_key_status` (all four read-only).

**0020 grants the runtime nothing.** Its INSERT on `tool_attempts` and `reconciliation_items` is table-level, so it covers the new column.

The inventory check also catches a forbidden privilege granted on a single column of a forbidden table, not only on the whole table. The raw-SQL refusals (10 statements) and the identity-borrowing refusals (8 attempts) are as in revision 1.

## 6. ACT-1: reconciliation resolutions through the Decision Authority

### 6.1 Cause

- The Decision Authority bound a resolution to a version listed in `panasa.approved_agents`.
- That table holds **delegation** approvals only: the Factory never lists a deployed agent's own version there.
- Worse, no table recorded the version a tool call actually ran under. `tool_attempts` and `reconciliation_items` had no version column. The only trace was an optional `runtime_version` field inside the hash-chained audit events.

So a resolution through the Factory for an enforced tenant failed closed (`identity_binding_mismatch`).

### 6.2 Selected design (option 2, with the approved conditions)

| Condition | How it is met |
|---|---|
| 1. Use the original version persisted with the item and its attempt | **Migration 0020.** `tool_attempts.agent_version` is written once by the runtime, from its own verified definition (`PgToolJournal(runtime_version=…)`), when the attempt starts. `reconciliation_items.agent_version` is set **by a database trigger** when the item is opened: from the linked attempt, else the linked review. |
| 2. Do not require `approved_agents` | The Decision Authority no longer reads it for resolutions. Its `approved_version` and `item_exists` store methods were removed. |
| 3. Validate against the original definition and execution identity | The Decision Authority loads the Factory's stored `DefinitionArtifact` for (tenant, agent, persisted version). It re-checks the artifact's self-consistency on parsing (identity, and definition hash recomputed from the definition), its identity, and its hash against the stored `definition_hash`. The persisted version must also agree with the attempt row and the review row. |
| 4. Bind the assertion to tenant, agent, version, run, tool, item and decision | `check_binding` with all seven taken from the database. The Factory signs exactly those values: it reads them with its own login, needs no running runtime, and checks the grant and separation of duties for **that** version before signing. |
| 5. Never accept the version from caller input | The request body has no version field; an extra field is refused (422). The item's version is set by the trigger, which discards whatever the inserting caller supplies. Both versions are immutable for every **application role** (runtime, decider, Factory, schema owner), enforced by privileges, row security and a trigger. *(Corrected 2026-11-08: a PostgreSQL superuser can disable triggers, so superuser access is outside this guarantee and is controlled separately; see `D16C_DB_0019_DEV_ACTIVATION.md` §4.1. The header comment of 0020 still says "for every role"; it is not edited, because `b2accf0`, the accepted rollback target, carries that exact file.)* |
| 6. Preserve historical and retired versions | Binding and signing need only the stored rows. An item of a retired version is resolved with no runtime of that version running. |
| 7. Grants, separation of duties, expiry, replay and revocation | Unchanged, now evaluated for the persisted version: current grant `version IN (0, v)`, the initiator, the assertion lifetime, the single-use nonce, and K-2a key status. |
| 8. Fail closed | Each failure gets a fixed code, and nothing is signed or recorded. `item_version_missing`: before 0020, or attempt and review disagree. `item_version_inconsistent`. `item_version_unregistered`: no stored definition. `item_version_unverifiable`: tampered or mismatched artifact. |

The runtime-recorded path, for tenants not yet cut over, is unchanged.

### 6.3 Code changes

| Area | Change |
|---|---|
| `migrations/0020_reconciliation_versions.sql` (new, routine) | Version columns, the derivation trigger, immutability triggers, and the decider's SELECT on the five needed `agent_versions` columns, with an own-tenant policy |
| `migrations.py` | The gated skip rule (§2); `routine()` |
| `tool_journal.py` | Both attempt inserts record `agent_version` |
| `decision_authority.py` | `item_binding()` with the four refusal codes; approved-version lookups removed |
| `decision-authority/app.py` | Resolutions bind via `item_binding` (version, run, tool); 409 with the code on an unverifiable binding |
| `control-plane/proxies.py` | Enforced tenants: `_resolve_via_authority` reads the item binding from the database; separation and grant are checked for that version; signs version, run and tool; a resolved item gets 409 `already_resolved`, an unversioned one 409 `item_version_missing` |
| `control-plane/supervisor.py` | `operator_assertion_for(tenant, agent, version, …)`, for a version that need not be running |
| `cli.py` | The gate status line reads the ledger |

### 6.4 Regression results

| Required test | Where | Result |
|---|---|---|
| Normal deployed-agent reconciliation after 0019 | control-plane, both engines | 200, recorded once with the run's version; a second request is 409 |
| Older-version reconciliation | DA suite (both modes) | each version's item binds only to its own version |
| Agent upgraded between the tool call and reconciliation | control-plane, both engines | v1 item resolved under v1 with v1 **retired** (stopped); v2 item under v2 |
| Missing and mismatched versions | DA suite; providers-postgres; control-plane | `item_version_missing`, `item_version_unregistered`, `item_version_unverifiable` (3 tamper cases), `item_version_inconsistent`; nothing recorded |
| Cross-tenant and cross-agent | DA suite; providers-postgres | 404 or no binding; nothing recorded |
| Forged version in the request or the assertion | DA suite | body version gives 422; assertion with another version, run or tool gives 403 `identity_binding_mismatch` |
| Concurrent resolution and replay | DA suite (both modes) | exactly one 200 out of 6; replay 401 `identity_assertion_replayed`; the same request retried is recognised |
| Decision Authority outage and recovery | control-plane, both engines | 503, nothing recorded; after restart 200 |
| Original decision and audit preserved | DA suite; activation test | item keeps its version; `resolved_by` is the human; the audit event carries `runtime_version` = the original version |
| Item version derived only by the database, and immutable | providers-postgres | a forged insert value is discarded; updates refused for runtime, decider, Factory and the schema owner (a plain superuser UPDATE also meets the trigger, but a superuser can disable it: outside the guarantee) |
| Both execution engines | control-plane | every Factory test is parametrised local and LangGraph |
| After activation, populated database | activation test | an item opened **before** activation resolved after it through the decider login, bound to version 1 |

### 6.5 Remaining risks, and the data migration reported separately

- **Items opened before 0020 have no persisted version.** The Decision Authority and the Factory refuse them (`item_version_missing`). A **backfill is not part of this change** and needs separate approval. It could derive the version from the hash-chained audit event of the attempt (`runtime_version`, present when the runtime ran with a version), and must fail closed where none exists. Nothing in a persistent environment was inspected, so the number of such items is unknown.
- **The runtime self-reports its version**, as it already does for `reviews.agent_version`. A compromised runtime login could record a wrong version for its own new attempts. It still cannot change any version once written, write another tenant's, or authorise a decision. The version must also exist with a verified stored definition.
- **The stored definition is integrity-checked, not signature-checked.** Its hash is recomputed and compared, but the customer's activation signature is not verified by the Decision Authority, which does not hold the customer's signing key. The Factory login can still update `agent_versions`, as it always could.
- **Rollback reach** (§9): releases before 0020 can no longer start on a database that has it.

## 7. Concurrency, replay, retention, expiry, revocation, outage

The whole Decision Authority suite runs in two modes: before the contract and **after 0019 is activated** (30 tests per mode; with 25 identity-proxy and 3 isolation tests, 88 in all). It covers:
- concurrent decisions;
- decisions, resolutions and nonce retention running together;
- replay and lost-acknowledgement recovery;
- expired assertions and key revocation;
- per-tenant nonce cleanup, rejection, and restart recovery;
- the ACT-1 cases in §6.4.

## 8. Preservation and tenant isolation

- **Ten-table fingerprint** (reviews, items, evidence, nonces, enforcement and history, legacy snapshot, keys, audit events and chain heads): identical across activation, the refused runtime decision and the rollback.
- **Pre-0014 history:** identical.
- **Tenant isolation:** each runtime login sees only its own tenant's reviews, before and after activation.

## 9. Fail-closed application rollback, without restoring privileges

On the activated, populated database:

| Check | Result |
|---|---|
| Release `b015097` (0001–0018) | **refuses to start**: `database has migration 0019 that this release does not know` |
| Release `f6512d6` (0001–0019, 0019 gated) | **refuses to start**: `database has migration 0020 that this release does not know` |
| A build of this release | migration job applies nothing; `verify` exit 0, `gated 0019…: activated` |
| Runtime privileges | identical before and after; none restored |
| Records | identical |
| The runtime | still cannot decide |

**Changed in this revision:** rolling back to a release before 0020 is no longer possible. That is the forward-only rule for an applied migration. The ordinary rollback target is now any build of this release or later.

The emergency privilege-restoring script was **not executed**. The tests check it statically and run its guard block alone, which refuses without an approval reference.

## 10. Gate on the final tree

Gates run through `deploy/local/run_gate.py`, each holding the cluster lock throughout, with no host stall.

**Attempt 1 failed.** The evidence is retained (`evidence/d16c_db/gate_run_act1_attempt1_failed.txt`, `…_failure.txt`).
- `test_the_runtime_role_holds_no_indirect_route` found that my two new 0020 trigger functions kept PostgreSQL's default PUBLIC EXECUTE. The runtime could therefore call them directly.
- They are invoker-rights and confer nothing the runtime lacks, but the project rule is that the runtime may execute only allowlisted functions.
- **Fix:** `REVOKE ALL … FROM PUBLIC` on both. This is the existing convention (0011, 0014), and triggers fire without the caller holding EXECUTE.
- 0020 had never been applied to a persistent database, so it was corrected in place, and the activation evidence was regenerated.

**Attempt 2 passed** (`evidence/d16c_db/gate_run_act1.txt`, `tracing_on_classification_act1.json`).

| Package | Result | Change vs `f6512d6` |
|---|---|---|
| runtime-core | 1606 passed | = |
| rag-engine | 65 passed | = |
| agent-harness | 573 passed, 3 skipped | = |
| model-gateway | 109 passed | = |
| providers-local | 107 passed | = |
| providers-aws | 170 passed, 3 skipped | = |
| langgraph-adapter | 42 passed | = |
| runtime | 96 passed | = |
| decision-authority | 88 passed | +20: the ACT-1 binding, forgery, version, cross-agent, concurrency and audit cases, in both modes |
| control-plane | 194 passed, 1 skipped | +6: an upgraded agent with its old version retired, a missing version, and a resolution outage, each on both engines |
| providers-postgres | 452 passed | +13: the database-level ACT-1 tests (derivation, forgery, immutability, binding refusals, isolation); the approved-version store test replaced |
| harness on LangGraph | 576 passed, 0 outbound attempts | = |
| tracing-on | all 285 failures explained by the tracing refusal | = |

The skips are unchanged and environmental. During this work Docker Desktop stopped twice. The affected targeted runs failed with connection errors only, and were rerun after a restart.

## 11. Remaining production dependencies (still open)

- **Activation in any persistent environment:** needs your separate approval.
- **Backfill of pre-0020 reconciliation items** (§6.5): reported separately; not performed.
- **K-1, K-2, F-3, H-6 (still enabled) and O1.**
- **Production adapter validation**, including SVID issuance and rotation for the identity proxy.
- **Real-VPC validation.**

None of these is marked complete. Nothing here claims production readiness.

---

**Follow-up (2026-11-08):** isolated persistent development activation, the read-only backfill assessment and the two security corrections are in `D16C_DB_0019_DEV_ACTIVATION.md`.
