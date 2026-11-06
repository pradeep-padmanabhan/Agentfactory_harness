# D16-C D-B — Migration 0019 Controlled Activation Report

**Scope:** isolated integration validation only (decision of 2026-11-06). Migration 0019 was
activated **only on disposable databases** that the tests created and then dropped. It was not applied to any shared, development,
staging, customer or production database. The emergency privilege-restoring script was
**not executed**. Nothing was pushed, merged or deployed. The protected UI is unchanged.

Evidence: `evidence/d16c_db/activation_0019/clean_install.json` and
`populated_activation.json`, written by `packages/providers-postgres/tests/test_contract_activation.py`
(`PANASA_ACTIVATION_EVIDENCE`). The full gate is in `evidence/d16c_db/gate_run_activation.txt`.

---

## 1. Exact checksum (item 1)

| | Value |
|---|---|
| File | `providers-postgres/src/panasa_providers_postgres/migrations/0019_decision_authority_contract.sql` (moved unchanged from `proposed/`, `git mv`) |
| SHA-256, bytes on disk | `c251570c252ee4bfaa30bdcc5c486731f5df68aab2e2a48fe2322f1b6fc9077d` |
| SHA-256, as the runner computes it (line endings normalised) | `c251570c252ee4bfaa30bdcc5c486731f5df68aab2e2a48fe2322f1b6fc9077d` |
| Reviewed in commit | `b015097` (same hash computed from `git show b015097:…`; `git diff b015097` on the file is empty) |
| Pinned in code | `migrations.GATED[19]` and `FORWARD_COMPATIBLE[19]` |
| Recorded in the ledger after activation | `[19, "decision_authority_contract", c251570c…077d]` |

**Not a single byte was modified, including the header.** The header still says "DRAFT, NOT
BUNDLED". Correcting that comment would change the checksum, so it was left as reviewed.

**Guards:**
- A gated file that differs from the pin is refused by the runner, before anything is applied (`MigrationChecksumError`, `test_activation_refuses_an_unknown_name_or_an_altered_gated_file`).
- A ledger entry with any other checksum stops both this release and the previous one (`test_a_release_refuses_a_contract_that_differs_from_the_pinned_one`).

## 2. Bundling: gated activation (item 2)

You chose this over plain bundling. Plain bundling would have made every routine `migrate` attempt the contract, and every service of this release refuse a database without it.

- **0019 is in the normal sequence:** numbered, checksummed and ordered after 0018.
- **A routine `panasa-db migrate` stops before it.** It is applied only by `panasa-db migrate --activate decision_authority_contract`. A routine run afterwards is a no-op.
- **Services accept a schema at 0018 (not activated) or at 0019 (activated).** Nothing else is accepted: a gap, an unknown later migration or a changed checksum still stops everything.
- **The previous release** (`b015097`: 0001–0018, with 0019 pinned as forward-compatible) also starts against an activated database. It is the ordinary rollback target (§8).
- **CLI:** `panasa-db migrate` and `verify` now print `gated 0019_decision_authority_contract: activated | NOT activated`.

Tests: `test_0019_is_bundled_gated_and_pinned_to_the_reviewed_checksum`,
`test_a_routine_run_never_activates_and_activation_is_explicit`.

## 3. Clean disposable database (item 3)

Run through the real CLI, as an operator would:

| Step | Login | Command | Exit | Output |
|---|---|---|---|---|
| 1 | migrator | `panasa-db migrate` | 0 | `applied=[1..18] schema_version=0018`, `gated 0019…: NOT activated` |
| 2 | migrator | `panasa-db migrate --activate decision_authority_contract` | **2** | `migration 0019_decision_authority_contract failed: CheckViolationError` (no active signing key); ledger still 18 |
| 3 | security admin | `panasa-db register-key …` | 0 | `registered …` |
| 4 | security admin | `panasa-db readiness` | 0 | `tenants=0 not_ready=0`, `contract_precondition=met` |
| 5 | migrator | `panasa-db migrate --activate decision_authority_contract` | 0 | `applied=[19] schema_version=0019`, `gated 0019…: activated` |
| 6 | migrator | `panasa-db migrate` | 0 | `applied=[] schema_version=0019` |

A clean install is therefore a **two-step** activation: register a signing key, then activate.

`panasa-db readiness` was corrected to mirror the migration exactly. With no tenants, the precondition is met, as the migration sees it. The CLI had previously reported NOT MET in that case.

## 4. Populated disposable database: history, then readiness (items 3 and 4)

Representative history, written in the order it would have happened:

| Tenant | Records |
|---|---|
| `tenant-mig` | Seeded at schema 0013, before evidence existed: approved, rejected, pending and timed-out reviews; an executed and an open reconciliation item; a nonce; a duplicate approval. Cut over later; its legacy snapshot lists the 3 unevidenced decisions and resolutions. |
| `tenant-act-1`, `tenant-act-2` | Runtime-recorded approval and rejection, with evidence (pre-cut-over path); a pending review; then `authority_enabled`, a Decision Authority approval, then `authority_enforced`. |

In total: 12 reviews, 2 reconciliation items, 6 evidence rows, 7 nonces, 3 legacy-snapshot rows, 3 enforcement records with 6 history rows, 6 audit events (2 chains), 1 signing key.

**Readiness before activation:**
- **Refused while one tenant had no heartbeat:**
  - `panasa-db readiness` exited **4**: `tenant=tenant-mig … heartbeat_age_s=none NOT READY (no decision-authority heartbeat in the last 300 seconds)`, `tenants=3 not_ready=1`, `contract_precondition=NOT MET`.
  - `migrate --activate` at the same moment exited **2**, and the ledger stayed at 18.
- **After that tenant's decider login beat:** readiness exited 0, all three tenants `ready`, `contract_precondition=met`.

## 5. Runtime privilege diff (item 5)

The general runtime role's privileges were read from the catalog ACLs (table, column and `SECURITY DEFINER` EXECUTE) before and after activation.

**The 21 decision-writing privileges the runtime held before activation:**

| Object | Privileges |
|---|---|
| `reviews` | UPDATE `decided_by`, `decision_token` |
| `reconciliation_items` | UPDATE `resolution`, `resolved_by`, `resolved_at` |
| `operator_decision_evidence` | INSERT on 10 columns (`tenant_id`, `agent_id`, `issuer`, `nonce`, `action`, `resource`, `subject`, `decision`, `key_id`, `assertion`) |
| `operator_assertion_nonces` | INSERT, DELETE |
| `review_grants` | SELECT on 4 columns (`tenant_id`, `user_id`, `agent_id`, `version`) |

**After activation:**

| | Result |
|---|---|
| Forbidden privileges held | **0** |
| Revoked by activation | exactly those **21** |
| Granted by activation | **none** |
| `SECURITY DEFINER` functions still executable by the runtime | `append_audit_event` (its own audit chain only), `session_tenant`, `session_workload`, `decision_enforcement_state`, `signing_key_status` (all read-only); unchanged and reviewed |
| What the runtime keeps | creating reviews, the expiry latch (`status`, `decided_at`), claims, opening items, lookups, tool attempts |

**Defect found and fixed in my own check:**
- The forbidden list named some privileges at table level, but the runtime held them **column by column**: evidence INSERT, and `review_grants` SELECT. The earlier inventory test therefore did not count those before activation.
- After activation nothing remained either way, but the check would not have caught a column-level grant left behind.
- Fix: a table forbidden as a whole now matches the same privilege on any of its columns. `reviews` and `reconciliation_items` are the exception, because they legitimately keep their status, claim and lookup columns; their decision columns are listed one by one.

**Raw SQL with the runtime credential after activation** (contract tests):
- 10 decision, resolution, evidence, nonce and grant statements are refused.
- 8 attempts to borrow another identity are refused: `SET ROLE` to the decider, owner or security administration; `SET SESSION AUTHORIZATION`; calling their functions with `app.workload='decider'`.
- In the populated database, the runtime's own decision path refuses for an enforced tenant, and nothing is recorded.

## 6. Factory → Decision Authority after activation (item 6)

Real Factory, real runtimes, real Decision Authority process. Every check below passed on **both engines** (local and LangGraph), on a database where 0019 was activated (`control-plane/tests/test_decision_authority_routing.py`):

| Check | Result |
|---|---|
| Approval | 200, recorded with evidence, `decided_by` = the reviewer |
| Duplicate approval | 409 `review_already_decided`, nothing recorded twice |
| Rejection | 200, recorded with evidence; a later approval is 409 |
| Reconciliation resolution | **see finding ACT-1**: refused as deployed today (fail closed); recorded exactly once when the agent version is Factory-approved; a second resolution is 409 |
| Runtime route for an enforced tenant | 410 `decision_authority_required` |
| Decision Authority down | 503 `decision_authority_unavailable`, nothing recorded; after restart the same review is approved |

### Finding ACT-1: resolutions through the Factory are refused for a normally deployed agent

**What happens:**
- The Decision Authority binds a resolution to an agent version recorded as Factory-approved in `panasa.approved_agents`.
- The Factory writes that table only for **delegation pins**. It never records a deployed agent's **own** version there (`supervisor._approve_pins`).
- So `POST /api/v1/agents/{id}/reconciliations/{item}/resolution` for an enforced tenant returns **403 `identity_binding_mismatch`**. The failure is closed: nothing is recorded.

**Before ACT-1:** this never showed, because every Decision Authority test seeds `approved_agents` itself, and no earlier test resolved through the Factory after cut-over.

**Impact:** for an enforced tenant, an unknown tool outcome cannot be resolved by a human through the Factory until this is fixed. Review approvals and rejections are not affected, because they bind to the version recorded on the review row.

**Not changed here:** the fix is a change to which component is the authority for approved versions. It is your decision, not something to slip into an activation step. Two options:
- (a) The Factory records each deployed version as approved.
- (b) The Decision Authority binds a resolution to the version recorded on the attempt or item row, as it does for reviews.

The test documents both sides: refused as deployed today, and recorded exactly once once the version is approved through the Factory's own login.

## 7. Concurrency, replay, retention, expiry, revocation, outage (item 7)

The whole Decision Authority suite runs in two modes: the per-tenant cut-over, and again **after 0019 has been activated** (`decision-authority/tests/test_decision_authority.py[contracted]`).

| Property | Test | Result after activation |
|---|---|---|
| Concurrent decisions on one review | `test_concurrent_decisions_on_one_review_record_exactly_one` | exactly one recorded |
| Concurrent decisions, resolutions and nonce retention together | `test_concurrent_decisions_resolutions_and_nonce_retention` | 6 decisions and 3 resolutions, each once; 200 expired nonces pruned |
| Replay (same assertion, another request) | `test_a_verified_decision_is_recorded_once_and_a_lost_acknowledgement_is_recognised` | 401 `identity_assertion_replayed`; the same request retried is recognised |
| Expired assertion | `test_an_assertion_for_anything_else_is_refused_and_nothing_is_recorded[exp]` | 401, nothing recorded |
| Key revocation | `test_a_revoked_key_is_refused_at_the_next_decision` | refused at the next decision, though the key is still in the trust document |
| Nonce cleanup by the Decision Authority, per tenant | `test_the_running_authority_prunes_its_tenants_long_expired_nonces` | expired nonces pruned; recent ones and other tenants' kept |
| Rejection | `test_a_rejection_is_recorded_once_and_cannot_be_turned_into_an_approval` | recorded once; a later approval is 409 |
| Outage and restart | `test_a_restarted_authority_recognises_its_committed_decision`; Factory-level outage in §6 | committed decision recognised after restart; 503 during the outage |

## 8. Preservation and tenant isolation (item 8)

**Records** (populated database):
- An order-independent fingerprint of every row of the ten decision-related tables was **identical** before and after activation, after the refused runtime decision, and after the rollback. The tables are reviews, reconciliation items, evidence, nonces, enforcement and its history, the legacy snapshot, signing keys, audit events and audit chain heads.
- The pre-0014 history, fingerprinted over the 0013 columns, was identical.

**Tenant isolation:** each tenant's runtime login sees only its own tenant's reviews, identically before and after activation (`tenant-act-1` 4, `tenant-act-2` 4, `tenant-mig` 4, and nothing of the others).

## 9. Fail-closed application rollback, without restoring privileges (item 9)

On the activated populated database:

| Check | Result |
|---|---|
| The previous release's migration job (`b015097`, 0001–0018) | applied **nothing** |
| The previous release's schema check | accepted the activated schema (version 19) |
| This release's `panasa-db verify` | exit 0, `gated 0019…: activated` |
| Runtime privileges | **identical** before and after the rollback; none restored |
| Records | identical |
| The runtime | still cannot decide (§5) |

The privilege-restoring emergency script was **not executed**. Since this decision, the tests no longer execute it, not even on a throwaway database:
- the earlier "drill" test was **removed**;
- a static test checks that the script's first statement is the approval guard, with no GRANT, REVOKE, policy or ALTER before it;
- only the guard block, extracted on its own, is run, and it refuses without an approval reference.

The fail-closed service recovery after activation (Decision Authority down: 503, nothing recorded; restart; resume) is in §6.

## 10. Gate on the final tree

One full gate through `deploy/local/run_gate.py`. The cluster lock was held throughout, there was no host stall, and it passed first time (`evidence/d16c_db/gate_run_activation.txt`, `tracing_on_classification_activation.json`). Before it, Docker Desktop had stopped overnight and was restarted; a targeted test run during that outage failed with connection errors only, and was rerun cleanly.

| Package | Result | Change vs `b015097` |
|---|---|---|
| runtime-core | 1606 passed | = |
| rag-engine | 65 passed | = |
| agent-harness | 573 passed, 3 skipped | = |
| model-gateway | 109 passed | = |
| providers-local | 107 passed | = |
| providers-aws | 170 passed, 3 skipped | = |
| langgraph-adapter | 42 passed | = |
| runtime | 96 passed | = |
| decision-authority | 68 passed | +2: rejection, in both modes |
| control-plane | 188 passed, 1 skipped | +4: rejection and reconciliation resolution after activation, on both engines |
| providers-postgres | 439 passed | +5: three gated-migration tests and two activation tests (+5); the emergency-script drill and the run of the whole script were replaced by a static guard check and a guard-only run (net 0) |
| harness on LangGraph | 576 passed, 0 outbound attempts | = |
| tracing-on | all 285 failures explained by the tracing refusal | = |

The skips are unchanged and environmental.

## 11. Remaining production dependencies (still open)

- **Activation in any persistent environment** (shared development, staging, customer, production): needs your separate approval.
- **ACT-1** (§6): needs your decision before Factory reconciliation resolutions work for enforced tenants.
- **K-1** (KMS signing) and **K-2** (SSM trust distribution).
- **F-3.**
- **Production adapter validation**, including SPIFFE SVID issuance and rotation for the identity proxy (SP-1).
- **Real-VPC validation.**
- **H-6** (still enabled) and **O1.**
- The 0019 header comment still reads "DRAFT, NOT BUNDLED". It is kept for checksum identity; any correction would need a new forward migration, or a re-review and re-pin.

None of these is marked complete. Nothing here claims production readiness.
