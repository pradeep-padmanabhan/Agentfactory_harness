# D16-C security gate after migration 0022: B-1, E-1, C-1, D-1

**Date:** 2026-11-10. **Base:** `86fe1b1`. **Branch:** `p0/runtime-delegation-slice` (local commits only).

**Instruction implemented:** "D16-C — Next Security Gate After Migration 0022", priorities 1–4.

**Not done, as instructed:**
- nothing pushed, merged or released;
- no AWS deployment;
- no persistent database migrated (0023 exists only on disposable databases);
- no persistent cluster permissions changed;
- no protected UI changes;
- no synthetic customer approvals in any persistent environment;
- trust v2 not connected to the live Decision Authority.

**Still open:** K-1, K-2, F-3, H-6, O1, PV-K1 and real-VPC validation.

**Not claimed:** production readiness.

---

## 1. B-1 revocation readiness

### 1.1 Contract (written before implementation)

`D16C_B1_REVOCATION_CHECKPOINT_CONTRACT.md` covers:
- customer authority and signing keys;
- tenant and environment binding;
- the monotonic sequence;
- cryptographic binding to the complete revocation state;
- freshness (60 min default, 24 h maximum) and a publication cadence of at least every 15 minutes, plus immediately after a revocation;
- missing, stale, conflicting and incomplete handling;
- historical effective-time semantics;
- key retirement versus compromise.

### 1.2 Implementation

| Part | Change |
|---|---|
| Migration `0023_revocation_checkpoints.sql` (additive) | Append-only `activation_revocation_checkpoints`, row-level security forced: the tenant's relay `INSERT`, the tenant's decider `SELECT`, nobody else |
| Store | `DecisionAuthorityStore.revocation_state(environment)`: checkpoints and revocations in **one statement** (one snapshot) |
| Decision Authority | **Enforced on every decision and resolution.** Readiness is assessed first. `503 no_checkpoint` / `revocation_state_stale` / `revocation_state_incomplete` / `checkpoint_conflict` record nothing. Then activations are judged with the readiness revocations (listed plus newer verified). `PANASA_DA_REVOCATION_MAX_AGE_SECONDS` (60–86400, default 3600) is validated at start-up. |
| Factory | Unchanged. Readiness refusals are 503, which the Factory reports as `decision_authority_unavailable`, so the existing 409 `*_version_*` mapping still applies to activation refusals. |
| Relay | Accepts signed checkpoints (1 MiB limit), checks tenant, environment, signature, window and canonical digest list, inserts idempotently and audits. Requires schema 23. |
| Preflight | Reports `revocation_state` and `migration_0023_applied`. `ready` requires the `ready` state. |
| M1 rollback | Guarded section 3 also removes the decider's checkpoint read. Not executed. |

### 1.3 Required proofs

| Requirement | Evidence (all pass in the gate) |
|---|---|
| Missing or stale checkpoints refuse decisions | End to end in both worlds (`test_decision_authority.py`): `test_without_a_checkpoint_every_decision_is_refused` (review and resolution, nothing recorded) and `test_a_stale_checkpoint_refuses_until_a_fresh_one_is_published`. Through the Factory: `test_without_a_customer_revocation_checkpoint_nothing_is_decided`. Units: `test_revocation_readiness.py`. Preflight: `test_the_preflight_reports_revocation_readiness`. |
| Conflicting checkpoints refuse decisions | `test_conflicting_checkpoints_refuse_until_a_higher_sequence` (end to end, both worlds); units |
| Missing referenced revocations refuse decisions | `test_a_checkpoint_listing_an_undelivered_revocation_refuses` (end to end); `test_replayed_and_out_of_order_items_cannot_restore_authorisation` (DB, the incomplete step); units |
| Replay and out-of-order items cannot restore authorisation | DB, through the relay: revocation before record, the newer checkpoint first, the older checkpoint replayed, everything re-relayed → refused. End to end: the activation record relayed again after a total revocation → still `409`. Units: re-serialised and duplicate records. |
| Ordinary key retirement cannot undo an effective revocation | DB: `test_ordinary_key_retirement_cannot_undo_an_effective_revocation`, judged with the trust before **and** after retiring K1. Units. Also pinned: the pre-B-1 rule un-revoked in this case (`live_rule is True`), which B-1 closes. |
| Historical work follows the approved policy | DB: earlier work authorised and later work refused under `ready`; with a stale checkpoint even earlier work is refused. End to end: future-effective revocation. |
| Tenant isolation and database privileges intact | `test_each_tenant_sees_only_its_own_revocation_state`; providers-postgres: relay insert-only and decider read-only on checkpoints, factory and runtime none, cross-tenant writes refused, isolation catalogue (every policy bound to the authenticated login); the relay's exact privilege set is now 4 entries |

### 1.4 Migration and rollback compatibility (disposable databases only)

- **Clean:** 0001–0023, 0019 activated before and after.
- **Populated 0022 → 0023** (`test_0023_on_a_populated_0022_database_preserves_records_and_privileges`):
  - contract activated, a record and a revocation present;
  - after 0023 both are kept and readable;
  - the runtime's privileges are identical, with no decision privilege restored;
  - the relay gains exactly `INSERT` on checkpoints and the decider exactly `SELECT`;
  - the Factory and runtime are unchanged.
- **Release floor:** releases without 0023 (`d837522`, `86fe1b1`) refuse a 0023 schema, so application rollback stays fail-closed. 0019's pinned checksum is unchanged.
- **F-4:** the M1 rollback at schema 0023 removes only the decider's rights, its checkpoint read included. Every other principal, the relay included, is unchanged. Not executed against any persistent database.
- **`panasa_devact_0019` is still at schema 22.** This release refuses it until 0023 is applied, which needs approval: request A-1.

---

## 2. E-1 maintenance-database hardening

- **Proposed script:** `deploy/local/postgres/harden_maintenance_databases.sql` revokes PUBLIC CONNECT and TEMPORARY on `postgres` and `template1`. It is **not** in the initdb scripts and was **not** applied to the persistent cluster.
- **Validation:** `deploy/local/e1_maintenance_hardening.py`, on a **disposable cluster**: a separate compose project `panasa-e1` with the same pinned image, init scripts and secrets, its own volume and port 55499. The cluster was removed (`down -v`) afterwards.
- **Evidence:** `evidence/d16c_db/e1_maintenance/hardening.json`.

| Check | Result |
|---|---|
| Before | Every role (tenant runtime, Factory, decider, relay; migrator, provisioner, operations, security administration) could connect to `postgres` and `template1` (PUBLIC) |
| After | All of them refused on `postgres` and `template1`; all still connect to their application database |
| Superuser | Still connects to both maintenance databases |
| CREATE DATABASE from template1 → provisioning → full migration (1..23) → tenant logins → schema checks | ok |
| New database ACL after provisioning | No PUBLIC entry, as before |
| Operations on the application database | ok |
| `pg_dump` / `pg_restore` (superuser) | ok, ledger identical |
| Cluster restart and health check | Healthy; the hardening persists |

**Failed attempts (preserved where the file still existed):**

| Attempt | Cause | Classification | Evidence |
|---|---|---|---|
| 1 | Temporary-table probe failed on a read-only-by-default role | Script defect; fixed with a catalog check | **Overwritten** by attempt 2, recorded here |
| 1b | `compose up --wait` timed out on a cold start | Environmental; no evidence produced | — |
| 2 | `pg_restore` failed: my script ran the full provisioning file on the restore target, pre-creating the dumped extensions | Script defect; fixed by provisioning grants only, as the recovery rehearsals do | `hardening_attempt2_FAILED_restore_target_provisioning.json` |
| 3 | Restart comparison failed | Script defect, diagnosed in 4: the second database re-provisioned the same tenant, rotating its passwords | `hardening_attempt3_FAILED_restart_comparison.json` |
| 4 | Same, with the difference recorded | As above | `hardening_attempt4_FAILED_script_rotated_tenant_passwords.json` |

None of these failures was caused by the hardening.

**Security note (process, not hardening).** Attempt 2's error printed the local bootstrap password: the `docker exec` helper passed it on the command line.
- It appeared in this session's terminal output only, not in any evidence file. A scan of the evidence for every local secret found none.
- All three local scripts with that pattern (`e1_maintenance_hardening.py`, `devact_0021_apply.py`, `recovery_rehearsal_0021.py`) now pass the password by environment-variable name only.
- **Recommendation R-7:** rotate the local development secrets (`make_secrets.py`). Not done here, because it affects the persistent local cluster.

**Approval request E-1:** apply the script to the local persistent cluster and add it to cluster bootstrap (local initdb and VPC IaC).

---

## 3. C-1 customer delivery adapter

**Implementation.** `decision-authority/src/panasa_decision_authority/delivery.py`. Local only; not connected to any customer system.

| Concern | Design |
|---|---|
| Authentication | Items are self-authenticating: the relay verifies them, then the Decision Authority. Each batch is described by a **customer-signed manifest** (domain `panasa.approval-delivery.v1\n`, same trust anchors). |
| Authorisation and permissions | Write access to the delivery location belongs to the customer (its IAM). The relay reads through `ManifestStore` only. The relay database login can only insert (0022 and 0023). |
| Transport | `DirectoryStore`: locally a directory; in a VPC, the **read-only mount of a mirror** of the customer's store, kept by a customer-run sync. The relay then needs no cloud SDK and no new egress; the Decision Authority package forbids AWS SDKs. Unsafe names, symlinks and oversized objects are refused. |
| Tenant binding | The manifest names tenant, environment and channel; each item is checked again |
| Ordering | Contiguous sequence plus a hash chain. A gap stops ingestion. Two manifests claiming one sequence: neither is applied. |
| Replay protection | Idempotent, append-only, revocations irreversible. A manifest at or below the cursor is a replay. The same sequence with other content is `replay_conflict` (alert). |
| Eventual consistency | An item not yet visible makes the manifest `pending`: stop, cursor unchanged, retry next run |
| Retries | The cursor moves only after every item is inserted or present. In-process retries with back-off. |
| Cursor durability | fsync of a temporary file, atomic rename, directory fsync where supported |
| Recovery | Crash before the cursor save → idempotent re-application. Lost cursor → re-apply from sequence 1 with the chain re-verified. |
| Audit | `activation.delivery.applied` / `replay` / `gap` / `pending` / `rejected` / `replay_conflict`, plus the relay's per-item events |

**Tests:** `tests/test_delivery.py`, 15, on a disposable database with the real relay login. They cover ordering, gaps, replays, conflicts, tampering, the eventually consistent store, the crash before the cursor save, retries, the lost cursor, store safety and cursor durability.

**Approval request C-1:** the customer-side mirror (bucket or prefix, sync job, IAM) and the volume holding the cursor, designed with the customer.

---

## 4. D-1 K-2 trust distribution (prepared; not deployed, not connected)

**IaC:** `deploy/aws/k2_trust/`. Terraform: `fmt` clean; `validate` passes with AWS provider 5.100.0, pinned in `.terraform.lock.hcl`. Never planned or applied against any account.

| Element | Design |
|---|---|
| Customer-controlled publisher | Role `panasa-<deployment>-trust-publisher`, assumable only by the named customer key-administration principals (no wildcards: variable validation). It may `PutParameter` / `GetParameter` / `GetParameterHistory` on **exactly** the trust parameter, and `GetPublicKey` / `DescribeKey` on the named signing keys. It cannot `kms:Sign`. |
| One SSM parameter per deployment | `/panasa/<deployment>/operator-assertion-trust`. Terraform creates it with a placeholder; the publisher owns the value (`ignore_changes = [value]`). |
| Read-only workload access | A policy attached to the runtime and Decision Authority roles: `ssm:GetParameter` on exactly that ARN. Explicit `Deny` on every SSM write, delete and label action, and on `kms:Sign` and key administration. |
| Signed version monotonicity | Workloads trust the document's own signed `version`. A restore of an old value through SSM history is refused (`version_rollback`). The publisher publishes above the highest signed version the parameter has **ever** held, found through history. This was found during testing: reading only the current value re-used a version after a restore. |
| Cache expiry and fail-closed start | `TrustFetcher.start` fails closed until a document is accepted; the Terraform placeholder is not one. A store outage is absorbed up to `S` = 15 min, then lookups fail closed, and recovery is automatic. |
| Rotation and compromise | Old + new → new only, with no valid key refused at any step. A compromised key is gone at the next refresh. The immediate path is K-2a (already implemented). |

**Integration code:** `decision-authority/src/panasa_decision_authority/trust_distribution.py`: publisher and fetcher behind a `ParameterStore` protocol, with no AWS SDK. Not imported by any service module (asserted), and trust v2 stays disconnected.

**Tests:** `tests/test_trust_distribution.py`, 15. An in-memory store with SSM semantics: overwrite, history, restore, outage, and a read-only workload view. Plus static checks that render the IaC policy templates and assert:
- exact resources and actions;
- no `kms:Sign` for the publisher;
- the explicit denies for workloads;
- named principals only;
- one parameter per deployment;
- no wildcards.

**Approval request D-1:** a non-production account for `terraform apply`, after PV-K1, and an SSM client behind `ParameterStore`.

---

## 5. Gate

**Runner.** `deploy/local/run_gate.py`, holding the shared-cluster lock. One counted attempt. No host stall.

**Evidence.**
- `evidence/d16c_db/security_gate_b1/gate/gate_run.txt`
- `evidence/d16c_db/security_gate_b1/gate/tracing_on_classification.json`

**Result: ALL GATES PASSED (including tracing-on).**

| Package | Result | Change vs `86fe1b1` |
|---|---|---|
| runtime-core | 1606 passed | = |
| rag-engine | 65 passed | = |
| agent-harness | 573 passed, 3 skipped | = |
| model-gateway | 109 passed | = |
| providers-local | 107 passed | = |
| providers-aws | 170 passed, 3 skipped | = |
| langgraph-adapter | 42 passed | = |
| runtime | 96 passed | = |
| decision-authority | 230 passed | +35 (B-1 end to end, DB and units, delivery transport, trust distribution, preflight) |
| control-plane | 198 passed, 1 skipped | +2 (checkpoint-only refusal and no-checkpoint 503, both engines) |
| providers-postgres | 500 passed | +13 (0023 privileges, isolation, populated 0022 → 0023, floor) |
| harness on LangGraph | 576 passed; **0 outbound attempts** | = |
| tracing-on | 285 failed, all explained by the production tracing refusal; 0 unexplained; 0 outbound | = |

**Failures:** 0 outside the classified tracing-on stage. **Skips:** unchanged and environmental.

**Environmental interruptions, not counted:**
- **Focused delivery run:** errored because Docker Desktop had stopped. Restarted, then 15 passed.
- **Focused control-plane routing run:** 2 genuine failures. The no-activation-record test now hit the earlier no-checkpoint refusal (503). The test was split into checkpoint-only (409) and no-checkpoint (503) cases; both pass, through both engines.
- **E-1 attempts:** §2.

---

## 6. Remaining risks and approval requests

| Id | Item | Request |
|---|---|---|
| A-1 | `panasa_devact_0019` at schema 22; this release refuses it | Approve 0023 there with the 0022 procedure (backup, rehearsal, allowlist), after the customer re-issue cadence is agreed. With no checkpoints, every decision there is refused, which is fail-closed and intended. |
| B-1 rollout | The Decision Authority now refuses every decision without a fresh customer checkpoint | Customer commitment to the cadence (≤ 15 min, 60 min maximum age) before any cut-over |
| E-1 | PUBLIC CONNECT and TEMPORARY on the maintenance databases (persistent local cluster) | Approve the hardening script for the persistent cluster and bootstrap |
| C-1 | VPC transport and cursor storage | Design with the customer |
| D-1 | Trust publisher, parameter and IAM | Non-production apply after PV-K1 |
| R-6 | A killed gate can leave orphaned test databases | Runner cleanup (not changed here) |
| R-7 | The local bootstrap password appeared in terminal output | Rotate the local secrets |
| — | K-1, K-2, F-3, H-6, O1, PV-K1, real-VPC validation | Open |
