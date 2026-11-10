# D16-C D-B — Migration 0021 Preflight, Revised F-4 Review, Signed-Record Ingestion Design

This document responds to the decisions on `d1ba603`:
- **0021:** approved for disposable testing only.
- **Rollback floor:** `d1ba603` proposed as the new minimum rollback release, subject to a compatibility and recovery test.
- **F-4:** fresh review required.
- **Ingestion:** design only.

**What was not done:**
- No persistent database was migrated. 0021 is **not** on `panasa_devact_0019`; the preflight there was read-only.
- No synthetic approvals were created for historical records.
- The emergency privilege-restoring script was not executed.
- Nothing was pushed, merged or deployed, and the protected UI is unchanged.

| Part | Content | Evidence (`evidence/d16c_db/`) |
|---|---|---|
| A | 0021 preflight report, and the `d1ba603` compatibility and recovery test | `preflight_0021/`, `rollback_floor/recovery_rehearsal_0021.json`, `activation_0021/` |
| B | Revised F-4 review: complete privilege inventory | `f4_review/f4_m1_rollback_inventory.json` |
| C | Signed-record ingestion design | (design only) |
| D | Final validation and gate | `gate_run_0021_review.txt` |

---

## Part A — Migration 0021 preflight report

### A.1 The tool

`python -m panasa_decision_authority.version_preflight --tenant <id> [--trust <file>] [--environment …]`:
- **Read-only:** it runs as the tenant's **decider** login (the identity its Decision Authority uses), in one READ ONLY transaction, and writes nothing. Tested: row counts are identical before and after, and a CLI test checks the exit code.
- **Reports:**
  - the schema and the minimum release;
  - every unresolved review and reconciliation item, with its bound version and when its work ran;
  - per relevant version: the stored definition's integrity, and every stored signed record with its exact defects;
  - the verdict per work item;
  - the tenant's trust-file and environment gaps.
- **Exit codes:** 0 only when every unresolved item is authorised and the configuration is complete; otherwise 6.
- **Verifier:** the same one as the decision path (`activation_trust.record_defects`), refactored to return its reasons.

**Tests:** `decision-authority/tests/test_version_preflight.py`, 3 tests on a disposable database:
- authorised and unauthorised reviews, an unversioned item, and a version with a **conflicting** signed record that approves other content;
- missing trust and environment reported as gaps;
- read-only;
- the CLI exits 6.

### A.2 Results on the persistent development database (`panasa_devact_0019`, read-only)

| | `devact-tenant-a` | `devact-tenant-b` |
|---|---|---|
| Schema | 0001–0020 (0019 activated); **0021 not applied** | same |
| Unresolved reviews | 0 | 0 |
| Unresolved reconciliation items | 0 | 0 |
| Historical versions needing a signed record **for unresolved work** | none | none |
| Signed records available | none (the table does not exist before 0021) | none |
| Missing or conflicting signature evidence | none relevant to unresolved work; no conflicting evidence | same |
| Trust file / environment | **not configured** (both gaps reported) | **not configured** |
| Verdict | **not ready** (exit 6) | **not ready** (exit 6) |

**Interpretation:**
- **Nothing outstanding today depends on a signature.** The two items opened before activation were resolved during the 2026-11-08 activation.
- **Future decisions will be refused** (`review_version_unauthorised` / `item_version_unauthorised`) for each tenant's live versions (agent-a version 1, and the historical agents) until two things happen:
  1. the customer's approval system supplies signed records for those versions through the approved ingestion path (Part C);
  2. each tenant's Decision Authority is configured with the customer's trust file and its environment.
- **No approvals were synthesised:** the development tenants have no customer approval system, so none exist.

### A.3 Migration compatibility and the new minimum release

| Release | Against a database with 0021 |
|---|---|
| `b015097` (0001–0018) | **refuses to start** (`database has migration 0019 that this release does not know`) |
| `f6512d6` (0001–0019) | **refuses to start** (`… 0020 …`) |
| `b2accf0` (0001–0020) | **refuses to start** (`… 0021 …`) |
| **`d1ba603`** and later | starts; its migration job applies nothing (schema 21) |

**`d1ba603` is the new minimum release** wherever 0021 is applied. Runtime decision-writing privileges stay revoked throughout: on both test databases, all 21 were revoked, none remained, and none were granted.

**Important for the persistent database:** 0021 is a **routine** migration, not a gated one. Any `panasa-db migrate` run with `d1ba603` or later **will apply it**. Until 0021 is approved for that database, no operator may run the migration job of this release against it.

### A.4 Compatibility and recovery test (Decision 2), disposable databases only

`deploy/local/recovery_rehearsal_0021.py` → `rollback_floor/recovery_rehearsal_0021.json`:

1. **Built** an activated database through the real migration path: routine run (0001–0018, 0020, 0021), a tenant with its three logins and a pending review, the cut-over, a heartbeat, then activation of 0019.
2. **Backed up** with `pg_dump -Fc`, and **restored** into a second disposable database, with the database-level grants re-provisioned first (F-1).
3. **After recovery, all of these were identical:**
   - the ledger;
   - every record (the ten-table fingerprint);
   - the runtime's privileges;
   - the **complete privilege inventory** of all seven principals (Part B's method).
4. **Release floor on the restored database:** the three earlier releases refuse; `d1ba603`+ starts and migrates nothing.
5. Both databases were dropped.

**Inventory finding during this test, fixed.** The first run reported eight "missing" direct grants for the migrator on `tenant_roles`. That table's ACL equals the owner's default, which `pg_dump` correctly omits, so after restore it reads NULL. My inventory had not applied PostgreSQL's defaults to NULL ACLs. It now does, using `acldefault` for the database, schemas, relations and sequences, so a default ACL and NULL compare equal. Effective privileges were identical in both runs.

**The rollback-floor test therefore passed.**

### A.5 Backup, activation, recovery and fail-closed rollback procedures (for the persistent database, when approved)

1. **Configure**, per tenant: the customer's activation trust file on the tenant's Decision Authority (`PANASA_DA_ACTIVATION_TRUST`, read-only, public keys only) and `PANASA_DA_ENVIRONMENT`. The Decision Authority refuses to start without them.
2. **Ingest** the customer's signed records for every version with unresolved work or expected decisions, through the approved ingestion path (Part C). Never synthesise them.
3. **Preflight:** `version_preflight` per tenant must exit 0.
4. **Back up:** `pg_dump -Fc`, recording its sha256. A restore must re-provision the database-level grants (F-1).
5. **Deploy** `d1ba603`+ and run `panasa-db migrate`, which applies 0021, a routine migration.
6. **Verify:**
   - the preflight again;
   - `/v1/health` of each Decision Authority;
   - one decision with a genuine signed record;
   - the 21 runtime privileges still revoked.

**Recovery:**
- Restoring the step-4 backup is **acceptable** for 0021. That backup is taken after 0019, so runtime decision privileges stay revoked.
- The rehearsal (A.4) proves such a restore is exact.
- Restoring any backup from before **0019** remains excluded: it would restore runtime decision privileges.

**Fail-closed rollback:**
- An application rollback goes to `d1ba603` or later only. Earlier releases refuse to start.
- Runtime decision privileges are never restored.
- If trust or records are missing, decisions fail closed with 409, and nothing is recorded.

---

## Part B — Revised F-4 review: the amended M1 rollback

### B.1 The change under review

`rollback/d16c_db_m1_rollback.sql` gained section 3. It revokes the decider rights that migrations added after the script was reviewed (each step skipped when its object does not exist):
- EXECUTE on `decision_authority_heartbeat()` (0018);
- SELECT on `agent_versions` (0020, column grants);
- SELECT on `activation_records` (0021);

and drops the two `decider_read` policies. Sections 1 and 2 are unchanged.

### B.2 Method

`packages/providers-postgres/tests/privilege_inventory.py` and `test_m1_rollback_inventory.py`, on a disposable database:
- **Schema:** the full routine schema (0001–0018, 0020, 0021; 0019 not activated, the only state in which the M1 rollback is allowed). A tenant is cut over and downgraded, which is the rollback's precondition.
- **Effective rights per real principal**, including inheritance, as PostgreSQL decides them (`has_*_privilege`):
  - the database (CONNECT, CREATE, TEMPORARY);
  - schemas `panasa`, `public`, `extensions` (USAGE, CREATE);
  - every table and view (7 privileges);
  - every column grant not covered by a table grant;
  - every **sequence** (USAGE, SELECT, UPDATE);
  - every function (EXECUTE, marked when SECURITY DEFINER);
  - transitive role memberships.
- **Direct grants:** every ACL entry for the seven group roles and PUBLIC, defaults applied (A.4), plus every row-level-security policy with its roles.
- **Principals:** the tenant's **runtime**, **Factory** and **decider** logins, the **migrator**, the **security-administration** login, **operations** and the **provisioner**.
- **Behaviour:** each actual principal performs representative work before and after: the decider reads reviews, activation records and stored definitions, and calls the heartbeat; the Factory reads; the runtime reads and raises a review; the migrator verifies the schema.

### B.3 Results

| Principal | Effective rights before → after | Change |
|---|---|---|
| Tenant decider login | **51 → 2** (only database CONNECT and membership of `panasa_decider`) | every decision right removed |
| Tenant runtime login | 136 → 136 | none |
| Tenant Factory login | 95 → 95 | none |
| Migrator | 406 → 405 | only EXECUTE on `duplicate_approvals_insert_guard()`, a function the rollback **drops** (section 1 restores the 0014 guards). This is an object removal, not a privilege change. |
| Security administration login | 16 → 16 | none |
| Operations | 61 → 61 | none |
| Provisioner | 112 → 112 | none |

**Details:**
- **The decider's 49 removed rights:** table SELECTs (reviews, items, attempts, business operations, evidence, nonces, approved agents, schema ledger, `activation_records`); column grants (decision columns, `agent_versions` columns, `review_grants` columns); nonce INSERT and DELETE; six SECURITY DEFINER functions including the heartbeat; and USAGE on schema `panasa`.
- **Direct grants:** 61 removed, all naming `panasa_decider` or the dropped function. Seven added, all `tenant_isolation` policies re-scoped to exclude the decider.
- **Sequences:** the migrator (as owner) and operations (SELECT) hold sequence rights on the three identity sequences. None changed, and the decider held none.

**Behaviour after the rollback:** every decider action **denied**; every Factory, runtime and migrator action still **allowed**.

### B.4 Assessment

- The amended script now does what it promises: the decider keeps no privilege beyond database CONNECT.
- It changes no other principal's effective rights, and does not touch runtime decision privileges.
- Its section 3 is safe on earlier schemas, because each step is guarded by existence.
- **Limits:**
  - The script is usable only before 0019 is activated (downgrades are refused after it), as before.
  - It still needs separate approval to run against any persistent database.

**Recommendation:** accept the amended script for review sign-off.

---

## Part C — Design: signed-record ingestion (design only; nothing implemented)

**Goal.** Bring customer-signed `SignedActivationRecord`s from the customer's **authoritative approval system** into `panasa.activation_records`, so that the Decision Authority can verify them. In production that system is the customer's DynamoDB activation store (`providers-aws` activation store), written only by the customer approval system.

### C.1 Shape

```
customer approval system ──(writes, signs)──► customer activation store (authoritative)
                                                     │  read-only
                                                     ▼
                 Activation Record Relay (customer VPC, one per tenant deployment)
                   validate → verify signature → idempotent INSERT (Factory login)
                                                     ▼
                              panasa.activation_records (append-only)
                                                     ▼
                         Decision Authority verifies again at decision time
```

- **The relay** is a small, customer-VPC service or job, with no Panasa runtime access.
- **It runs under its own least-privilege identity:**
  - read-only access to the tenant's activation-store partition;
  - a **dedicated database login** that may only INSERT and SELECT `activation_records` for its own tenant. The design recommends this rather than the general Factory login; it would need a new `panasa_record_relay` group (a later migration, not in this step).
- **The Decision Authority's trust never rests on the relay.** It verifies every record itself at decision time. The relay only prevents bad data from accumulating, and gives early visibility.

### C.2 Validation before storage

For each candidate record, the relay rejects it, and stores nothing, unless:
1. it parses as `SignedActivationRecord` (schema version 1) and is at most 16 KiB;
2. `tenant_id` is the relay's own tenant;
3. `environment` is the relay's configured environment;
4. `(agent_id, version)` exists in `agent_versions` with a self-consistent artifact, and the record's `definition_hash` equals it. A mismatch means **conflicting evidence**: it is not stored, it is reported, and it is alerted;
5. the signature verifies with the tenant's trust anchors, which are the **same file and verifier** as the Decision Authority's (`activation_trust`), unrevoked;
6. `approved_at` is not in the future, beyond the runtime's clock skew.

Rejections are recorded with fixed reason codes (C.6), never with record content.

### C.3 Idempotency and duplicates

| Case | Handling |
|---|---|
| **Identity** | `record_digest` = SHA-256 of the canonical signed record, the same digest as the activation store's content-addressed `activation_id` |
| **Insert** | `INSERT … ON CONFLICT (tenant_id, agent_id, version, record_digest) DO NOTHING`: re-running the relay is harmless |
| **An exact duplicate** | A no-op |
| **A different record for the same version** (a re-approval, or a new window) | Stored alongside. Any valid one authorises work done inside its window. |
| **Never** | Updating or deleting stored records. Superseded and revoked state is evaluated, not erased (C.5). |

### C.4 Tenant and environment isolation

- **One relay per tenant deployment**, with its own store partition, database login and trust file.
- **The database enforces the tenant:** the table's row security only accepts rows for the login's own tenant (`tenant_isolation WITH CHECK`).
- **Environment:** each relay runs in exactly one environment and rejects records for any other. Production and development approvals are separate records signed for separate environments, and the Decision Authority checks the environment again.

### C.5 Trusted key rotation and revocation

- **Distribution:** the trust file (public keys and `revoked_key_ids`) is distributed by the customer, read-only, to both the Decision Authority and the relay, through the same mechanism (K-1/K-2: from customer KMS `GetPublicKey` into a mounted file or secret).
- **Rotation:** add the new key as an anchor first, then sign with it, then retire the old key by revoking it. Records signed with a revoked key stop authorising at the next decision. That is intended, because revocation answers a compromise.
- **Ordinary retirement:** a key retired *without* compromise must therefore **stay listed** as an anchor, unrevoked, until no unresolved work depends on records it signed. The preflight shows exactly which versions would lose authorisation.
- **Compromised key:** revoke immediately. Affected unresolved work becomes refused (fail closed) until the customer **re-signs** those approvals with a new key. Re-signing is a customer act; never a Panasa one.
- **Revoked activations:** a revoked activation in the activation store means re-approval is required. The relay should bring the store's revocation state across as a separate, append-only revocation record, and the Decision Authority should refuse a revoked activation even within its window. **This is a gap today:** the current table has no revocation record type, so this needs a follow-up migration and its own approval.

### C.6 Historical versions and expired approvals

- **Historical versions:** authorisation is judged at the time the work ran. A version's record must be ingested for as long as any unresolved work bound to that version exists. The relay backfills **existing** records from the activation store for every version that has unresolved work (reported by the preflight). It **never creates** a record.
- **Expired approvals** (`not_after` passed) are stored all the same. They still authorise work that ran inside their window, and nothing after it.
- **Versions with no customer record** remain undecidable: their work stays refused. The resolution is a customer approval, or an operator decision outside this path (for example a reviewed dismissal), each with its own approval.

### C.7 Audit evidence and failure recovery

**Every relay run appends hash-chained audit events, as the security-administration or relay identity:**
- `activation_record.relayed`: tenant, agent, version, environment, `record_digest`, `key_id`;
- `activation_record.rejected`: the same identifiers, plus a fixed reason code;
- `activation_record.conflict`: a hash mismatch against the stored definition.

No signature, no record content and no key material is logged.

**Failure recovery:**
- The relay is stateless and idempotent. A crashed or partial run is simply re-run.
- Store or database outages are retried with backoff, and nothing is partially written: each record is one INSERT.
- Persistent rejections are alerted.
- The relay's lag is observable, so missing records show up before a decision is refused. Until then, decisions fail closed with 409.

### C.8 Not included, and needs approval to build

- The relay service itself and its activation-store adapter (production integration).
- The `panasa_record_relay` login group (a later migration).
- The revocation record type (C.5).
- Distribution of trust files (K-1/K-2).

---

## Part D — Final validation and gate

**Repeated validation on disposable databases**, all within the gate:

| Check | Where | Evidence |
|---|---|---|
| Clean and populated migrations (0001–0021, 0019 activated) | `providers-postgres/tests/test_contract_activation.py`, re-run with evidence | `activation_0021/`: 21 runtime privileges revoked, none remaining, none granted; ledger 1–21 |
| Factory-to-Decision Authority decisions and resolutions | `control-plane/tests/test_decision_authority_routing.py` | both engines, with customer records relayed through the Factory login |
| Historical-version reconciliation | decision-authority and control-plane suites | older and retired versions resolve under their own version |
| Adversarial signature tests | `decision-authority/tests/test_activation_trust.py`, `test_decision_authority.py` | every record defect refused; the Factory-forgery case refused |
| Application rollback | activation and contract tests; recovery rehearsal (A.4) | releases before `d1ba603` refuse; `d1ba603`+ starts and migrates nothing |
| Amended M1 rollback (F-4) | `test_m1_rollback_inventory.py` | Part B |

**Gate.** Run through `deploy/local/run_gate.py`, holding the cluster lock throughout.

**Attempt 1 was incomplete** (`evidence/d16c_db/gate_run_0021_review_attempt1_incomplete.txt`):
- Every package passed (providers-postgres 465), as did the LangGraph harness suite.
- The runner then stopped before the tracing-on stage, with no failure and no verdict. Docker Desktop had stopped, and was found down afterwards.
- It was not counted as a pass. Docker was restarted and the complete gate rerun.

**Attempt 2 passed** (`evidence/d16c_db/gate_run_0021_review.txt`, `tracing_on_classification_0021_review.json`):

| Package | Result | Change vs `d1ba603` |
|---|---|---|
| runtime-core | 1606 passed | = |
| rag-engine | 65 passed | = |
| agent-harness | 573 passed, 3 skipped | = |
| model-gateway | 109 passed | = |
| providers-local | 107 passed | = |
| providers-aws | 170 passed, 3 skipped | = |
| langgraph-adapter | 42 passed | = |
| runtime | 96 passed | = |
| decision-authority | 120 passed | +3: the read-only preflight |
| control-plane | 196 passed, 1 skipped | = |
| providers-postgres | 465 passed | +1: the F-4 complete-inventory test |
| harness on LangGraph | 576 passed, 0 outbound attempts | = |
| tracing-on | all 285 failures explained by the tracing refusal | = |

The skips are unchanged and environmental.

## Still open

| Item | Status |
|---|---|
| 0021 on the persistent development database | **Not approved.** Its migration job must not be run there until it is. |
| Signed-record relay, its login group, revocation records, trust distribution | Design only (Part C) |
| F-4 script | Submitted for review sign-off (Part B) |
| K-1, K-2, F-3, H-6 (still enabled), O1, production adapters, real-VPC validation | Open |

Nothing here claims production readiness.
