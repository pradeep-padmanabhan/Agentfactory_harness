# D16-C D-B — Isolated Persistent Development Activation of 0019, and Backfill Assessment

**Decision of 2026-11-08:**
- 0019 is approved for **one isolated persistent development database** only.
- The historical backfill is approved as a **read-only assessment**: no data modification.

**Done:**
- the activation, on the dedicated database below;
- the assessment;
- the two security corrections: §4.1 (superuser scope, wording corrected) and §4.2 (signature verification, designed but not implemented).

**Not done:**
- No shared, staging, customer or production database was touched.
- No data was backfilled.
- The emergency privilege-restoring script was not executed.
- Nothing was pushed, merged or deployed, and the protected UI is unchanged.

| | |
|---|---|
| Procedure (reviewable code) | `decision-authority/scripts/isolated_dev_activation.py` (`prepare`, `activate`) |
| Evidence | `evidence/d16c_db/devact_0019/prepare.json`, `activate.json` |
| Local state (git-ignored) | `deploy/local/devact_0019/`: the PKI, trust document, credential files and the snapshot |

---

## 1. The isolated persistent development database

| | |
|---|---|
| Database | `panasa_devact_0019` on the local PostgreSQL container. **Persistent:** the procedure refuses to recreate it and never drops it. |
| Isolation | A dedicated database. Tenants `devact-tenant-a` and `devact-tenant-b` exist only there; test runs drop only roles they themselves create. |
| The shared database | The local `panasa` database is **not** used. It has no Panasa schema at all; it hosts only the cluster lock. |
| History | Written as pre-0020 code wrote it: three **resolved**, unversioned reconciliation items, with the runtime's hash-chained audit events and the Factory's run, deployment and definition records. Seeded at schema 0013, because the 0014 guard forbids creating an already-resolved item. |
| Current work | Created after 0020: per tenant, a pending review and a **versioned** unknown tool outcome, written through the runtime's own login. |
| Cut-over | Both tenants: `runtime_recorded` → `authority_enabled` → `authority_enforced`. |
| Schema before activation | 0001–0018 and 0020 (the routine run, through `panasa-db migrate`); 0019 not activated |

## 2. Pre-activation checks (all passed)

| Check | Result |
|---|---|
| 0020 installed, 0019 not | `panasa-db verify`: `schema_version=0020 ok`, `gated 0019…: NOT activated`; ledger 1–18 and 20 |
| Decision Authority operational | One real process per tenant over mutual TLS: `/v1/health` returned **200** `{"status": "ok"}` for both; each beat through its own decider login |
| Tenant readiness | `panasa-db readiness`: exit 0; `tenants=2 not_ready=0`; `active_signing_key=true`; `contract_precondition=met` |
| No unresolved item depends on a missing historical version | `panasa-db backfill-assess` per tenant, run with the tenant's **Factory** login in a READ ONLY transaction: exit 0, `unresolved_without_version = 0` for both (§3) |
| Database snapshot preserved | `pg_dump -Fc`: `deploy/local/devact_0019/snapshots/panasa_devact_0019_before_0019.dump`, 221 114 bytes, sha256 `cf2383d77a873784a435b465018f627ce11f5266970d61e32609b04daf03712a` |
| Fail-closed rollback procedure verified | **Rehearsed on a disposable restore of that snapshot**, then that copy was dropped. Activation applied `[19]`. Exactly the 21 privileges were revoked and none granted. The runtime's decision write was refused (`InsufficientPrivilegeError`). `b015097` and `f6512d6` **refuse to start**. This release migrates nothing and verifies. Privileges were unchanged by the rollback checks. |

**The snapshot is not a rollback path.** Restoring it would return the database to before 0019, bringing back the runtime's decision privileges, which you excluded. It is disaster-recovery evidence only; using it would need separate approval.

## 3. Activation and post-activation verification

| | Result |
|---|---|
| Activation | `panasa-db migrate --activate decision_authority_contract`: `applied=[19]`, `gated 0019…: activated` |
| Ledger | 1–20; the 0019 row carries `c251570c252ee4bfaa30bdcc5c486731f5df68aab2e2a48fe2322f1b6fc9077d` (the reviewed checksum) |
| Privilege diff | **21 revoked** (exactly the set in the activation report, §5), **none granted** |
| Decisions through the real Decision Authority | Both tenants: approval **200** (`decided_by` = the reviewer); the same assertion as another request **401** `identity_assertion_replayed` |
| Resolutions (ACT-1 path) | Both tenants: the versioned item resolved **200**, bound to version 1 and its run and tool |
| The runtime | A direct decision-column write: `InsufficientPrivilegeError`, for both tenants |
| Rollback checks | `b015097`: refused (`database has migration 0019 that this release does not know`). `f6512d6`: refused (`… migration 0020 …`). This release: `migrate` applies nothing; schema 20 verifies. Runtime privileges unchanged. |
| Emergency privilege restore | **Not executed** |

**State left behind:**
- **The Decision Authority processes were stopped at the end.** Decisions for the two tenants now fail closed (no authority) until a Decision Authority is started again for them.
- **Two development signing keys are active, not one.** The first `activate` attempt registered a key, then stopped in the rehearsal before touching the persistent database (§5, F-1).

## 4. Security corrections

### 4.1 Superusers can bypass trigger-based immutability (wording corrected)

- **What holds:** a recorded `agent_version` on `tool_attempts` and `reconciliation_items` cannot be changed by any **application role**:
  - **runtime, decider and Factory:** refused, by missing column privileges or by the immutability trigger;
  - **the schema owner:** forced row security leaves it no row to update, and the trigger is behind that.
- **What does not hold:** a PostgreSQL **superuser** can disable triggers (`ALTER TABLE … DISABLE TRIGGER`, `session_replication_role = replica`). The suite does this deliberately in `test_an_item_inconsistent_with_its_attempt_is_refused`, so superuser access is outside the guarantee. Superuser access must be controlled separately:
  - break-glass only, and never a service credential;
  - individually authorised and logged (statement logging or audit extension);
  - on a managed database, limited to the provider's restricted administrative role.
- **Defence in depth that remains:** the Decision Authority still refuses an item whose version disagrees with its attempt or review (`item_version_inconsistent`). It cannot detect a superuser who rewrites every related row consistently.
- **Corrected:**
  - the activation report §6.2 and §6.4;
  - the test, renamed `test_a_recorded_version_is_immutable_for_every_application_role`, now states its scope and also checks the schema owner.
- **Not edited:** 0020's header comment still says "for every role". Changing the file would change its checksum, and `b2accf0`, the accepted rollback target, carries that exact file.

### 4.2 Independent signature verification of the definition (design; required before production activation)

**The gap.** The Decision Authority recomputes the stored definition's hash. That proves the artifact is self-consistent, **not** that the customer authorised that version. The Factory login can write both the artifact and `definition_hash` in `agent_versions`.

**Design.** The Decision Authority verifies a **customer-signed activation record** for the persisted version, with a trusted public key the Factory cannot change. It reuses the verifier the runtime already uses at start-up (`panasa_runtime_core.config.activation`):

- **The record.** An `ActivationRecord` is already defined (tenant, agent, version, `definition_hash`, environment, `approved_by_ref`, `approved_at`, optional `not_after`, `key_id`). It is signed by the customer's approval system over `canonical_activation_payload` (sorted-key UTF-8 JSON).
- **Storage.** Signed records are stored where the Factory may write them, for example a new `panasa.activation_records` table: an attacker who can write them still cannot forge a signature. The table is append-only for application roles.
- **Trust.** Trust comes **only** from the Decision Authority's own verifier configuration. Its public keys are supplied out of band by the customer: a read-only file in the Decision Authority task, or a KMS `Verify` call. That is the same distribution problem as K-1 and K-2, and is solved with them.
  - The `key_id` in a record only *selects* a key.
  - No database row that the Factory, the runtime or a Panasa operator can write may add or change a trusted key.
  - Revocation follows the K-2a pattern: a key-status registry under security administration, refused at the next verification.
- **Check at resolution time**, inside `item_binding`. The resolution fails closed with a new fixed code, `item_version_unauthorised`, unless:
  1. a signed record exists for (tenant, agent, persisted version) in the deployment's environment;
  2. its signature verifies with a trusted, unrevoked key;
  3. its `definition_hash` equals the hash recomputed from the stored artifact;
  4. the record was not expired at `approved_at`. Historical versions must stay resolvable after retirement, so `not_after` is checked against the record's own validity window, not against today.
- **Review decisions** should get the same check against `reviews.agent_version`, so both decision kinds rest on customer authorisation.
- **Tests to add when it is built:**
  - a valid record;
  - each failure: no record, an unknown key, a revoked key, a forged signature, a hash mismatch, another environment, another version;
  - a tampered artifact together with a matching tampered hash (passes today, must be refused);
  - a retired version with a valid historical record;
  - verifier unavailable (fail closed).
- **Gate:** production activation stays blocked until this is implemented and reviewed. It does not block this development activation.

## 5. Findings in this step

- **F-1: a snapshot restore needs database-level grants re-provisioned.**
  - The first rehearsal restore failed at activation (`migration bootstrap refused: InsufficientPrivilegeError`). A custom-format `pg_dump` carries no **database-level** privileges, such as CONNECT for each role group and CREATE for the migrator.
  - **Fix:** before `pg_restore`, the procedure runs the database-level block of the provisioning file (`deploy/local/postgres/initdb/20_provision_database.sql`). The rerun passed.
  - **This is an operational requirement for any disaster-recovery restore.** It is recorded here and in the script.
  - The failed attempt changed nothing in the persistent database except registering one development signing key.
- **F-3: an intermittent deploy failure whose cause cannot be recovered.** See §7.
- **F-2: no real historical data exists in this environment.** The local shared `panasa` database has no Panasa schema. The assessment below therefore ran on the history seeded in the development database. The real assessment must be run, read-only, against each environment that holds pre-0020 data before 0019 is activated there.

## 6. Historical backfill: read-only assessment

### 6.1 The assessment

`panasa_providers_postgres.backfill_assessment` and `panasa-db backfill-assess --tenant <id>`:
- **Identity:** it runs with the tenant's own **Factory** login, so row-level security limits it to that tenant.
- **Read-only:** it uses one READ ONLY transaction. Tested: an attempted write inside it is refused, and the database fingerprint is unchanged afterwards.
- **Output:** JSON per item.
- **Exit code:** **5** while any unresolved item has no version. That is the 0019 pre-activation check.

It classifies every item without a recorded version against two independent kinds of evidence.

**Evidence sources:**

| Writer | Source | Caveat |
|---|---|---|
| Runtime | `runtime_version` on the item's `reconciliation.opened` audit event | This is the version of the runtime that **opened** the item, possibly a later one detecting after an upgrade. That is why it can never stand alone. |
| Runtime | `reviews.agent_version` of the linked review, or of the HITL review for the same run and tool | |
| Factory | `playground_runs.version` for the run | |
| Factory | `deployments` with status `ACTIVE` triggered before the attempt started | Evidence only when exactly **one** such version exists |

**Categories:**

| Category | Meaning | Backfill eligible |
|---|---|---|
| `verified` | Identity consistent (tenant, agent, run, call, tool); every source present agrees on one version; at least one **runtime-written AND one Factory-written** source; the stored definition of that version verifies | Yes (still needs approval and the §4.2 signature check) |
| `single_source` | One version, but only one kind of source (e.g. the audit field alone) | No |
| `conflicting` | Sources disagree | Never |
| `no_evidence` | No source at all | No |
| `identity_unverified` | Its attempt or review is missing, or names another run or tool | No |
| `definition_unverifiable` | Independently confirmed version, but no stored definition, or one failing its integrity check | No |

**Tests:** `packages/providers-postgres/tests/test_backfill_assessment.py`, on a disposable database with history written before 0020 and then upgraded:
- one item per category, all classified correctly, including a resolved one;
- nothing written;
- the CLI's JSON and exit code 5;
- every version still NULL afterwards.

### 6.2 Results on the isolated development database

| Tenant | Item | Category | Version |
|---|---|---|---|
| `devact-tenant-a` | `both_sources_agree` (resolved) | `verified` | 1 |
| `devact-tenant-a` | `runtime_audit_only` (resolved) | `single_source` | 1 (insufficient) |
| `devact-tenant-a` | `no_evidence` (resolved) | `no_evidence` | — |
| `devact-tenant-b` | none | — | — |

Unresolved items without a version: **0** for both tenants, so 0019 could be activated.

### 6.3 Proposed backfill procedure (for review; NOT executed, writes nothing until approved)

1. **Scope.** Only items classified `verified` are eligible. Initially only **open** ones: resolved items need no binding to be resolved, and their history is already final. Every other category is never backfilled. An open item in those categories needs a separate operator decision, for example a reviewed dismissal path.
2. **Evidence package.** For review, before any write:
   - per tenant, the assessment JSON;
   - per eligible item, every source value with its row identity: the audit event's sequence and hash, the review id, the `playground_runs` row, the deployment ids, and the definition hash;
   - a database snapshot taken first (database-level grants included, F-1).
3. **The write mechanism (not built).** One `SECURITY DEFINER` function, `panasa.backfill_item_version(tenant, item, version, evidence_digest)`, executable **only** by security administration. In one transaction it:
   - re-derives the classification inside the database and refuses unless the item is still unversioned, the evidence still matches `evidence_digest`, and the version is still `verified`;
   - sets the version **once**: NULL to a value, through a narrowly scoped exemption the immutability trigger recognises only inside this function;
   - appends a `reconciliation.version_backfilled` audit event naming the sources and the approver.

   Nothing else can use the exemption.
4. **Order.** A dry run (the function in report-only mode); review of its output; approval per tenant; execution per tenant; a second read-only assessment, which must then show the backfilled items as versioned and nothing else changed.
5. **Production dependency.** Before production, §4.2 must also hold for each backfilled version: a customer-signed activation record for it.

## 7. Gate on the final tree

Gates run through `deploy/local/run_gate.py`, each holding the cluster lock throughout, with no host stall.

**Attempt 1 failed in the control plane.** The evidence is retained (`evidence/d16c_db/gate_run_devact_attempt1_failed.txt`, `…_failure.txt`).
- `test_high_risk_delegation_needs_all_four_authorities[local]` failed: an orchestrator redeploy ended `FAILED` / `internal_error` with no failed stage.
- **No control-plane code changed in this step.** The test passed in the previous gate and in 3 of 3 isolated reruns (both engines).
- **Classified as an intermittent, pre-existing failure with an undetermined cause.** The deployer converts any unexpected exception into `internal_error` without recording its type (`deployer.py`, the final `except Exception`), so the cause cannot be recovered. Finding **F-3**: record at least the exception class there, so the next occurrence is diagnosable. Not changed here, being outside this step's scope.

**Attempt 2 passed** (`evidence/d16c_db/gate_run_devact.txt`, `tracing_on_classification_devact.json`).

| Package | Result | Change vs `b2accf0` |
|---|---|---|
| runtime-core | 1606 passed | = |
| rag-engine | 65 passed | = |
| agent-harness | 573 passed, 3 skipped | = |
| model-gateway | 109 passed | = |
| providers-local | 107 passed | = |
| providers-aws | 170 passed, 3 skipped | = |
| langgraph-adapter | 42 passed | = |
| runtime | 96 passed | = |
| decision-authority | 88 passed | = |
| control-plane | 194 passed, 1 skipped | = |
| providers-postgres | 455 passed | +3: the read-only backfill assessment (classification, read-only proof, CLI exit code) |
| harness on LangGraph | 576 passed, 0 outbound attempts | = |
| tracing-on | all 285 failures explained by the tracing refusal | = |

The skips are unchanged and environmental.

## 8. Still open

| Item | Status |
|---|---|
| Activation in shared development, staging, customer or production | Not approved |
| Data backfill | Not approved; procedure §6.3 is for review |
| Independent signature verification (§4.2) | Design only; required before production activation |
| K-1, K-2, F-3, H-6 (still enabled), O1 | Open |
| Production adapters, including SVID issuance and rotation | Open |
| Real-VPC validation | Open |
| Rollback target | `b2accf0` or a later compatible release; runtime decision privileges are never restored |

Nothing here claims production readiness.
