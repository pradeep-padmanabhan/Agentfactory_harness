# D16-C: 0021 dev application, customer approval relay, activation revocation, K-1/K-2 continuation

**Date:** 2026-11-10. **Branch:** `p0/runtime-delegation-slice` (local commits only).

**Instruction implemented:** "D16-C — Migration 0021 and Ingestion Decisions", decisions D1–D4.

**Not done, as instructed:**
- nothing pushed or merged;
- nothing deployed to AWS;
- no shared, customer or production database migrated;
- no customer deployment;
- no protected UI changes;
- no production signing or trust-distribution infrastructure.

**Still open, as instructed:** F-3, H-6, O1 and real-VPC validation.

**Not claimed:** production readiness.

---

## Part A — D1: migration 0021 on the isolated persistent development database

**Database.** `panasa_devact_0019`, the isolated persistent development database. It holds only `devact-tenant-a` and `devact-tenant-b`.

**Procedure.** `deploy/local/devact_0021_apply.py`.

**Evidence.** `evidence/d16c_db/devact_0021/apply.json`.

### A.1 Before applying

| Precondition (D1) | Result |
|---|---|
| No unresolved reviews or items, both tenants | Read-only `version_preflight` with each tenant's decider login: 0 reviews, 0 items |
| Migration checksum | The 0021 file and the bundled migration both hash to `22f9cd94…7095`. The applied 0001–0020 checksums match the release. Pending: `[21]` only. |
| Application compatibility | `b2accf0` (0001–0020) starts on the pre-0021 schema. The `8dec158` release refuses it until 0021 is applied. |
| Restorable backup, captured and verified | `pg_dump` saved to `deploy/local/devact_0019/snapshots/panasa_devact_0019_before_0021.dump` (sha256 `a9dbd32c…7257`; git-ignored). Restored into a disposable database: ledger, records and the complete privilege inventory were identical. The verification database was dropped afterwards. |
| No shared, customer or production data | Only the two `devact-` development tenants are present |
| Fail-closed while trust, environment and genuine customer records are unavailable | No trust files and no environment configured. 0 signed records. No approval synthesised. |

### A.2 Application

`panasa-db migrate` produced `applied=[21] schema_version=0021`, with 0019 already activated.

### A.3 After applying

| Check (D1) | Result |
|---|---|
| Migration history | 1–21, with the expected names and checksums |
| Database privileges | Only the `activation_records` grants and policies were added. Runtime privileges are unchanged, and the runtime holds none of the 21 revoked decision privileges. Records are unchanged. |
| Tenant isolation | Per tenant: 0 rows of the other tenant visible; a write for the other tenant is refused |
| Service start-up | The Factory and runtime schema checks pass at schema 21 (release `8dec158`). The Decision Authority without customer trust refuses to start (exit 3, `missing PANASA_DA_ACTIVATION_TRUST,PANASA_DA_ENVIRONMENT`). |
| Fail-closed behaviour | 0 signed records. The preflight reports `ready: false` with both configuration gaps. Any decision would be `409 *_version_unauthorised`. |

**Not run:** the M1 rollback (D2) and the emergency privilege restore.

**Observations:**
- Operations gained `SELECT` on `activation_records` through `pg_read_all_data`, but row-level security gives it no rows.
- Default-ACL entries for the new index appear in the direct listing.

**Consequence of this submission (Part B).** Migration 0022 is a routine migration. The application release in this commit expects schema 22, so it refuses to start on `panasa_devact_0019`, which stays at 0021. That is the same fail-closed release-floor behaviour as 0021.
- 0022 has **not** been applied to `panasa_devact_0019` or to any persistent database. Doing so needs a separate decision.
- Until then, the last release that runs on that database is `8dec158`.

---

## Part B — D2: the amended M1 rollback

**Provisionally accepted. Not executed.**

- The evidence is preserved, unchanged: `evidence/d16c_db/f4_review/f4_m1_rollback_inventory.json`.
- 0022 adds a decider right: `SELECT` on `activation_revocations`, with its `decider_read` policy. The script's guarded section 3 now removes it too, skipping it when the table does not exist. That keeps "removes every decider privilege" true.
- `test_m1_rollback_inventory.py` now runs at schema 0001–0018 plus 0020–0022, with the relay login among the principals. It asserts that every principal other than the decider keeps exactly its effective privileges, including the relay. The gate passes it (Part F).

---

## Part C — D3: customer approval relay, relay role, idempotent ingestion, revocation

### C.1 The relay database role (least privilege)

**Cluster bootstrap.**
- New `NOLOGIN` group `panasa_record_relay`, defined in `deploy/local/postgres/initdb/10_roles.sh`.
- The provisioner holds ADMIN on it (no INHERIT, no SET).
- It is in the database CONNECT list in `20_provision_database.sql`.
- On the existing local cluster it was created once by `deploy/local/postgres/add_record_relay_role.sql`. That script is idempotent and grants nothing in any database.
- In `panasa_devact_0019` the group has no CONNECT, no schema usage and no table grants (checked).

**Tenant login.**
- `tenancy` gained workload `relay`.
- Login `pt_<digest>_relay`: connection limit 2, the same session limits as the decider, covered by the resource watchdog.
- Registered through `register_tenant_role` with kind `relay`.

**Migration `0022_record_relay.sql`** (routine, additive; refuses to run if the group is missing).

| Change | Purpose |
|---|---|
| `tenant_roles` kind `relay`; `register_tenant_role` maps `relay` → `panasa_record_relay` and refuses a login holding any other Panasa group | The relay login is bound to one tenant, like every tenant login |
| Relay: schema `USAGE`; `SELECT` on `schema_migrations`; `EXECUTE` on `session_tenant()` and `append_audit_event()` | Refuses an incompatible schema; audits into its tenant's chain |
| `REVOKE INSERT ON activation_records FROM panasa_factory`; `GRANT INSERT … TO panasa_record_relay`, with an INSERT-only policy bound to the authenticated login | **The relay is the only writer of customer approvals.** The Factory keeps `SELECT`. |
| New append-only `activation_revocations`, with row-level security forced: relay `INSERT` (own tenant), decider `SELECT` (own tenant), nobody else | Signed revocations |

**What the relay login can and cannot do.** Asserted by `providers-postgres/tests/test_activation_records.py`:
- Its whole table-privilege set is: `INSERT` on `activation_records`, `INSERT` on `activation_revocations`, and `SELECT` on `schema_migrations`.
- It cannot read back what it wrote, update or delete it, or touch `reviews`, `reconciliation_items` or `agent_versions`.
- It cannot write another tenant's row.

**Other roles:**
- The Factory can no longer insert records or revocations.
- The decider and the runtime cannot insert either.
- The runtime reads neither table.

**Isolation catalogue.** The relay group was added to `APP_GROUPS`. Every relay policy binds rows to the authenticated login (`session_tenant()` and `app.tenant_id`).

### C.2 Signed activation revocations

**Format.** `decision-authority/src/panasa_decision_authority/activation_revocation.py`.

`ActivationRevocation` fields:
- `tenant_id`, `agent_id`, `version`, `environment`;
- `activation_digest`: the exact activation withdrawn;
- `effective_from`;
- `revoked_by_ref`, `revoked_at`;
- `reason_code`: a code, never free text;
- `key_id`.

**Signing:**
- Signed with a key from the **same** customer trust anchors as activation records.
- The signed bytes are `panasa.activation-revocation.v1\n` followed by the canonical JSON. This domain separation means an activation signature can never verify as a revocation, or the reverse (tested).

**Semantics, enforced in `activation_trust`:**

| Case | Result |
|---|---|
| Work ran at or after `effective_from` (minus the 5-minute clock skew, judged towards the revocation) | That activation no longer authorises it |
| Work ran earlier | Still resolvable (a planned retirement) |
| `effective_from` at or before the activation's `approved_at` | Withdraws it entirely |
| Several revocations of one activation | The earliest `effective_from` wins |
| A revocation naming another activation digest | Has no effect: a separate activation of the same version stays valid |
| Revocation that does not parse, names another tenant, agent, version or environment, or whose signature fails (unknown or revoked key, forgery) | **Ignored.** It cannot be from the customer, and ignoring it can never widen authorisation. |

**Never undone.** Re-authorising a version needs a new activation record.

**Decision Authority enforcement:**
- `app.customer_authorised` now reads the version's revocations (`DecisionAuthorityStore.activation_revocations`).
- `authorised(…, stored_revocations=…)` applies them.
- A withdrawn version is refused with the existing fixed codes, `409 review_version_unauthorised` / `item_version_unauthorised`. No new external code was introduced.
- The read-only preflight reports `migration_0022_applied`, plus per version: `signed_revocations`, `revocation_defects` and `revoked_activations`. It still runs on a 0021 database (`to_regclass`).

### C.3 The relay (`panasa_decision_authority.relay`)

Local implementation only: a separate process, run as `python -m panasa_decision_authority.relay`, with only the tenant's relay login.

**Per item** (one transaction each), read from a read-only directory source (`*.json`, regular files, no symlinks):

1. **Classify:** a signed activation record or a signed revocation. Anything else is rejected as `unknown_kind`.
2. **Check:**
   - `too_large`: over 16 KiB, the column limit;
   - `unparsable`;
   - `tenant_mismatch`;
   - `environment_mismatch`;
   - `signature_untrusted_or_invalid`, against the relay's **own** copy of the customer's public keys. A private key in that file is refused.
3. **Insert idempotently** with `ON CONFLICT DO NOTHING`. The digest is SHA-256 of the normalised signed JSON. A re-run or a duplicate reports `duplicate` and changes nothing.
4. **Audit**, in the same transaction, through `append_audit_event`: `activation.relay.inserted` / `duplicate` / `rejected`. The event holds kind, agent, version, digest and reason codes, and nothing else.

**Start-up refusal (exit 3).** The relay refuses unless:
- the login is a `_relay` login;
- it is bound to the configured tenant;
- the schema is at least 22.

**Exit codes:** 0 when everything was inserted or already present; 7 when anything was rejected (the other items are still processed); 3 when refused. The JSON report contains no content (tested).

**The relay cannot mint customer approvals:**
- It holds no private key and contains no signing code. A static test parses `relay.py`, `activation_revocation.py` and `activation_trust.py`, and finds no private-key type, key generation, private-key loading or `sign` call.
- The trust loader refuses a private key at run time.

**The Decision Authority re-verifies independently.** The relay's acceptance is never a reason to authorise. Tested:
- A record from a key the relay was (mis)configured to trust, but the authority does not, authorises nothing.
- A forged record written around the relay, through the relay login directly, authorises nothing.
- A forged revocation stored in the table is ignored by the running authority, end to end.

### C.4 Tests added or changed

| Area | Tests |
|---|---|
| Relay role and tables | `providers-postgres/tests/test_activation_records.py`: the relay writes and the decider reads, own tenant only; idempotent re-insert; 25 refused misuses across factory, decider, runtime and relay; cross-tenant writes refused; login bound, `connlimit` 2, single group, exact privilege set |
| Catalogue | `test_isolation_catalog.py`: the relay group; INSERT-only policies checked on WITH CHECK |
| Migration floor | `test_migrations.py`, `test_decision_authority_contract.py`: a release without 0022 refuses a 0022 schema |
| Populated 0021 → 0022 | `test_activation_records.py::test_0022_on_a_populated_0021_database_preserves_records_and_privileges`: contract activated, a Factory-written record present; after 0022 the record is kept and readable by the Factory and decider, the Factory can no longer insert, and the runtime's privileges are identical (no decision privilege restored) |
| M1 rollback | `test_m1_rollback_inventory.py`: Part B |
| Revocation semantics | `decision-authority/tests/test_activation_revocation.py`, 12 tests, including duplicate, replayed (re-serialised) and out-of-order records that cannot restore a revoked activation; only a new activation (another digest) authorises again |
| Relay | `decision-authority/tests/test_relay.py`: insert-once and audit; 9 rejection variants; login refusal; CLI exits 0/7/3; independent re-verification; revocation relayed before its record, then the record twice, still refused; three no-minting static checks |
| End to end | `test_decision_authority.py::test_a_customer_revocation_withdraws_authorisation_for_later_work`, for both the per-tenant and contracted worlds: forged revocation ignored; future-effective revocation leaves earlier work decidable; total revocation refuses decisions and resolutions; other versions are unaffected |
| Helpers | DA `world.store_activation` (and the new `store_revocation`) and control-plane `Routed.authorise` now write through the relay login, the only writer since 0022 |

---

## Part D — D4: K-1/K-2 design continuation and local validation

**Nothing is deployed:** no KMS key, no SSM parameter, no trust publisher, no fetcher.

### D.1 Unchanged decisions (2026-10-29)

- **K-1:** Ed25519 on the customer's KMS. PV-K1, validating the key spec and signing algorithm in the target account, is still open: it needs that account.
- **K-2:** versioned, write-protected trust documents; `R` = 60 s polling; `S` = 15 min staleness.
- **K-2a:** prompt revocation in the decision transaction, already implemented (`operator_signing_keys`).

### D.2 Continued design

**Trust document v2:**
```json
{"format": "panasa.operator-assertion-trust.v2", "issuer": "...", "version": N, "not_after": "<ISO>",
 "keys": {"<kid>": {"alg": "EdDSA", "public_key_pem": "...", "not_before": "<ISO>", "not_after": "<ISO>"}}}
```
- An explicit `format` tag lets a v1 reader and a v2 reader never confuse documents.
- The `alg` allowlist is `{"EdDSA"}`, per K-1. No contract change.

**Cache rules (§1.4/§1.6, made precise):**
- The issuer is pinned by configuration.
- `version` is monotonic. A lower version is a rollback and is refused.
- The **same version with different content is refused** as a conflict. This was a gap in §1.3: it prevents a writer from replacing a document without bumping the version.
- A re-confirmation of identical content refreshes staleness.
- A refused document never replaces the last good one, and raises a security alert.
- After `S` without a successful confirmation, or after the document's own `not_after`, every lookup fails closed.
- A key is usable only inside its own window.
- An unknown `kid` triggers at most one refresh every 10 s, and is never accepted before a refresh succeeds.

**Still to decide, when infrastructure is approved:**
- the publisher process and its IAM;
- the SSM VPC endpoint (R17);
- alert routing;
- whether the Decision Authority moves from its file trust (`trust.py`) to v2 alongside the runtimes.

### D.3 Local validation

**Implementation.** `decision-authority/src/panasa_decision_authority/trust_v2.py`: a validator and an in-memory cache.
- **Not wired in.** No service module imports it, and a test asserts that.
- It has no network access and imports no AWS SDK.

**Tests** (`tests/test_trust_v2.py`, 20). These are the infrastructure-free tests listed in §1.6:
- rotation overlap and retirement;
- rollback and same-version conflict refused, with the last good document kept;
- staleness and expiry fail closed;
- key validity windows; a key past its own `not_after`, or removed from a later version (retired or revoked by the publisher), verifies nothing, and an older version cannot bring it back;
- rate-limited unknown-kid refresh;
- poll schedule;
- 12 invalid-document refusals, including a private key, a non-Ed25519 key, a non-allowlisted algorithm, the wrong issuer, nine keys, a naive timestamp and unknown fields.

**Not covered.** KMS-outage refusal and real SSM refresh need LocalStack or the target account; they remain with PV.

---

## Part E — Residual risks and open items

| Item | Status |
|---|---|
| 0022 on `panasa_devact_0019` | Not applied. This release refuses that database until a separate decision applies 0022. |
| Relay delivery | Source is a local directory only. How the customer's approval system delivers signed items in a VPC (bucket, queue) is not designed or deployed here. |
| Relay trust drift | The relay's trust file is independent of the Decision Authority's. A mismatch can only reject valid items (availability) or admit items the authority then refuses. It never authorises anything. |
| Revocations are never undone | By design. Re-authorising needs a new activation record. |
| Leftover test logins | Relay test logins remain as cluster roles after a test database is dropped, the same as the existing decider test logins. None has rights in any remaining database. |
| F-3, H-6, O1, real-VPC validation, PV-K1 | Open |

---

## Part F — Gate

**Runner.** `deploy/local/run_gate.py`, holding the shared-cluster lock throughout. No host stall was recorded.

### F.1 Attempts

| Run | Result | Evidence |
|---|---|---|
| Focused control-plane routing run, before the gate | 24 passed, 1 failed: `test_a_resolution_outage_fails_closed_and_recovery_resumes[local]`. The restarted Decision Authority did not open its port within the test's 30 s. Rerun alone: 2 passed. That restart path uses only the decider login and is untouched by this change. This is a test-harness timing failure of the same kind as the open F-3, not counted as a pass. The same test passed in the gate. | `evidence/d16c_db/relay_0022/cp_routing_focused_run_intermittent_restart.txt` |
| Gate attempt 1 | **Interrupted on purpose** after langgraph-adapter (all packages reached had passed), to add the security tests listed in Part C.4 / D.3 before a counted run. No verdict; not counted. | `evidence/d16c_db/relay_0022/gate_run_attempt1_interrupted_to_add_tests.txt` |
| Gate attempt 2 | **ALL GATES PASSED (including tracing-on)** | `evidence/d16c_db/relay_0022/gate/gate_run.txt`, `evidence/d16c_db/relay_0022/gate/tracing_on_classification.json` |

### F.2 Attempt 2, package by package

| Package | Result | Change vs `8dec158` |
|---|---|---|
| runtime-core | 1606 passed | = |
| rag-engine | 65 passed | = |
| agent-harness | 573 passed, 3 skipped | = |
| model-gateway | 109 passed | = |
| providers-local | 107 passed | = |
| providers-aws | 170 passed, 3 skipped | = |
| langgraph-adapter | 42 passed | = |
| runtime | 96 passed | = |
| decision-authority | 171 passed | +51: revocation (12), relay (17), trust v2 (20), end-to-end revocation (2, both worlds) |
| control-plane | 196 passed, 1 skipped | = (helper now writes through the relay login) |
| providers-postgres | 487 passed | +22: relay role, revocations, populated 0021 → 0022 |
| harness on LangGraph | 576 passed; **0 outbound attempts** | = |
| tracing-on | 285 failed, all 285 explained by the production tracing refusal; 0 unexplained; 0 outbound attempts | = |

Failed: 0 outside the classified tracing-on stage. Skips unchanged and environmental.

### F.3 Migration and rollback compatibility (within the gate)

- Clean disposable databases: 0001–0022 routine, then 0019 activated; and 0019 activated before 0022.
- Populated: 0021 with the contract activated and records present, then 0022 (Part C.4).
- Releases without 0022 (`8dec158` and earlier) refuse a 0022 schema: application rollback stays fail-closed.
- 0019 is byte-identical; its pinned checksum `c251570c…077d` is unchanged and still verified.
- The 21 revoked runtime decision privileges stay revoked; none is restored by 0022 (asserted).
- The amended M1 rollback at schema 0022 removes exactly the decider's rights (including `activation_revocations`) and leaves every other principal, the relay included, unchanged. **Not executed against any persistent database.** The emergency privilege restore was not executed.
