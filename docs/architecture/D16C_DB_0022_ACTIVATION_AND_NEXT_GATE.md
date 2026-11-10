# D16-C: 0022 on the isolated dev database; revocation readiness; approval delivery; K-2 integration

**Date:** 2026-11-10. **Base:** `d837522`. **Branch:** `p0/runtime-delegation-slice` (local commits only).

**Instruction implemented:** "D16-C — Migration 0022 and Next Architecture Gate", decisions A–D.

**Not done, as instructed:**
- nothing pushed, merged or released;
- no AWS deployment;
- no production database migration;
- no protected UI changes;
- no emergency privilege restoration.

**New mechanisms are local only.** Revocation readiness, the delivery adapter and trust v2 are local, unwired and not activated anywhere. Tests assert that no service module imports them.

**Still open:** K-1, K-2, F-3, H-6, O1, PV-K1 and real-VPC validation.

**Not claimed:** production readiness.

---

## Part A — Decision A: migration 0022 on `panasa_devact_0019`

**Procedure.** `deploy/local/devact_0022_apply.py`.

**Evidence.** `evidence/d16c_db/devact_0022/apply.json`.

### A.1 First runs stopped before anything was applied

| Run | Stopped at | Cause | Action |
|---|---|---|---|
| 1 | The default-privilege inventory | A type error in my catalog query (`text \|\| "char"`) | Cast fixed; the database stayed at schema 21 (checked) |
| 2 | The relay-group check across the cluster | Two things. **(a)** 14 orphaned disposable test databases (`panasa_rt_*`, `panasa_test_*`, `panasa_da_*`, `panasa_f_*`) left by the interrupted gate attempt of the previous step. Two of them gave the relay group CONNECT through test provisioning. **(b)** The cluster maintenance database `postgres` keeps PostgreSQL's default PUBLIC CONNECT and TEMPORARY. | **(a)** Checked: idle, test-harness names, about 10 MB of test data each. Dropped; the list is in the evidence. **(b)** Not changed: a cluster-wide default that every role inherits, outside this decision's scope. The check now requires that the relay group have **no rights on any Panasa database**, and **no direct ACL entry anywhere**. On `postgres` its rights must equal the decider group's (both PUBLIC-derived). Reported as risk R-1. |

### A.2 Before applying: every check passed

| Check | Result |
|---|---|
| Only development data | Tenants: `devact-tenant-a`, `devact-tenant-b` |
| No unresolved historical work | Read-only preflight, decider login: 0 reviews, 0 items, both tenants |
| Schema 21 and checksums | Ledger 1–21, every checksum matches the release. Pending: `[22]`. The 0022 file is byte-identical to the bundled one. The 0019 pinned checksum is unchanged. |
| Release compatibility | This release (`d837522`+) **refuses** the 0021 schema. `8dec158` starts (schema 21). |
| Complete privilege inventory | Effective (including inherited, through `has_*_privilege`), direct ACLs, policies and **default privileges** (`pg_default_acl`). Principals: every tenant login, the relay group, migrator, security administration, operations, provisioner. |
| Relay group on unrelated databases | No rights on any Panasa database. No direct ACL entry on any database. On `postgres`, only the PUBLIC default (R-1). No relay login exists for the dev tenants. |
| Restorable backup | `deploy/local/devact_0019/snapshots/panasa_devact_0019_before_0022.dump` (sha256 `1b6c19d6…c552`; git-ignored). Restored into a disposable copy: ledger, records, counts, complete inventory and default privileges identical. |
| **Rehearsal** | 0022 applied to that restored copy first. The privilege diff was checked against an explicit allowlist: **no unexpected change**. Records and default privileges unchanged. No runtime decision privilege. Copy dropped. |

### A.3 Application

`panasa-db migrate` produced `applied=[22] schema_version=0022`.

### A.4 After applying

**Privilege diff: identical to the rehearsal's, and inside the allowlist.**

| Principal | Change |
|---|---|
| Factory logins | Lost `INSERT` on `activation_records` (the relay is the only writer) |
| Decider logins | Gained `SELECT` on `activation_revocations`. Their full effective set is in the evidence (52 entries per tenant). |
| Relay group | Gained exactly: schema `USAGE`; `SELECT` on `schema_migrations`; `INSERT` on `activation_records` and `activation_revocations`; `EXECUTE` on `session_tenant()` and `append_audit_event()` |
| Migrator | Owner of the new table |
| Operations | `SELECT` on the new table (`pg_read_all_data`); row-level security returns no rows |
| Runtime, security administration, provisioner | No change |

**Other checks:**

| Check | Result |
|---|---|
| Default privileges | Unchanged |
| History | 1–22, with the 0022 checksum |
| Records | Unchanged: fingerprint and counts (0 activation records, 5 agent versions, 6 tenant roles, 8 audit events) |
| Runtime decision-writing privileges | Still revoked; the runtime's privileges are identical |
| Tenant isolation and writers | Per tenant: 0 other-tenant rows visible (Factory: records; decider: revocations). Factory and decider inserts refused, for their own tenant and the other. |
| Relay | No rights on any Panasa database, as before. No relay login. No CONNECT on this database: enabling ingestion is a separate step that needs approval. |
| Start-up | This release starts (schema 22). The Factory and runtime schema checks pass. `8dec158` and `b2accf0` refuse. |
| Fail-closed authorisation | The Decision Authority without customer trust refuses to start (exit 3). The preflight reports `ready: false`, `migration_0022_applied: true`. With an **ephemeral** trust anchor (made in memory, never stored, no matching records), every stored agent version of both tenants is **not authorised**: 0 records, 0 revocations. |

**Not run:**
- the M1 rollback;
- the emergency privilege restore;
- relay login provisioning;
- the relay CONNECT grant.

---

## Part B — Decision B: revocation readiness (design and local tests)

**Implementation.** `decision-authority/src/panasa_decision_authority/revocation_readiness.py`. Not wired in and not activated.

**Tests.** `tests/test_revocation_readiness.py`, 11.

### B.1 The gap

Under today's rule, the absence of a revocation row reads as "not revoked". A stalled or lossy delivery path therefore fails open on revocation.

A second gap was found while testing (residual risk R-2):
- Revocations count only if they verify with the current trust file.
- If the customer retires or revokes the key that signed a revocation, that revocation silently stops counting, and the activation is authorised again.
- `test_key_rotation_keeps_attested_revocations_and_retires_old_checkpoints` pins this behaviour of the live rule.

### B.2 Mechanism

**The checkpoint.** A customer-signed `RevocationCheckpoint` per tenant and environment:
- `sequence`: monotonic;
- `issued_at` / `valid_until`;
- `revocation_digests`: the complete set of revocations in force;
- the same customer trust anchors as activation records;
- domain `panasa.revocation-checkpoint.v1\n`.

**States, judged at decision time:**

| Situation | State | Decision |
|---|---|---|
| Forged or invalid checkpoint or revocation (unparsable, other tenant or environment, bad or untrusted signature) | ignored | It cannot widen authorisation. A forged higher-sequence checkpoint cannot mask the real one. |
| No verified checkpoint | `no_checkpoint` | refuse, including historical work |
| Missing authoritative update: the checkpoint lists a revocation that is not stored | `revocation_state_incomplete` | refuse |
| Expired synchronisation freshness: past `valid_until`, older than `max_age` (default 1 h), or issued in the future beyond the clock skew | `revocation_state_stale` | refuse |
| Two verified checkpoints, same sequence, different content | `checkpoint_conflict` | refuse |
| An older checkpoint replayed to hide a newer revocation | The highest sequence decides | refuse until the revocation is present |
| Fresh, complete, unambiguous | `ready` | Activation judged as today, with readiness revocations |

**Trust-key rotation and revocation:**
- A revocation listed in the current checkpoint counts by digest even after its own key is retired: the checkpoint, signed by a current key, re-attests it. This closes R-2.
- A checkpoint signed only by a retired or revoked key does not verify, so it counts as no checkpoint (fail closed) until the customer re-issues one.
- Revocations newer than the checkpoint count only if they verify.

**Historical decisions:**
- In the `ready` state, work that ran before a revocation's `effective_from` stays decidable under its earlier valid activation (tested).
- In any other state, every decision is refused, because a missing revocation could reach back.
- Already-recorded decisions are never reopened.

### B.3 Activation requires review

Activating readiness needs:
- a checkpoint table: an append-only `activation_revocation_checkpoints` written by the relay and read by the decider, in a new migration;
- relay support for checkpoints, which the delivery adapter already carries as items;
- a wiring change in `app.customer_authorised`;
- the customer's commitment to a re-issue cadence shorter than `max_age`.

Without a fresh checkpoint every decision fails closed, so cut-over needs a customer-side rollout first. **Decision needed: B-1.**

---

## Part C — Decision C: customer-controlled approval delivery (design and local tests)

**Implementation.** `decision-authority/src/panasa_decision_authority/delivery.py`. Not wired into the relay CLI.

**Tests.** `tests/test_delivery.py`, 11. They run on a disposable database with the real relay login.

| Concern | Design (implemented locally) | Tested |
|---|---|---|
| Authentication | Items are self-authenticating: the relay verifies them, then the Decision Authority. Batches are described by a **customer-signed manifest** (domain `panasa.approval-delivery.v1\n`, same trust anchors). | Stranger-signed manifest rejected |
| Authorisation | Write access to the delivery location belongs to the customer (its IAM). The relay identity only reads it. The relay database login only inserts (0022). | The source directory is unchanged after delivery |
| Tenant binding | The manifest names tenant, environment and **channel**; all must match. Each item is still checked individually. | Other tenant, environment or channel rejected |
| Idempotency | Append-only, `ON CONFLICT DO NOTHING`, revocations irreversible | Re-run: replays, nothing new |
| Replay protection | A manifest at or below the cursor is a replay, skipped and audited. The same sequence with other content is `replay_conflict`: a security alert, never applied. | Both |
| Ordering | Contiguous sequence plus a hash chain (`previous_manifest_digest`). A **gap stops** ingestion; it does not skip. A broken chain is rejected. Two manifests claiming one sequence: neither is applied. | Gap, then recovery when the batch arrives; broken chain; conflict |
| Integrity | Per-item SHA-256 in the manifest. A missing, oversized or altered item rejects the whole manifest. | Altered item: nothing applied, cursor unchanged |
| Retries | The cursor moves only after every item is inserted or already present. In-process retries with back-off. A failure re-raises with the cursor unchanged. | Transient failure; retry succeeds |
| Audit evidence | `activation.delivery.applied` / `replay` / `gap` / `rejected` / `replay_conflict` in the tenant's audit chain (channel, sequence, manifest digest, item count, reasons; no content), plus the relay's per-item events | Event sequence asserted |
| Recovery | Local cursor, written atomically. If it is lost, everything is re-applied from sequence 1, idempotently, with the chain re-verified. | Lost cursor: all `duplicate`, cursor restored |
| No minting, no writes to the customer store | No signing or private-key code (static check extended to `delivery.py` and `revocation_readiness.py`). The source is only read. | Static check; source unchanged |

**Open for design with the customer** (decision **C-1**):
- the concrete VPC transport (a customer S3 prefix or a queue) and its IAM;
- the publisher on the customer side;
- channel naming;
- how a relay task holds its cursor (a task-local volume vs. a customer-owned store).

The adapter must never write to the customer's authoritative approval store, whatever is chosen.

---

## Part D — Decision D: K-2 trust v2 integration design

**Trust v2 stays disconnected.** `trust_v2.py` is local and imported by nothing, as in the previous step; its 20 tests pass in the gate.

| Element | Design |
|---|---|
| Trust publisher | A **customer-controlled** process with its own role (the key-administration path), separate from the Factory. On rotation or retirement it builds the v2 document from the KMS public keys (`kms:GetPublicKey`), increments `version`, sets `not_after` (proposed 7 days) and per-key windows. It verifies the result with the same validator before writing. |
| Distribution | One SSM Parameter per deployment, `/panasa/<deployment>/operator-assertion-trust`, `SecureString` or `String` (public content, integrity-critical). Written with `Overwrite` only by the publisher role, with the parameter's own version history kept. A VPC interface endpoint for SSM (R17). |
| Workload permissions | Runtimes and the Decision Authority: `ssm:GetParameter` on **exactly** that parameter ARN; no `PutParameter`, no wildcard, no KMS permission. The Factory: read only (it signs via `kms:Sign`, K-1). Key policy conditions pin the signing algorithm and calling role. |
| Version monotonicity and rollback refusal | The cache refuses a lower `version`, and the same version with different content (`version_conflict`). The SSM parameter version is not trusted for this: only the signed document's own `version` counts. A rollback via SSM history is therefore refused. |
| Cache expiry and fail-closed start-up | In memory only. Poll `R` = 60 s; one rate-limited refresh (≤ 1 per 10 s) on an unknown `kid`. Staleness `S` = 15 min after the last successful confirmation, and never past the document's `not_after`. At start-up the service does not serve decisions until one document is accepted (`503 identity_trust_unavailable`). A document that fails validation keeps the last good one, subject to `S`, and raises a security alert. |
| Key rotation | Publish old + new keys (version + 1) → wait `R` + `S` → switch the Factory signer → wait the assertion lifetime + skew → publish without the old key (version + 1) → disable the KMS key. |
| Key revocation (compromise) | Immediate: K-2a (`operator_signing_keys`, in the decision transaction; already implemented). Converging: publish a document without the key (version + 1). The cache's staleness bound limits a runtime that cannot refresh. |
| Activation order | (1) PV-K1 in the target account; (2) publisher plus parameter in a non-production account; (3) a fetcher behind the existing `TrustCache`; (4) the Decision Authority and runtimes switch from file trust behind a configuration flag, after review. |

**Decisions needed:** K-1 / PV-K1 (unchanged) and **D-1** (approve the publisher, parameter and IAM for a non-production account).

---

## Part E — Remaining risks

| Id | Risk | Status |
|---|---|---|
| R-1 | The cluster maintenance database `postgres` keeps PUBLIC CONNECT and TEMPORARY. Every role on the local cluster, the relay group included, can connect to it and create temporary objects; it holds no Panasa data. | **Decision E-1:** revoke PUBLIC on `postgres` in local and VPC cluster bootstrap. Not changed here (cluster-wide, outside scope). |
| R-2 | Live rule: a revocation stops counting if its signing key is later retired or revoked, which un-revokes the activation | Closed by readiness (B), which is not activated. Until then, do not retire a customer key that signed a revocation in force. |
| R-3 | Revocation state can be stale or incomplete without detection under the live rule | Closed by readiness (B), which is not activated |
| R-4 | No relay login or CONNECT on `panasa_devact_0019`: ingestion is not possible there yet | Intended; enabling needs approval |
| R-5 | Delivery transport and cursor storage in a VPC are not designed with the customer | C-1 |
| R-6 | 14 orphaned test databases were found; a killed gate can leave more | Cleanup documented. The gate runner itself does not drop databases created by killed children. |
| — | K-1, K-2, F-3, H-6, O1, PV-K1, real-VPC validation | Open |

---

## Part F — Gate

**Runner.** `deploy/local/run_gate.py`, holding the shared-cluster lock throughout. One attempt. No host stall recorded.

**Evidence.**
- `evidence/d16c_db/next_gate/gate/gate_run.txt`
- `evidence/d16c_db/next_gate/gate/tracing_on_classification.json`

**Result: ALL GATES PASSED (including tracing-on).**

| Package | Result | Change vs `d837522` |
|---|---|---|
| runtime-core | 1606 passed | = |
| rag-engine | 65 passed | = |
| agent-harness | 573 passed, 3 skipped | = |
| model-gateway | 109 passed | = |
| providers-local | 107 passed | = |
| providers-aws | 170 passed, 3 skipped | = |
| langgraph-adapter | 42 passed | = |
| runtime | 96 passed | = |
| decision-authority | 195 passed | +24: readiness (11), delivery (11), no-minting static checks on the two new modules (2) |
| control-plane | 196 passed, 1 skipped | = |
| providers-postgres | 487 passed | = (inventory helper now lists the relay group) |
| harness on LangGraph | 576 passed; **0 outbound attempts** | = |
| tracing-on | 285 failed, all explained by the production tracing refusal; 0 unexplained; 0 outbound | = |

- **Failures:** 0 outside the classified tracing-on stage.
- **Skips:** unchanged and environmental.
- **Within the gate:** the migration-floor, populated 0021 → 0022 and F-4 rollback tests (schema 0022) pass.
- **Focused security tests run before the gate:** decision-authority 195; F-4 plus activation-records 32.
