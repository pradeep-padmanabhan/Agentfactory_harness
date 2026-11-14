# K2-E2 — Trust floor emergency reset: customer runbook (draft for review)

**Status:** design and local evidence only. Conditionally approved (2026-11-13); findings F1–F4 closed locally in the database the same day (`D16C_K2_E2_CLOSURE.md`). Gated migration 0025 is **not** applied to any persistent database, and trust v2 is not connected to any service. Nothing in this runbook has been rehearsed in a customer environment.

**Audience:** the customer's security operations team (who would run it) and the architecture reviewers (who approve it).

**Scope:** recovering the K-2 trust version floor (gated migration 0025) when the floor must move outside the normal "raise only" path. That happens after a trust-signing root is compromised, or after an operational error. Normal operation never needs this runbook: the trust-update principal only ever raises the floor, and only after verifying the signed document.

---

## 1. What the database enforces (and what it does not)

Facts below are from `0025_trust_version_floor.sql` (revised 2026-11-13) and are tested on a disposable database (`test_recovery_identity_and_floor.py`, `test_trust_reset_governance.py`, `test_trust_audit_export.py`, `decision-authority/tests/test_trust_updater_pg.py`).

| Control | Enforced by | Notes |
|---|---|---|
| Only INDIVIDUAL security administrators, in scope, can request, approve or cancel | `panasa._secadmin_person(tenant, environment)`: a `panasa_secadmin` member login registered by identity provisioning to exactly one person, for that tenant and environment, not deregistered | The shared bootstrap login holds no EXECUTE on the reset functions (K2E2-N1: granted per registered login, revoked on deregistration) and is never registrable. Workload, Factory, operations, trust-update and exporter logins cannot call the functions |
| Two different **people** | Approval refuses the requester's login **and** the requester's person (a new login for the same person is still the requester) | One person can hold only one active login; a login belongs to one person (F4) |
| At most one active reset per tenant and environment | Partial unique index on pending requests; stale requests marked `expired` in the requesting transaction | F2 |
| Cancellation of a pending reset | `cancel_trust_floor_reset(request_id, reason)`: in-scope individual, reason 10–500 characters; actor, person, time recorded; approve and cancel lock the same row | F1. An approved reset can never be cancelled or reversed |
| No approval before the evidence left the database | Approval refused (`evidence_not_exported`) until the request's outbox row is acknowledged by the exporter | F3 failure policy |
| No recovery before the reset evidence left the database | `raise_trust_floor` returns `evidence_not_exported` in `awaiting_new_document` while request, approval or revocation rows are unacknowledged | F3 failure policy |
| Authentication evidence | Every history row records login, person, client address and server process id (links to the server's connection log) | MFA is enforced by the customer IdP. Registration needs a verified, signed IdP assertion (K2E2-F4a): its id and digest are recorded once (`trust_identity_assertions`) for correlation with the IdP sign-in log |
| Freshness | Approval refused more than 24 hours after the request | |
| Reason and category | Table constraints: category `root_compromise` or `operational`; reason 10 to 500 characters; `root_compromise` names at least one key id and `operational` names none | |
| Root revocation | Approval inserts each named key into `trust_root_revocations`; append-only trigger | Irreversible for every application and administrative role |
| No silent reactivation | Approval refused if the target is below the highest version raised by a root that stays trusted | |
| Fail closed until recovery completes | State `awaiting_new_document`: workloads accept nothing; updater accepts only a document above the target, by a trusted root | |
| Atomic approval | One function, one transaction | A failed approval leaves nothing half-applied (§6.2) |
| Evidence | History, revocations, requests (once finished) and the outbox are append-only (triggers); every history row is chained into the outbox | **Not superuser-proof** in the database; tampering is DETECTED by the exporter's chain check and the external copy (§5) |

**What the database cannot enforce:**
- **Superuser tampering.** A PostgreSQL superuser can disable the triggers. Detection, not prevention: the exporter refuses a broken chain (`chain_broken`), and the immutable external copy keeps what was already delivered.
- **MFA and the person behind a login.** These are attested at registration by customer identity provisioning; the database cannot verify them.

## 2. When to use this runbook

| Trigger | Category | Compromised key ids |
|---|---|---|
| A trust-signing root key is known or suspected compromised (KMS key policy changed unexpectedly, signature from an unexpected principal, a document version far above the expected sequence) | `root_compromise` | Required |
| The floor was raised by mistake to a version the customer cannot publish above (for example a typo in the publisher's version) | `operational` | None (the database refuses key ids for this category) |

A compromised **workload** (runtime or Decision Authority) is **not** a reason for a floor reset. Workloads cannot raise the floor; contain them through the normal incident process.

## 3. Procedure

### 3.1 Containment (first hour; before any database change)

1. **Open an incident** and name an incident lead, who is not one of the two approvers.
2. **Stop new trust documents from being published.**
   - Remove `kms:Sign` from the publisher's role for the suspected root, or disable the KMS key (`DisableKey` is reversible; `ScheduleKeyDeletion` is not and must not be used yet).
   - Record the CloudTrail event ids.
3. **Stop the trust-update principal.** Disable its scheduler and revoke its login's `CONNECT`. While it is stopped, nothing can raise the floor further; workloads keep enforcing the current floor.
4. **Snapshot the evidence before anything changes:**
   - an export of `trust_version_floor_history`, `trust_root_revocations`, `trust_floor_reset_requests`, `trust_updaters` and `trust_version_floors`;
   - the current SSM parameter value **and its full parameter history**;
   - the CloudTrail events for the KMS key and the SSM parameter.
   Write the export to the external immutable store (§5) and record its sha256 digest in the incident.
5. **Decide the target version** (§4).

Containment changes no database state. If the reset is abandoned, re-enabling the publisher and the updater restores normal operation.

### 3.2 Two-person authorisation

- **Two different named people.** Each uses their **own** security-administration login, provisioned for that one person through the customer's identity provider.
- **Enforced by the database (F4):** each acting login must be registered by identity provisioning (`panasa_provisioner`) to one person, from a verified IdP assertion (`security_admin_identity.PgSecurityAdminProvisioner`; the assertion id and digest, a fresh authentication at most 15 minutes old, an MFA method mapped from `amr`), and a tenant/environment scope that the assertion grants. Each assertion is single-use; one IdP subject has at most one active login. A login can never be re-bound to another person; a person can hold only one active login; approval refuses the requester's person. Security administration cannot register administrators.
- **The customer still must:**
  - federate those logins with the IdP and enforce MFA there;
  - keep the registry accurate (deregister on leave or role change);
  - review membership quarterly;
  - keep approver and requester in different reporting lines for `root_compromise`.
- **Separate channels.** The approver independently checks the request through a channel other than the requester's message: the incident record, the evidence export digest and the CloudTrail events.

### 3.3 Request and approval

1. **Security administrator 1 requests.** The database refuses a second active request for the same tenant and environment (`an active reset already exists`); a mistaken one is cancelled first:
   ```sql
   SELECT panasa.cancel_trust_floor_reset('<request id>', '<incident id and reason>');
   ```
2. **Request:**
   ```sql
   SELECT panasa.request_trust_floor_reset(
       'tenant-id', 'production', <target>, 'root_compromise',
       ARRAY['<compromised-key-id>'], '<incident id and one-line reason>');
   ```
3. **Confirm export.** The exporter must have delivered and acknowledged the request (approval is refused with `evidence_not_exported` until it has). Check the object in the external store.
4. **Security administrator 2 independently approves** (within 24 hours):
   ```sql
   SELECT panasa.approve_trust_floor_reset('<request id>');
   ```
5. **Record** the request id, both people, and the approval time in the incident. The history already records login, person, client address and server process id.

### 3.4 Completing recovery

After approval, the state is `awaiting_new_document`. Every workload refuses every document, and the agent services that depend on trust fail closed. That is intended, and it is the outage the customer accepts by resetting.

1. **Remove the compromised root from the bootstrap trust file.** Redeploy it with the new pinned digest (`RootTrust` bootstrap digest pin).
2. **Sign a new trust document** with a remaining or replacement root. Its version must be **above the target**.
3. **Re-enable the trust-update principal.** It verifies the document and raises the floor; the state returns to `normal`.
4. **Verify:**
   - `trust_floor_state` shows `normal`, the new version and the revoked key id;
   - a workload restart succeeds;
   - a document signed by the revoked root is refused (`root_revoked`), even by a workload still holding the old bootstrap.
5. **Close the incident** with a second evidence export to the external store (§5), and a digest comparison with the first.

## 4. Choosing the target version

- **Root compromise.** The target must be at least the highest version raised by any root that stays trusted; the database refuses anything lower. Use exactly that value. The next genuine document must be above it.
- **Operational.** Use the highest version the customer can genuinely publish above. A target above the mistaken value is pointless; a target below a still-trusted raise is refused.
- **If unsure,** choose the higher candidate. A higher target costs only a larger next version number. A refused approval costs a new request.

## 5. Protected audit evidence and the external immutable copy

**What the database gives:** append-only history for every application and administrative role. **It is not superuser-proof.** A PostgreSQL superuser (in AWS RDS, `rds_superuser` members can do most of this) can disable or drop the triggers, edit the rows, and re-enable them. The tests prove that the triggers refuse a superuser's **plain** `UPDATE`/`DELETE` statements, nothing more. *(The earlier report claimed "even for the superuser"; corrected 2026-11-13.)*

**Design for tamper evidence beyond the database:**

1. **Store.**
   - A customer-owned S3 bucket in a **separate security or logging account**.
   - Object Lock in **compliance mode**, with a retention period agreed with the customer (proposed: 7 years, matching audit retention).
   - Versioning on, and a bucket policy denying `s3:PutBucketObjectLockConfiguration` and deletes to every principal.
   - Nobody in the workload account, the database operators included, can delete or shorten retention.
2. **Export.**
   - An export job runs on every history change (polling the history table's sequence) and at least hourly.
   - It writes new history and revocation rows as JSON Lines.
   - Each batch carries the previous batch's sha256, so the chain is verifiable.
   - The job's role can `PutObject` only; it cannot read back, delete or overwrite.
3. **Verify.**
   - A scheduled verifier in the security account recomputes the chain.
   - It compares the latest exported state with the live tables (row counts, the last sequence, per-row digests).
   - It alerts on any divergence. A history row missing from the database but present in the export is the signature of superuser tampering.
4. **Incidents.** The §3.1 and §3.4 exports go to the same store, so every reset has a before and an after snapshot that nobody in the workload account can change.

**Status (2026-11-13):** the outbox, the exporter (`panasa_providers_postgres.trust_audit_export`) and the failure policy are implemented and tested LOCALLY against `LocalObjectLockStore`, a filesystem stand-in with write-once and compliance-retention semantics. As built, the exporter writes one object per outbox row (key `panasa-trust-audit/<tenant>/<environment>/<seq>-<digest>.json`), re-verifies the chain before writing, reads each object back, and acknowledges with the exact digest. The S3 Object Lock adapter and the read-only scheduled verifier are implemented (`panasa_providers_aws.trust_audit_s3`, K2E2-F3a) and tested against in-process emulation only. The bucket, the separate logging account, the IAM policies (templates from `iam_policies()`) and the schedule are customer-account infrastructure: not provisioned, and no upload has happened (acceptance plan item 3, `D16C_CUSTOMER_ACCEPTANCE_PLAN.md`).

## 6. Recovering from partial or failed operations

### 6.1 Root compromise, all roots compromised

There is no remaining trusted root to sign a new document. Recovery:
1. request and approve the reset revoking every compromised key;
2. generate a **new** root in the customer KMS;
3. publish a new bootstrap trust file containing only the new root, and redeploy it everywhere with the new pinned digest;
4. sign and publish a document above the target. The updater raises; recovery completes.

Workloads stay fail-closed throughout, which is the correct posture when no trust anchor is trustworthy.

### 6.2 Failed operations

| Situation | Database state | Recovery |
|---|---|---|
| The request call fails | No request row (the insert and history row are one transaction) | Retry |
| The request succeeds, approval never happens | One pending request; floor unchanged; nothing revoked | Cancel it (`cancel_trust_floor_reset`), or let it expire after 24 h; a new request marks it `expired` |
| The exporter is down | Approval refused (`evidence_not_exported`); after an approval, the floor cannot leave `awaiting_new_document` | Restore the exporter or destination; it resumes from the first unacknowledged row without duplicates |
| The exporter stops with `chain_broken` or `destination_conflict` | Nothing further acknowledged | Treat as tampering: incident, compare the external copy with the database, do not proceed |
| Approval refused (same login, expired, target below a still-trusted version, no pending request) | Unchanged: the function raised before any change, or rolled back | Fix the cause; for an expired request, request again |
| Approval fails mid-way (connection lost) | Unchanged or fully applied, never partial (one transaction). Check `approved_at` on the request | If `approved_at` is null, retry the approval within 24 hours; otherwise continue at §3.4 |
| Approved, but the bootstrap redeploy or the new document is delayed | `awaiting_new_document`; workloads fail closed | Complete §3.4. No database action is needed or possible: the floor cannot be lowered back |
| The wrong key was revoked | Revocation is irreversible | Rotate: add a replacement root to the bootstrap, sign the next document with it (§6.1, steps 2 to 4) |
| The target is higher than intended | Floor at that target | The next document must be above it. Re-issue at a higher version; no other harm |

## 7. Findings and decisions requested

| Id | Finding | Status (2026-11-13) |
|---|---|---|
| K2E2-F1 | A pending reset request could not be withdrawn | **Closed locally:** `cancel_trust_floor_reset` |
| K2E2-F2 | Concurrent pending requests were possible | **Closed locally:** database-enforced single active reset |
| K2E2-F3 | Evidence is not superuser-proof | **Closed locally as design + local proof:** outbox, exporter with chain check, failure policy. **Adapter and verifier implemented (F3a, emulation only). Open for acceptance:** the customer-owned Object Lock bucket, IAM and schedule |
| K2E2-F4 | Two-person approval depended on the login-to-person mapping | **Closed locally:** individual registry, one login per person, person-level separation, shared login refused. **Assertion contract implemented (F4a). Open for acceptance:** the customer IdP integration and MFA enforcement |
| K2E2-N1 | The shared bootstrap login inherited EXECUTE on the reset functions | **Closed locally:** per-login grants only |
| K2E2-N2 | The migration role owns the evidence objects (can disable triggers, TRUNCATE, replace functions) | **Detected, not prevented:** `evidence_integrity` monitor against an external baseline and the immutable copy; ownership unchanged (needs a separate decision) |

Production readiness for K2-E2 needs:
- DB-A (0025 on a persistent database);
- F3's customer infrastructure provisioned;
- F4's IdP integration and MFA evidence;
- one rehearsal of §3 in a non-production customer environment (acceptance plan item 3, `D16C_CUSTOMER_ACCEPTANCE_PLAN.md`).
