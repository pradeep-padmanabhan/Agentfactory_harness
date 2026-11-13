# K2-E2 — Trust floor emergency reset: customer runbook (draft for review)

**Status:** design and local evidence only. Conditionally approved (2026-11-13). Gated migration 0025 is **not** applied to any persistent database, and trust v2 is not connected to any service. Nothing in this runbook has been rehearsed in a customer environment.

**Audience:** the customer's security operations team (who would run it) and the architecture reviewers (who approve it).

**Scope:** recovering the K-2 trust version floor (gated migration 0025) when the floor must move outside the normal "raise only" path. That happens after a trust-signing root is compromised, or after an operational error. Normal operation never needs this runbook: the trust-update principal only ever raises the floor, and only after verifying the signed document.

---

## 1. What the database enforces (and what it does not)

Facts below are from `0025_trust_version_floor.sql` and are tested on a disposable database (`test_recovery_identity_and_floor.py`, `decision-authority/tests/test_trust_updater_pg.py`).

| Control | Enforced by | Notes |
|---|---|---|
| Only security administration can request or approve a reset | `panasa._is_secadmin()` inside both SECURITY DEFINER functions; EXECUTE granted only to `panasa_secadmin` | Workload, Factory, operations and trust-update logins cannot call either function |
| Two different people | `approve_trust_floor_reset` refuses when `requested_by = session_user` | The database sees **logins**, not people. See §3.2 |
| Freshness | Approval refused more than 24 hours after the request | |
| Reason and category | Table constraints: category `root_compromise` or `operational`; reason 10 to 500 characters; `root_compromise` names at least one key id and `operational` names none | |
| Root revocation | Approval inserts each named key into `trust_root_revocations`; append-only trigger | Irreversible for every application and administrative role |
| No silent reactivation | Approval refused if the target is below the highest version raised by a root that stays trusted | |
| Fail closed until recovery completes | State `awaiting_new_document`: workloads accept nothing; updater accepts only a document above the target, by a trusted root | |
| Atomic approval | One function, one transaction | A failed approval leaves nothing half-applied (§6.2) |
| Evidence | `trust_version_floor_history` and `trust_root_revocations` are append-only (triggers) | **Not superuser-proof** (§5) |

**What is not enforced:**
- **No withdrawal.** A pending request cannot be withdrawn. It stays pending until approved or until it expires after 24 hours. Finding **K2E2-F1**.
- **Concurrent requests.** Nothing prevents two pending requests for the same tenant and environment. Approving both, in turn, is possible. Finding **K2E2-F2**.
- **Superuser tampering.** A PostgreSQL superuser can disable the append-only triggers. Neither the history nor the revocations are immutable against a superuser.

Both findings are mitigated procedurally (§3.3) until a database change is approved.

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
- **The rule is only as strong as the login mapping.** The database refuses the same login, not the same person, so one person holding two security-administration logins defeats it. The customer must:
  - map every `panasa_secadmin` member login to exactly one named individual (an IdP-federated login, not a shared password);
  - review that membership quarterly;
  - keep approver and requester in different reporting lines for `root_compromise`.
- **Separate channels.** The approver independently checks the request through a channel other than the requester's message: the incident record, the evidence export digest and the CloudTrail events.

### 3.3 Request and approval

1. **Before requesting, list pending requests** and stop if any exist (mitigates K2E2-F2):
   ```sql
   SELECT request_id, target_version, category, requested_by, requested_at
     FROM panasa.trust_floor_reset_requests
    WHERE tenant_id = $1 AND environment = $2 AND approved_at IS NULL
      AND requested_at > clock_timestamp() - interval '24 hours';
   ```
   (Run as security administration or operations. A stale or mistaken pending request cannot be withdrawn (K2E2-F1); wait for it to expire, and record that in the incident.)
2. **Security administrator 1 requests:**
   ```sql
   SELECT panasa.request_trust_floor_reset(
       'tenant-id', 'production', <target>, 'root_compromise',
       ARRAY['<compromised-key-id>'], '<incident id and one-line reason>');
   ```
3. **Security administrator 2 independently approves** (within 24 hours):
   ```sql
   SELECT panasa.approve_trust_floor_reset('<request id>');
   ```
4. **Record** the request id, both login names, and the approval time in the incident.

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

**Status:** design only. Nothing is provisioned, and the exporter and verifier are not written. Both are customer-account infrastructure and need the customer's account and approval.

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
| The request succeeds, approval never happens | One pending request; floor unchanged; nothing revoked | It expires after 24 h. It cannot be withdrawn (K2E2-F1). Record it in the incident and request again if still needed |
| Approval refused (same login, expired, target below a still-trusted version, no pending request) | Unchanged: the function raised before any change, or rolled back | Fix the cause; for an expired request, request again |
| Approval fails mid-way (connection lost) | Unchanged or fully applied, never partial (one transaction). Check `approved_at` on the request | If `approved_at` is null, retry the approval within 24 hours; otherwise continue at §3.4 |
| Approved, but the bootstrap redeploy or the new document is delayed | `awaiting_new_document`; workloads fail closed | Complete §3.4. No database action is needed or possible: the floor cannot be lowered back |
| The wrong key was revoked | Revocation is irreversible | Rotate: add a replacement root to the bootstrap, sign the next document with it (§6.1, steps 2 to 4) |
| Two requests were approved in turn (K2E2-F2) | Both applied in order. The floor is the second target, and both revocation sets apply | Continue at §3.4 with a document above the second target. Report it as a procedural failure |
| The target is higher than intended | Floor at that target | The next document must be above it. Re-issue at a higher version; no other harm |

## 7. Findings and decisions requested

| Id | Finding | Proposed change (needs approval; not made) |
|---|---|---|
| K2E2-F1 | A pending reset request cannot be withdrawn | `withdraw_trust_floor_reset(request_id)` for the requester or a second security administrator, appending `reset_withdrawn` to history |
| K2E2-F2 | Concurrent pending requests are possible | A partial unique index on pending requests per tenant and environment, or a check in `request_trust_floor_reset` |
| K2E2-F3 | Evidence is not superuser-proof | The external immutable copy and verifier of §5 (customer-account infrastructure) |
| K2E2-F4 | Two-person approval depends on the login-to-person mapping | Customer control: IdP-federated, individually named security-administration logins, reviewed quarterly |

Production readiness for K2-E2 needs:
- decisions on F1 and F2;
- F3 provisioned in a customer account;
- the customer's approval of F4;
- one rehearsal of §3 in a non-production customer environment.
