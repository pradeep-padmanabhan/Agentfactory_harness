# Activation trust: rotation, emergency revocation, recovery and break-glass

> **Scope:** D16F F7 / F7.1 (AR-1124-5, AR-1124-9). Applies to the shared tenant runtime in
> AWS, where signed activation is mandatory.
>
> **Prepared locally only.** No step here has been run against real AWS. Real IAM, KMS, S3
> Object Lock, Secrets Manager and DynamoDB behaviour is validated only by the separately gated
> acceptance suite.

## 1. Parties and what each one controls

| Party | Controls | Cannot |
|---|---|---|
| Customer **approval writer** | Writes and revokes signed activation records (activation table), with the **activation** signing key (K-1) | Write the ledger; change anchors; deploy |
| Customer **trust publisher** | Writes the anchor document and the revocation **ledger** entries, with the **revocation** signing key (its own KMS key) | Write activation records; change the pinned anchor digest; deploy |
| Deployer (pipeline role) | Pins the anchor document's SHA-256, the revocation floor (`revocation.min_sequence`) and the image digest; deploys | Write records, ledger entries or anchors |
| Break-glass | The above, under the break-glass mechanism (`iam_user_mfa` or `identity_center`), short sessions; every assumption alarms | Act unaudited |
| Factory / Panasa | Nothing in this list | Hold any customer private key; write records, ledger entries or documents |

**F71-D2: separate authorities.** In AWS signed mode the anchor document must contain at least
one `activation` anchor and one `revocation` anchor, and no anchor with both. The runtime
refuses to start otherwise (`tenant_host_trust_anchors_usage_not_separated`,
`…_no_activation_authority`, `…_no_revocation_authority`).

- A revocation key never grants activation.
- An activation key cannot sign ledger entries.
- Combined (legacy) anchors are accepted only in local development with
  `PANASA_TRUST_ANCHORS_ALLOW_COMBINED_USAGE=true`. That setting is itself refused under the AWS
  invariant.

## 2. The revocation ledger (F71-D1)

**Where it lives.** A customer-owned bucket in the customer's **logging account**, with
versioning, Object Lock **COMPLIANCE** (configurable retention) and SSE-KMS
(`modules/revocation_ledger`). Each tenant has its own prefix; entries are
`revocations/<tenant>/<sequence:010d>.json`.

**Each entry is:**

- signed by a revocation key;
- chained to its predecessor's payload digest;
- cumulative: every revoked key and activation so far;
- valid for at most 24 hours (`expires_at`).

**How writes are protected:**

- Publication is a conditional write (`If-None-Match`); the bucket policy refuses any write
  without it.
- Deletion, retention changes and governance bypass are break-glass only. COMPLIANCE retention
  cannot be shortened by anyone, including break-glass and the account root, until it expires.

**What the runtime verifies on every read:**

- the listing is complete;
- one version per key and no delete markers. Object Lock does not stop a new **version**
  under an existing key, so a second version is detected and treated as replacement;
- sequences are contiguous;
- the chain digests match;
- each entry is cumulative;
- every entry is signed by a revocation key not revoked by an earlier entry;
- the tenant matches;
- validity and clock skew (5 minutes) are within limits.

Any failure fails closed: the revoked sets never shrink, and every run is refused once
freshness lapses.

**Restarts and replicas.** Every start rebuilds the state from the ledger. A cumulative
**checkpoint** entry is published at least every `PANASA_TRUST_LEDGER_CHECKPOINT_INTERVAL`
entries (default 100), so start-up verifies at most that many. All replicas read the same,
strongly consistent ledger.

**Two freshness clocks (F71-D3).** Either one lapsing refuses every run (503, `/ready` 503):

- **document validity:** the newest entry's signed `expires_at`. Re-reading the same entry
  never extends it; only a **heartbeat** entry (same sets, new sequence and expiry) does;
- **connectivity:** a successful verified read within `max_stale_seconds` (default 15 min,
  bounds 2–60 min).

**Maximum propagation delay:** one poll interval plus one ledger read. Defaults: 60 s + 8 s.
Tested in `test_propagation_within_one_poll_interval`.

**Ledger growth and cost.**

- Volume: about one heartbeat per day per tenant plus revocations, which is a few hundred small
  objects per tenant per year.
- Retention: COMPLIANCE retention keeps every entry for the configured period (it cannot be
  deleted earlier, which is the point). After retention, a lifecycle rule may expire entries
  older than the latest checkpoint.
- Cost: dominated by request costs of the polls (one listing per tenant per minute per
  replica). Size this in the approved environment.

**Recovery.**

- A COMPLIANCE object cannot be removed, so a wrongly published entry is corrected only by
  publishing a newer one. Never publish an entry that would revoke a key you still need.
- A lost ledger KMS key makes the ledger unreadable, so every tenant fails closed. Protect the
  key with break-glass-only administration.

## 3. Normal key rotation (planned, adds trust: two parties)

1. **Customer:** creates the new activation or revocation key and publishes an anchor document
   with both the old and the new key, each with its `usage`.
2. **Deployer:** pins the new digest and deploys. If the deployment fails, the old tasks keep
   serving with the old, uncompromised anchors.
3. **Customer (activation key):** re-signs the activation records with the new key.
4. **Customer:** publishes an anchor document in which the old key carries `retired_at`; the
   deployer pins it and deploys.
   - A retired **revocation** key keeps verifying ledger entries issued at or before its
     retirement (historical verification).
   - A retired **activation** key is no longer trusted for activation.

## 4. Emergency revocation of a key (removes trust: customer alone)

1. **Trust publisher:** `deploy/local/trust/revoke_by_key.py publish-keys` (ledger-first). It
   reads and verifies the ledger, builds the next cumulative entry, signs it with the
   revocation KMS key and writes it conditionally; on a race it re-reads and retries. It
   reports complete only after re-reading and verifying the entry.
2. **Every running runtime** enforces it within the propagation bound. New runs, resumes,
   delegations, tool calls and the final response release under that key are refused
   (`trust_key_revoked`).
   - An external operation already in flight is **not** cancelled or reversed. Its result is
     journalled and the run stops.
3. **Approval writer:** `by-key` reconciles the activation table (revokes the records signed
   with the key).
4. **Deployer:** raises `revocation.min_sequence` (defence in depth).
5. **Customer:** follows §3 to remove or retire the key in the anchor document.

**Only activation key compromised.** The revocation authority revokes it. Every agent stops
(503) until a new activation key is added (§3) and records are re-signed.

**Revocation key compromised.** It can only **add** revocations (a denial of service, which
alarms), never trust.

- Revoke it with itself or another revocation key; a key may revoke itself.
- Every later entry it signs is then refused. A restarted host refuses a ledger containing
  such an entry and fails closed until a new checkpoint signed by a valid revocation key is
  published after the anchor update (§3).

## 5. Revoking one activation (F71-D4: ledger-first)

`revoke_by_key.py revoke-activation` runs in this order:

1. The trust publisher publishes the activation id (content-addressed digest) to the ledger.
2. The entry is re-read and verified.
3. Only then does the approval writer revoke the record in the table.
4. The revocation is reported complete only after steps 1–3.

**Failure and repeat cases:**

| Situation | Outcome |
|---|---|
| Publisher fails | Nothing is reported complete; run again |
| Table step fails or is interrupted | The ledger already makes the runtime refuse it; a re-run reconciles the table |
| Duplicate request | Idempotent: already in the ledger, so no new entry; already REVOKED in the table, so reconciled |
| Concurrent publishers | Conditional writes plus re-read and retry; nothing is lost |

The runtime refuses an activation revoked by **either** the ledger or the table.

## 6. Activation-table restore

1. Restore to a **new** table (PITR always restores to a new name).
2. **Approval writer:** run `reconcile-restore --restored-table <restored>` **from the ledger
   alone**; the original table is not needed. It revokes in the restored table every activation
   listed in the ledger or signed with a revoked key.
   - It re-reads the ledger until the high-water sequence is stable, which handles a revocation
     landing during the restore.
   - Missing, incomplete or unverifiable ledger evidence makes it refuse (non-zero exit, with
     evidence).
3. **Deployer:** a reviewed Terraform change points `platform/activation_table_arn` at the
   restored table, then redeploys through the pipeline. Never edit SSM or task definitions by
   hand; the guard denies it outside the pipeline.
4. Verify:
   - `trust_revocation.stale = false`;
   - a revoked agent returns 503;
   - an active agent returns 200.

## 7. Transition from the F7 secret channel (F71-D1b) and rollback

1. **Before cut-over:** the trust publisher publishes, as ledger checkpoint sequence 1 (or the
   next one), every key revoked so far: the final F7 revocation document's set.
2. The deployer deploys the F7.1 runtime (ledger only; the secret channel code and environment
   are removed) and raises `revocation.min_sequence` to the current ledger sequence.
3. **The retired F7 secrets** stay frozen with their final document (`prevent_destroy`). Nothing
   reads them, and they are never updated. There is never more than one authoritative source.
4. **Rollback** to an F7 image cannot restore revoked trust:
   - the frozen secret holds the final cumulative set;
   - the F7 runtime honours the raised floor;
   - the anchor document's `revoked_key_ids` (§3) applies to every version.

## 8. Anchor document recovery and replacement; Terraform drift; decommissioning

These are unchanged from F7:

- **Secret recovery window:** 30 days; `prevent_destroy` stops accidental replacement at
  **plan** time.
- **Drift:** routine `terraform plan` needs no break-glass. A policy drift means break-glass
  was used (and alarmed); investigate, then run a `-target`ed break-glass apply.
- **Decommissioning:**
  1. revoke every activation (ledger-first);
  2. scale the tenant runtime to zero and remove its stack;
  3. move the tenant to `decommissioned_tenants`; its documents are retained, not published;
  4. under break-glass, after the agreed retention, remove them. The tenant's ledger prefix
     stays until its retention expires.

## 9. Break-glass (F71-D6)

- **Restricted:** break-glass is the only exception (besides the owning customer role) in the
  trust resources, the ledger, the image repositories and the deployment guard.
- **Mechanisms:**
  - `iam_user_mfa`: writes need MFA authenticated within one hour.
  - `identity_center` (preferred for enterprises, subject to customer approval): MFA and a
    session of one hour or less are enforced by the identity provider and permission set.
    IAM-user MFA condition keys are **not** used, because federated sessions do not carry them
    and would be locked out. An attributable operator identity is required instead (see
    `modules/activation_trust`).
- **Audited:** every assumption of the break-glass role raises an alarm.

## 10. Deployment integrity

See `docs/security/DEPLOYMENT_ENFORCEMENT_MAP.md`. It separates the preventive controls
(identity policy, resource policy, SCP **output**, SCP **attached**, which the customer must
evidence) from the detective ones. Nothing in it is verified in real AWS.
