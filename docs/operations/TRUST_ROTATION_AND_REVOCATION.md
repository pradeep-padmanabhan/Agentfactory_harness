# Activation trust: rotation, emergency revocation, recovery and break-glass

> D16F F7 (AR-1124-5). Applies to the shared tenant runtime in AWS (signed activation is
> mandatory there). **Prepared locally; no step here has been run against real AWS.** Real IAM,
> KMS, Secrets Manager and DynamoDB behaviour is validated only by the separately gated
> acceptance suite.

## 1. Parties and what each one controls

| Party | Controls | Cannot |
|---|---|---|
| Customer approval system (writer role) | Writes and revokes signed activation records (activation table) | Change trust anchors or the deployment |
| Customer trust publisher | Writes the tenant's **anchor document** and **revocation document** (Secrets Manager) | Change the pinned anchor digest or deploy |
| Deployer (pipeline role) | Pins the anchor document's SHA-256, the revocation floor (`revocation.min_sequence`) and the image digest; deploys | Write activation records or trust documents |
| Break-glass | Everything above, with MFA no older than 1 hour; every assumption raises an alarm | Act unaudited |
| Factory / Panasa | Nothing in this list | Hold any customer private key, write records or documents |

The runtime holds no private key. It verifies:

- the anchor document against the pinned digest, at start-up;
- every activation record against the anchors, on every new run, resume, delegation and
  sensitive tool call;
- the revocation document against the anchors, every poll interval (60 s by default).

## 2. Normal key rotation (planned, adds trust: two parties)

1. **Customer:** creates the new signing key (K-1 process) and publishes a new anchor document
   containing both the old and the new public key.
2. **Deployer:** pins the new document's SHA-256 (`activation_anchor_sha256`) and deploys.
   - New tasks start only if the delivered document matches the pin.
   - If the deployment fails, the old tasks keep serving with the old, uncompromised anchors.
     This is acceptable for planned rotation.
3. **Customer:** re-signs the activation records with the new key (new records; the old ones are
   superseded).
4. **Customer:** publishes an anchor document without the old key, or listing it in
   `revoked_key_ids`; the deployer pins it and deploys.

## 3. Emergency revocation (key suspected or known compromised; removes trust: customer alone)

A stolen signing key alone cannot create or change activation records, because the table only
accepts writes from the writer role. Revocation must still take effect without waiting for a
successful redeploy.

1. **Customer trust publisher:** publishes a new revocation document (`sequence` + 1,
   cumulative: every key revoked before plus the compromised key). It is signed with a still
   trusted key that is not itself revoked; a key may also revoke itself.
2. **Every running tenant runtime** applies it within one poll interval. From then on, every new
   run, resume, delegation and tool call under an activation signed by that key is refused
   (`trust_key_revoked`, 503).
   - A run already in progress finishes its current model step; its next tool call is denied
     and the run fails closed.
   - No new trust can come from this channel: the document has no anchor field, and the runtime
     only ever adds to its revoked set.
3. **Customer approval writer:** runs `deploy/local/trust/revoke_by_key.py by-key`, first
   without `--execute` to review, then with `--execute`. This irreversibly revokes every ACTIVE
   activation signed with the key, so the records themselves are revoked as well. The tool:
   - refuses ambient credentials;
   - refuses any identity other than the writer role;
   - writes an evidence file.
4. **Deployer:** raises `revocation.min_sequence` to the new sequence and deploys. After that, no
   restart can apply an older revocation document, even if an older secret version is restored.
5. **Customer:** follows §2 to remove the key from the anchor document. Once that is pinned, the
   revocation is permanent even without the revocation document.
6. **If revocation cannot propagate** (for example the secret is unreachable), the runtime keeps
   its revoked set; it never un-revokes.
   - After `max_stale_seconds` (15 minutes by default, approved range 2 minutes to 1 hour) with
     no valid document, the host refuses every run (`trust_revocation_stale`) and `/ready`
     returns 503.
   - The `revocation-poll-failed` alarm fires first.
   - Last resort: scale the tenant service to zero (operator action).

**Why rollback, replay, restart or an older document cannot undo a revocation:**

- **Rollback** — the sequence never decreases (`revocation_sequence_rollback`).
- **Replay** — the same sequence with different content is refused (`revocation_sequence_reused`).
- **Removing a key** — every document must contain every key already revoked
  (`revocation_not_cumulative`).
- **Restart** — the floor `min_sequence` (§3.4) and the pinned anchor document (§3.5) survive it.
- **An older document version** — it was signed before the revocation. If it was signed by the
  now-revoked key, it fails authentication; otherwise its sequence is below the floor or the
  in-memory high-water mark.

## 4. Activation-table restore (point-in-time recovery)

A restored backup may contain records that were ACTIVE before a revocation. It must never be
able to re-activate them.

1. Restore to a **new** table (PITR always restores to a new name). The original table is kept.
2. **Customer approval writer:** runs `revoke_by_key.py reconcile-restore --source-table <original>
   --restored-table <restored>`, first without and then with `--execute`. Every activation that is
   REVOKED in the original but ACTIVE in the restored table is revoked in the restored table.
   - If the original is lost, run `by-key --table <restored>` for every key in the current
     revocation document.
   - Records signed with revoked keys are refused by the runtime anyway, because key revocation
     is independent of the table.
3. **Deployer:** points the platform at the restored table with a reviewed Terraform change
   (import the restored table as `module.activation_trust.aws_dynamodb_table.activations`, or
   rename), so `/panasa/<env>/platform/activation_table_arn` changes. Then redeploys the tenant
   runtimes; the new task definitions carry the new table name.
   - Do not edit SSM or the task definition by hand: the deployment guard denies it outside the
     pipeline, and the drift would hide the change.
4. Verify:
   - the runtime's `/control/resources` shows `trust_revocation.stale = false`;
   - a known-revoked agent returns 503;
   - a known-active agent returns 200.

## 5. Anchor or revocation secret recovery and replacement

- Secrets have a 30-day recovery window, and `prevent_destroy` stops an accidental replacement
  at **plan** time.
- **Restoring a deleted secret:** break-glass `RestoreSecret`. The customer re-publishes the
  current documents. The anchor document's digest must equal the pin; otherwise the deployer
  pins the re-published document after review.
- **Replacing a secret** (for example a renamed path): a reviewed change that first removes
  `prevent_destroy` in the module.
  1. The customer publishes both documents to the new secret.
  2. The deployer deploys the tenant runtimes, which read the new ARNs from SSM.
  3. The old secret is deleted under break-glass, with the recovery window.
- **Cross-region DR:** the secrets are not replicated by default (replication actions are
  break-glass only). A replica's policy must be as strict as the primary's.

## 6. Terraform drift

- Routine `terraform plan` needs no break-glass.
- Drift on a secret or table policy means someone changed it outside Terraform, which is
  possible only with break-glass and therefore alarmed. Investigate first.
- Restore the policy with a break-glass apply limited by `-target` to that policy resource,
  after review.
- Never add `ignore_changes` to these policies: that would hide real drift.

## 7. Tenant decommissioning

1. **Writer:** revokes every activation of the tenant (`by-key` for each key, or per agent).
2. **Deployer:** scales the tenant runtime to zero, then removes the tenant runtime stack.
3. **Deployer:** moves the tenant from `synthetic_tenants` to `decommissioned_tenants`. The
   documents are **retained** and no longer published to any runtime.
4. **Break-glass**, after the retention period agreed with the customer: a reviewed change
   removes the tenant from `decommissioned_tenants` and lifts `prevent_destroy` for that change.
   The secrets are then deleted with the recovery window, and the activation records are
   archived (they remain REVOKED; never re-activated).

## 8. Break-glass: restricted, time-limited, audited

- **Restricted:** break-glass is the only exception (besides the owning customer role) in the
  activation table, anchor and revocation secret, image repository and deployment-guard
  policies.
- **Time-limited:** every break-glass write there is denied unless the session has MFA
  authenticated within `break_glass_max_session_seconds` (default and maximum 1 hour).
  - The break-glass role's own trust policy, which the customer owns, must also require MFA and
    a maximum session duration of 1 hour.
- **Audited:** every assumption of the break-glass role raises an alarm on the platform alarm
  topic (EventBridge on CloudTrail). Every change to a guarded resource is in CloudTrail.

## 9. Deployment integrity (why a development image cannot bypass signed activation)

- **Image profile:** the release image carries `/etc/panasa/image-profile = aws`, root-owned and
  read-only. The tenant runtime refuses pin-only whatever the environment says.
  - Development builds use `--build-arg PANASA_IMAGE_PROFILE=local` and are never pushed to the
    release repositories.
- **Only the pipeline** (and break-glass) can push images, register task definitions, change
  services or pass the runtime roles. This is enforced by the image-repository policies and the
  mandatory deployment-guard policy; the organisation SCP output covers roles created later.
  Services deploy by digest only, and tags are immutable.
- **ECS-injected variables** (`AWS_EXECUTION_ENV`, container credentials, task metadata) are
  each a signed-mode trigger on their own, and the module refuses any attempt to set them.
  Whether ECS lets a task definition blank them is checked by live criterion 10.
- **Detective controls:** an `unsigned-start` alarm fires on any start-up line whose mode is not
  `signed`. A `deployment-outside-pipeline` alarm fires on any guarded call by another
  principal.
- **Residual risk:** the account root and break-glass are not constrained by identity policies.
  Someone holding the pipeline role's rights can bypass the preventive layers until the
  detective alarm fires.
