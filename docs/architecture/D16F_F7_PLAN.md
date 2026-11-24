# D16F F7 — Security hardening and deployment-readiness preparation: plan

> Status: **plan only (2026-11-24). Waiting for architecture approval and decisions F7-D1 to
> F7-D5.** No implementation changes are made until the plan is approved.
>
> Basis: AR-1124-3 (F6 local milestone `efc3281` accepted; AWS-managed DynamoDB encryption
> approved for Panasa non-production; F7 planning approved).
>
> Scope is local only. Nothing in this plan authorizes Git push or merge, AWS deployment,
> real AWS credentials, persistent migrations (0024–0027 stay gated), CI/CD activation,
> downloading unapproved dependencies, or approving vulnerability exceptions.
>
> These gates stay separately tracked and unchanged: K-1, K-2, C-1, PV-K1, O1, DB-A, H-6,
> TS-1, container security, CI/CD activation and real-AWS validation. The AI security coverage
> review (Data, Model, LLM Application, Agent, Supply Chain, Runtime) is also tracked
> separately and is not part of F7.

Each workstream below is split into four parts:

- **Existing:** controls in the code at `efc3281`, verified by reading it.
- **Missing:** gaps found by that reading.
- **Proposed:** the local changes F7 would make.
- **External:** activities that need network access, real AWS or a separate approval. None of
  these is done in F7. They are collected in §9.

## 1. Workstreams

| | Workstream | Review item |
|---|---|---|
| W1 | Activation table encryption: configurable customer-managed KMS key for enterprise | §2 of the review |
| W2 | Trust management: normal rotation vs emergency revocation | §3A |
| W3 | Signed activation that cannot be bypassed by changing environment variables | §3B |
| W4 | Terraform break-glass, secret replacement, DR, drift, tenant decommissioning | §3C |
| W5 | Real-AWS acceptance suite safeguards | §4 |
| W6 | Security toolchain plan | §5 |
| W7 | Workload-based performance test plan | §6 |

## 2. W1 — Activation table encryption

**Existing**
- In `platform/activation.tf`, `server_side_encryption { enabled = true }` with no
  `kms_key_arn`. This is the **AWS-managed key** (`aws/dynamodb`), not the AWS-owned key
  (which is what you get when the block is omitted).
- The comment there records why: the platform's customer-managed keys are each bound to
  another service through `kms:ViaService`.
- The anchor secret is encrypted with the platform `secrets` key.

**Missing**
- The key type is chosen by a comment, not by configuration.
- An enterprise customer has no way to require a customer-managed key, and nothing refuses a
  plan that lacks one.

**Proposed (F7-D1 = A recommended)**
- A new variable `activation_table_kms_key_arn` (default `null`, meaning the AWS-managed key,
  set explicitly). It sets `server_side_encryption.kms_key_arn` when given.
- A new variable `require_customer_managed_keys` (default `false`). When `true`, a
  `precondition` fails the plan if `activation_table_kms_key_arn` is `null`.
- An optional `activation_table_key` resource in the platform stack, created only when
  `create_activation_table_key = true`:
  - a dedicated key that is not reused from any service-bound key, with rotation on;
  - key policy: `kms:ViaService = dynamodb.<region>.amazonaws.com`, plus encryption context
    `aws:dynamodb:tableName = <table>`;
  - decrypt for the approval writer role and the tenant runtime role pattern only;
  - administration for break-glass only.
- Matching `kms:Decrypt` (via DynamoDB) in the tenant runtime and writer policies, only when a
  customer-managed key is set.
- One shared key for the shared table, not one per tenant, as the review says.
- Mocked tftests:
  - the default is the AWS-managed key, explicit;
  - a supplied key is used;
  - the precondition refuses `require_customer_managed_keys = true` without a key;
  - the created key's policy is bound to DynamoDB and the table.
- Documentation of the encryption boundary:
  - Encryption protects the records at rest only.
  - Authorization comes from the customer signature and the writer-only resource policy.
  - Disabling a customer-managed key makes every tenant runtime fail closed, because records
    become unreadable, so it doubles as an emergency stop. That trade-off is the customer's
    to make.

**External:** none. Real KMS and DynamoDB behaviour is covered by the W5 live criteria.

## 3. W2 — Normal rotation and emergency revocation

**Existing (verified)**
- **Anchor document format:** `{"anchors": [...], "revoked_key_ids": [...]}`. Revoked key IDs
  are never trusted (`AsymmetricSignatureVerifier`, `agent_harness/signing.py`).
- **Signature checked every run:** each run reads the activation record with a consistent
  read and re-verifies its signature against the loaded anchors
  (`activation_store._verify_signature`). A record whose key is no longer trusted gives
  `untrusted_key`, so the run is refused with 503.
- **Revocation is irreversible:** activation records go ACTIVE → REVOKED and never back. A
  record once seen REVOKED is never reported ACTIVE again, even if the store regresses.
- **Writing records is restricted:** only the customer approval-writer role and break-glass
  can write to the activation table (resource policy). **A stolen signing key alone cannot
  create or change records**; an attacker also needs the writer role.
- **Anchors are loaded once:** the anchor document is delivered at task start by
  `secret_files` to tmpfs, pinned by SHA-256, and loaded once.

**Missing (the review's concern is confirmed)**
- A running task keeps trusting a compromised key until it restarts. This is because the
  anchors only change at start-up.
- A replacement deployment that fails its digest check leaves the old tasks running with the
  old anchors.
- Today, emergency revocation without a successful redeploy works only by revoking the
  affected activation records one by one. No tool exists to find "every record signed with
  key K".

**Proposed (F7-D3 = A recommended)**

1. **Separate the two procedures** in a runbook (`docs/operations/TRUST_ROTATION_AND_REVOCATION.md`):

   | | Normal rotation | Emergency revocation |
   |---|---|---|
   | Trigger | Planned key change | Key suspected or known compromised |
   | Adds trust? | Yes: the new key is added | No: it only removes trust |
   | Who | Both parties: customer publishes the document, deployer pins its digest | Customer alone: revocation needs no deployer step |
   | Failed redeploy | Old tasks keep serving with the old (uncompromised) key: acceptable | Must not leave the key trusted: see 2 and 3 |
   | Effect on agents | None if records are re-signed before the old key is retired | Agents whose records use the key stop (503) until re-signed with a trusted key |

2. **One-way revocation channel in the running runtime.** Revoking trust can be done by one
   party; adding trust still needs both.
   - The tenant host re-reads its own anchor secret every
     `PANASA_TRUST_REVOCATION_POLL_SECONDS` seconds (default 60, bounded to 30–900). It uses
     the task role, which already has `GetSecretValue` on that ARN for `secret_files`. It
     never accepts a new anchor or algorithm from this channel.
   - From the new document it accepts **only additions to `revoked_key_ids`**. Anything else
     that differs is ignored and logged (`trust.revocation_poll.ignored_change`). The
     revoked set only grows; nothing is ever un-revoked at run time.
   - The verifier's revoked set is replaced atomically. The next run that needs a record
     signed by the newly revoked key is refused with 503 (`untrusted_key`).
   - Unreadable, malformed or oversized document: keep the last known revoked set (fail
     safe, nothing is un-revoked), log `trust.revocation_poll.failed`, and count it in
     `/control/resources`.
     - After `PANASA_TRUST_REVOCATION_MAX_STALE_SECONDS` (default 900) without a successful
       read, the host stops admitting runs (503 `trust_revocation_stale`) until a read
       succeeds.
     - This fail-closed stale bound is part of F7-D3, because it trades availability for a
       bounded revocation delay.
   - Accepted risk: someone who can write the anchor secret (the customer trust publisher or
     break-glass) can revoke every key and stop that tenant. That is a denial of service
     confined to the tenant, not a trust escalation.
3. **Revoke-by-key tool.** `deploy/local/trust/revoke_by_key.py` takes a tenant and a key ID
   and lists every ACTIVE activation record signed with that key. With `--revoke` it uses the
   existing irreversible `revoke()` path.
   - It is meant to run under the customer approval-writer identity, never the Factory's.
   - It is tested on moto and the emulator only.
   - This gives immediate, per-record revocation even when 2 is unavailable.
4. **Scale-to-zero** stays in the runbook as the last resort. It is an operator action, not
   code.

**Negative tests (local: moto, emulator, unit)**
- A revoked key published mid-run → the next run is 503 and earlier runs are unaffected.
- A document that adds an anchor or changes an algorithm → ignored, still untrusted.
- A document that drops a revoked ID → the revoked set does not shrink.
- Secret unreadable → the last set is kept; after the stale bound the host refuses runs.
- Oversized or malformed document → ignored and counted.
- Revoke-by-key run under a non-writer identity → denied (moto resource-policy emulation, if
  supported; otherwise the emulator); revocation is irreversible.

**External:** live criterion 9 (W5): a real revocation propagates within the poll interval.

## 4. W3 — Signed activation that cannot be bypassed by changing environment variables

**Existing**
- Trigger: `signed_required(env)`, which fires on `PANASA_ARTIFACT_STORE=s3` or on either ECS
  task-metadata variable.
- The Terraform module always sets `PANASA_TENANT_ACTIVATION=signed` and has no off switch.
- The Harness refuses `PANASA_ALLOW_PIN_ONLY` in `RUNTIME_ENVIRONMENT=production`.
- In the tenant host, **`PANASA_TENANT_ACTIVATION` defaults to `pin-only` when absent.**
- PC-1 already documents digest pinning plus IAM restriction of `ecs:RegisterTaskDefinition`
  and `UpdateService`, but the Terraform does not implement it for the tenant runtime.

**Missing**
- Today all the triggers are environment variables. Whoever controls the task definition can
  remove them:
  - Removing `PANASA_ARTIFACT_STORE`, setting `PANASA_TENANT_ACTIVATION` to `pin-only`,
    switching to a file store and somehow suppressing the metadata variable would run
    pin-only. That last step is hard: ECS injects the variable. Whether a container-defined
    value can override or blank it must be proven in real AWS (live criterion 10).
  - Nothing outside the process detects pin-only mode.

**Proposed (F7-D2 = A recommended): four independent layers**

| Layer | Change | What it closes |
|---|---|---|
| L1 Image | Release image build argument `PANASA_IMAGE_PROFILE=aws` writes a read-only `/etc/panasa/image-profile` (`aws`). The local build writes `local`. With profile `aws`, the tenant host **refuses pin-only regardless of the environment** (`tenant_host_signed_activation_required:image_profile`). The profile file is part of the digest-pinned, signature-verified image (PC-1), so changing it means deploying a different image. | Environment-only bypass |
| L2 Runtime | Extra triggers: `AWS_EXECUTION_ENV` starting with `AWS_ECS`, and either container credential URI variable. The mode must be explicit: when `PANASA_TENANT_ACTIVATION` is absent, start-up is refused (`tenant_host_activation_mode_missing`), with no default. Local compose and tests set `pin-only` explicitly. | A single missing variable flipping the mode |
| L3 Infrastructure (preventive) | Optional Terraform `deployment_guard` policy document: deny `ecs:RegisterTaskDefinition`, `ecs:UpdateService`, `ecs:CreateService` and `iam:PassRole` for the tenant runtime roles to everyone except the pipeline role and break-glass. Documented as the customer's to attach (permissions boundary or SCP). Mocked tftest only. | Changing the task definition outside the pipeline |
| L4 Detective | Start-up structured log `tenant_host.activation_mode` (mode, triggers, image profile; no secrets). In Terraform, a CloudWatch metric filter and alarm on `mode=pin-only` in the tenant log group. A prepared, not deployed, verifier script that checks the active task definition for `signed`, an anchor digest and a pinned image digest. | Late or silent bypass |

**Negative tests (local)**
- Image profile `aws` with every AWS variable removed and `pin-only` set → refused.
- Each L2 trigger alone → refused.
- No mode variable → refused.
- Local profile with explicit `pin-only` → allowed, as today.
- The start-up log carries the mode and no secret values.
- tftest:
  - the alarm exists;
  - the guard policy denies exactly the intended actions;
  - the module still exposes no switch.

L2's "no default" changes local start-up behaviour. Existing tests that relied on the
implicit default are changed to set the mode explicitly; no assertion is weakened.

**External:** live criterion 10 (W5): whether ECS lets a task definition override or blank
the injected variables. The SCP is attached by the customer.

## 5. W4 — Break-glass, secret replacement, DR, drift, decommissioning

**Existing**
- Anchor secret policy:
  - document changes: customer trust publisher and break-glass only;
  - `PutResourcePolicy`, `DeleteResourcePolicy`, `DeleteSecret`, `RestoreSecret` and related
    actions: break-glass only.
  - 30-day recovery window.
- Activation table: deletion protection, point-in-time recovery, writer-only resource policy.
- Anchor secrets are not replicated across regions.

**Missing (by reading; none of this has been exercised)**

| Scenario | What happens today | Risk |
|---|---|---|
| Secret replacement (for example a name change) | Terraform creates a new secret, then fails to delete the old one, because `DeleteSecret` is break-glass only. The apply fails midway. The tenant task's ARN changes, but the new secret is empty until the customer publishes to it. | Partial apply. A task started with an empty secret refuses to start (correct), but nothing explains why. |
| Drift reconciliation | A policy edited outside Terraform shows as drift. Terraform's own `PutResourcePolicy` is denied unless run as break-glass. | Running routine applies as break-glass becomes the habit, which widens the boundary. |
| DR (region or account loss) | No secret replica. Table PITR restore goes to a new table name, which the tenant runtime does not reference. | Recovery path undefined. |
| Tenant decommissioning | Removing a tenant from the map tries to delete its secret (denied) and leaves its activation records ACTIVE. | Partial apply, and live records left behind. |

**Proposed**
- `lifecycle { prevent_destroy = true }` on the anchor secrets and the activation table, so
  accidental replacement or deletion fails at **plan** time instead of midway through apply.
- `ignore_changes` on the anchor secret's policy is **not** proposed: it would hide real drift.
- A `decommissioned_tenants` list variable. Tenants in it keep their anchor secret resource,
  in a retained state, until a separate break-glass removal step. The runbook orders:
  1. revoke the tenant's activations (writer, revoke-by-key or per agent);
  2. scale the tenant runtime to zero;
  3. remove the tenant runtime stack;
  4. delete the secret under break-glass (with the recovery window);
  5. archive the records.
- DR runbook section:
  - restoring the table through PITR needs a Terraform `import` or rename step, and
    re-pointing the platform SSM parameter;
  - re-creating the anchor secret needs the customer to republish and the deployer to pin
    again, both parties as normal;
  - optional cross-region replica of the anchor secret, with the replica policy as strict as
    the primary (a variable, default off).
- Drift runbook section:
  - routine `terraform plan` needs no break-glass;
  - a policy drift is resolved only by a break-glass apply limited by `-target` to that
    policy, with the change reviewed.
- **Local policy-evaluation tests.** A small evaluator for the policy grammar these documents
  use (`Allow`/`Deny`, `Action` lists, `ArnNotEquals`/`ArnLike` on `aws:PrincipalArn`, and
  `LeadingKeys`). It runs over the rendered JSON of the anchor secret, activation table and
  tenant runtime policies. Each scenario checks allow or deny for:
  - each principal: deploy role, trust publisher, writer, tenant runtime A and B,
    break-glass, Factory;
  - each action used by the four scenarios.

  It complements the mocked tftests. It does not replace AWS policy evaluation: SCPs, the
  account root and identity policies are not modelled.

**External:** live criterion 11 (W5): a real `terraform plan`/`apply` dry run of replacement
and decommissioning in the approved account.

## 6. W5 — Real-AWS acceptance suite safeguards

**Existing (`tests/f6_live_config.py`)**
- An explicit `PANASA_LIVE_ACCEPTANCE=f6` opt-in.
- `environment` must be in `{nonprod, dev, test}`, and the account ID must be 12 digits.
- An `approval_ref` must be present.
- Five distinct per-principal profiles.
- No ambient credentials.
- Each profile's STS account is checked at run time.
- An SDK service allow-list (S3, KMS, STS, DynamoDB, Secrets Manager).
- Object Lock retention of 1 day on created objects.

**Missing**
- Region is checked only for presence.
- Identity is checked by account only, not by role.
- Resource names are not checked for scope.
- There is no cleanup manifest.
- Denials are recorded only as pass or fail booleans, with no evidence.
- The `approval_ref` is a free string, which, as the review says, proves nothing.

**Proposed**

| Safeguard | Change |
|---|---|
| Region allowlist | A constant in code (`ALLOWED_REGIONS = {"eu-west-2"}`), not in the run configuration. Any other region is refused (`region_not_allowed`). |
| Account | Still in configuration (no real account ID is committed). It must equal the account in a separate approval record (below). Every profile's STS identity must be in it. |
| Role identity | New configuration key `expected_roles` (principal → role ARN). At run time the STS `Arn` of each profile must be the assumed-role form of exactly that role (`role_identity_mismatch`). The roles must be pairwise distinct. |
| Approval record | `PANASA_F6_APPROVAL_FILE`: approval reference, account, region, approver, scope (`f6-acceptance`) and `expires_at`. It must match the configuration and be unexpired. It is still **not proof of approval**; that lives in the customer's change system, and the report says so. |
| Resource scope | Bucket must match `^panasa-(nonprod\|dev\|test)-[a-z0-9-]+-<account>$`. Activation table must contain the environment name. Tenant IDs must start with `acceptance-`. Every created S3 key must sit under `tenants/<tenant>/artifacts/f6-acceptance-<run-id>-…`. Any name containing `prod` that is not `nonprod`, or `production`, is refused. |
| Production protection | The above, plus: every mutating helper checks the scope again before calling, and the SDK allow-list stays narrow. |
| Dedicated resources | The runbook states the acceptance tenants, keys and roles are created only for the run, with permissions limited to them. The suite refuses tenants without the prefix. |
| Cleanup | Each created object (key, version ID, retain-until), activation record and secret version is written to a run manifest in the evidence directory. A separate `f6_live_cleanup.py` deletes them after retention expires (1 day). Break-glass early deletion is optional and recorded. Activation records end REVOKED, never deleted. |
| Audit evidence | Each expected denial records the service, API, principal ARN, error code, HTTP status, request ID (and `x-amz-id-2` for S3) and a timestamp to `evidence/…/f6_live_evidence.json`. The IDs allow CloudTrail correlation by the customer; the suite does not read CloudTrail. |

New live criteria added to the suite (still not run):
- 9: revocation propagates (W2);
- 10: ECS environment override behaviour (W3);
- 11: Terraform replacement and decommission dry run (W4, a separate runbook step).

Local refusal tests are extended for each new safeguard. Still no AWS calls.

**External:** running the suite (separately gated).

## 7. W6 — Security toolchain

**Existing (verified)**
- Workflows (`.github/workflows/d16e-verify.yml`, `d16e-deploy-nonprod.yml`) already
  reference gitleaks, osv-scanner, bandit, semgrep, checkov, grype, syft and cosign.
- 22 action references are `@PIN_REQUIRED` (9 distinct actions).
- The workflows are not active.
- Base images in `runtime/Dockerfile` are digest-pinned (`python:3.12-slim@sha256:5e2b…`,
  `uv:0.12.3@sha256:2d89…`).
- Locally: ruff S (bandit-equivalent) rules are enabled only in `control-plane`, and grype
  with an offline database is available.
- Images are built with provenance off.

**Missing**
- Trivy (container and IaC) and trufflehog.
- DAST.
- Provenance attestations.
- Pinned action SHAs.
- A current scanner database.
- Bandit-style rules on the other 10 Python projects.
- Base-image refresh for `zlib1g`.

**Proposed: local work (no network)**
- **S rules on every project.** Run `ruff --select S` in report mode on all 11 non-legacy
  projects.
  - Fix clear findings.
  - List the rest per rule with a justification or an issue.
  - Then propose turning S on as a gate per project.
  - No existing rule is relaxed; `noqa` only with a reason.
- **Workflow hardening (files only, still inactive):**
  - add Trivy config and IaC scanning, and a secondary Trivy image scan beside grype;
  - add trufflehog verified-only secret scanning beside gitleaks;
  - turn provenance on (`--provenance=mode=max`, `--sbom=true`);
  - add `cosign attest` for the SBOM, with a `cosign verify-attestation` step before deploy;
  - add least-privilege `permissions:` per job;
  - placeholders stay `@PIN_REQUIRED`.
- **CVE gate script:** for each remaining HIGH finding, the evidence needed for a review
  (package, fixed version, reachability notes). No exception is drafted as approved.
- **DAST and penetration-test preparation:**
  - an OWASP ZAP baseline/API scan plan against the Runtime API OpenAPI document, for the
    approved QA environment;
  - a scope document for the independent penetration test (assets, trust boundaries,
    out-of-scope, rules of engagement).

  Both are documents only.

**External:** every download and every action-SHA lookup, listed in §9.

## 8. W7 — Workload-based performance test plan

**Existing:** `deploy/local/capacity/pg_capacity.py` measures connection admission only.

**Proposed:** `docs/architecture/D16F_PERFORMANCE_TEST_PLAN.md` (plan) and, under F7-D5 = A,
a local load driver.

- **Scenarios:**
  1. single agent, steady and burst;
  2. orchestrator (local only while H-6 is open);
  3. N concurrent tenants on one database;
  4. connection saturation together with workload;
  5. RAG retrieval;
  6. tool execution;
  7. checkpoint writes and resume;
  8. audit-log write rate;
  9. recovery after a runtime restart.
- **Metrics:**
  - p50, p95 and p99 latency;
  - error and 503 rate (`runtime_busy`, `Retry-After`);
  - pool wait time and exhaustion counters (`/control/resources`);
  - database connections and locks;
  - checkpoint write latency;
  - audit write latency;
  - tokens and cost from the mock model;
  - resident memory per task.
- **Driver:**
  - `deploy/local/load/run_load.py`, asyncio plus `httpx` (already a dependency); no new
    dependency;
  - targets the local tenant runtime with a deterministic mock model;
  - writes JSON results;
  - the same script runs later in the approved environment.
- **Rules:**
  - local numbers decide nothing;
  - no instance sizing and no RDS Proxy without measured evidence and architecture approval;
  - database sizing stays configurable.

## 9. Activities that need external approval (none done in F7)

| ID | Activity | Needs |
|---|---|---|
| N-1 | Pull a refreshed `python:3.12-slim` digest (zlib1g fix) and rescan | Network, then base-image review |
| N-2 | Resolve the 9 actions' commit SHAs and verify them against their release tags | Network (GitHub API), then pipeline review |
| N-3 | Fetch a current grype database, plus Trivy and its database | Network |
| N-4 | Fetch gitleaks, trufflehog, cosign, syft binaries and the bandit/semgrep packages and rules into the offline cache | Network and dependency approval |
| N-5 | Activate the CI workflows | CI/CD activation approval |
| N-6 | Run the live acceptance suite (criteria 1–11) | Real-AWS approval, customer roles, approval record |
| N-7 | DAST against a running QA deployment | Approved QA environment |
| N-8 | Independent penetration test | Separate engagement |
| N-9 | Workload measurement in an approved environment | Approved environment |
| N-10 | Approving any residual HIGH finding | Signed, time-limited exception by the approver (never by this work) |

## 10. Decisions requested

| ID | Question | Recommended | Alternative |
|---|---|---|---|
| F7-D1 | Customer-managed key support for the activation table | **A:** optional key ARN (default AWS-managed, explicit), optional dedicated key, and a `require_customer_managed_keys` precondition | B: always create a dedicated key |
| F7-D2 | Bypass hardening | **A:** all four layers, including the image profile and "mode required, no default" | B: L2 triggers and L4 detection only (no image or default change) |
| F7-D3 | Emergency revocation | **A:** one-way revocation poll with a fail-closed stale bound, plus revoke-by-key tool and runbook | B: tool and runbook only (revocation needs records revoked or a restart) |
| F7-D4 | Container scanners | **A:** keep grype as the gating image scanner (baseline continuity); add Trivy for IaC/config and as a second image scan | B: switch the image gate to Trivy |
| F7-D5 | Performance work in F7 | **A:** plan plus local load driver (no new dependencies) | B: plan document only |

## 11. Verification for the implementation (after approval)

The full gate, emulator suite, locks, Terraform validate plus tftests, database fingerprints
unchanged, tree digest, secret pattern scan, and the container rebuild and offline rescan
(if L1 changes the Dockerfile).

There are no persistent migrations, no AWS calls and no push. The result is a local commit
and a report, then a stop for architecture review.
