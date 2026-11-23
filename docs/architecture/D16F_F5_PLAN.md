# D16F F5 — Runtime artifact retrieval and publish-to-activation integration: plan

> Status: **plan only (2026-11-23), awaiting architecture decisions F5-D1 and F5-D2.** No code
> changed. Basis: AR-1123-3 (R3 accepted; F5 local planning and implementation recommended) and
> AR-1123-6 (required F5 evidence). Panasa AWS and customer VPC deployment remain **not
> authorized**. Separately gated and unchanged by this plan: real AWS IAM/KMS/Object Lock
> validation, persistent migrations (0024–0027), container CVE acceptance, CI/CD activation,
> production H-6. Open: K-1, K-2, C-1, PV-K1, H-6, O1, DB-A, real-VPC validation, TS-1.

## 1. Goal (from the review)

Demonstrate locally, against the AWS Emulator and disposable PostgreSQL, the whole sequence:

```
Factory publishes artifact (S3 publisher, AR-1123-1)
  -> S3 artifact store, tenant KMS key, write-once, content-addressed
  -> tenant runtime retrieves and verifies (tenant, agent, version, definition hash)
  -> customer-signed activation verified by the Harness
  -> agent becomes executable
```

with negative tests for cross-tenant access, tampered artifacts, revoked activations, missing
KMS permission and stale active-version records; plus runtime secure configuration, a
PostgreSQL connection-capacity assessment and failure/rollback/recovery tests.

## 2. Current state (verified in code, 2026-11-23)

| Piece | State |
|---|---|
| Factory → S3 publish | Done (R3, `artifact_publisher.py`); emulator-tested at the store level |
| Desired state (PostgreSQL, gated 0027) and pull reconciler | Done (`reconciler.py`, `tenant_host.py`), file store only |
| Runtime S3 retrieval | **Refused on purpose**: `PANASA_ARTIFACT_STORE=s3` → `tenant_host_artifact_store_not_available` (`tenant_host.py:325`, D16F-R3-R2) |
| AWS SDK in the runtime image | **Absent.** The runtime project (`runtime/pyproject.toml`) has no dependency on `panasa-providers-aws` or boto3; its venv and `uv.lock` contain neither (only a marker-gated reference through `providers-local[bedrock]`, not installed) |
| Customer-signed activation in the tenant host | **Not composed.** Locally activation is pin-only (D16F-R3-R5). Signed activation and revocation are proven only on the AWS activation adapter in isolation (`providers-aws/tests/test_activation_runtime.py`: DynamoDB activation adapter + ECDSA verification) |
| Terraform switches | `artifact_delivery = "control"` in both stacks (unchanged until F5 is accepted) |

So two parts of the required sequence need an architecture decision before implementation:
the runtime's S3 client (F5-D1) and signed activation in the tenant host (F5-D2).

## 3. Decisions needed

### F5-D1 — How the tenant runtime reads S3

| Option | What it means | Assessment |
|---|---|---|
| **A (recommended)** | Add an optional `aws` extra to the runtime (`panasa-providers-aws==0.3.11`, the slim SDK set already pinned for the Factory). `tenant_host` imports only `panasa_providers_aws.artifact_store` lazily, and only when `PANASA_TENANT_DELIVERY=reconcile` and `PANASA_ARTIFACT_STORE=s3`; a boundary test enforces that single import. The S3 store is read-only from the runtime (`get` only; the runtime's IAM policy already denies `PutObject`) | Same pattern as AR-1123-1. **Consequence:** boto3/botocore enter the runtime image's dependency set → `uv.lock` change, image rebuild and a new container scan; acceptance of any resulting finding stays with the separately gated container CVE process (not signed or approved here) |
| B | A separate fetcher sidecar per tenant task syncs verified artifacts to a tmpfs directory; the runtime keeps `FileArtifactStore` | Keeps the SDK out of the runtime process but adds a container per tenant (needs an approved reason under the one-image rule), adds a sync-freshness race and duplicates verification |
| C | Hand-rolled SigV4 HTTP client in the runtime | Rejected: custom request signing and KMS/SSE handling is a security liability |

### F5-D2 — "Customer-signed activation verified" in the shared tenant host

| Option | What it means | Assessment |
|---|---|---|
| **A (recommended)** | Compose the existing AWS activation adapter (DynamoDB activation records + ECDSA verification, already emulator-tested) into the tenant host when the AWS composition is selected, so each published version needs a valid customer-signed activation before it serves; revocation of that record blocks new runs on the next per-run check. Emulator test keys only; no real KMS or customer key | Closes D16F-R3-R5 locally (on the emulator). Touches the runtime composition only; the Factory still cannot sign (no signing key or permission is given to it, and a test proves a Factory-authored record is refused) |
| B | Keep pin-only activation locally; prove the S3 path only, and leave signed activation for the AWS composition later | Smaller, but the review's sequence (step 4) and the "revoked activation" negative test would not be demonstrated end to end |

## 4. Work plan (assuming F5-D1 = A and F5-D2 = A)

1. **Runtime S3 retrieval** (`runtime`): accept `PANASA_ARTIFACT_STORE=s3` in reconcile mode;
   build a read-only `S3ArtifactStore` from `PANASA_ARTIFACT_BUCKET`, `_BUCKET_OWNER`,
   `_KMS_KEY_ARN` and `TENANT_ID`; endpoint override allowed only for the emulator (the
   existing emulator gating in providers-aws), never in `RUNTIME_ENVIRONMENT=production`.
2. **Secure start-up configuration**: refuse to start (reason codes only, no values logged) if
   the bucket, owner account or key ARN is missing or malformed, the key is not in the owner
   account, the tenant is invalid, or `preflight` fails (no Object Lock, non-GOVERNANCE
   default, no versioning, no SSE-KMS). Refuse any of these variables when delivery is
   `control` (no silent half-configuration).
3. **Signed activation composition** (F5-D2 A) in the tenant host's AWS composition.
4. **End-to-end emulator test** (new, runs in the emulator suite): Factory process publishes
   through `artifact_publisher` → emulator S3/KMS → tenant host (disposable PostgreSQL with
   gated 0027) pulls and verifies → signed activation present → `/chat` (mock model) succeeds.
5. **Negative tests** (each must fail closed, reason code asserted):

   | Case | How |
   |---|---|
   | Cross-tenant access | Tenant B's runtime configured with tenant A's prefix/key → refused before any request; a record pinned to an object written under A's prefix → refused |
   | Tampered artifact | Object bytes replaced out of band (direct emulator write under the pinned key, bypassing the publisher) → hash/metadata mismatch, version not activated, others unaffected |
   | Revoked activation | Revoke the signed activation record → next run refused; artifact stays stored; desired state unchanged |
   | Missing KMS permission | Tenant key disabled or a different key configured → decrypt fails → version not activated, already-active versions keep serving |
   | Stale active-version record | Stale generation write refused (CAS); a record pointing at an earlier version → rollback; a record whose pin no longer matches any stored artifact → refused |

   The emulator does **not** enforce IAM or KMS key policies; these tests prove the runtime's
   fail-closed behaviour, not AWS authorization. That evidence stays with the gated real-AWS
   validation.
6. **PostgreSQL connection capacity assessment** (document + a local load test): per-tenant
   budget (`db_max_connections`, default 10) × tenants + Factory + decision authority +
   migrations/admin headroom against the instance `max_connections`; demonstrate pool
   exhaustion gives `503 runtime_busy` with `Retry-After` before execution, and recovery once
   connections free.
7. **Failure, rollback and recovery tests**: S3 unreachable at start (refuse) and mid-run
   (active set unchanged, retried next pass); runtime restart rebuilds the active set from the
   desired state; rollback via desired state to an earlier version; PostgreSQL unreachable
   (no change); a half-written desired change (CAS) never activates.
8. **Terraform**: keep both switches `control` by default. Add mocked tests only for the
   `reconcile` configuration of the tenant runtime (environment, read-only policy). Nothing
   applied.
9. **Verification**: full gate, emulator suite, lock checks, Terraform mocked tests,
   persistent-database fingerprints before and after, secret scan, code-tree digest; report
   `D16F_F5_IMPLEMENTATION_REPORT.md`; local commit only.

## 5. Not in F5

Real AWS IAM/KMS/Object Lock/VPC validation; any migration on a persistent database; container
CVE acceptance or exception signing; CI/CD activation; production H-6; enabling the
`artifact_delivery` switches in any real environment; customer-hosted topology changes.
