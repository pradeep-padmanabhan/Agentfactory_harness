# D16F F5 — Runtime S3 retrieval and publish-to-activation integration: implementation report

> Status: **implemented and verified LOCALLY (2026-11-23), awaiting architecture review.**
> Decision basis: AR-1123-6 (required F5 evidence), AR-1123-7 (F5-D1 = A, F5-D2 = A).
> Record: AR-1123-8. Plan: `D16F_F5_PLAN.md`.
>
> Nothing was deployed. No real AWS credential was used, no AWS pipeline was activated, and no
> migration was applied to a persistent database (gated 0027 only on disposable test
> databases). The `artifact_delivery` Terraform switches still default to `control`. Panasa AWS
> and customer VPC deployment remain **not authorized**.

## 1. What changed

| Area | Change |
|---|---|
| Runtime (`runtime`) | New `aws_delivery.py`, the only runtime module that may reference `panasa_providers_aws`, and only its `artifact_store` and `factory` modules (boundary test). `tenant_host` accepts `PANASA_ARTIFACT_STORE=s3` in `reconcile` delivery: a READ-ONLY store bound to this tenant's prefix and KMS key, preflighted at start-up. New `PANASA_TENANT_ACTIVATION=pin-only` (default, unchanged) or `signed`: the customer-signed activation path is lent to every agent composition. `compose_runtime(..., activation=)` passes it to the Harness; orchestrators are refused in signed mode (H-6 stays the separately gated path). New optional extra `aws = ["panasa-providers-aws[runtime]==0.3.11"]` (also in the dev group so the gate runs the tests) and dev dependency `moto==5.2.2` |
| providers-aws | `ReadOnlyArtifactStore`, `runtime_store`, `runtime_store_from_env` (no `put` at all; endpoint override refused in production). `factory.signed_activation(env)` → `SignedActivation(source, status, verifier)`: the existing DynamoDB activation adapter and the customer's PUBLIC anchors, same validation as `AwsProviderFactory`, no pin-only fallback. **IAM fixes** (§4) in `iam_policies` |
| providers-local | `LocalProviderFactory(pools, activation=None)` and `bundle_of(providers, activation=None)` register a supplied signed activation path; `LocalRunner.start(..., activation=)` forces `PANASA_ALLOW_PIN_ONLY=false` whenever one is supplied, so a missing or invalid signature can never fall back to pin-only |
| Terraform | **IAM fixes** (§4) in `modules/artifact_store` (publisher and runtime outputs) and `modules/tenant_runtime`; the tenant runtime refuses `PANASA_TENANT_ACTIVATION`, `PANASA_AWS_ACTIVATIONS_TABLE` and `PANASA_TRUST_ANCHORS_FILE` through free-form environment variables. Switches unchanged (`control`) |
| Emulator script | `deploy/local/aws-emulator/run_emulator_suite.py` also runs the runtime F5 suite against the emulator |

## 2. Start-up configuration (secure by default)

The host refuses to start (reason codes only; no bucket name, account, ARN or path is ever echoed) when:

- `s3` lacks `PANASA_ARTIFACT_BUCKET`, `_BUCKET_OWNER`, `_KMS_KEY_ARN` or `AWS_REGION`, or the bucket name is malformed;
- the owner account or key ARN is invalid, or the key is not in the owner account;
- the preflight fails (no Object Lock, a non-GOVERNANCE default, no versioning, no SSE-KMS, unknown bucket, unreachable S3);
- both `s3` and a file-store directory are configured;
- artifact settings appear without `reconcile` delivery, or signed-activation settings appear without `PANASA_TENANT_ACTIVATION=signed` (refused, never silently ignored);
- `signed` is selected without the activation table or the trust anchors;
- the `aws` extra is not installed.

Host-only settings are removed from every agent's environment.

## 3. The sequence and its negative cases (AR-1123-6)

`runtime/tests/test_tenant_s3_signed_pg.py` (19 tests). Each runs against a real disposable PostgreSQL database with gated 0027 and an emulated AWS account: in-process moto by default, or the local AWS Emulator.

| Case | Result asserted |
|---|---|
| Publish → S3 (tenant key, write-once, lock) → PostgreSQL desired → pull + verify → customer signs → serve | Before signing: refused `activation:activation_record_missing`. After signing: activated, `/chat` 200, observed `serving`, and the verified bytes are written by the runtime itself |
| Stored or signed alone | Nothing activates without a desired-version record |
| Record signed by anyone but the customer (e.g. the Factory with its own key) | The record is in the table, but the runtime refuses it (`activation:activation_record_missing`: it does not verify against the customer's anchors). Positive control: the customer's own signature then activates the same version |
| Revoked activation | Next run `503`. The artifact stays stored and the desired state is unchanged |
| Tampered bytes under the pinned key (out of band, bypassing the publisher) | `artifact_checksum_mismatch`; the other agent still activates and serves |
| Cross-tenant | Tenant B pinning tenant A's artifact: `artifact_not_found`. A's bytes copied into B's prefix: `artifact_pin_mismatch` |
| Missing or wrong KMS key | A runtime bound to another tenant's key: `artifact_not_tenant_kms`. **Emulator only:** with the tenant key disabled, a new version is refused, the serving version keeps serving, and publishing anything new fails with `KMS.DisabledException` |
| Stale or unsatisfiable desired records | A stale generation raises `StalePublicationError` (compare-and-swap). Retirement and rollback work through the desired state. A record whose artifact was never stored: `artifact_not_found`, and serving versions stay |
| S3 failing mid-run | New version refused `s3_unreachable` (the reason code is kept); serving versions untouched; the next pass catches up once S3 is back |
| Restart | A fresh host rebuilds its active set from the desired state alone |
| Unsafe or incomplete configuration (6 cases) | Host refused with codes, and no values in the reasons |
| Bucket without Object Lock | Host refused |
| Orchestrator in signed mode | Refused `signed_activation_orchestrator_not_supported` |

**Not proven by these tests:** IAM and KMS key-policy enforcement (neither moto nor the emulator enforces IAM; the tests prove the runtime's own fail-closed behaviour), Object Lock compliance semantics, VPC endpoints and customer VPC isolation. The publisher in these tests calls the same `S3ArtifactStore.put` the Factory's `artifact_publisher` calls; the Factory process itself is not started (its S3 settings and boundary are tested in control-plane).

## 4. Findings: two R3 IAM defects, fixed (static reading; real-AWS confirmation gated)

1. **Preflight permissions missing.** Both the publisher and the runtime run `preflight`, which reads the bucket's Object Lock, versioning and encryption settings. Neither policy granted `s3:GetBucketObjectLockConfiguration`, `s3:GetBucketVersioning` or `s3:GetEncryptionConfiguration`, so on real AWS the first publish and the first pull would have been denied.
   - **Fixed:** a read-only `ReadBucketSafetySettings` statement on the bucket ARN only, in `iam_policies` (publisher and runtime), `modules/artifact_store` (both outputs) and `modules/tenant_runtime`.
2. **Publisher GET could never match.** The publisher's `s3:GetObject` (used by the write-once idempotency check) sat in a statement conditioned on `s3:x-amz-server-side-encryption`, a key present only on uploads, so the GET would have been denied.
   - **Fixed:** GET moved to its own statement (`ReadOwnPublishedArtifacts`, tenant prefix and owner account only). The upload statement keeps `PutObject` and `PutObjectRetention` with the encryption conditions.

Both fixes are covered by Python and Terraform test assertions. One existing Terraform assertion ("a runtime reads only its own tenant prefix") was widened to admit exactly the new statement: matched by Sid, by the exact bucket ARN and by its three read-only actions. Every other statement is still held to the original rule. Whether real IAM evaluates these policies as intended is part of the gated real-AWS validation.

## 5. PostgreSQL connection capacity assessment (non-production)

Connection budgets in the code (maximum per pool):

| Consumer | Budget | Source |
|---|---|---|
| Tenant runtime (all agents of one tenant) | `db_max_connections`, default 10 (1–100), hard budget with `db_acquire_timeout_seconds` (default 5); exhaustion → `503 runtime_busy` + `Retry-After` before execution | `tenant_host.py`, `modules/tenant_runtime` |
| Factory | `PANASA_DB_POOL_MAX_SIZE`, default 8 (1–64), **per tenant the Factory touches** (`ResolvedTenantPools`) | `control-plane/settings.py`, `app.py` |
| Decision Authority | pool default 10 (`SingleTenantPools`) per instance | `decision-authority/__main__.py` |

Per tenant, worst case:

| Component | Connections |
|---|---|
| Tenant runtime during a rolling deployment (`deployment_maximum_percent = 200`, so two tasks) | 2 × 10 = 20 |
| Factory | 8 |
| Decision Authority | 10 |
| **Total** | **38** |

Steady state (one runtime task) is 28 per tenant.

The non-production instance is `db.t4g.medium` (4 GiB), and the parameter group does not set `max_connections`. The RDS default is `LEAST(DBInstanceClassMemory/9531392, 5000)`, so roughly **400–450** on this class. `DBInstanceClassMemory` is below the nominal 4 GiB, and the real value must be read with `SHOW max_connections` on the instance; it was not verified here. Allowing about 15 connections for RDS/superuser reservations, migrations and operators:

| | Tenants on one non-production instance |
|---|---|
| Worst case (38 per tenant) | about **10** |
| Steady state (28 per tenant) | about **14** |

Local evidence for the budget mechanics (existing, re-run in the gate) is `runtime/tests/test_runtime_connections_pg.py`:
- one pool shared by many agents under concurrency;
- exhaustion fails fast with `503` and recovers;
- no leaks across activation, replacement and rollback;
- recovery after the server ends connections;
- no cross-tenant pool use.

Options for the architecture review (not decided here):
- lower per-tenant budgets;
- a larger instance class or an explicit `max_connections`;
- connection pooling in front of PostgreSQL (e.g. RDS Proxy). This would be a new component and needs its own decision.

## 6. Final verification (same code tree)

Code tree digest `2c4cec6b06fc91f349dee0936fd329ffc39efa0fabe739dd779b149a5348a8f2`, 1,340 files,
base HEAD `997bce9`. The digest was identical before the gate and after both the gate and the
emulator suite (`evidence/d16f/gate_f5/`).

| Check | Result | Evidence |
|---|---|---|
| Full project gate | **ALL GATES PASSED on its first run (including tracing-on).** runtime-core 1615; rag-engine 65; agent-harness 638 (3 skipped); model-gateway 109; providers-local 108 (+1); providers-aws 516 (+5; 31 skipped); langgraph-adapter 42; runtime 284 (+26; 1 skipped: the disabled-key case, emulator only); decision-authority 312; control-plane 362 (1 skipped); providers-postgres 657; harness-on-langgraph 641 (585 invocations, 0 outbound); tracing-on: 332 failures, all explained by refusals, 0 unexplained | `evidence/d16f/gate_f5/` |
| AWS Emulator suite | providers-aws 534 passed, 13 skipped; **runtime F5 suite 19 passed** (the full sequence, every negative case, including the disabled tenant key) | `evidence/d16f/emulator_f5/`, `emulator_f5_console.txt` |
| Dependency locks (11 projects) | All consistent. runtime 80 packages (was 68): boto3/botocore 1.43.78, jmespath, python-dateutil, s3transfer, six, urllib3 (runtime extra), moto, werkzeug, xmltodict, responses, markupsafe 3.0.3 (dev only), all at the providers-aws lock's versions | `gate_f5/lock_check.txt` |
| Terraform | 10 nonprod stacks validate; `artifact_store` 5/5, `tenant_runtime` 14/14 (+1) | `gate_f5/terraform.txt` |
| Secret scan of the 22 changed files (pattern scan) | No matches (gitleaks, trufflehog and bandit are not installed; semgrep needs network) | — |

Persistent databases, identical before and after: `panasa` empty; `panasa_devact_0019` 23
migrations, 55 tables, 89 rows, fingerprint `5cead44c…2052`. Gated 0027 was applied only to
disposable test databases.

**Failures during development (fixed before the gate):**

- `test_an_incomplete_reconcile_configuration_is_refused[...not_available]` expected the
  pre-F5 refusal; replaced by the new refusals (§1, AR-1123-8).
- Test-support bugs in the new suite: the RLS-bound Factory login (one tenant per test
  database), duplicate keyword overrides, a patched read hit by re-publishing.
- On the emulator, the first disabled-key test failed because publishing with a disabled key is
  refused (`KMS.DisabledException`): correct behaviour, the test was reordered and now asserts
  it.
- The `ruff format` default width rewrote unrelated lines of `run_emulator_suite.py`; reverted,
  and only the intended change was applied. Windows CRLF line endings introduced by edits
  were normalised back to LF.

These results are local only. They do not validate real AWS IAM, KMS key policies, Object Lock
compliance, VPC endpoints or customer VPC isolation.

## 7. Still open

Separately gated: real-AWS validation (including the two IAM fixes of §4), persistent
migrations 0024–0027, container scan and CVE acceptance for the runtime image (which now
carries the AWS SDK), CI/CD activation, production H-6, enabling `artifact_delivery` in any
real environment, delivery of the customer trust-anchor file to a tenant runtime task (needed
before `signed` can be set in Terraform). Open: K-1, K-2, C-1, PV-K1, H-6, O1, DB-A, real-VPC
validation, TS-1, the capacity options in §5.
