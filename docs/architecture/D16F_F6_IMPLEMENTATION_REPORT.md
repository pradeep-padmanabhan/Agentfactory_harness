# D16F F6 — Signed activation deployment and AWS security readiness: implementation report

> Status: **implemented and verified LOCALLY (2026-11-24), awaiting architecture review.**
> Basis: AR-1123-9 (F5 review; F6 recommended), AR-1124-1 (F6-D1 = A, F6-D2 = A, F6-D3 = A).
> Record: AR-1124-2. Plan: `D16F_F6_PLAN.md`.
>
> Nothing was deployed or applied. No real AWS credential was used and no AWS call was made;
> the live acceptance suite was not run. No persistent migration. No vulnerability exception
> was approved or signed, and no CI/CD workflow was activated. Panasa AWS and customer VPC
> deployment remain **not authorized**.

## 1. Priority A: signed activation as a deployment invariant

### 1.1 Runtime (`runtime/src/panasa_runtime_api/aws_delivery.py`, `tenant_host.py`)

| Rule | Behaviour (reason codes only; no path, digest or document content echoed) |
|---|---|
| **Invariant (F6-D2)** | `signed_required(env)` has two independent triggers: S3 artifact delivery (`PANASA_ARTIFACT_STORE=s3`), or running under ECS (`ECS_CONTAINER_METADATA_URI_V4` or `ECS_CONTAINER_METADATA_URI`, set by ECS in every task). Under either trigger, `pin-only` refuses start-up with `tenant_host_signed_activation_required`. Local development (file store, not on ECS) keeps pin-only |
| **Pinned anchor document (F6-D1)** | In signed mode, `PANASA_TRUST_ANCHORS_SHA256` (64 lowercase hex) must match the SHA-256 of the delivered document. It is mandatory under the invariant and optional (but enforced when given) locally. Refusal codes: `digest_missing`, `digest_invalid`, `digest_mismatch`, `unreadable`, `too_large` (64 KiB cap) |
| Settings out of mode | The digest pin, anchor file or activation table without `signed` mode is refused (not ignored). All are host-only and never reach an agent's composition |
| Unchanged | No pin-only fallback in signed mode (F5). Orchestrators are still refused in signed mode, so H-6 is not weakened |

### 1.2 Terraform (mocked tests only; nothing applied)

- **Platform (`environments/nonprod/platform/activation.tf`):**
  - **Activation table** (`panasa-<env>-activations`): point-in-time recovery, deletion protection, AWS-managed DynamoDB key. The platform's customer-managed keys are each bound to another service through `kms:ViaService`, so this choice is open for review. A table resource policy denies `PutItem`, `UpdateItem`, `DeleteItem`, `BatchWriteItem` and `ConditionCheckItem` to every principal except the customer approval-system role and break-glass.
  - **One anchor secret per tenant** (`panasa/<env>/tenants/<t>/activation-trust-anchors`). Its value is written by the customer trust publisher, never by Terraform (no secret version in state).
  - **Secret resource policy:** denies value changes (`PutSecretValue`, `UpdateSecret`, `UpdateSecretVersionStage`, `RotateSecret`, `CancelRotateSecret`) to all but the publisher and break-glass. Policy and lifecycle changes (`Put/DeleteResourcePolicy`, `Delete/RestoreSecret`) are denied to all but break-glass.
  - **Consequence:** after creation, Terraform itself can no longer change that secret's policy or metadata without break-glass. This is deliberate: the deployer cannot rewrite the document they pin.
  - **New variables** `activation_writer_role_arn` and `trust_publisher_role_arn`. New SSM parameters: `platform/activation_table_arn` and `tenants/<t>/activation_anchors_secret_arn`.
- **`modules/tenant_runtime`** always runs signed; no variable turns it off:
  - **Environment:** `PANASA_TENANT_ACTIVATION=signed`, the table name, `PANASA_TRUST_ANCHORS_FILE` on tmpfs, and the new required, validated variable `activation_anchor_sha256` passed as `PANASA_TRUST_ANCHORS_SHA256`.
  - **Delivery:** the anchor secret is delivered by the existing `secret_files` start-up step (fail closed).
  - **Task policy:** `dynamodb:GetItem` only, on this tenant's partition (`dynamodb:LeadingKeys = TENANT#<t>#AGENT#*`).
  - **Protected variables:** none of these can be set through free-form environment variables.
- **Nonprod `tenant-runtime` stack** passes `activation_anchor_sha256`; the tfvars examples are updated.

### 1.3 Rotation (two-party by construction)

1. The customer's trust publisher writes a new version of the anchor secret.
2. The deployer changes `activation_anchor_sha256` to the new document's digest and applies.
3. The task restarts with both.

If only one party acts, the runtime refuses to start (`digest_mismatch`) and the previous task keeps serving (`deployment_minimum_healthy_percent = 100`).

## 2. Priority B: real-AWS security acceptance tests (prepared, NOT run)

- **`packages/providers-aws/tests/f6_live_config.py`:** the gate. The suite runs only when all of these hold:
  - `PANASA_LIVE_ACCEPTANCE=f6`;
  - a configuration naming ONE non-production account (`environment` is `nonprod`, `dev` or `test`; 12-digit id) and an `approval_ref`;
  - one distinct profile each for publisher, runtime A, runtime B, approval writer and outsider;
  - no ambient credential variables.

  At run time every profile's STS account must match the named account before any other call.
- **`test_f6_security_live.py`:** 8 criteria, with a report of names, ARNs and PASS/FAIL/SKIPPED only:
  1. Publisher/runtime separation.
  2. Cross-tenant S3 denial.
  3. KMS key-policy restrictions (wrong context, other key, wrong key under a tenant prefix).
  4. Object Lock GOVERNANCE: no overwrite, no unconditional put, no early delete, no bypass, no shortening; and the break-glass bypass if a break-glass profile is configured.
  5. VPC endpoint denial from outside the VPC.
  6. The preflight permissions (F5 fix).
  7. Activation table: own partition only, no runtime/publisher/outsider writes.
  8. Revocation and restart, in two phases around the customer's revocation and a forced redeploy.

  Criteria 1–4, 6 and 7 need a runner inside the VPC; criterion 5 needs one outside it.
- **`_sdk.f6_acceptance_client_for_profile`:** its own allow-list (s3, kms, sts, dynamodb, secretsmanager); a named profile is mandatory.
- **Evidence locally (`test_f6_live_refusals.py`, 22 tests in the gate):** every refusal path, and a clean-environment run showing all 8 live tests skipped with `not_enabled`. No AWS call.

## 3. Priority C: container security

| Item | Result |
|---|---|
| Rebuild | `panasa/agent-runtime:f6-local`, image id `sha256:8bd91231…96bd` (local store; labelled `-dirty`, so never promotable). boto3 1.43.78 importable in the image. The build fetched the locked, hash-verified wheels from the package index inside the builder stage, as D16E did |
| SBOM | syft v1.54.1 (pinned digest), offline: `evidence/d16f/f6_container/sbom_agent-runtime.spdx.json` |
| Scan | grype v0.120.1 (pinned digest), offline, database v6.1.10 built **2026-11-16** (8 days old at scan time; recorded in `grype_db_status.txt`). Must be re-scanned with a current database in CI |
| Result | Critical 0, High 61 (2 fixable), Medium 71, Low 17, Negligible 50, Unknown 16, all `deb` (base image). **Python-package findings: 0. Identical to the D16E remediated baseline: no finding added or removed by the AWS SDK** (`grype_comparison_vs_d16e.txt`) |
| Fixable HIGH | `zlib1g` CVE-2026-76844 and CVE-2026-85091, fixed in `1:1.3.dfsg+really1.3.1-1+deb13u1`. They come from the Debian base layer, so the fix is a base-image refresh under the separate G2 base-image review, not made here |
| Gate | `vuln_gate` with no register: **FAIL** (59 × `high_no_fix_without_valid_exception`, 2 × `high_fix_available_never_exceptable`), the same as D16E. **The deployment security gate stays BLOCKED.** No exception approved or signed |

## 4. Priority D: CI/CD and secret scanning readiness

- **Action pins:** 22 `uses:` references across `d16e-verify.yml` (12) and `d16e-deploy-nonprod.yml` (10), all still `@PIN_REQUIRED`.
  - Pinning them needs the reviewed commit SHA of each action version, which needs network access and a pipeline review. **Not done; no SHA was guessed.**
  - The existing IaC test accepts only a 40-hex SHA or the placeholder, and the workflows are manual-trigger only.
- **Secret scanning and SAST:**
  - gitleaks, trufflehog, bandit, trivy and cosign are not installed, and bandit is not in the offline cache.
  - semgrep is installed, but its registry rules need network access.
  - ruff's flake8-bandit (`S`) rules are enabled in **control-plane only**; the other packages rely on the CI semgrep/bandit jobs, which are not activated.
  - The pattern scan of changed files is the only local secret scan, as in F5. **The review's "additional validation required" stays open.**
- **Signing and provenance:**
  - The deploy workflow already verifies cosign signatures against a KMS key (`awskms:///…`) before deployment. Images are built with `--provenance=false`, so no SLSA provenance is generated yet.
  - Proposed for the pipeline review: build the OCI archive, scan it, attach the SBOM and provenance as attestations (cosign attest), sign by digest with the customer KMS key, and verify signature plus attestation before deploy.
  - Not implemented: it needs keys and an active pipeline.

## 5. Capacity model and load-test preparation

New tool `deploy/local/capacity/pg_capacity.py` (read-only):
- `census`: limits, reserved slots and live connections by application;
- `model`: the per-tenant budget from the code defaults;
- `saturate`: N concurrent `SELECT 1` clients through pgbench, no writes.

Local results (local cluster only; they decide nothing):

| Measurement | Result |
|---|---|
| Local `max_connections` | 100 (superuser reserved 3, `reserved_connections` 0), so **97 usable**; 1 client connection at rest |
| Model, local cluster, code defaults | 28 per tenant steady, 38 worst case, about 2 tenants |
| Model, `db.t4g.medium` **estimate** (`max_connections` ≈ 410, not measured) | About 13 tenants steady, about 10 worst case |
| Same estimate, reduced budgets (runtime 5, Factory 4) | About 20 tenants steady, about 16 worst case |
| Saturation probe | 50 clients: all admitted (peak 50). 120 clients: refused by the server (`too many clients`), pgbench aborted, no client hung |

**Procedure for the approved environment:** `census` against the real instance (its actual `max_connections` and reserves) with the services running, then `saturate` near the computed budget, then the existing per-tenant exhaustion tests (`test_runtime_connections_pg.py`) against that database. Evaluate reduced pool limits before RDS Proxy; size the instance from the measurements and headroom.

## 6. Tests

| Suite | Result |
|---|---|
| runtime `test_tenant_signed_invariant.py` (new) | 11 passed |
| runtime `test_tenant_s3_signed_pg.py` (F5; now carries the pinned digest) | 18 passed, 1 skipped (moto); see §7 for the emulator run |
| runtime `test_tenant_host.py`, `test_boundaries.py` | passed |
| providers-aws `test_f6_live_refusals.py` (new) | 22 passed (8 live tests skipped by design) |
| providers-aws `test_iac_nonprod.py` | 37 passed (+3 F6) |
| Terraform `modules/tenant_runtime` | 17/17 (+3 F6 runs; 2 exact-list assertions updated to include exactly the new anchor parameter) |

## 7. Final verification (same code tree)

Code tree digest `11edab9a0ecae3e0db5c3af8bfa5dbca83f3d448bcf016141aca64ba8ff9ce14`, 1,346 files,
base HEAD `25870e3`. The digest was identical before the gate and after both the gate and the
emulator suite (`evidence/d16f/gate_f6/`).

| Check | Result | Evidence |
|---|---|---|
| Full project gate | **ALL GATES PASSED on its first run (including tracing-on).** runtime-core 1615; rag-engine 65; agent-harness 638 (3 skipped); model-gateway 109; providers-local 108; providers-aws 536 (+20; 39 skipped, of which 8 are the live acceptance tests refused by design); langgraph-adapter 42; runtime 295 (+11; 1 skipped: the emulator-only disabled-key case); decision-authority 312; control-plane 362 (1 skipped); providers-postgres 657; harness-on-langgraph 641 (585 invocations, 0 outbound); tracing-on: 332 failures, all explained by refusals, 0 unexplained | `evidence/d16f/gate_f6/` |
| AWS Emulator suite | providers-aws 554 passed, 21 skipped (13 as before + the 8 live tests); runtime F5 suite 19 passed with the pinned anchor digest | `evidence/d16f/emulator_f6/`, `emulator_f6_console.txt` |
| Dependency locks (11 projects) | All consistent (no dependency change in F6) | `gate_f6/lock_check.txt` |
| Terraform | 10 nonprod stacks validate (platform with `activation.tf`); `artifact_store` 5/5, `tenant_runtime` 17/17 | `gate_f6/terraform.txt` |
| Container | §3 | `evidence/d16f/f6_container/` |
| Capacity | §5 | `evidence/d16f/f6_capacity/` |

Persistent databases, identical before and after (the capacity probes are read-only):
`panasa` empty; `panasa_devact_0019` 23 migrations, 55 tables, 89 rows, fingerprint
`5cead44c…2052`.

**Failures during development (fixed before the gate):**

- The invariant tests first failed because building the activation adapter creates an SDK
  client, which resolves credentials; the runtime's test network guard refused the
  instance-metadata lookup. Fix: inert test credentials and `AWS_EC2_METADATA_DISABLED`, in
  the test only. Also a missing test subdirectory.
- Two Terraform exact-list assertions expected two tenant parameters; F6 adds exactly one
  (the anchor secret). Both were updated to the new exact lists, not loosened.
- The first container build command passed two build contexts and failed; it was re-run as
  `build.sh` does. The first census query grouped by an aggregate expression and was fixed.
- The refusal test first expected 9 skipped live tests; there are 8.

These results are local only. They do not validate real AWS IAM, KMS key policies, the
DynamoDB and Secrets Manager resource policies, Object Lock, VPC endpoints or customer VPC
isolation, and the acceptance suite has not been run.

## 8. Still open

Separately gated:
- real-AWS execution of the acceptance suite (needs approval, an account, roles and profiles), and real IAM/KMS/Object Lock/VPC validation;
- customer K-1 signing keys and their approval system (who writes activation records in AWS);
- the base-image refresh for `zlib1g` and the residual HIGH findings (separate, signed, time-limited approvals);
- action SHA pins and an activated CI with gitleaks/semgrep/bandit/osv;
- provenance attestations;
- measured database sizing in an approved environment;
- migrations 0024–0027, H-6, and enabling `artifact_delivery` in any real environment.

Open: K-1, K-2, C-1, PV-K1, O1, DB-A, H-6, container security, real-AWS validation, TS-1.
