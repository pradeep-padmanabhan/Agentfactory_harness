# D16E: Panasa AWS non-production preparation: implementation and verification report

**Date:** 2026-11-17. **Branch:** `p0/runtime-delegation-slice` (base `80dc887`; nothing pushed or merged).

**Scope:** local development, configuration, documentation and testing only, per the instruction "D16E: Panasa AWS Non-Production Preparation". No AWS account was contacted. No Terraform was applied, no image pushed or signed, no persistent migration run, and no protected UI changed. H-6 stays enabled, automatic recovery stays disabled, and trust v2 stays disconnected from production services.

**Status:** implementation status is reported separately from AWS acceptance. **Nothing in this report is AWS acceptance evidence.** Panasa AWS non-production deployment remains **blocked** (§11).

| Workstream | Implementation status | Blocks deployment? |
|---|---|---|
| G1 AWS infrastructure as code | Done (validated, mocked tests) | No (needs applying under approval) |
| G5 Shared network ownership | Done | No |
| G6 Least-privilege deployment roles | Done (static checks only) | No (needs IAM Access Analyzer / simulator in AWS) |
| G2 Containers | Remediated per approval (base re-pinned, pip removed, Hatchling pinned, F-E4 opt-in listener, signed exception gate); **security gate still fails** (61 won't-fix/unfixed HIGH per image, exceptions only proposed) | **Yes:** HIGH findings need resolution or signed acceptance |
| G3 Cognito sign-in | Done (local, signed fixtures) | **Yes:** persistent account directory and revocation list missing |
| G4 ClamAV signature mirror | Done (module, tests, local rehearsal) | Yes until the acquisition image, schedule and egress subnet exist |
| H6-NP preparation | Done (scenario and guards pass locally) | Execution needs approval E |
| CI/CD definitions | Done (manual-trigger only, not activated) | Actions need SHA pins |

---

## 1. Infrastructure modules implemented (G1)

All under `deploy/aws/`. Every module pins `hashicorp/aws ~> 6.0`, except the existing `k2_trust` (`~> 5.0`, unchanged; see D16E-C2).

| Module | Owns | Created |
|---|---|---|
| `modules/network` | VPC, app/data subnets (2–3 AZs), optional ingress subnets for an internet-facing ALB only, private route table (no default route, **no NAT**), S3/DynamoDB gateway endpoints, 11 interface endpoints (STS, KMS, SSM, Secrets Manager, ECR api/dkr, Logs, Monitoring, X-Ray, SNS, Bedrock runtime), common security groups (workloads, endpoints, database), Cloud Map private DNS namespace, flow logs. Publishes every identifier to SSM `/panasa/<env>/network/*` | Once per environment |
| `modules/network_lookup` | Nothing: reads the published network identifiers | Used by every consumer |
| `modules/platform_keys` | One customer-managed KMS key per purpose (rds, secrets, ecr, ssm, sns, s3, logs) with named administrators and `kms:ViaService`-scoped use | Once per environment |
| `modules/database` | RDS PostgreSQL 17 (private, `rds.force_ssl`, TLS ≥ 1.2, SCRAM, connection/DDL logging, KMS, deletion protection, managed master secret), and **empty** Secrets Manager containers for each login (migration, factory, runtime, decision_authority, record_relay, operations, backup). Terraform never holds a database password and never creates roles, grants or schema | Once per environment |
| `modules/ecs_cluster` | One Fargate cluster | Once per environment |
| `modules/ecs_service` | One hardened Fargate service: digest-only image, read-only root, non-root UID, all capabilities dropped, no public IP, no ECS Exec, circuit-breaker rollback, previous version kept until healthy (R22), separate execution and task roles both bounded. Refuses: tags, `PANASA_DEPLOYMENT_TARGET=local`, secret-looking environment variables, the raw orchestrator switch, and the H6-NP window in any prod/production/live environment | Per service |
| `modules/agent_runtime` | **The only per-agent resource set:** one runtime service for one agent version, built on `ecs_service`, reading shared network and platform identifiers from SSM | Per agent version |
| `modules/ingress` | Internal (default) HTTPS ALB for the console/API only, TLS 1.3 policy, HTTP→HTTPS, invalid headers dropped, AWS-managed WAF rules plus per-IP rate limit, no request sampling; `0.0.0.0/0` refused | Once per environment |
| `modules/ecr` | One repository per image (not per agent): immutable tags, scan on push, KMS | Once per environment |
| `modules/observability` | Encrypted SNS alarm topic; ECS CPU/memory, ALB 5xx, RDS CPU/storage/connections alarms (metrics only) | Once per environment |
| `modules/cognito` | User pool (MFA ON, TOTP, admin-created users only, advanced security enforced), PKCE public client, 15-minute tokens, token revocation, role and tenant/environment groups | Once per environment |
| `modules/audit_bucket` | **Logging account:** Object Lock COMPLIANCE bucket, logging-account KMS key, verifier role, encrypted alert topic; bucket policy mirrors `iam_policies()` plus cross-account Allow and `ProtectRetentionControls` | Once per environment |
| `modules/clamav_mirror` | Private signature bucket (Object Lock, write-once, endpoint-only reads), bucket key, ECDSA P-256 manifest-signing key, least-privilege task policies for the acquisition and scanner tasks | Once per environment |
| `modules/cicd_roles` | GitHub OIDC provider, plan and apply roles per account, permissions boundary (§3) | Once per account |

### 1.1 Stacks and order (`environments/nonprod/`)

Each stack has its own state key, partial S3 backend (`use_lockfile`, no DynamoDB table), `allowed_account_ids` pinned, and a non-production-only environment check. Only `*.example` configuration with placeholder accounts (`111111111111` workload, `222222222222` logging) is committed; real `*.tfvars` and `backend.hcl` are git-ignored.

| # | Stack | Account | Applied by |
|---|---|---|---|
| 1 | `state` | each | named human administrator (local state, then migrated) |
| 2 | `cicd-workload`, `cicd-logging` | workload, logging | named human administrator, once |
| 3 | `logging` | logging | logging-account apply role |
| 4 | `network` | workload | workload apply role |
| 5 | `security-keys` (K-1) | workload | **KMS administrator**, not the pipeline (D16E-C3) |
| 6 | `platform` | workload | workload apply role |
| 7 | `security-trust` (K-2) | workload | **security owner**, after 6 creates the roles it attaches to |
| 8 | `agent-runtime-example` | workload | workload apply role, per agent version |

### 1.2 Validation evidence (`evidence/d16e/g1_terraform/`)

- `terraform fmt -check`: clean across `modules`, `environments`, `k1_signing`, `k2_trust`.
- `terraform validate`: **9/9 stacks valid** (Terraform 1.15.8, AWS provider 6.73.0; `security-trust` 5.100.0).
- `terraform test` with mocked providers (no credentials, no API call): K-1 6, network 4, ecs_service 8, agent_runtime 3, audit_bucket 2: **23 passed, 0 failed** (`terraform_final.txt`). Attempt 1 failed two runs on test-fixture defects (mocked SSM values not ARNs; computed policy at plan time), preserved in `terraform_test_attempt1.txt`, fixed in the fixtures only.
- Static policy and pipeline checks in `packages/providers-aws/tests/test_iac_nonprod.py`: **26 passed** (part of the gate).
- **Not run (tools not installed locally):** checkov, tfsec, tflint. The CI definition runs checkov; IAM Access Analyzer and the policy simulator need the AWS account.

## 2. Shared network ownership (G5)

- The network stack is the **only** owner of VPC, subnets, routes, endpoints, private DNS and common security groups. It publishes identifiers to SSM; every other stack reads them through `network_lookup`. A test fails if any file outside `modules/network` declares a network resource type, and if the per-agent stack declares any shared resource (`test_shared_network_resources_are_owned_by_the_network_module_only`, `test_per_agent_stacks_create_no_shared_infrastructure`).
- Dynamic agents: a new agent version is one `agent_runtime` stack (a service, two bounded roles, a log group, a DNS record). Ten agents are ten small stacks on one VPC, one endpoint set, one cluster, one database and one runtime image repository.
- Ordering is explicit through SSM (network → security-keys → platform → security-trust → agents) and exercised in `agent_runtime.tftest.hcl` (the agent stack consumes the published platform identifiers and creates nothing shared).
- Open: the ClamAV acquisition job needs a dedicated egress-only subnet behind an allowlisting proxy/firewall; not in the network module yet (§12).

## 3. IAM roles and trust boundaries (G6)

Replaces the legacy `AdministratorAccess` bootstrap (S-15) for non-production. Templates in `modules/cicd_roles/policies/`.

| Role | Trust | Can | Can never |
|---|---|---|---|
| Plan (per account) | GitHub OIDC, `aud=sts.amazonaws.com`, `sub=repo:<org/repo>:environment:nonprod-<kind>-plan` | Describe/List/Get for the managed resource types; read its state prefix; write only its `*.tflock` | Any other write (explicit `NotAction` deny) |
| Apply, workload | OIDC, `…:environment:nonprod-workload-apply` (required reviewers = approval gate) | The approved resource types in the region; create/update roles **only** named `panasa-nonprod-*` and **only** with the workload permissions boundary; pass those roles only to ECS tasks, flow logs, Scheduler and RDS monitoring | Touch the plan/apply roles, the boundary or OIDC providers; remove boundaries; attach managed policies; create policies, users, access keys or federation; touch Organizations, account, CloudTrail, GuardDuty or Config; bypass/shorten retention, legal holds, delete object versions; set lock/lifecycle configuration on any bucket except the signature mirror; assume any role (so it cannot reach the logging account); read or write secret values |
| Apply, logging | OIDC, `…:environment:nonprod-logging-apply` | The audit bucket, its key and topic, the verifier role (with boundary) | Delete the bucket/objects/versions, bypass or change retention, delete the bucket policy, schedule key deletion, pass roles, assume roles |
| Workload boundary | Attached to every created role | Ceiling of runtime service actions | Any `iam:*`, Organizations, account, `sts:AssumeRole`; weaken audit retention |
| Audit bucket policy | — | Cross-account exporter writes (write-once, customer key only) | Anyone but the named retention-admin role changing lock, versioning, encryption, lifecycle or the policy itself, even the logging deploy role after the first apply |

Whole-service wildcards remain in the workload apply role for `elasticloadbalancing:*`, `servicediscovery:*` and `cognito-idp:*` (region-limited, under the explicit denies). They are listed as reviewed exceptions in the test and should be narrowed with IAM Access Analyzer policy generation after the first non-production apply.

**Target customer model (Phase 3):** customer-owned Git, CI/CD and these roles; the customer's pipeline pulls the generated Terraform. Panasa holds no customer credentials (F0, R57, R58).

## 4. Container build results (G2): conditionally accepted, gate failed

Evidence: `evidence/d16e/g2_containers/` (design, build logs, inspection, smoke runs, SBOMs, grype, base-image review, F-E4, Hatchling; original scans preserved byte-identical in `baseline_80dc887_dirty/`).

- Images (local tags only; revision label `80dc887…-dirty`, **do not promote**):
  - `panasa/agent-runtime:d16e-local` `sha256:5c682ff1fd7b…` 74.4 MB;
  - `panasa/factory-control-plane:d16e-local` `sha256:1405dd563b30…` 58.9 MB;
  - `panasa/decision-authority:d16e-local` `sha256:5907f67d3118…` 58.6 MB.
- Python 3.12; base `python:3.12-slim@sha256:2c941e86…` (the reviewed compose digest); uv `0.12.3@sha256:2d890623…` builder-only; multi-stage `uv sync --frozen --no-dev`; non-root UID 10001; exec-form entrypoints, `STOPSIGNAL SIGTERM`; stdlib health checks; allowlist `.dockerignore` (no docs, legacy, frontend, `deploy/local` secrets, keys).
- Smoke runs (no network, read-only root, `/tmp` tmpfs, `--cap-drop ALL`, no-new-privileges): all healthy; SIGTERM exit 0 in 0.8–2.4 s; correct typed refusals on missing settings and in production.
- **Vulnerability gate failed:** 15 critical / 148 high per image. These are **one set** (10 distinct critical, 50 distinct high CVEs) from the base image, none in Panasa code or locked dependencies.
- **Base-image review (proposal, not applied):** newest `python:3.12-slim@sha256:5e2bdb1b…` (Python 3.12.16, Debian 13) with pip removed → **0 critical, 61 high (19 distinct)**; 17 of the 19 are Debian won't-fix, 2 (zlib) have a fix not yet in the image. No free, supported Python 3.12 base is HIGH-free (distroless python ships 3.11/3.13; Chainguard 3.12 needs a subscription; bookworm is in LTS). A self-assembled distroless-cc variant reached 0 critical / 24 high as a later hardening option. **Decision needed:** keep "fail on any HIGH" (blocks every free base) or adopt "fail on any critical and any fixable high; won't-fix highs only through a dated, signed VEX exception list" (`G2_BASE_IMAGE_REVIEW.md` §5.1).
- **F-E4 (proposal):** the loopback restriction is in the **application listeners** (runtime `__main__.py:48-51`, control plane `__main__.py` hard-coded `127.0.0.1`, Decision Authority by design behind its `0.0.0.0` identity proxy). Minimal fix: keep loopback default; accept exactly `0.0.0.0` only with `PANASA_LISTEN_SCOPE=task-network` and not in local-mock mode; Decision Authority unchanged. Exposure stays controlled by private subnets, security groups and the internal ALB. The control-plane change only helps together with the decision to allow it to run outside local mode (§11).
- **Hatchling (proposal):** `[tool.uv] build-constraint-dependencies = ["hatchling==1.33.0", …]` in the three service pyprojects (tested on a throwaway copy; grype clean on the six build wheels). uv pins build tools by version, not hash: a recorded residual.
- Reproducibility: control plane and Decision Authority byte-identical across clean OCI exports; the runtime differs in one `.pyc`.

### 4.1 Remediation (approved 2026-11-17, implemented)

Evidence: `evidence/d16e/g2_containers/remediated_2026-11-17/` (`REMEDIATION_RESULTS.md`); the original scans in `baseline_80dc887_dirty/` are untouched and checksum-verified.

- Base re-pinned in all three Dockerfiles to `python:3.12-slim@sha256:5e2bdb1b0d542d5039cffb8181c65930093949194a65c365dfb1b0fe13a4fa5b` (Python 3.12.16, Debian 13); review entries `D16C2_DEPENDENCY_REVIEW.md` §11 and `D16_DEPENDENCY_REGISTER.md` §1.3a (attestations present; signature not verified locally, cosign not installed). The compose pin is unchanged.
- pip/ensurepip removed from the final stage; builds, start-up, health checks and smoke runs pass.
- Hatchling and its build closure pinned exactly (`hatchling==1.33.0` and five others) through `[tool.uv] build-constraint-dependencies` in the three service pyprojects; the lock change is a `[manifest] build-constraints` block only; `uv lock --check` passes; the builder selects exactly 1.33.0. uv pins build tools by version, not hash (residual).
- F-E4 opt-in listener: runtime and control plane keep loopback by default; exactly `0.0.0.0` only with `PANASA_LISTEN_SCOPE=task-network` (runtime: explicit non-`local` deployment target, no egress guard; control plane: `PANASA_FACTORY_HOST` with Cognito auth only); Decision Authority and client-side loopback checks unchanged; `ensure_local` unchanged. Tests: 25 runtime, 19 control plane.
- Vulnerability-exception gate `panasa_providers_aws.vuln_gate` (CLI; 52 tests): any CRITICAL fails and is never exceptable; any HIGH with a fix fails and is never exceptable; a no-fix HIGH passes only with an exact CVE + package + version + image repository/digest match in an APPROVED register signed with Ed25519 by a key in `deploy/containers/vulnerability-exception-trust.json` (currently **no keys**), with approver, reason and expiry ≤ 90 days and not passed; anything malformed, unknown, unsigned, tampered or expired fails the whole gate. Wired into `d16e-verify.yml` (still manual-trigger, actions unpinned).

| Image (`:d16e-local`, revision `-dirty`, do not promote) | Image ID | Critical | High | Medium | Low |
|---|---|---|---|---|---|
| `panasa/agent-runtime` | `sha256:4572a2f5b051…` | 0 | 61 | 71 | 17 |
| `panasa/factory-control-plane` | `sha256:80bcaad2a63e…` | 0 | 61 | 71 | 17 |
| `panasa/decision-authority` | `sha256:00b8e37a771f…` | 0 | 61 | 71 | 17 |

Before remediation each image had 15 critical / 148 high. The 61 highs are 19 distinct CVEs in Debian base packages: 2 zlib CVEs have a Debian fix not yet in the base (never exceptable; clear only with a future re-pin), 17 are Debian won't-fix.

**Gate result: FAIL for all three images** (`gate_runs.txt`): without a register, 59 × `high_no_fix_without_valid_exception` + 2 × `high_fix_available_never_exceptable`; with the proposed register, `register_not_approved`.

**Proposed exception register** (`PROPOSED_VULNERABILITY_EXCEPTIONS.json/.md`): status PROPOSED, unsigned, approver PENDING, proposed expiry 2027-02-15; 177 entries (17 CVEs × 59 package matches per image × 3 images); 36 in libraries the services load (libc6, libsqlite3-0, libuuid1, libgcc-s1), 141 present but not loaded; zlib excluded. **Nothing is approved.** The deployment security gate stays blocked until every finding is resolved or explicitly accepted by separate security approval.

## 5. Cognito integration (G3)

Design note: `evidence/d16e/g3_cognito_design.md`; tests: `g3_control_plane_tests.txt`.

- `PANASA_FACTORY_AUTH=local|cognito` (default `local`, which keeps its existing restrictions). Cognito mode refuses to start with any local account store, local signing key or new-user password; local mode refuses any Cognito setting.
- Token validation: RS256 only (`none`, HMAC including public-key HMAC, other algorithms, weak/non-RSA keys, unknown kid, `jku/jwk/x5u/x5c/crit`, duplicate members, non-canonical base64url and oversize tokens refused); exact issuer; access tokens only; app-client allowlist; `exp/iat/nbf` with 30 s skew; maximum lifetime (default 60 min, 15 recommended). Bare 401; reasons kept server-side.
- JWKS: HTTPS only (no redirects, 64 KiB cap) or file; 1 h cache; rotation; unknown-kid refresh at most every 30 s; **fail closed** when expired and unreachable.
- Authorization: role from exactly one `panasa-<role>` group; tenant and environment from exactly one `tenant:<tenant>:env:<env>` group, environment must equal the deployment scope; bound to the current account record (exists, active, same tenant and role: no escalation).
- MFA: pool-level guarantee only (Cognito access tokens carry no `amr`); `PANASA_COGNITO_REQUIRE_POOL_MFA=true` is required (D16E-C5).
- Revocation: by `jti`, by refresh lineage (`origin_jti`), subject sign-out-before, disabled account; **in-memory, per process**.
- Audit correlation: `auth_method`, `auth_subject`, `auth_token_id`, `auth_origin_token_id`, `auth_client_id`; the token is never logged.
- Login/refresh return 410 `login_via_identity_provider` in Cognito mode (D16E-C4); the UI hosted-UI/PKCE flow waits for O1.
- Tests: **91 new**; control plane full suite **291 passed, 1 skipped**.
- Open: persistent account directory (Cognito mode refuses to start without one: `identity_provider_account_directory_not_configured`), persistent shared revocation list, Factory composition outside local mode, JWKS reachability from a VPC without internet (not verified whether a `cognito-idp` interface endpoint serves the JWKS).

## 6. ClamAV mirror (G4)

Design: `evidence/d16e/g4_clamav_mirror_design.md`.

- `panasa_providers_aws.clamav_signatures`: acquisition (full CVDs + `.sign`, header and MD5 checks, `sigtool --info/--verify`, 14-day ceiling, no version regression, content-addressed write-once objects, KMS-signed manifests, audited rollback only with approval/operator/reason refs) and scanner-side install (pinned public key, sequence/version/freshness checks, staged download, sha256 and header re-check, `sigtool` again, atomic swap with backups, previous set kept on any failure, reload hook). Sanitised per-run report; SNS alert sink. boto3 only through `_sdk` (dependency-isolation test passes).
- Tests: **32 new** (moto, synthetic CVD fixtures, fake verifier); providers-aws full suite 364 passed (before `test_iac_nonprod.py` was added).
- Local rehearsal with the pinned image's real `sigtool`, `--network none`: tampered `.sign` refused; genuine set (daily 28184, main 63, bytecode 339) published; idempotent re-run; install; corrupted object refused with previous files intact; repair succeeds (`g4_local_rehearsal.json`).
- The 14-day policy is unchanged and stale signatures still refuse uploads. Contradictions with `D16C2_SIGNATURE_MIRROR_DESIGN.md` reported, not resolved: 24 h production default there vs the 14-day ceiling here (stricter values are accepted); the official CDN needs pinned cvdupdate (acquisition image not built); EICAR pre-publish load and clamd version check after reload not implemented. GPL and signature-redistribution review still open.
- Needs real AWS: bucket, keys, roles (Terraform module prepared), acquisition task and image, schedule, egress-only acquisition subnet, scanner task wiring, alarms.

## 7. Security integration status

| Area | Prepared locally | Needs Panasa AWS (approval) |
|---|---|---|
| K-1 KMS | `security-keys` stack (signer bindings to deterministic role names; key ARNs published to SSM); PV-K1 validator and live test (existing) | Apply keys; PV-K1 analyse/sign/negative checks |
| K-2 trust | `security-trust` stack on the existing module; workload read attached to DA and control-plane roles | Apply after platform; publish document; reset rehearsal |
| C-1 checkpoints | Existing relay and contract; `record_relay` login container | Customer-controlled mirror transport (C1-D1/D2) |
| Immutable audit | `audit_bucket` module (logging account, COMPLIANCE, separate key custody, migration role denied, retention controls reserved to break-glass); **F-E1 fixed** (cross-account Allow); drift test against `iam_policies()` | Apply; `test_trust_audit_s3_live.py` (7 tests) |
| PostgreSQL | RDS module; separate login containers (migration separate, N2); RLS/isolation tests unchanged in the gate; 0024/0025 still gated; no persistent migration | Create RDS; migrate 0001–0023 on empty; T12 restore; DB-A rehearsal on a copy |
| Bedrock | Interface endpoint; per-agent invoke policy from explicit catalog ARNs (wildcards refused); existing read-only preflight and gateway timeout/failure tests | Model access; `bedrock_preflight`; one budgeted smoke call |

## 8. H6-NP preparation

Runbook and fixtures: `evidence/d16e/h6np/` (`H6NP_RUNBOOK.md`, synthetic definitions, `h6np_window.tfvars.example`).

- `runtime/tests/test_h6np_scenario.py`: one window, three real runtime processes (pinned orchestrator; `orders-local` MEDIUM ceiling; `payer-local` HIGH with its own human approval), runtime HTTP API only, `RUNTIME_ENVIRONMENT=test`, throwaway PostgreSQL per test including `PgTreeSpendLedger`; both engines.
- `runtime/tests/test_h6np_guard.py` (16 tests): `start_harness` refuses even with the switch; the test runtime refuses without the switch, with any other value, in PRODUCTION and for an unpinned orchestrator; a static check over every deployment-shaped file permits the switch only in the `ecs_service` window construct.
- The only way to set the switch in Terraform is `orchestrator_test_window = { approval_ref }`, refused for prod/production/live (tested in `ecs_service.tftest.hcl` and `agent_runtime.tftest.hcl`).

| # | Property | Scenario step (plus further tests in the runbook) |
|---|---|---|
| 1 | Activation only under the switch; refusals; audited | `p1_activation_only_under_the_controlled_test_switch` |
| 2 | Delegation to both specialists | `p2_delegation_to_both_specialists` |
| 3 | Tenant isolation | `p3_tenant_isolation` |
| 4 | Tool authorization | `p4_tool_authorization` |
| 5 | Revocation | `p5_revocation_between_steps`, `p5b_revoked_pin_refused_on_the_next_run` |
| 6 | Budget and limits | `p6_budget_and_execution_limits` |
| 7 | Checkpoint and recovery | `p7_checkpoint_and_recovery` |
| 8 | Audit and observability | `p8_audit_and_observability` |

Focused 18 passed; runtime full suite 162 passed. Recorded: one langgraph run failed step 7 while PostgreSQL was restarting (passed in the three runs after, possible flake under database restarts); the non-granted tool is shown as never exposed (explicit refusal proven in Harness tests); fixture hashes must be regenerated with the approved model route at window time. The AWS window itself needs approval E.

## 9. CI/CD readiness

- `.github/workflows/d16e-verify.yml`: lint/type/test matrix (11 packages with PostgreSQL service), gitleaks, semgrep + bandit, osv-scanner, Terraform fmt/validate/test + checkov, image build with SBOM and grype `--fail-on high`.
- `.github/workflows/d16e-deploy-nonprod.yml`: OIDC plan (read-only role, plan SHA-256 recorded) → apply in the `nonprod-workload-apply` environment (required reviewers), refuses a plan whose digest differs from the approved one, applies exactly that plan, re-plans with `-detailed-exitcode`; image references verified as signed digests.
- **Not activated:** `workflow_dispatch` only; every action is `@PIN_REQUIRED` until reviewed SHAs are recorded; no stored AWS keys (tested).
- Missing before activation: the image-signing role and key, the release step that pushes and signs images, repository variables for the backend/tfvars, GitHub environments with reviewers.

## 10. Test results and evidence

| Check | Result | Evidence |
|---|---|---|
| Terraform fmt / validate / test | clean / 9 of 9 / 23 passed | `g1_terraform/` |
| IaC and pipeline static checks | 26 passed | gate (providers-aws) |
| ClamAV mirror | 32 passed; rehearsal PASS | `g4_*` |
| Cognito | 91 new; control plane 291 passed, 1 skipped | `g3_control_plane_tests.txt` |
| H6-NP | 18 focused; runtime 162 passed | `h6np/h6np_tests.txt` |
| Containers | build/smoke pass; **scan gate failed** | `g2_containers/` |
| Full gate | see §10.1 | `gate/` |
| AWS Emulator suite | see §10.2 | `emulator/` |
| Persistent dev database | see §10.3 | `gate/persistent_db_fingerprint_*` |

### 10.1 Full gate

**ALL GATES PASSED (including tracing-on)**: attempt 5, token `4947decf`, started 2026-11-17 17:11:37 UTC, final tree (§10.3). Source: `gate/gate_run.txt`.

| Package | Result |
|---|---|
| runtime-core | 1608 passed |
| rag-engine | 65 passed |
| agent-harness | 638 passed, 3 skipped |
| model-gateway | 109 passed |
| providers-local | 107 passed |
| providers-aws | 442 passed, 31 skipped |
| langgraph-adapter | 42 passed |
| runtime | 187 passed |
| decision-authority | 311 passed |
| control-plane | 310 passed, 1 skipped |
| providers-postgres | 637 passed |
| harness-on-langgraph | 641 passed; graph invocations 585, outbound attempts 0 |
| harness-on-langgraph, tracing on | 332 failed, all explained by the tracing refusal (unexplained 0), 309 passed: the expected classification (`gate/tracing_on_classification.json`) |

Earlier attempts are preserved under `failed_attempts/`. None was a product failure, and none was bypassed:

| Attempt | Outcome |
|---|---|
| 1 | Superseded by the container remediation. |
| 2 | Windows removed `%TEMP%` mid-run. |
| Duplicate launch | Refused by the cluster lock, as designed. |
| 3 | The launching session exited and Docker Desktop stopped. |
| 4 | Windows MAX_PATH: the longer temp root put a test lock-file path at 264 characters, against a 260 limit with long paths disabled. |

Attempt 5 differs from attempt 4 only in the TMP/TEMP root (`E:\pgt`). No test, assertion, package list or gate condition changed.

### 10.2 AWS Emulator

**461 passed, 12 skipped, 0 failures, 0 errors** (473 tests, 7 min 24 s), image `panasa-aws-emulator:1.0.382` (`sha256:4844c760a934…`), on the same tree as the gate and with no AWS credential environment variables set. Evidence: `emulator/junit.xml`, `emulator/pytest.txt`, `emulator/compatibility_matrix.json`.

The emulator checks API behaviour only. It does **not** validate real AWS IAM, KMS security boundaries, S3 Object Lock compliance or customer VPC isolation.

### 10.3 Integrity

- **Code-tree digest** (every file outside `docs/`, line endings normalised): `b1411a727aac748b3402f49c0c5ee2d88dabdb8bc0d477fbdc514658dd2214e3`, 1,294 files, on HEAD `80dc887` plus the D16E working tree.
  - Identical before the gate and after both the gate and the emulator run (`gate/code_tree_digest_before_gate.txt`, `gate/code_tree_digest_after_gate_and_emulator.txt`).
  - The earlier `2e4953d8…` digest (1,289 files) is from before the container remediation.
- **Persistent databases:** identical before and after.
  - `panasa_devact_0019`: schema 23, 55 tables, 89 rows, fingerprint `2fd3f1e773e1eaa4…`.
  - `panasa`: empty, fingerprint `1391876e…`.
  - No migration was applied, so 0024 and 0025 stay gated.
  - The three leftover disposable `panasa_f_*` databases from interrupted test runs, present before the gate, were gone afterwards. They are not persistent stores.
- **Dependency locks:** all three service `uv.lock` files pass `uv lock --check`.
- **Image digests:** recorded in `g2_containers/remediated_2026-11-17/`. They are local-only `-dirty` builds and must not be promoted.
- **Secrets scan** of the changed and new files: clean.

## 11. Remaining blockers (AWS deployment)

1. **G2 vulnerability gate:** 61 HIGH per image (19 distinct CVEs) remain; 2 need a future base re-pin, 17 need resolution or a signed, expiring exception through separate security approval (§4.1).
2. **F-E4:** opt-in listener implemented; usable only once the services may run outside local mode (item 6).
3. **Hatchling:** pinned (residual: version, not hash).
4. **F-E2 file-based secrets:** services read keys, certificates and trust documents from files; ECS injects secrets as environment variables only. Needs an approved materialisation approach (e.g. an init container writing from Secrets Manager into an ephemeral volume, or settings that accept secret values).
5. **F-E3 AWS deployer:** the control plane starts agent runtimes as local subprocesses; there is no backend that generates and hands per-agent Terraform (`agent_runtime`) to the pipeline.
6. **Factory outside local mode:** the control plane still refuses non-local deployment targets in both auth modes (`ensure_local`) and limits CORS to loopback origins. Cognito mode also needs a **persistent account directory** and **persistent revocation list**.
7. **Runtime providers in TEST on AWS:** the runtime refuses production with local providers; the AWS composition (Bedrock gateway, PostgreSQL stores) must be the configured path for the AWS window.
8. **ClamAV acquisition image, schedule and egress subnet** (G4).
9. **CI/CD activation prerequisites** (§9).

Unchanged and open: K-1, K-2, C-1, PV-K1, H-6, O1, DB-A and real-VPC validation.

## 12. AWS deployment prerequisites (before an approval review)

- Items 1–7 of §11 resolved and re-gated.
- Accounts: workload and logging accounts in the non-production OU with SCPs, org CloudTrail, GuardDuty, Config, budgets (D16E W1).
- Named human administrators for the `state` and `cicd-*` stacks; KMS administrator and security owner for `security-keys`/`security-trust`; break-glass and retention-admin roles.
- ACM certificate and hostname for the console; Panasa VPN CIDR for the internal ALB.
- Approved image digests (re-pinned base, scanned, SBOM, signed).
- Approvals A–E recorded (`D16E_PANASA_AWS_NONPROD_READINESS.md` §7).

## 13. Rollback procedures

| Area | Rollback |
|---|---|
| Any stack | Re-apply the previous approved plan; non-production `destroy` (audit bucket objects cannot be deleted: hence 1-day rehearsal retention) |
| Application release | Redeploy the previous image digest; previous version keeps serving until healthy (circuit breaker rollback, `minimum_healthy_percent = 100`) |
| Database | Restore the verified snapshot; DB-A only on a restored copy in Phase 2 |
| KMS | `DisableKey` (reversible); never schedule deletion during Phase 2 |
| Signature mirror | Audited `rollback()` republishes an older verified set under a new sequence; scanner keeps the previous set on any failure |
| Cognito sign-in | Set `PANASA_FACTORY_AUTH=local` only in local development; in AWS, stop the service (no fallback to local auth) |
| H6-NP window | Set `orchestrator_test_window = null`, apply, prove H-6 refuses again (runbook teardown) |
| Pipeline roles | Remove the GitHub environment reviewers' approval or delete the OIDC trust (human administrator) |

## 14. Readiness statement

**Panasa AWS deployment is not yet approved.** The platform is **not ready for an AWS deployment approval review**. Infrastructure definitions, roles, sign-in, signature mirror, the H6-NP scenario and pipeline definitions are prepared and locally verified, but §11 items 1–7 block a working deployment. Nothing here claims production readiness, and no local result is AWS acceptance evidence.
