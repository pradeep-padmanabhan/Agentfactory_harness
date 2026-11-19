# D16F — AWS Deployment Integration and Security Closure: Scope and Approval Boundaries

Status: **APPROVED for local implementation** ("D16F — Architecture Approval and
Documentation Baseline", 2026-11-18). Decisions D16F-C1..C6 are approved with the
conditions recorded in §4. Approval covers local implementation only; it is not an AWS
deployment approval.
Basis: "D16E — Final Architecture Review" (2026-11-18), which accepted `c62294e` as the
completed D16E local milestone and recommended D16F, subject to this scope and these
boundaries being recorded first. Decision record: `DECISIONS_AND_CONFLICTS.md`, AR-1118-7..13.

Panasa AWS deployment and customer VPC deployment remain **blocked**.

## 1. Purpose

D16F closes the blockers that stop the existing architecture from running in Panasa AWS.
It adds no new infrastructure modules and no new product features. When D16F is done, the
platform should be ready for an AWS deployment *approval review*. D16F does not grant that
approval.

## 2. Workstreams

| ID | Priority | Workstream | Required outcome (from the review) | Closes |
|---|---|---|---|---|
| F1 | P0 | Secrets and certificates | ECS-compatible delivery that keeps the file-based interfaces where appropriate; private keys never in logs, argv, environment dumps or application configuration | F-E2 |
| F2 | P0 | Deployment integration | A controlled, versioned AWS deployment adapter that deploys agent definitions into the approved **shared** Harness runtime | F-E3 |
| F3 | P0 | Factory AWS start-up | A supported non-local configuration with restricted browser origins; `ensure_local` stays the default and stays strict in local mode | `ensure_local` / CORS |
| F4 | P0 | Cognito identity | A persistent account directory, server-side tenant-membership and role resolution, and a revocation list | G3 residual |
| F5 | P0 | Runtime configuration | Bedrock (through LiteLLM) and PostgreSQL wired for AWS non-production | Runtime AWS composition |
| F6 | P0 | Container security | Each of the 19 CVEs remediated, or individually accepted by the security owner through the signed register | G2 / G2-R6 |
| F7 | P1 | ClamAV | Acquisition image, schedule and network-controlled distribution; 14-day freshness unchanged | G4 residual |
| F8 | P1 | CI/CD | Immutable action references (full commit SHAs), recorded scanner digests, signing-role integration; workflows stay inactive | CI/CD activation prerequisites |

## 3. Architectural constraints (from the review)

- **F2 — no per-agent container.** Creating or deploying an agent must not create a separate
  ECS service, task definition or container. Agent definitions are published as versioned,
  immutable artifacts and loaded by the shared Harness runtime through a controlled workflow.
- **F4 — the token is not the authority.** A Cognito token authenticates the user only.
  Tenant authorisation always comes from the trusted account directory: the user's active
  tenant membership and permitted roles. The `custom:tenant_id` claim alone, or any other
  token claim alone, never authorises access to a tenant. A revoked or suspended account is
  refused even while its token is unexpired.
- **F1 — fail closed.** A missing, unreadable or wrongly scoped secret stops the service at
  start-up. It is never replaced by a default.
- **F6 — no approval by implementation.** The exception mechanism (G2-R5) stays fail-closed
  for expired, unsigned, unapproved or mismatched entries. The trust file stays empty until
  the security owner provides a key. Claude does not sign or approve exceptions.
- **F8 — inactive.** Pinning actions does not activate the workflows. Activation and real
  AWS credentials need separate approval.

## 4. Approved decisions

All six decisions are **approved** with the conditions below. The table after this one keeps
the original question and rationale for traceability. A new decision that conflicts with
this baseline stops implementation and goes back for architecture approval.

| ID | Approved decision | Conditions | Acceptance criteria |
|---|---|---|---|
| D16F-C1 | Shared Harness runtime for Panasa non-production | The legacy per-agent ECS topology (§51.5/§58) is superseded **for Panasa non-production only**. It stays documented and is not deleted; customer-hosted/enterprise topology is not changed by this decision. Deploying an agent never creates an ECS service, task definition or container | A deployment publishes a versioned, immutable, integrity-checked agent definition; the shared runtime loads it only through the controlled workflow; tests prove no per-agent compute resource is generated for this environment; tenant isolation and signed activation still apply |
| D16F-C2 | Service-specific Secrets Manager retrieval through least-privilege ECS task roles | Each service reads only its own secrets (`secretsmanager:GetSecretValue` scoped to named ARNs, no wildcards); values go to memory or a restricted tmpfs file; the existing secure file-based interfaces are kept; no secret in environment variables, argv, logs, task metadata or application configuration | Missing, unreadable or wrongly scoped secret stops start-up (fail closed, no default); tests cover each failure; IAM policy tests reject wildcard secret access; log/redaction tests show no secret value |
| D16F-C3 | PostgreSQL persistent account directory | Added through a **new gated migration**. It is not applied to any persistent database without separate approval. Migration 0019 is untouched; 0024 and 0025 stay gated | Migration is tested only on ephemeral databases; gate keeps it unapplied; DB fingerprints of persistent databases unchanged |
| D16F-C4 | Directory-status authorisation on every authenticated request, plus Cognito global sign-out | Tenant membership, roles and account status come from the directory on every request. Fail closed when the directory is unreachable or the record is missing, suspended or revoked. Global sign-out is called on revocation, but neither JWT expiry nor global sign-out is relied on alone | Tests: revoked/suspended account refused with a valid unexpired token; token claims alone never grant a tenant; directory outage refuses; revocation audited |
| D16F-C5 | Configuration-driven, allowlisted Bedrock model selection | Model IDs come from backend configuration (R37) and must be on an allowlist; no model chosen in code; calls go through LiteLLM (R27) | Non-allowlisted model rejected before any provider call; no hardcoded model IDs in runtime code; tests run without real Bedrock calls |
| D16F-C6 | Remediate CVEs with newer pinned versions of the current base image first | Strict scanning stays unchanged (fail on HIGH/CRITICAL). Any residual risk needs separate, individual security-owner approval through the signed register. A base-image change needs its own approval. Claude does not sign or approve exceptions | Images pinned by digest; vulnerability gate passes only by remediation or owner-signed exceptions, otherwise reported as failing |

### 4.1 Security boundaries for D16F implementation

- Existing security gates, tenant isolation, signed activation, audit requirements and default-deny behaviour stay in force.
- Security controls fail closed (R39). Only rate limiting may fail open.
- No real AWS credentials, no AWS pipeline activation, no runtime internet access.

### 4.2 Unresolved dependencies (not closed by D16F)

- Security-owner key and individual review of the 19 CVEs (needed for any signed exception).
- Approval to apply the new directory migration (and 0024/0025) to persistent databases.
- AWS deployment approval review, real AWS IAM/KMS/S3 Object Lock validation and real-VPC validation.
- K-1, K-2, C-1, PV-K1, H-6, O1, DB-A.
- CI/CD activation and the real signing role.

### 4.3 Original questions (for traceability)

| ID | Question | Why it matters | Proposed default |
|---|---|---|---|
| D16F-C1 | **Shared runtime vs the legacy per-agent ECS task.** Legacy spec §51.5/§58 generates one ECS task definition and service per agent (same image, `AGENT_ID` in the environment). The review (and the "one modular runtime image" rule) requires agent definitions to be deployed into a shared Harness runtime | Changes how Factory "deploy" behaves, and how the legacy per-agent IaC is preserved, replaced or retired. This must be an explicit decision under the feature-preservation rules | Shared runtime for Panasa non-production. Record the per-agent IaC path as superseded for this environment only; keep the legacy behaviour documented, not deleted |
| D16F-C2 | **F1 delivery mechanism.** ECS injects Secrets Manager values only as environment variables. Options: (a) the service fetches from Secrets Manager at start-up into memory or a tmpfs file through the task role; (b) an init container writes to a shared tmpfs volume; (c) environment injection, then the entrypoint moves the value to a tmpfs file and clears the variable | (c) leaves the value in the task metadata and environment. (a) needs `secretsmanager:GetSecretValue` on the task role, scoped to that service's secrets only | (a), with per-service scoped access, file interfaces unchanged |
| D16F-C3 | **Account directory store.** PostgreSQL (existing provider, migrations) or DynamoDB | A PostgreSQL store needs a new migration, which must stay gated and must not be applied to persistent databases without approval | PostgreSQL, with a new gated migration that is not applied persistently |
| D16F-C4 | **Revocation semantics.** Revocation by directory status only, or also by token `jti` / `origin_jti` | Cognito access tokens live up to 1 hour. Status-based checks on every request close that window without a token denylist | Directory status checked on every request; Cognito `GlobalSignOut` called on revocation |
| D16F-C5 | **Bedrock model catalogue for non-production** | The model IDs must be backend-configured, never hardcoded (R37) | Configuration only; no model is chosen in code |
| D16F-C6 | **F6 remediation route** | Some CVEs may have no fix in Debian trixie yet. A distroless or alternative base would be an image-architecture change | Rebuild on newer pinned digests first; any base-image change needs its own approval |

## 5. Approval boundaries

**Authorised (scope approved 2026-11-18):** local development, configuration,
documentation, local tests, the full project gate, the AWS Emulator suite, and local
commits when the gate passes.

**Not authorised:**

- push or merge;
- any AWS deployment, real AWS credentials, or Terraform apply/plan against an account;
- persistent database migrations;
- CI/CD activation;
- signing or approving vulnerability exceptions;
- changes to production security restrictions;
- changes to protected UI code;
- runtime internet access, or changes to production configuration;
- disabling or extending the 14-day signature freshness policy;
- enabling the H-6 test switch in production;
- UI-driven orchestrator tests (no O1).

**Unchanged:**

- Automatic recovery stays disabled.
- Trust v2 stays disconnected from production services.
- Migration 0019 is untouched.
- Migrations 0024 and 0025 stay gated.
- Windows networking is unchanged.
- Failures are preserved, not bypassed.
- Emulator results are never presented as validation of real AWS IAM, KMS boundaries, S3 Object Lock compliance or customer VPC isolation.

**Still open:** K-1, K-2, C-1, PV-K1, H-6, O1, DB-A and real-VPC validation.

## 6. Completion criteria

1. F1–F6 are implemented and tested locally, or explicitly blocked with recorded evidence.
2. F7 and F8 are prepared.
3. The full gate and the AWS Emulator suite pass on the final tree.
4. DB fingerprints, secrets, image digests and locks are verified.
5. The vulnerability gate passes only through remediation or security-owner-signed exceptions. If that has not happened, it is reported as still failing.
6. The report states that Panasa AWS deployment is not yet approved, and lists what an AWS deployment approval review would still need.

## 7. Workstream status

| ID | Status |
|---|---|
| F1 | Implemented locally (checkpoint 1, `ea88c5c`); real-AWS tmpfs validation open |
| F4 | Implemented locally (checkpoint 1, `ea88c5c`); migration 0026 gated, not applied |
| F2 | Implemented locally (AR-1118-17, `D16F_F2_IMPLEMENTATION_REPORT.md`); awaiting architecture review; AWS publication transport open (D16F-F2-R3) |
| F3, F5, F6, F7, F8 | Not started; next workstream only after the F2 review |
