# D16F F6 — Signed activation deployment and AWS security readiness: plan

> Status: **plan only (2026-11-23), awaiting decisions F6-D1 to F6-D3.** Basis: AR-1123-9
> (F5 accepted; F6 local preparation recommended). Local scope only: no AWS deployment, no
> real credentials, no persistent migrations, no production H-6, no protected UI work. Panasa
> AWS and customer VPC deployment remain **not authorized**. Open gates unchanged: K-1, K-2,
> C-1, PV-K1, O1, DB-A, H-6, container security, real-AWS validation, TS-1.

## 1. Priorities (from the review)

| | Work | Outcome |
|---|---|---|
| A | Customer trust-anchor delivery to tenant tasks + signed-mode invariant | Terraform can run a tenant runtime in `signed` mode; AWS mode without a valid anchor refuses to start |
| B | Real-AWS security acceptance tests, prepared (not run) | Opt-in live suite, refused unless explicitly enabled against a named non-production account |
| C | Container security | Final runtime image rebuilt and rescanned; fixable findings resolved; residual HIGH findings listed for separate, signed, time-limited approval (never approved here) |
| D | CI/CD and secret scanning readiness | Toolchain gaps closed where possible offline; pinned actions; signing/provenance verification prepared |
| — | Capacity model + load-test preparation | Measurement procedure and a parameterised load test for an approved environment; no sizing decision |

## 2. Facts that shape the design (verified 2026-11-23)

- An approved mechanism already delivers files to ECS tasks without environment injection: the
  start-up step `secret_files` (D16F-C2, AR-1118-9). It reads exactly the Secrets Manager ARNs
  in the service manifest through the task role and writes owner-only files on tmpfs, failing
  closed on anything missing, empty, oversized or wrongly scoped. The tenant runtime already uses
  it for its database password and control token.
- `ssm_trust_store` (K-2) exists, but it is "prepared, not wired" and tied to the gated K-2
  cut-over, so reusing it would couple F6 to an open gate.
- The tenant host today decides "signed" only from `PANASA_TENANT_ACTIVATION`; nothing ties the
  mode to the deployment target.
- Local scanners: `semgrep` (needs network for registry rules); the D16E container images
  `anchore/syft:v1.54.1` and `anchore/grype` (vulnerability database freshness needs network);
  gitleaks, trufflehog, bandit, trivy and cosign are **not installed**.

## 3. Decisions needed

### F6-D1 — How the customer's trust-anchor document reaches the tenant task

| Option | Mechanism | Assessment |
|---|---|---|
| **A (recommended)** | A customer-owned Secrets Manager secret per tenant (`/panasa/<env>/tenants/<t>/activation-trust-anchors`), written only by the customer's trust-publisher role, delivered by the EXISTING `secret_files` step to a read-only tmpfs file. The task role may only `GetSecretValue` on that one ARN. Publisher-only write and a Factory deny go in the secret's resource policy. Rotation: a new secret version plus a task restart. Integrity on top: Terraform pins the SHA-256 of the expected document (`activation_anchor_sha256`), and the runtime refuses a delivered document whose digest differs | Reuses an approved, fail-closed path with no new component. Anchors are public, but write access is the integrity boundary, enforced by IAM plus the pinned digest. Cost: rotation needs a Terraform change for the digest pin (deliberate: a two-party change) |
| B | Same delivery without the digest pin | Simpler rotation, but integrity rests on IAM alone |
| C | SSM parameter like K-2 `ssm_trust_store` | Couples F6 to the gated K-2 cut-over; a second delivery path to maintain |

### F6-D2 — What makes signed activation mandatory (the invariant)

| Option | Rule | Assessment |
|---|---|---|
| **A (recommended)** | Any tenant host using AWS artifact delivery (`PANASA_ARTIFACT_STORE=s3`), or started from the AWS non-production image configuration (`RUNTIME_ENVIRONMENT=test` with `PANASA_RUNTIME_MODE=tenant-host` under ECS, detected by the ECS task metadata variable), MUST run `signed`; `pin-only` is refused at start-up. The Terraform module always sets `signed` and delivers the anchor; there is no variable to turn it off | Enforced in code (two independent triggers) and in IaC. Local development (file store, no ECS) keeps pin-only |
| B | Trigger on `PANASA_ARTIFACT_STORE=s3` only | Simpler; a control-delivery AWS task could still start pin-only |

### F6-D3 — Real-AWS acceptance-test form

| Option | Form | Assessment |
|---|---|---|
| **A (recommended)** | A new opt-in live module (`test_f6_security_live.py`) following the existing `*_live.py` pattern. It is refused unless `PANASA_LIVE_ACCEPTANCE=f6`, a named non-production account id matching STS, and separate per-principal profiles (publisher, runtime A, runtime B, unauthorised). It covers IAM publisher/runtime separation, cross-tenant S3 denial, KMS key-policy denial, Object Lock GOVERNANCE (no overwrite, no early delete, no bypass without break-glass), the S3 gateway-endpoint condition, revocation and restart. Runs here only in "dry" mode: every refusal path is tested, and no AWS call is made | Matches established practice; nothing executes against AWS without separate approval |
| B | A written runbook only | No executable evidence |

## 4. Work plan (assuming A / A / A)

1. **Trust-anchor delivery**: `modules/tenant_runtime` adds the anchor secret to `secret_files`.
   Its environment always sets `PANASA_TENANT_ACTIVATION=signed`,
   `PANASA_TRUST_ANCHORS_FILE=/dev/shm/panasa-secrets/activation_anchors.json`,
   `PANASA_AWS_ACTIVATIONS_TABLE` and the pinned `PANASA_TRUST_ANCHORS_SHA256`. The task policy
   grants read-only DynamoDB access to that tenant's activation partition (leading-key
   condition). A new platform/tenant Terraform piece creates the secret shell and its resource
   policy (customer publisher writes; Factory and runtime denied writes). Mocked tests only.
2. **Runtime invariant** (`tenant_host`, `aws_delivery`): refuse pin-only under F6-D2's
   triggers; verify the anchor file digest against `PANASA_TRUST_ANCHORS_SHA256` when it is set
   (required under the triggers); reason codes only. Tests for every refusal and for the happy
   path on moto and the emulator.
3. **Acceptance-test preparation** (F6-D3 A), dry-run tested locally.
4. **Container**: rebuild the runtime image with the `aws` extra, then generate an SBOM (syft)
   and scan it (grype, with the cached database and its age recorded). Resolve fixable findings
   by version pins where offline-available; list residual HIGH findings for separate approval;
   sign nothing and approve nothing.
5. **CI/CD and secret scanning**: inventory workflow action pins (commit SHA). Run semgrep with
   any locally available rules and bandit if it can be installed offline from the cache;
   otherwise record the gap. Prepare cosign/provenance verification steps without keys.
6. **Capacity**: a measurement procedure (`SHOW max_connections`, reserved connections, a live
   connection census by application name) and a parameterised load test (tenants × agents ×
   concurrency) that runs locally against the local cluster now, and against an approved
   environment later. Local results are recorded as local only; no sizing decision.
7. Verification as for F5: full gate, emulator suite, locks, Terraform, database fingerprints,
   tree digest, then a report and a local commit only.

## 5. Not in F6

Real-AWS execution, deployment, enabling `artifact_delivery` in any real environment,
production H-6 or orchestrators in signed mode, protected UI work, persistent migrations,
vulnerability approvals or signing, RDS Proxy.
