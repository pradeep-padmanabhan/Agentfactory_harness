# Panasa AWS non-production: deployment-readiness package

**Date:** 2026-11-16. **Status:** plan for review. Nothing in this document has been executed. No AWS account has been touched, no resource created, nothing pushed or merged.

**Basis:** architecture review of 2026-11-16, which accepted `ca8c190` (ClamAV refresh) and `80dc887` (AWS Emulator integration) as local milestones. The review authorised preparation for a Panasa AWS non-production environment (Phase 2). Deployment, persistent migrations, push and merge, and any customer VPC activity each still need explicit approval.

**Audience:**
- architecture reviewers;
- Panasa's delivery lead, platform engineer, cloud security owner, DBA, identity owner and UI/product owner, who would execute and sign off Phase 2.

| Phase | Where | Status |
|---|---|---|
| 1. Local testing | Developer workstation, Docker, AWS Emulator | **Accepted** (2026-11-16) |
| 2. Panasa AWS non-production | A Panasa-owned AWS account (`DEPLOYMENT_MODE=prototype`) | **This package.** Preparation only |
| 3. Customer VPC | Customer-owned account, Git, CI/CD, IAM and KMS | Pending. `D16C_CUSTOMER_ACCEPTANCE_PLAN.md` applies unchanged |

---

## 0. Ground rules for Phase 2

1. **Panasa-owned account, synthetic data only.** No customer data, credentials or documents enter the environment. Test tenants, agents and knowledge bases are synthetic.
2. **Non-production only.** `RUNTIME_ENVIRONMENT` is TEST or DEVELOPMENT throughout. Production is never configured in this account.
3. **No customer runtime dependency is created.** Phase 2 proves the build, not a service a customer relies on. Panasa holds credentials for its own account only. Nothing in Phase 2 changes F0, R03 or R04 for Phase 3.
4. **Restrictions stay in force:**
   - automatic recovery disabled (`PANASA_RECOVER_STANDARD_RUNS` unset);
   - trust v2 disconnected from production services;
   - H-6 refusal enabled, except for the separately approved, time-boxed test activation in §4.
5. **Every change goes through the pipeline.** Plans are approved with a recorded digest. There are no manual console changes, except the break-glass procedure in W2.
6. **Stop on anything unexpected.** Record it, roll back, report. Never bypass a failed check.
7. **Phase 2 evidence does not replace Phase 3 acceptance.** It shows that the steps work in a real AWS account. Each customer acceptance item must still pass in the customer's own account, run by the customer.
8. **Telemetry off, no payloads in logs** (R15, R16, R30, R45).

---

## 1. Readiness verdict

**Not ready to deploy.** The local software is accepted, but the deployment layer for the current architecture does not exist yet. These gaps were found while preparing this package. They are preparation work, mostly local. None needs AWS access to begin.

| # | Gap | Evidence | Needed before deployment |
|---|---|---|---|
| G1 | **No platform IaC for the current architecture.** `deploy/aws/` holds only the K-1 signing-key module (`k1_signing`) and the K-2 trust module (`k2_trust`). Nothing defines the VPC, the container services (runtime, control plane, Decision Authority), RDS PostgreSQL, the load balancer, ECR, or the logging account. `legacy-reference/.../bootstrap/` targets the legacy DynamoDB architecture, uses `AdministratorAccess` (S-15) and is read-only | `find . -name "*.tf"` outside `legacy-reference` returns only those two modules | W3, W6, W8 modules written, validated, scanned (`tfsec`/`checkov`) and reviewed as code |
| G2 | **No production-grade container images.** `runtime/Dockerfile` is a 5-line starter on an unpinned `python:3.11-slim` (the project uses 3.12). `control-plane` and `decision-authority` have no Dockerfile | `runtime/Dockerfile` | W8: pinned base digest, `uv.lock`, non-root user, health check, scan, SBOM, signature (R31) |
| G3 | **Factory sign-in is local-only.** `control-plane` accounts and tokens are LOCAL_MOCK only and refused outside local mode (D13-4). The non-production Factory therefore has no supported user sign-in | `control-plane/src/panasa_factory_api/local_auth.py`, `accounts.py` | W7: a decision on the IdP for Factory users, then an adapter behind the existing account-binding contract. This is a separate item from the security-administration assertion contract (F4a), which already exists |
| G4 | **ClamAV signatures in AWS.** With no egress, the bundled signatures expire after 14 days and every knowledge-base upload is refused | F-C2-1, `D16C2_DEPENDENCY_REVIEW.md` | W10: private signature mirror (F-C2-1), or an approved re-pin cadence for the time-boxed rehearsal only. The GPL and signature-licence review (§3 of that document) also remains open |
| G5 | **Shared network resources have no owner in the IaC model.** Per-agent IaC must not create VPC endpoints: two agents in one VPC would conflict (S-10 note) | Section 65, S-10 | W3: a separate "environment network" stack, created once per environment |
| G6 | **Deploy role over-privileged.** The Panasa bootstrap role is `AdministratorAccess` | S-15 | W2 |

**Already in place:**
- K-1 key IaC and the PV-K1 validator (`deploy/aws/k1_signing`, `providers-aws` `pv_k1`);
- K-2 trust IaC, SCP and policies (`deploy/aws/k2_trust`);
- S3 Object Lock adapter, verifier and live tests, prepared but never run (`test_trust_audit_s3_live.py`);
- read-only Bedrock preflight and least-privilege invoke policy (`bedrock_preflight`, `iam.bedrock_local_invoke_policy`);
- PostgreSQL providers, migrations 0001–0023 and gated 0024/0025, with the privilege inventory script;
- production tree-spend ledger `PgTreeSpendLedger` (the gateway refuses the local SQLite ledger outside development);
- IdP assertion contract for security administration (`security_admin_identity`, `keys_from_jwks`);
- egress-guard and evidence-integrity monitors.

---

## 2. Target environment

```
Panasa AWS Organization (non-production OU, SCP-guarded)
├── nonprod-workload account   eu-west-2
│   ├── VPC: private subnets only for workloads, no NAT route for them
│   │   ├── ECS Fargate: agent runtime · control plane · Decision Authority (mTLS)
│   │   ├── ClamAV + signature mirror (internal only)
│   │   ├── RDS PostgreSQL 17 + pgvector 0.8.x (verify-full TLS, private)
│   │   └── VPC endpoints: STS, KMS, SSM, Secrets Manager, ECR api/dkr,
│   │       CloudWatch Logs, X-Ray, Bedrock runtime; S3 and DynamoDB gateway endpoints
│   ├── ALB (TLS 1.2+/1.3) → Factory console and API only
│   ├── KMS: K-1 signing keys; data keys for RDS, backups, SSM and logs
│   └── ECR: immutable tags, scan on push, deployment by digest only
├── nonprod-logging account
│   └── Audit bucket: Object Lock COMPLIANCE (short retention), SSE-KMS
│       with a logging-account key, verifier role, SNS alerts
└── CI/CD (GitHub OIDC): plan role (read-only) · apply role (scoped) · no long-lived keys
```

Versions match the accepted local stack: PostgreSQL 17 with pgvector 0.8.7 (`deploy/local/compose.yaml`), Python 3.12.

---

## 3. Workstreams

"Local" means the work can be done and reviewed without AWS access. "AWS" means it needs the approved account.

| W | Workstream | Local deliverables | AWS steps (each needs approval) | Accepted when |
|---|---|---|---|---|
| W1 | **Account baseline** | Account/OU design; SCPs (deny leaving the org, deny disabling CloudTrail, GuardDuty or Config, region allowlist, deny `iam:CreateUser` access keys); budgets | Create or assign the accounts; org CloudTrail to the logging account; GuardDuty; Config; budget alarms | SCP simulation refuses each denied action; trail delivering; budget alarm fires on a test threshold |
| W2 | **Least-privilege deployment roles (S-15)** | GitHub OIDC trust limited to repo, branch and environment; **plan role** (read-only plus state read); **apply role** limited to the resource types in W3–W12, with a permissions boundary; break-glass role (MFA, alarmed, sealed procedure); IAM policies in Terraform and checked by Access Analyzer policy validation | Create the roles; IAM policy simulator checks | No `AdministratorAccess` or `*:*`; plan role cannot write; apply role cannot create IAM users, change SCPs or touch the logging account; break-glass use raises an alarm |
| W3 | **Networking (R17, F6, S-10)** | "Environment network" stack (G5): VPC, private subnets in 2+ AZs, endpoint list, security groups, flow logs; per-service egress allowlist from F6 | Apply the stack | Reachability matrix: every non-allowlisted destination refused and visible in flow logs; AWS APIs only through endpoints; no NAT path for workloads |
| W4 | **KMS and K-1 / PV-K1** | Key inventory (signing, RDS, backup, SSM, logs, audit); policies deny wildcard principals and `kms:*` | Apply `deploy/aws/k1_signing`; run PV-K1 (`analyse`, `sign`, negative checks) | `pv_k1_report.json` all PASS; refused calls visible in CloudTrail; no key scheduled for deletion |
| W5 | **Immutable audit storage (K-2 / F3a)** | `k2_trust` variables for the logging account; short non-production retention (proposed: 1 day) | Apply; run `test_trust_audit_s3_live.py` with `PANASA_F3A_LIVE_CONFIG` | All 7 live tests PASS; `custody_findings()` empty; the verifier reports `ok`; the alert drill delivers |
| W6 | **Database and migration rehearsal (DB-A, T12, N2)** | RDS module (private, verify-full TLS, customer-managed KMS key, automated backups, deletion protection); role and credential layout matching local (migration credentials separate from every runtime credential, N2) | (a) Create RDS; (b) migrate 0001–0023 on an **empty** instance; (c) T12 backup → restore into an isolated instance → checks; (d) DB-A rehearsal on a restored copy: privilege inventory, `--activate` 0024/0025, diff against the allowlist; (e) store the integrity baseline in the W5 bucket | Checksums equal the accepted commit; rehearsal diff within the allowlist; restore checks pass; no restored trust floor lower than the source |
| W7 | **Identity** | (a) **Decision:** IdP for Factory users (G3); adapter design behind the existing account binding, with role mapping to admin, developer, analyst and auditor (Stage C decisions unchanged); (b) security-administration IdP mapped to the F4a contract (issuer, audience, ES256/RS256, JWKS rotation, `amr`/`acr`, person claim, scope claim) | Register the application; run the §3.3 checklist of the customer acceptance plan against the real IdP | Every §3.3 refusal observed; every registration traces to a signed assertion with MFA and an IdP log entry; no local auth reachable |
| W8 | **Images and supply chain (R31, F11)** | Dockerfiles for runtime, control plane and Decision Authority (G2); CI: build → Trivy/grype (fail on HIGH/CRITICAL) → SBOM → Cosign; tasks reference `@sha256:` only | Push to ECR; deploy by digest | Scan clean; SBOM and signature stored; no task uses a tag |
| W9 | **Model access (Bedrock)** | Catalog of non-production model ARNs; invoke policy from the catalog; per-agent and tree budgets (`PgTreeSpendLedger`) | Enable model access; run `bedrock_preflight` (read-only, no inference); then a single budgeted smoke call | Preflight clean; invoke allowed only on catalog ARNs; budget refusal observed when exceeded |
| W10 | **ClamAV in AWS (F-C2-1)** | Signature-mirror design completed (`D16C2_SIGNATURE_MIRROR_DESIGN.md`); licence review | Deploy scanner and mirror behind the egress allowlist; signature-age alarm | Scanner refuses uploads after the freshness limit; the mirror refreshes signatures without the scanner having egress |
| W11 | **Observability (R30, R45, R46)** | CloudWatch log groups, X-Ray sampling, OTel collector off by default; log scrubber checks | Deploy | Log sample scan finds no prompt, response, payload or secret; traces carry only allowed fields |
| W12 | **Pipeline and lifecycle** | CI workflow: `fmt`/`validate` → scans → `plan` (digest recorded) → approval → `apply` of that plan file only | Run end to end | Applied plan digest equals the approved one; a second plan is empty; one `destroy` and re-apply leaves nothing orphaned |

---

## 4. End-to-end validation in Panasa AWS

### 4.1 Single agent (H-6 enabled, the default)

1. Create a synthetic standard agent through the Factory API: model, guardrails, one LOW-risk connector, one knowledge base.
2. Upload documents: the ClamAV scan passes and an EICAR test file is refused.
3. Validate and deploy through the pipeline (no manual apply).
4. Invoke: guardrail block and pass, a tool call, a RAG answer, a HITL review for a HIGH-risk tool, spend recorded.
5. Restart the runtime mid-run: no duplicate tool execution; automatic recovery remains off.
6. Tenant isolation: a second synthetic tenant cannot read the first tenant's agents, runs or documents.
7. Roll back to the previous version (new version created from the old configuration, R23); the previous version stays live until the health check passes (R22).

### 4.2 Orchestrator (H-6 acceptance decision, separate from the H-6 lift)

H-6 stays enabled. Orchestrators can run only through the existing **controlled test activation** (`start_orchestrator_test_runtime`), which:
- needs `PANASA_ORCHESTRATOR_TEST_ACTIVATION=enabled-incomplete`;
- refuses PRODUCTION;
- accepts only pinned orchestrators;
- audits every activation.

It is not a bypass. The proposed **H-6 non-production acceptance decision (H6-NP)** would authorise exactly this:

| Item | Proposed scope |
|---|---|
| Where | The Panasa non-production account only |
| What | One pinned orchestrator with two pinned synthetic specialists, through the API |
| Duration | One named test window; the variable is removed afterwards, and its presence anywhere else is a finding |
| Tree limits | `PgTreeSpendLedger`, tree deadline, delegation depth |
| Checks | Routing and delegation trace; narrowed authority; specialist HITL suspends the tree clock (D12-4); a crashed specialist is settled once (D13-1); delegation acceptance never automatic (D13-2); refusal for an unpinned or production configuration |
| Not included | Lifting H-6; production; any UI |

**O1:** UI-driven orchestrator testing needs written O1 authorisation from the UI owner naming the screens. Without it, Phase 2 validates orchestrators through the API only. The protected UI is not changed.

**H-6 lift:** stays a separate decision, made only after the H6-NP results, O1, and the customer acceptance gates.

---

## 5. Rollback

| Area | Rollback |
|---|---|
| Any Terraform stack | Re-apply the previous approved plan, or `destroy` (non-production) |
| Application release | Redeploy the previous image digest; the previous agent version stays live until health checks pass |
| Database | Restore the verified pre-change snapshot; DB-A happens only on a restored copy in Phase 2 |
| KMS | `DisableKey` (reversible); never schedule deletion during Phase 2 |
| Audit bucket | Objects cannot be deleted (COMPLIANCE), hence the 1-day retention |
| Orchestrator test window | Remove the activation variable and restart; H-6 refuses again |
| Whole environment | Destroy the workload stacks; the logging account keeps the evidence until retention ends |

---

## 6. Evidence required before Phase 3 promotion

Phase 2 is complete only when every item below exists, is sanitised (R30) and is signed off.

- [ ] W1–W12 acceptance rows met, with plan and apply digests and a reachability matrix.
- [ ] IAM: policy simulator and Access Analyzer results; no administrator role used by the pipeline (S-15 closed for non-production).
- [ ] `pv_k1_report.json` (PV-K1 PASS in a real account).
- [ ] `f3a_live_report.json` (F3a PASS) with custody findings empty.
- [ ] DB rehearsal: 0001–0023 migration log; T12 restore report; DB-A rehearsal diff within the allowlist; integrity baseline object key.
- [ ] IdP: the §3.3 refusal list and assertion-to-log matches; Factory sign-in through the approved IdP.
- [ ] Images: scan, SBOM and signature per digest.
- [ ] §4.1 single-agent run log and audit extract.
- [ ] §4.2 H6-NP results, only if H6-NP is approved.
- [ ] Destroy and re-apply evidence.
- [ ] A residual-risk statement naming what Phase 2 did **not** prove: customer IAM, customer KMS custody, customer network, customer IdP, and customer data handling. Those remain Phase 3.

---

## 7. Execution order and approvals

```
Prep (local, no AWS)   G1 IaC · G2 images · G3 IdP decision + adapter · G4 mirror design · G5 network stack · G6 roles
Approval A  ─ account access for W1/W2 (baseline + roles)
Wave 1      W1 baseline → W2 roles → W12 pipeline skeleton
Approval B  ─ W3/W4/W5 applies
Wave 2      W3 network · W4 KMS + PV-K1 · W5 audit bucket + F3a
Approval C  ─ W6 database (RDS, migration 0001–0023 on empty, T12, DB-A rehearsal on a copy)
Wave 3      W6 · W7 IdP · W8 images · W9 Bedrock preflight · W10 ClamAV · W11 observability
Approval D  ─ §4.1 single-agent E2E
Approval E  ─ H6-NP orchestrator test window (+ O1 if UI is included)
Close       evidence pack (§6) → architecture review → Phase 3 planning
```

Each lettered approval is separate and recorded. An approval covers only its wave.

---

## 8. Decisions requested

| # | Decision | Recommendation |
|---|---|---|
| E-1 | Authorise the local preparation work G1–G6 (IaC modules, Dockerfiles, IdP adapter design, mirror design, network stack, roles), with nothing applied | Approve. It is all local and reviewable as code |
| E-2 | IdP for Factory users in non-production (G3) | Decide the provider. The adapter stays behind the existing account binding, and the local auth stays LOCAL_MOCK-only |
| E-3 | ClamAV in Phase 2: build the signature mirror (F-C2-1) first, or allow a time-boxed rehearsal with a re-pinned image | Mirror. A re-pin keeps the 14-day policy but blocks again after it |
| E-4 | Audit bucket retention for the rehearsal | 1 day COMPLIANCE |
| E-5 | H6-NP scope as in §4.2 | Approve the scope now; schedule it after §4.1 passes |
| E-6 | Whether Phase 2 includes UI-driven orchestrator tests (needs O1) | API only unless O1 is granted |
| E-7 | Account structure: separate workload and logging accounts | Approve; it mirrors the customer model and makes the custody tests meaningful |

---

## 9. Unchanged

- **Open:** K-1, K-2, C-1, PV-K1, H-6, O1, DB-A and real-VPC validation. Phase 2 produces rehearsal evidence for K-1/PV-K1, K-2, DB-A and VPC isolation. Customer acceptance in Phase 3 still closes them.
- **Not authorised by this package:** any AWS deployment, persistent migration, push, merge, release, protected UI change or customer integration.
- **Emulator:** emulator results remain non-evidence for IAM, KMS boundaries, Object Lock compliance and VPC isolation (`D16C_AWS_EMULATOR_LOCAL_TESTING.md`).
- No code, configuration or migration was changed by this package. Migration 0019 is untouched.

---

## 10. Status after D16E local preparation (2026-11-17)

Implementation and verification: `D16E_IMPLEMENTATION_REPORT.md`. Decisions E-1..E-7 and conflicts D16E-C1..C5, F-E1: `DECISIONS_AND_CONFLICTS.md`.

| Gap | Status |
|---|---|
| G1 platform IaC | Implemented (`deploy/aws/modules`, `environments/nonprod`); 9 stacks validate; 23 mocked `terraform test` runs pass |
| G2 images | Remediated per approval (Python 3.12.16 base, pip removed, Hatchling pinned, F-E4 opt-in listener, signed expiring exception gate): 0 critical, **61 high per image remain**; the exception gate FAILS; a proposed, unsigned exception register awaits separate security approval |
| G3 Factory sign-in | Cognito adapter implemented and tested locally; persistent account directory and revocation list still missing |
| G4 ClamAV signatures | Mirror module, Terraform storage and local rehearsal done; acquisition image, schedule and egress subnet open |
| G5 shared network | Implemented; ownership enforced by tests |
| G6 deploy roles | Least-privilege plan/apply roles and boundary implemented; static checks only |

Local verification of the final tree (code-tree digest `b1411a72…`, 1,294 files):

- Full project gate: **ALL GATES PASSED (including tracing-on)**.
- AWS Emulator suite: 461 passed, 12 skipped, 0 failed.
- Persistent databases unchanged; no migration applied.
- Four earlier gate attempts failed for environmental reasons. They are preserved, not bypassed.

These results are local only. They do not validate real AWS IAM, KMS boundaries, S3 Object Lock compliance or customer VPC isolation.

New gaps found: F-E2 (file-based secrets vs ECS environment injection), F-E3 (no AWS deployer for agent runtimes), F-E4 (loopback-only listeners), and the Factory's local-only start-up (`ensure_local`). **AWS deployment remains blocked**; the platform is not yet ready for a deployment approval review.

---

## 11. Status after D16F F2 — shared runtime per tenant (2026-11-19)

Implementation and verification: `D16F_F2_IMPLEMENTATION_REPORT.md`. Decision AR-1118-16; record AR-1118-17; review items D16F-F2-R1..R5 (`DECISIONS_AND_CONFLICTS.md`).

- Panasa non-production target topology: one shared Harness runtime per tenant (`modules/tenant_runtime`, `environments/nonprod/tenant-runtime`), provisioned at tenant onboarding. Deploying an agent publishes a verified version to that runtime and never creates compute. `modules/agent_runtime` is kept and marked superseded for Panasa non-production only. The customer-hosted topology is unchanged.
- Local verification (code-tree digest `191a2dca…`, 1,320 files, same tree for both runs): full gate **ALL GATES PASSED (including tracing-on)**; AWS Emulator suite 517 passed, 12 skipped, 0 failed; 10 stacks validate; 28 mocked `terraform test` runs pass; locks consistent; persistent databases unchanged; no migration applied.
- One gate attempt and one emulator attempt failed for environmental reasons. Both are preserved with root causes.
- **New AWS blocker D16F-F2-R3:** the publication transport from the Factory to tenant runtime tasks and the delivery of per-agent files across tasks are not implemented for AWS (locally: loopback and a shared filesystem).
- **AWS deployment remains blocked.** K-1, K-2, C-1, PV-K1, H-6, O1, DB-A, container vulnerability approvals and real AWS security validation remain separately gated.

---

## 12. Status after the F2 review follow-up (2026-11-19, local only)

Record AR-1119-1; report `D16F_F2_IMPLEMENTATION_REPORT.md` §8.

- **D16F-F2-R1 closed by evidence:** the Harness verifies the customer-signed activation at start-up and before every run, resume and sensitive tool action; the Decision Authority re-verifies it for decisions; the tenant host and Factory cannot authorise. No code change; tests added.
- **D16F-F2-R4 fixed locally:** one owned or lent PostgreSQL pool set per composition (was 2, or 3 for an orchestrator), closed deterministically on shutdown, deactivation, replacement, rollback and partial failure.
- **D16F-F2-R5 fixed locally:** one budgeted pool per tenant runtime (default 10 connections, 5 s acquire timeout; IaC `limits.db_max_connections`, `db_acquire_timeout_seconds`); exhaustion returns 503 `runtime_busy`; metrics at `/control/resources`.
  - Per-tenant maximum: was up to 960, now the budget.
  - Cluster sizing per environment remains open (F5).
- **D16F-F2-R3 design proposed** (`D16F_F2_R3_ARTIFACT_DELIVERY_DESIGN.md`): content-addressed, write-once S3 artifact store and a pull-based reconciler in each tenant runtime using its own task identity. The activation authority is unchanged. It needs decisions D-R3-1..6, and it remains an AWS blocker until it is approved and implemented.
- Local verification results: see the report §8.5. **AWS deployment remains blocked**; the gates listed in §11 are unchanged.

---

## 13. Status after R3 local implementation (2026-11-20, local only)

Decisions AR-1120-1 (F2 follow-up accepted; D-R3-1..6), record AR-1120-2, report `D16F_R3_IMPLEMENTATION_REPORT.md`.

- **Pull delivery implemented locally:**
  - a content-addressed, write-once artifact store (local file store; S3 store with tenant KMS keys and GOVERNANCE Object Lock prepared and emulator-tested);
  - authoritative desired versions in PostgreSQL (gated 0027, disposable databases only, optimistic concurrency, append-only history);
  - a tenant runtime that pulls, verifies and activates through the unchanged Harness path.
- The Factory can no longer push in this mode. Publishing never activates, and a version no longer desired stops serving while its artifact stays stored.
- The 503 `runtime_busy` conditions are in place: `Retry-After`, bounded-retry guidance, and the `exhausted` and `rejected_busy` counters.
- **Still blocking AWS:**
  - Factory-to-S3 wiring needs a boundary exception decision (D16F-R3-R1);
  - runtime S3 retrieval (F5, D16F-R3-R2);
  - Terraform for the artifact bucket and keys (D16F-R3-R3);
  - real AWS validation of IAM, KMS, Object Lock and VPC endpoints;
  - F5 capacity and load testing;
  - container HIGH vulnerabilities;
  - ClamAV operational integration;
  - CI/CD activation and security scanning;
  - K-1, K-2, C-1, PV-K1, H-6, O1 and DB-A.
- **AWS deployment and customer VPC deployment remain blocked.** Local verification results: report §7.

---

## 14. Status after R3 completion (2026-11-23, local only)

Decisions AR-1123-1, record AR-1123-2, report `D16F_R3_IMPLEMENTATION_REPORT.md` §8.

- The Factory's S3 artifact publisher is wired under the approved narrow boundary exception: one module, one providers-aws module, and one store per tenant with its own KMS key.
- Mocked Terraform now exists and is not applied:
  - the non-production artifact bucket (GOVERNANCE Object Lock, versioning, TLS only, gateway-endpoint only, write-once, tenant key only, break-glass-only retention controls);
  - one KMS key per tenant;
  - publisher and runtime task policies;
  - the pull switches in the platform and tenant-runtime stacks.
- Both switches **default to `control`** and must stay there until F5 wires the runtime's S3 retrieval.
- **Still blocking AWS:**
  - F5 (runtime AWS composition, including S3 retrieval, and capacity/load testing);
  - real AWS validation of IAM, KMS, `ExpectedBucketOwner`, Object Lock and VPC endpoints, plus per-tenant KMS cost and quota validation;
  - container HIGH vulnerabilities;
  - ClamAV operational integration;
  - CI/CD activation and security scanning;
  - K-1, K-2, C-1, PV-K1, H-6, O1 and DB-A.
- **AWS deployment and customer VPC deployment remain blocked.**
