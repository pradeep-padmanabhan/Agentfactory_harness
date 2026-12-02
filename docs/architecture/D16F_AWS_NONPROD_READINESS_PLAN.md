# D16F — AWS non-production readiness plan

> **Planning only.** This document authorises nothing: no Git push, CI activation, AWS access,
> Terraform apply, migration, signing with real keys or deployment. Each step below names the
> approval it needs. The architecture is unchanged; single-agent **and** multi-agent orchestrator
> functionality are both mandatory for the MVP.
>
> Inputs: `D16F_F7_CONSOLIDATED_ACCEPTANCE.md` (F7 closed locally), `D16F_RELEASE_SECURITY_VALIDATION_REPORT.md`,
> `D16F_CONTAINER_VULNERABILITY_ASSESSMENT.md`, `D16F_F7_SECURITY_EVIDENCE_DEPLOYMENT.md`.

## 1. Remaining release security blockers (must clear before any AWS deployment)

| # | Blocker | Exit criterion |
|---|---|---|
| B1 | Container gate FAILED: fixable `libzstd1` HIGH (Trivy) + 82 HIGH without fix | `libzstd1` fixed (base re-pin); remaining HIGHs fixed, reduced (hybrid base, if approved) or individually excepted through the signed process — **no blanket acceptance** |
| B2 | CI review items: trivy-action version, trufflehog `latest` image and verification egress, osv image by tag, gitleaks licence | workflow decisions recorded and applied |
| B3 | Evaluation-only lock `filelock` HIGH | bumped (not shipped, but scanned) |
| B4 | Registry signing not exercised | signed in the customer's registry with the customer key (step 4.3) |
| B6 | ~~Full local gate FAILED: intermittent `test_processes_standard_recovery.py` failures.~~ **CLOSED for local development, 2026-11-30.** The cause was separate clock reads per sweep stage. Each sweep pass now uses one instant, and runs recovery cannot decide are deferred (`evidence/d16f/b6_remediation/REMEDIATION.md`). Recovery file: 10 valid runs, 270/270 passed. After the approved ClamAV signature refresh (daily v28197, verified), the **complete gate passed from the beginning** on the final tree, digest `849c4392…` (`evidence/d16f/b6_closure/B6_CLOSURE.md`). Distributed recovery / clock skew remains an AWS acceptance item (§5). | sweep-timing diagnosed ✔, cause fixed ✔, full gate passed ✔ |
| B7 | `security-trust` aws provider lock 5.100.0 vs 6.73.0; local `panasa_provisioner` and `panasa_ops` passwords in pytest output. **2026-12-01: remediation implemented and validated locally** (`D16F_B7_IMPLEMENTATION_REPORT.md`): central sanitisation of connection errors plus defensive redaction (16 canary regression tests); tenant derivation confirmed local-only; `security-trust`/`k2_trust` aligned to 6.73.0 (the existing lock, equivalence shown); rotation rehearsed on a disposable cluster (7/7); complete gate passed (attempt 4); persistent data and schema unchanged. **2026-12-01: local rotation executed** (AR-20261201-B7-ROTATION-01; 5 administrative + 1,166 tenant logins). **2026-12-02: test-setup remediation (AR-20261202-B7-TEST-01); complete gate passed from the beginning; inventory reconciled; fingerprints, roles, grants and memberships unchanged; final local credential scan clean.** Submitted for architecture review (report §4.8). Credentials stay loopback-only and are never used for AWS. | lock aligned ✔; sanitisation + redaction + regression tests ✔; all local credentials rotated ✔; complete gate ✔; architecture review pending |
| B5 | Open gates K-1, K-2, C-1, PV-K1, O1, DB-A, H-6, TS-1 | each closed or explicitly scoped out of non-production by its owner |

## 2. Controlled Git push and CI verification (next milestone)

Prerequisites: approval to push the branch to the customer-controlled remote (or a Panasa
non-production remote); branch protection and required reviews configured; repository secrets
**not** needed for `d16e-verify` (it never uses AWS); a self-check that no evidence file contains
secrets (done: gitleaks/trufflehog clean of live credentials). Then: activate `d16e-verify` on
`workflow_dispatch` only, run it once, compare its results with the local gate and the local
scans (same pinned tools/digests), and only then add `pull_request` triggers. The deployment
workflow `d16e-deploy-nonprod` stays inactive until §4 approvals.

## 3. Customer-owned security bootstrap (customer actions, before Panasa deploys anything)

1. Separate **workload** and **logging** accounts; break-glass (IAM user + MFA or Identity Center)
   and its alarm; retention-admin role in the logging account.
2. Security-bootstrap role (logging account) and the customer IAM administrator, distinct from both
   pipeline roles; SCP **attached by the customer** (the repository only outputs it; not claimed).
3. Customer KMS keys (activation table option, audit evidence key, ledger key).
4. GitHub OIDC trust for the pipeline roles (no stored AWS keys).
5. Signing: the customer's activation/revocation authorities (separate keys, F71-D2) and the
   customer image-signing key in KMS; no Panasa production key enters the customer account.

## 4. AWS infrastructure deployment sequence (non-production)

Each step: `terraform plan` reviewed → approval → `apply` by the owning pipeline/role → acceptance
tests (§5) → next step. Confirm the order against each stack's remote-state references before use.

| Step | Stack (`deploy/aws/environments/nonprod/…`) | Applied by |
|---|---|---|
| 4.1 | `state` (state bucket, lock, KMS) | customer bootstrap |
| 4.2 | `security-keys` | security-bootstrap |
| 4.3 | `logging` (audit evidence bucket, verifier, alert topic; `tenant_exporter_role_arns`) | logging pipeline (creation only) |
| 4.4 | `security-evidence` (revocation ledger, evidence alarms, exporter policies) | security-bootstrap |
| 4.5 | `security-trust` (trust anchors, activation trust) | security-bootstrap |
| 4.6 | `network` (VPC, endpoints, default-deny egress) | workload pipeline |
| 4.7 | `cicd-logging`, `cicd-workload` (pipeline roles, guard) | customer bootstrap |
| 4.8 | `platform` (ECS cluster, deployment guard, ECR policy, activation table) | workload pipeline |
| 4.9 | images: mirror/build into the customer ECR **by digest**, scan, sign with the customer key | customer pipeline |
| 4.10 | `tenant-runtime` (per-tenant tasks, secrets, roles) | workload pipeline |
| 4.11 | `agent-runtime-example` (synthetic agents) | workload pipeline |

## 5. Acceptance tests in AWS (prepared criteria; none run yet)

- **IAM:** pipeline-only task-definition/service changes; break-glass alarm; workload role cannot
  reach the logging account; security-bootstrap cannot delete/disable evidence alarms; exporter
  roles one per tenant.
- **KMS:** keys usable only via the intended service and context (incl. the **S3 Bucket Keys
  bucket-ARN encryption context** for evidence exporters); key-admin separation.
- **SCP:** attached by the customer; denial evidence for deployment-bypass attempts (live
  criteria 10, 11 of the F6/F7 acceptance suite).
- **Object Lock:** COMPLIANCE retention enforced (delete/overwrite/shorten refused for every
  principal incl. the pipelines); write-once (`If-None-Match`) enforced.
- **Evidence (AR-1124-15 §2):** cross-account exporter authorisation; cross-tenant read/write
  denial; run-audit vs reset-evidence isolation; custody verification (`custody_findings`,
  `bucket_policy_findings`); onboarding/offboarding; delivery and reconciliation.
- **Revocation:** ledger propagation bound; record- and key-level revocation; restore
  reconciliation.
- **Distributed recovery (outstanding, from the B6 closure):** the B6 correction was validated on
  one host only (one PostgreSQL, real runtime processes, at most two runtimes on one clock). Not
  yet shown:
  - several runtime tasks on separate hosts with measured clock skew;
  - run recovery, terminal settlement and reconciliation across tasks during a task kill and a
    database failover;
  - exactly one outcome per run under the checkpoint compare-and-set;
  - no recoverable run abandoned.

  Distributed production readiness must not be claimed until this passes in AWS (§9, §10).
- **ClamAV signature maintenance:** acquisition, install, freshness alarms and failed-update
  recovery as designed in `D16F_CLAMAV_SIGNATURE_MAINTENANCE_DESIGN.md` (design only, not
  approved).

## 6. Tenant provisioning and gated migrations

Per synthetic tenant: database logins via `tenancy.provision` (runtime, factory, decider, relay,
exporter); gated migrations (0024–0028) applied only to the **non-production** database after their
own approval (never `panasa`/`panasa_devact_*` locally); `plan_evidence_buckets` for the evidence
layout; tenant secrets and roles via `tenant-runtime`.

## 7. Real AWS audit exporter validation

Schedule `run_audit_export` per tenant with its exporter login and role; verify delivery to the
COMPLIANCE bucket, read-back, export-lag and failure metrics/alarms, reconciliation with
`TrustAuditVerifier` (missing/duplicate/conflict), an exporter outage and recovery, and an
attempted cross-tenant write (refused by IAM).

## 8. Secrets Manager and trust anchors

Per-tenant runtime secrets (database password files delivered by the secret-files mechanism),
trust-anchor documents (two-party), revocation ledger publisher, activation records signed by the
customer authority; verification that no secret value appears in logs, images or evidence.

## 9. Functional end-to-end validation

| Area | Validation |
|---|---|
| **Standard agent** | signed activation → chat → tool call (keyed idempotency, no resend) → HITL pause/approve/resume → final audit committed → operator run view; restart/recovery; revocation refusal |
| **H-6 signed multi-agent orchestrator** | implement and accept H-6 (signed delegation in AWS signed mode, specialist grants, wait/resume/cancel, recovery, expiry); today refused in signed mode — **mandatory for the MVP**, separate approval |
| **RAG** | PostgreSQL knowledge index (pgvector), ingestion with the malware scanner path, tenant-scoped retrieval, citations only from the own KB |
| **Memory** | session/long-term memory tenant isolation and retention |
| **Tool execution** | real executors (DEP-INF-05) with no client-level retries, SSRF/egress allowlist, credentials from Secrets Manager |
| **HITL** | reviewer authorisation, separation of duties, expiry settlement |

## 10. Performance, load and tenant isolation

Repeat the F7.1/F7.2 scenarios (S2–S13, AC-1..AC-11) in AWS to establish the **AC-7/AC-8
baselines**; size RDS, ECS and (if needed) RDS Proxy only from those measurements; cross-tenant
canaries and negative probes under load; failure injection (database failover, task kill).

## 11. Formal QA handover criteria

Container gate passed (or signed exceptions); CI green on the pinned workflows; all §5 acceptance
tests evidenced; §9 single-agent **and** orchestrator scenarios passed; AC-1..AC-11 met with AC-7/AC-8
baselines recorded; runbooks (deployment, rollback, revocation, evidence) exercised; open gates
closed or scoped; known limitations listed.

## 12. Estimated non-production cost (UNVERIFIED)

> **Unverified estimates** from general list-price knowledge for `eu-west-2`; no pricing lookup was
> made (no network authorisation). Verify with the AWS Pricing Calculator before approval.

| Item | Assumption | Est. USD / month |
|---|---|---|
| ECS Fargate | ~6 always-on tasks (console, runtime, control plane, decision authority, 2 tenant runtimes), 0.5 vCPU / 1 GB each | 100 – 150 |
| RDS PostgreSQL | single-AZ `db.t4g.medium`, 50 GB gp3, 7-day backups | 70 – 100 |
| Application Load Balancer | one ALB, low traffic | 20 – 30 |
| VPC interface endpoints | ~10 endpoints × 2 AZs (no NAT for workloads) | 140 – 180 |
| KMS | ~10 customer keys + requests | 10 – 15 |
| Secrets Manager | ~20 secrets | 8 – 12 |
| S3 + DynamoDB | evidence, ledger, artifacts; on-demand tables | 5 – 20 |
| CloudWatch | logs, metrics, alarms | 20 – 60 |
| CodeBuild / ECR | build minutes, image storage | 10 – 30 |
| **Subtotal (infrastructure)** | | **≈ 380 – 600** |
| Bedrock model usage | test traffic only; highly variable | 50 – 300 |

## 13. Required approvals and rollback

**Approvals (in order):** Git push and CI activation; base-image remediation (and hybrid base, if
chosen); customer bootstrap completion (§3); each Terraform stack plan; gated migrations on the
non-production database; customer image signing; tenant onboarding; H-6 implementation and its
non-production activation; performance test plan; QA handover.

**Rollback:** applications — redeploy the previous image **digest** (task definitions reference
digests; the guard limits who can do this); configuration — revert the Terraform change through the
pipeline (no manual edits); activation — revoke by record or key through the ledger (fail-closed);
database — gated migrations are forward-only, so restore from snapshot plus ledger-first
reconciliation (`revoke_by_key.py reconcile-restore`); evidence — never deleted (COMPLIANCE), only
access removed. Infrastructure destroy for non-production requires break-glass and the
`prevent_destroy` exceptions of the evidence and trust resources.

## 14. Parallel work

| Can run in parallel | Depends on |
|---|---|
| B1 base remediation decision ∥ B2/B3 CI and lock fixes ∥ customer bootstrap (§3) | — |
| B6 recovery-test diagnosis ∥ B7 lock/credential hygiene (B7 now also covers the local `panasa_ops` password seen in B6 diagnosis output) | — (B6 closed and accepted on 2026-11-30; B7 implemented and validated locally on 2026-12-01; rotation executed 2026-12-01; closure submitted for architecture review 2026-12-02) |
| Controlled Git push + CI verification (§2) | B2, B6, B7 architecture acceptance |
| H-6 orchestrator implementation (local) ∥ real tool executor (DEP-INF-05) ∥ RAG/memory/HITL test preparation | — (local work; no AWS) |
| Stacks 4.1–4.5 (customer + security-bootstrap) | §3 |
| Stacks 4.6–4.11 | 4.1–4.5, B1, B4 |
| AWS acceptance (§5–§8) and functional validation (§9) | 4.11 |
| Performance baselines (§10) | §9 |
| QA handover (§11) | all above |
