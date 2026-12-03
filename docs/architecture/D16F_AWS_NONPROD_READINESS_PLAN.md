# D16F — AWS non-production readiness plan

> **Planning only.** This document authorises nothing: no Git push, CI activation, AWS access,
> Terraform apply, migration, signing with real keys or deployment. Each step below names the
> approval it needs. The architecture is unchanged; single-agent **and** multi-agent orchestrator
> functionality are both mandatory for the MVP.
>
> **Updated 2026-12-03 (AR-20261203-B7-CLOSURE-01):** B7 accepted and closed; the consolidated
> B1–B4 execution plan (§15), the B5 dependency matrix (§16), the observation register (§17), the
> remaining blockers (§18) and the proposed next approval (§19) added. Planning only.
>
> Inputs: `D16F_F7_CONSOLIDATED_ACCEPTANCE.md` (F7 closed locally), `D16F_RELEASE_SECURITY_VALIDATION_REPORT.md`,
> `D16F_CONTAINER_VULNERABILITY_ASSESSMENT.md`, `D16F_F7_SECURITY_EVIDENCE_DEPLOYMENT.md`.

## 1. Remaining release security blockers (must clear before any AWS deployment)

| # | Blocker | Exit criterion |
|---|---|---|
| B1 | Container gate FAILED (2026-11-27 scan of the `f84e427` images, DB now stale): fixable `libzstd1` HIGH (Trivy only) + 82 HIGH rows without fix (24 CVEs: 55 `wont-fix`, 27 `not-fixed`). The validated images predate the B6/B7 source changes, so they are **not** release candidates for the current tree. Plan: §15 phases 2–3 and 6 | `libzstd1` fixed (base re-pin); remaining HIGHs fixed, reduced (hybrid base, if approved) or individually excepted through the signed process — **no blanket acceptance**; images rebuilt and rescanned from the approved commit with a current database |
| B2 | CI review items: trivy-action version, trufflehog `latest` image and verification egress, osv image by tag, gitleaks licence. Added 2026-12-03 (§15.D): CI semgrep/bandit versions differ from the locally verified ones and `pipx` installs are not hash-pinned; CI image build uses `--provenance=mode=max` (differs from the reproducible local build); Trivy secondary check fails only on CRITICAL, so a Trivy-only fixable HIGH (like `libzstd1`) passes; no SLSA provenance attestation in the deploy workflow; cosign transparency-log default undecided; pytest temporary credential files in the scan scope | workflow decisions recorded and applied (workflows still inactive); first `workflow_dispatch` run matches the local results |
| B3 | Evaluation-only lock `filelock` HIGH (`packages/rag-engine/evaluation/semantic/uv.lock`, `filelock` 4.0.12, fixed in 4.2.1; `setuptools` Low, fixed in 84.1.0). Still open: a lock change is a dependency upgrade and needs PyPI access (both on hold) | bumped (not shipped, but scanned) with `uv lock` against the approved index; the 11 product locks unchanged |
| B4 | Registry signing not exercised. Blob signing, SBOM and SLSA v1 provenance attestations were rehearsed with a disposable key on 2026-11-27 (`D16F_RELEASE_SECURITY_VALIDATION_REPORT.md` §8) | B4a: registry signing rehearsed locally (disposable key, local registry, if approved); B4b: signed in the customer's registry with the customer key (step 4.9) and verified before deployment |
| B6 | ~~Full local gate FAILED: intermittent `test_processes_standard_recovery.py` failures.~~ **CLOSED for local development, 2026-11-30.** The cause was separate clock reads per sweep stage. Each sweep pass now uses one instant, and runs recovery cannot decide are deferred (`evidence/d16f/b6_remediation/REMEDIATION.md`). Recovery file: 10 valid runs, 270/270 passed. After the approved ClamAV signature refresh (daily v28197, verified), the **complete gate passed from the beginning** on the final tree, digest `849c4392…` (`evidence/d16f/b6_closure/B6_CLOSURE.md`). Distributed recovery / clock skew remains an AWS acceptance item (§5). | sweep-timing diagnosed ✔, cause fixed ✔, full gate passed ✔ |
| B7 | ~~`security-trust` aws provider lock 5.100.0 vs 6.73.0; local `panasa_provisioner` and `panasa_ops` passwords in pytest output.~~ **ACCEPTED AND CLOSED for local development, 2026-12-03 (AR-20261203-B7-CLOSURE-01)**, commits `d97f4f9` / `aa0cff2`, code tree `30f9b3ff…`. Remediation (sanitisation, redaction, 16 canary tests), provider alignment to 6.73.0, local rotation (AR-20261201-B7-ROTATION-01; 5 administrative + 1,166 tenant logins), test-setup remediation (AR-20261202-B7-TEST-01), complete gate, reconciliation, unchanged fingerprints, roles, grants and memberships, clean local credential scan (`D16F_B7_IMPLEMENTATION_REPORT.md`). Not to be reopened without a genuine new regression or security finding. Remaining observations: §17. Credentials stay loopback-only and are never used for AWS. | lock aligned ✔; sanitisation + redaction + regression tests ✔; all local credentials rotated ✔; complete gate ✔; architecture acceptance ✔ |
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
| ~~B6 recovery-test diagnosis ∥ B7 lock/credential hygiene~~ | — (B6 accepted 2026-11-30; B7 accepted and closed 2026-12-03, AR-20261203-B7-CLOSURE-01) |
| Controlled Git push + CI verification (§2) | B2 decisions applied, TS-1, §15 phases 1–6 (B6 and B7 accepted) |
| H-6 orchestrator implementation (local) ∥ real tool executor (DEP-INF-05) ∥ RAG/memory/HITL test preparation | — (local work; no AWS) |
| Stacks 4.1–4.5 (customer + security-bootstrap) | §3 |
| Stacks 4.6–4.11 | 4.1–4.5, B1, B4 |
| AWS acceptance (§5–§8) and functional validation (§9) | 4.11 |
| Performance baselines (§10) | §9 |
| QA handover (§11) | all above |

## 15. Consolidated B1–B4 execution plan (AR-20261203-B7-CLOSURE-01; for architecture approval)

> **Planning only. Nothing in §15–§19 has been executed or is authorised by this document.** It
> consolidates the remaining B1–B4 work into one ordered sequence. It does not replace the
> existing documents: the release request (`docs/security/RELEASE_READINESS_APPROVAL_REQUEST.md`,
> refreshed in its §R), the release validation report, the container assessment and this plan stay
> authoritative for their own content.

### 15.0 Starting point (measured on 2026-12-03, not assumed)

| Fact | Consequence |
|---|---|
| N-1 to N-4 executed on 2026-11-27 (AR-1124-15). The verified tools are cached on the operator workstation: cosign 3.1.6, gitleaks 8.30.1, trufflehog 3.100.1, grype 0.120.1 (`2b09e745…`), syft 1.54.1 (`3eb5379b…`), Trivy 0.76.2 (`8f6bb947…`), bandit 1.9.4 and semgrep 1.136.0 (hash-locked wheels), the saved semgrep rule packs | These tools can be reused offline after re-checking their recorded digests and checksums. They do not need to be downloaded again |
| The validated release images were built from `f84e427`. Since then 35 non-documentation files changed, including the `src/` trees of all three services and packages copied into their build contexts (B6 sweep fix, B7 sanitisation) | The 2026-11-27 images are **not** release candidates for the current tree. All three must be rebuilt from the approved commit |
| The grype and Trivy databases were built on 2026-11-27 | Stale. A current database is needed before any result counts, and the inventory below must be re-measured |
| Never executed locally: IaC scanning (checkov, `trivy config`), osv-scanner, registry signing, any CI run | These are new work, not reruns |
| Last formal secret scan: gitleaks and trufflehog over the full history at `d362a70` (2026-11-27). Since then only B7's local exact-value scan (not a formal scan) | A formal Gitleaks and TruffleHog run on the current tree is outstanding (O-5) |
| Base pin `python:3.12-slim@sha256:191083cd…` (built 2026-11-24); uv `0.12.3@sha256:2d890623…`; 11 hash-pinned product `uv.lock` files | Pins stay digest-based. A base change is a Dockerfile change only |

**Approval classes used below:** [A] architecture decision · [L] local execution, no network ·
[N] read-only external download · [B] base-image refresh and release build · [D] dependency
upgrade · [G] Git push · [C] CI activation · [W] AWS · [X] vulnerability exception. Every class
except [A] is on hold today.

### 15.1 Ordered sequence

| Phase | Activities | Blockers | Depends on | Approval | Effort (engineering days) | Exit evidence |
|---|---|---|---|---|---|---|
| 0 | Decisions D-1 to D-5 (§15.2) | B1–B4 | — | [A] | review only | decisions recorded in `DECISIONS_AND_CONFLICTS.md` |
| 1 | Formal Gitleaks (history and working tree, `--redact`) and TruffleHog (`--no-verification --no-update`, history and filesystem) on the current tree; Bandit and Semgrep (saved packs, `--metrics=off`); the same formal secret scanners over the pytest temporary area (O-4 baseline, counts only); triage with the 2026-11-27 rules; check that no evaluation image carries a release tag | B2, O-5 | approval only (cached tools) | [L] | 1–1.5 | `evidence/d16f/b1b4/phase1/` (triage files, counts, no values) |
| 2 | Read-only downloads of §R in the release request: scanner databases, Trivy checks bundle, checkov, osv-scanner and its offline database, base-image resolution, and the conditional items | B1, B3, B4a, scanning | D-1, D-3, D-5 | [N] (+[D] for B3) | 0.5–1 | `network_log.md`, `tools.md` update, digests and checksums |
| 3 | Base re-pin commit (three Dockerfiles), then clean-checkout builds of runtime, control-plane and decision-authority, two builds each (byte-identical); SBOM; grype + `vuln_gate`; Trivy; review of Trivy-only fixable HIGH; comparison with 2026-11-27; evaluation-image non-promotion check. If D-1 = hybrid: variant build, smoke test, library-list owner recorded | B1 | 2 | [B] | 1–1.5 (slim); +3–5 (hybrid) | images, SBOMs, gate JSON, comparison table |
| 4 | checkov 3.2.469 on `deploy/aws` (11 stacks and modules); `trivy config` with `trivy.yaml` (Terraform, Dockerfiles, compose); osv-scanner offline and Trivy fs on the 12 locks; triage with documented rationale | scanning | 2 | [L] | 1.5–3 (first IaC scan: finding count unknown) | scan outputs and triage files |
| 5 | Signing rehearsal on the new digests with a disposable key: signature, SPDX SBOM and SLSA v1 provenance attestations; verification; negative tests (modified digest, wrong key, evaluation-image digest); keys destroyed. B4a in a local registry if D-5 = yes | B4a | 3 | [L] | 0.5–1 (+0.5 registry) | `signing/verification_results.txt` |
| 6 | Complete gate from the beginning on the final tree; emulator suite; Terraform offline validate and tests; lock check; persistent-database fingerprints; tree digest before and after; final formal secret scan; container-gate result recorded as is | all | 3–5 | [L] | 0.5–1 (elapsed hours not counted) | gate output, digests |
| 7 | Apply D-4 to the two **inactive** workflows; extend the workflow-pin test; no trigger added | B2 | 0, 6 | [A] then [L] | 1–2 | workflow diff, test |
| 8 | Controlled Git push and one `workflow_dispatch` run of `d16e-verify` (§2); compare with phases 1–6 | B2 | 7, TS-1 | [G] + [C] | 1–2 | CI run record and comparison |
| 9 | If residual HIGH remain after phase 3: prepare an individual, signed, time-limited, digest-specific exception package for review (none drafted until asked) | B1 | 3, D-2 | [X] | 1–2 (preparation) | exception drafts for the approver |
| 10 | B4b: sign in the customer's registry with the customer key and verify before deployment (step 4.9) | B4 | §3, §4 | [W] | in AWS acceptance | customer pipeline evidence |

```
Phase 0 --> Phase 2 --> Phase 3 --> Phase 5 --+
   |            +-----> Phase 4 --------------+--> Phase 6 --> Phase 7 --> Phase 8
   |                                          |                              ^
Phase 1 (can start on approval, no network) --+                        TS-1 -+
Phase 3 --> Phase 9 (only if residual HIGH)        Phase 10 after AWS §3-§4
```

**What closes B1, stated plainly:** a base refresh fixes `libzstd1` and any Debian fixes
published since 2026-11-27. It cannot remove the 55 `wont-fix` rows. The hybrid base is estimated
to reduce 82 rows to about 23, which still fails the gate. The gate passes only when every
remaining HIGH is fixed upstream or individually excepted through the signed process (phase 9,
approval [X]). No path in this plan passes the gate automatically.

### 15.2 Decisions requested (phase 0)

| ID | Decision | Options | Recommendation |
|---|---|---|---|
| D-1 | Base-image strategy | (a) refresh `python:3.12-slim` only (the approach approved for N-1); (b) adopt the hybrid CPython 3.12 + nine libraries on `gcr.io/distroless/cc-debian13` (D16E option G); (c) fallback `apt-get install --only-upgrade libzstd1` (new `deb.debian.org` destination; breaks digest-only base provenance) | (a) now. (b) as a separately approved hardening step with a named owner for the library list. (c) not recommended |
| D-2 | Path for residual HIGH | Wait for Debian fixes; or prepare individual signed exceptions after phase 3 | Decide after phase 3, on the measured inventory |
| D-3 | B3 evaluation lock bump (`filelock` to at least 4.2.1, `setuptools` to at least 84.1.0, evaluation project only) | approve or keep open | approve; it is not shipped, but it is scanned and the fix exists |
| D-4 | B2 workflow decisions (§15.D) | as listed | as listed |
| D-5 | B4a local registry rehearsal | needs one more download (a registry image by digest, loopback only) | optional; B4b in the customer registry is still required |

### 15.A Container security

| Topic | Current state | Remaining action | Phase |
|---|---|---|---|
| Gate failure | grype gate FAIL on all three `f84e427` images: 0 CRITICAL, 82 HIGH rows (24 CVEs), 0 fixable per grype; Trivy-only fixable HIGH `libzstd1` CVE-2026-124851 | re-measure on rebuilt images with a current database | 2, 3 |
| Base candidates | (1) the next `python:3.12-slim` (Debian 13) build that contains `libzstd1 1.5.7+dfsg-1+deb13u1`; digest resolved in phase 2 and accepted only if it matches `docker-library/repo-info` and the package version inside the image is at least the fixed one. (2) Hybrid on `gcr.io/distroless/cc-debian13` (D-1 b); digest resolved in phase 2. A local `latest` copy from D16E exists but has no recorded digest age and is **not** used. Rejected: `distroless/python3-debian13` (Python 3.13), Chainguard (3.15 free; 3.12 needs a subscription), `slim-bookworm` (more HIGH) | D-1 | 0, 2 |
| Locks and pins | 11 product locks hash-pinned and current; base and uv by digest; `uv sync --frozen` refuses hash mismatches (negative test passed) | no product lock change in B1; re-run the hash negative test in phase 3 | 3 |
| Builds | `deploy/containers/build.sh`, `--provenance=false`, `SOURCE_DATE_EPOCH` = commit time, `VCS_REF` without `-dirty` | build all three from a clean checkout of the approved commit; two builds byte-identical | 3 |
| Vulnerability inventory (2026-11-27, to be re-measured) | **Fixable:** `libzstd1` (Trivy). **Not fixable:** 27 rows `not-fixed` (9 OpenSSL CVEs × `libssl3t64`, `openssl`, `openssl-provider-legacy`) and 55 rows `wont-fix` (ncurses, gcc-14, sqlite, acl, util-linux family, perl-base, glibc). Exposure: 19 rows in libraries the services load, 63 never loaded (`D16F_CONTAINER_VULNERABILITY_ASSESSMENT.md` §3) | new inventory with the phase-2 database; any newly fixable HIGH blocks | 3 |
| Reproducibility and provenance | byte-identical rebuilds proven on 2026-11-27; provenance generated locally from a clean commit | repeat for the new tree; commit the provenance generator under `deploy/containers/` (N-1b option) so CI can reuse it | 3, 5, 7 |
| Evaluation image not promoted | `panasa/agent-runtime:f7-eval-profile` (and older `d16e-local`, `f6-local`) exist locally | release tags only `rel-<commit>`; signed subjects compared against the evaluation image digest; verification refuses it (negative test); the evaluation image is never signed or attested | 1, 5 |

### 15.B Security scanning

Formal scanner results and local pattern scans are different evidence. Only the former count as
scanner validation.

| Scan | Formal result to date | Local pattern / other | Remaining | Phase |
|---|---|---|---|---|
| SAST | Bandit 1.9.4 (0 HIGH) and Semgrep 1.136.0 (6 false-positive warnings) on the 2026-11-27 tree | ruff `S` in every gate | rerun on the current tree | 1, 6 |
| SCA / dependencies | Trivy fs on 12 locks: 11 product locks 0 vulnerabilities; evaluation lock `filelock` HIGH. grype on image Python packages: 0 | `uv lock --check --offline` | osv-scanner (never run, offline database); Trivy fs rerun | 2, 4 |
| Gitleaks | 8.30.1, full history at `d362a70`: 0 live credentials after triage | B7 exact-value scan CLEAN (2026-12-02), **not** a formal scan | rerun on the current tree | 1, 6 |
| TruffleHog | 3.100.1, full history: 0 findings | — | rerun on the current tree, `--no-verification` | 1, 6 |
| Grype and Trivy (images) | 2026-11-27, `f84e427` images | — | rebuilt images, current database | 3 |
| IaC | **never executed** | Terraform validate and 107 module tests (not a security scan) | checkov, `trivy config` | 4 |
| Container configuration | **never executed** (Dockerfiles, compose) | non-root user and read-only profile file tested | `trivy config` | 4 |

- **Test-generated credentials:** pytest temporary directories keep tenant password files (O-4).
  Phase 1 scans them with the formal tools and reports counts only; the lifecycle fix is O-4.
- **Database freshness:** each scan records the database build time. A database older than five
  days is refreshed before results are used (grype's own default freshness limit).
- **False positives:** one triage file per scanner (rule, file, line, rationale, reviewer). No
  inline suppression (`nosec`, `nosemgrep`, ignore files) without architecture review; there are
  none today. Gitleaks baselines only through the reviewed triage file.
- **Evidence retention:** all outputs committed under `evidence/d16f/b1b4/`. Secret-scanner
  output is redacted; values never appear.

### 15.C Supply-chain security

| Control | Current state | Remaining | Phase / approval |
|---|---|---|---|
| GitHub Action SHA pinning | 29 action uses (13 actions) and 3 scanner images pinned by full SHA or digest; a test forbids tags and placeholders; transitive actions reviewed | action defaults still mutable: `trivy-action` installs Trivy 0.70.0 unless given a version; the TruffleHog action runs `:latest`; osv-scanner action image by tag; `pipx run` installs semgrep, bandit and checkov without hashes. Re-check pins just before activation | 7 [A/L] |
| Image digest pinning | base and uv by digest; task definitions reference digests only (Terraform guard, tested) | carry the phase-3 digests into the deployment inputs | 3, 10 |
| Tool authenticity | publisher checksums and signatures verified on 2026-11-27 | checkov (hash-locked wheels) and osv-scanner (digest) in phase 2; offline re-check of cached tools before use | 2 [N] |
| SBOM | syft SPDX locally; CI step exists | regenerate for the new images | 3 |
| Image signing | disposable-key blob signing rehearsed | B4a (local registry, optional); B4b (customer registry, required) | 5, 10 |
| Signed build provenance | SLSA v1 predicate generated locally and attested; the deploy workflow attests only the SBOM | add a provenance attestation and its verification to the deploy workflow; commit the generator | 7 |
| Verification before deployment | `verify-images` (signature + SBOM attestation) is required by `apply`; F11 layered customer controls prepared (verify, re-sign, digest pin, IAM/SCP, detective verifier); ECR and ECS do not enforce signatures natively | add provenance verification; validate in AWS | 7, AWS §5 |
| Local signing rehearsal | done on 2026-11-27 with keys destroyed; only the public key kept (`REHEARSAL_ONLY`) | repeat on the new digests | 5 [L] |

### 15.D CI/CD readiness

| Topic | Current state | Remaining |
|---|---|---|
| Inactive workflows | `d16e-verify.yml` (`workflow_dispatch` only): lint, types and tests per package; secret scan; SAST; SCA; Terraform fmt, validate, test, checkov, `trivy config`; image build, SBOM, grype gate, Trivy. `d16e-deploy-nonprod.yml` (`workflow_dispatch` only): plan, sign-images, verify-images, apply; GitHub environments with required reviewers; AWS OIDC; customer KMS signing key | stay inactive until phase 8 |
| Required gates | every package suite, secret scan, SAST, SCA, IaC scan, container gate (grype + signed exceptions), Trivy cross-check, signature and attestation verification before apply | add: a Trivy-only fixable HIGH fails (B1 lesson); provenance verification |
| Decisions D-4 (pipeline review) | — | (1) pass `version: v0.76.2` to `trivy-action`; (2) pin the TruffleHog version and use `--no-verification` (verification calls send candidate secrets to their issuers); (3) osv-scanner image by digest, offline database; (4) `GITLEAKS_LICENSE` for an organisation repository, or run the cached gitleaks binary directly; (5) align semgrep and bandit versions with the verified ones and install from hash-locked requirements, not `pipx run`; (6) CI build uses `--provenance=mode=max`, unlike the reproducible local build: keep BuildKit provenance off and attest provenance with cosign, so CI and local digests can be compared; (7) cosign transparency log: public Rekor or `--tlog-upload=false` with matching verification (customer decision); (8) pytest temporary-directory handling in the scan scope (O-4) |
| Permissions and isolation | `contents: read` in every verify job; no `id-token` in verify; `persist-credentials: false`; deploy jobs use OIDC (no stored AWS keys) behind protected environments | runner choice (GitHub-hosted or customer self-hosted) and branch protection are customer decisions |
| Customer-owned deployment | workflows run in the customer's repository with the customer's OIDC roles and KMS key; Panasa holds no credentials (F0, R03, R04) | unchanged |
| Unsigned or unverified artifacts | `apply` needs `verify-images`; digest-only task definitions; deployment guard; detective verifier (F11 correction) | provenance verification (phase 7); AWS validation (§5) |
| Activation boundaries | — | in order, each separately approved: workflow edits while inactive [A/L]; push to the approved remote [G]; one `workflow_dispatch` of `d16e-verify` [C]; `pull_request` triggers [C]; `d16e-deploy-nonprod` only after the §3 and §4 approvals [C + W] |

### 15.E External downloads

Refreshed request: `docs/security/RELEASE_READINESS_APPROVAL_REQUEST.md` §R. Nothing has been
downloaded under this approval.

## 16. B5 dependency matrix

The MVP requires **both** standard single-agent and orchestrator multi-agent execution. H-6
(signed orchestrator capabilities) is MVP-mandatory and is not deferred beyond MVP acceptance.

| Gate | What it is | Local work remaining | Needs real AWS to validate | Before AWS non-production deployment? | Depends on | Owner (executes) | Effort (estimate) |
|---|---|---|---|---|---|---|---|
| TS-1 | Takeover test flake under load (`providers-postgres`, AR-1123-4) | fix with a controllable clock, keeping the ownership and no-increment assertions | no | **yes**: before CI activation (a flaky gate blocks CI) | — | Panasa (Harness / providers-postgres) | 1–2 d |
| O1 | Written UI-owner authorisation naming the protected orchestrator screens | obtain the authorisation; then the authorised UI changes and Playwright tests | no for the UI work; the orchestrator acceptance gates on the production composition need AWS | **authorisation: yes** (it unblocks the H-6 UI work); acceptance during AWS | — | customer UI / product owner; Panasa implements | authorisation: none; UI work 3–6 d |
| H-6 | Signed multi-agent orchestrator: signed delegation in AWS signed mode, specialist grants, wait/resume/cancel, recovery, expiry; today refused in signed mode | full local implementation and acceptance (needs its own plan) | yes: signed mode with real KMS and the real composition | **local implementation: yes**, complete before functional validation (§9); AWS signed-mode validation during non-production; the production lift is a separate approval | O1 (UI part), K-1 (signing), PV-K1, DB-A | Panasa | 10–20 d (low confidence; longest pole, start early) |
| C-1 | Checkpoint delivery transport (DB-backed locally) | transport decision C1-D1 / C1-D2 (mirror bucket or sync job, cadence, freshness window) | yes: the real transport | **decision: yes** (it shapes the platform stack); validation during AWS | D-1 Terraform | customer integration engineer | 0.5–1 d decision; 1–2 d validation |
| PV-K1 | Real KMS validation (Ed25519 raw and P-256 digest signing, key policies) | none (validator built, emulated) | **yes** | no: first AWS wave (it needs `security-keys`, step 4.2); blocks signed activation | step 4.2 | customer KMS administrator | about 1 d |
| K-1 | Production signing algorithm and key store (Ed25519 on KMS) | record the decision after PV-K1; signer wiring behind flags is a separate approval | yes (through PV-K1) | no: must pass before signed tenant activation (step 4.10) | PV-K1 | Panasa + customer KMS administrator | 0.5 d decision; 2–4 d wiring |
| DB-A | Gated migrations 0024–0028 on the non-production database | none (disposable-database rehearsals done) | yes: non-production RDS | no: after the platform stack, before tenant onboarding (§6) and K-2 | T12 backup and restore, step 4.8 | customer DBA | 1–2 d (+1–2 d T12) |
| K-2 | Trust distribution and emergency reset | none locally (K2-E1/E2 proofs) | **yes**: Object Lock destination, IdP, real SSM/KMS | no: during non-production acceptance | PV-K1, D-1 Terraform, DB-A | customer security operations | 3–5 d |

**Before AWS non-production deployment (local or decision items):** TS-1 fixed; O1 authorisation
on file; H-6 local implementation and acceptance under way (complete before §9 functional
validation); C-1 transport decision. **Only validatable in AWS:** PV-K1, K-1 (through PV-K1),
DB-A, K-2, the C-1 transport, H-6 signed mode.

## 17. Observation register (carried from B7; AR-20261203-B7-CLOSURE-01)

Recorded for tracking only. **No remediation is started under this approval.**

| ID | Observation | Risk today | Proposed action | Target milestone | Approval needed |
|---|---|---|---|---|---|
| O-1 | asyncpg bounds a connection's release-time reset by the timeout of the acquire that obtained it | low: production budgets are 2 s and 5 s; only very small budgets are exposed | document a minimum acquire budget; consider an explicit release timeout in the pool wrapper; watch in the §10 performance runs | before performance baselines (§10) | source change [L] |
| O-2 | Distributed clock skew: multi-host recovery not validated; locally, a zero-margin cross-clock timestamp assertion in providers-postgres remains | medium for distributed claims; test stability locally | AWS: the §5 distributed-recovery criteria. Locally: treat the zero-margin assertion like TS-1 (controllable clock, same assertion) | local fix before CI; AWS during acceptance | [L] test change; [W] |
| O-3 | The membership fingerprint is order-sensitive: `string_agg(... ORDER BY 1)` orders by a constant, so rows are read in heap order | low: false "changed" signals; the set check worked | order by the row text in `rotate_local_secrets.catalog_snapshot` and the catalog checks; recompute baselines | before the next catalog comparison or rotation | local tooling change [L] |
| O-4 | Pytest temporary directories keep tenant password files written by decision-authority tests until pytest rotates them out | low locally; matters for the CI scan scope and shared runners | session cleanup or a pytest temporary-path retention policy; restrictive file permissions; CI scan-scope decision (D-4 item 8) | before CI activation | test-infrastructure change [L] |
| O-5 | Formal Gitleaks and TruffleHog validation of the current tree outstanding (last: `d362a70`) | medium until rerun | phase 1 with the cached verified tools | phase 1 | [L] |
| O-6 | Production tenant credentials must be generated independently (already done by `tenancy.provision`, 256-bit) with tenant-scoped secret access; onboarding automation (R-1); no standing operations credential (R-2); derivation refused outside loopback (R-3) | medium until validated in AWS | implement R-1 and the R-3 guard; validate per-tenant `GetSecretValue` scoping in AWS (§8) | R-3 before CI; R-1 before tenant onboarding; scoping in AWS §8 | [L]; [W] |
| O-7 | `deploy/aws/k1_signing/.terraform.lock.hcl` locks aws provider 6.72.0 (other stacks 6.73.0) | low (constraint `~> 6.0`) | align in a reviewed change | before PV-K1 | [L] |
| O-8 | Leftover `pt_*` test-tenant logins accumulate in the shared local cluster (about 80 per gate run) | low; enlarges any future local rotation | an approved cleanup procedure | when convenient | local database change |

O-7 and O-8 are additional B7 findings (`D16F_B7_IMPLEMENTATION_REPORT.md` §7), listed so that
nothing is lost.

## 18. Remaining blockers and acceptance criteria

| Blocker | State (2026-12-03) | Accepted when |
|---|---|---|
| B1 container | FAILED (2026-12-03 remediation round: 24 HIGH all `wont-fix`; `libzstd1` fixable only by a newer base; image digest not reproducible, root cause found and fix proposed; see `evidence/d16f/b1b4_remediation/SUMMARY.md`) | phase-3 images from the approved commit; every HIGH fixed or individually excepted (signed, time-limited, digest-specific); 0 CRITICAL; Trivy-only fixable HIGH resolved; reproducible; evaluation image not promoted |
| B2 CI | individual review complete (39 Checkov, 6 Semgrep, AWS-0132 mitigated, WORM validated); Terraform and scanner-integration proposals await approval; workflows inactive | D-4 applied; pin test passes; one `workflow_dispatch` run matches the local results; O-4 handled |
| B3 evaluation lock | **remediated** 2026-12-03 (filelock 4.2.1, setuptools 84.1.0; osv and Trivy fs 14 → 0; product locks unchanged); retroactive approval S-1 pending | lock bumped (D-3); Trivy fs and osv-scanner show no HIGH; product locks unchanged |
| B4 registry signing | rehearsal only; local-registry validation planned, download S-5 requested | B4b: signed in the customer registry with the customer key; signature, SBOM and provenance verified before deployment |
| B5 gates | open | per §16 |
| B6 | **accepted** 2026-11-30 | — |
| B7 | **accepted and closed** 2026-12-03 | — |
| MVP functional | standard agent accepted locally; orchestrator refused in signed mode | §9 passes for the standard agent **and** the H-6 signed orchestrator |

## 19. Effort summary and proposed next execution approval

**Effort (engineering days, excluding approval and customer waiting time; estimates):**
- B1–B4 phases 1–8: about 8–14 days with the slim refresh, plus 3–5 days for the hybrid base.
- Phase 9 (exception preparation, only if asked): 1–2 days.
- Local B5 items: TS-1 1–2 days; H-6 10–20 days; O1 UI work 3–6 days after authorisation.
- Observations O-1 to O-8: about 3–5 days in total.

**Proposed next approval (recommended):** one bounded approval covering:
1. decisions D-1 to D-5 (§15.2);
2. phases 1–6, within the §R destinations of the refreshed release request, stopping after
   phase 6 with a results report;
3. explicitly excluded: workflow changes, Git push, CI activation, AWS, vulnerability exceptions,
   persistent migrations, credential rotation.

**Alternative:** stage it: phase 1 alone (no network), then a separate approval for phases 2–6
after the phase-1 results.

**Separately (each its own approval, local only, can run in parallel):** the TS-1 fix; the O1
authorisation request to the UI owner; an H-6 local implementation plan; the O-3 and O-4 fixes.
