# D16F F7 — Security hardening and deployment-readiness preparation: implementation report

> Status: **implemented and verified LOCALLY (2026-11-24), awaiting architecture review.**
> Basis: AR-1124-3 (F6 accepted), AR-1124-5 (F7 plan approved: F7-D1..D5 = A, with conditions).
> Record: AR-1124-6. Plan: `D16F_F7_PLAN.md`.
>
> Nothing was deployed or applied. No real AWS credential was used and no AWS call was made; the
> live acceptance suite was not run. No persistent migration (0024–0027 stay gated). No
> vulnerability exception was approved, no CI/CD workflow was activated, H-6 is unchanged, and
> no customer private signing key entered the Factory or the Harness. Panasa AWS and customer VPC
> deployment remain **not authorized**. **Two deviations are recorded in §9.**

## 1. Decisions implemented

| Decision | Implemented as |
|---|---|
| F7-D1 customer-managed key option | `modules/activation_trust`: explicit AWS-managed key by default; `activation_table_kms_key_arn` or a dedicated created key; `require_customer_managed_keys` precondition |
| F7-D2 four bypass layers | L1 image profile (Dockerfile + runtime), L2 explicit mode and ECS triggers, L3 **mandatory** deployment guard and image-repository push policy, L4 start-up line and alarms |
| F7-D3 emergency revocation | One-way revocation channel (Harness `trust_revocation`, provider source, tenant host poller), 15-minute configurable fail-closed rule, authorised revocation tool, runbook |
| F7-D4 scanners | grype kept as the image gate; Trivy (config/IaC and secondary image scan) added to the inactive CI |
| F7-D5 performance | Nine-scenario plan, local load driver (existing dependencies), local runs |

## 2. Emergency revocation (F7-D3)

### 2.1 Design

- **Separate channel.** The pinned trust-anchor document (two-party, loaded at start-up) is
  unchanged. Each tenant also has a customer-signed **revocation document** in its own secret.
  The running host re-reads it every `PANASA_TRUST_REVOCATION_POLL_SECONDS` (default 60,
  bounds 30–900).
- **Revoke only.** The document format has no anchor or algorithm field; a document carrying
  one is refused as malformed. The runtime's revoked set only ever grows.
  `AsymmetricSignatureVerifier.bind_revocations()` returns a verifier over the same anchors
  that also consults the state; binding twice is refused.
- **Authenticated.** The document is signed by a pinned anchor that is not itself revoked
  (`verify_revocation_document`). Signing happens customer-side; in the emulator tests it is
  done with customer KMS keys. The Harness holds no private key.
- **Tenant-scoped.** `tenant_id` must equal the host's tenant. The secret is per tenant, and
  the task role reads only its own (Terraform).
- **No reversal:**
  - rollback is refused: the sequence never decreases;
  - replay is refused: the same sequence with different content is rejected;
  - documents must be cumulative;
  - after a restart, the floor is the deployer-pinned `PANASA_TRUST_REVOCATION_MIN_SEQUENCE`
    plus the pinned anchor document's own `revoked_key_ids`;
  - an older document signed by a now-revoked key fails authentication.
- **Freshness.** `issued_at` cannot be in the future (5-minute skew) or regress. A past
  `expires_at` makes the information stale.
- **Missing, invalid or stale information.** A failure never un-revokes. With no document yet
  applied, or none applied for `PANASA_TRUST_REVOCATION_MAX_STALE_SECONDS` (default 900; approved
  bounds 120–3600 and at least two polls), every key is untrusted (`trust_revocation_stale`).
  The host then:
  - returns 503 with `Retry-After` for agent routes and delegations;
  - returns 503 from `/ready`;
  - keeps `/health` at 200.
- **Enforcement points.** `HarnessRuntime.verify_activation_now` now asks the verifier for a
  revocation denial on the record's key, independently of the status provider. It is called
  before:
  - every new run;
  - every checkpoint resume;
  - every sensitive (approval-gated) tool action, and in fact every tool call (RV-1);
  - every delegation.

  The DynamoDB status adapter also uses the bound verifier.
- **In-progress runs (defined and tested).** A run already admitted finishes the model step in
  progress. Its next tool call is denied and the run fails closed (`LoopStatus.FAILED`, no tool
  executed). A run with no further tool call completes, and no new run is admitted.
- **Orchestrators** are still refused in signed mode (H-6 unchanged), so delegated executions do
  not occur in AWS. The enforcement point is in place for them anyway.

### 2.2 Authorised revocation tool (`deploy/local/trust/revoke_by_key.py`)

- **Customer-side only:** run under the approval-writer identity.
  - An explicit `--profile` is required; ambient credential variables are refused.
  - The caller's STS ARN must be the assumed-role form of `--expected-writer-role`, else
    `caller_not_the_approval_writer`.
  - Nothing is written without `--execute`.
- **`by-key`** revokes every ACTIVE activation of the tenant signed with the key through the
  existing irreversible writer path.
- **`reconcile-restore`** revokes in a restored table every activation that is REVOKED in the
  source, so a restored backup cannot re-activate a record.
- **Evidence file** for every run: caller ARN, tenant, key, every record and result, and the
  writer's audit events.

### 2.3 Files

- **Harness:**
  - `agent_harness/trust_revocation.py` (new);
  - `signing.py` (`bind_revocations`, `revocation_denial`, revocation-document verification);
  - `runtime.py` (enforcement).
- **providers-aws:** `factory.py` (`signed_activation(env, revocations)`,
  `SecretRevocationSource`, `revocation_source`). The runtime still imports only the two
  approved modules.
- **Runtime:** `aws_delivery.py` (settings, source), `tenant_host.py` (state, poll at start-up
  before reconciling, poll loop, admission, `/ready`, `resources()["trust_revocation"]`).
- **Runbook:** `docs/operations/TRUST_ROTATION_AND_REVOCATION.md`. It covers normal rotation vs
  emergency revocation, restore and redirect, secret recovery and replacement, drift,
  decommissioning, break-glass, and deployment integrity.

## 3. Activation bypass protection (F7-D2)

| Layer | Change |
|---|---|
| L1 image | `runtime/Dockerfile`: `ARG PANASA_IMAGE_PROFILE=aws` (the release default) writes `/etc/panasa/image-profile`, root-owned, `0444`, directory `0555`, with label `io.panasa.image-profile`. Any other value fails the build. With profile `aws` the tenant host refuses pin-only whatever the environment. No variable names the profile file |
| L2 runtime | No default mode: `tenant_host_activation_mode_missing`. Triggers, each sufficient on its own: image profile, S3 delivery, either ECS metadata variable, `AWS_EXECUTION_ENV=AWS_ECS*`, either container-credential URI. Revocation settings without signed mode are refused as conflicting |
| L3 infrastructure (mandatory) | `modules/deployment_guard`, always instantiated by the platform stack with required inputs (no switch). It denies `ecs:RegisterTaskDefinition`, `DeregisterTaskDefinition`, `DeleteTaskDefinitions`, `CreateService`, `UpdateService`, `DeleteService`, `RunTask` and `StartTask`, `iam:PassRole` on `panasa-<env>-*` roles, and ECR image writes, to every principal except the pipeline role(s) and break-glass. It is attached to every guarded role, has an identical SCP output, and an EventBridge alarm fires on any such call by another principal. `modules/ecr`: a mandatory repository policy with the same push denial (resource-side) |
| L4 detective | Start-up JSON line `tenant_host.activation_mode` (mode, triggers, image profile; no values) and `tenant_host.start_refused`. Tenant runtime alarms: `unsigned-start` fires on any start whose mode is not `signed` (stricter than "pin-only"), and `revocation-poll-failed` |
| Terraform environment | `modules/tenant_runtime` refuses `PANASA_ALLOW_PIN_ONLY`, every revocation variable and every ECS-injected variable through `environment_variables` |

**Permissions reviewed:**

- task-definition registration and service modification: pipeline and break-glass only (guard
  plus SCP output);
- image replacement: repository policy plus guard; tags immutable; deployment by digest;
- `iam:PassRole`: guard on `panasa-<env>-*`;
- pipeline identities: the only exception, alongside break-glass.

**Residual risk:** the account root and break-glass are not constrained by identity policies. A
holder of the pipeline role's rights can act until the detective alarm fires. Whether ECS lets a
task definition blank the injected variables is checked only by live criterion 10.

## 4. Break-glass and disaster recovery

- **`modules/activation_trust`** holds the F6 resources, moved with `moved` blocks:
  - `prevent_destroy` on the table and on every anchor and revocation secret;
  - `decommissioned_tenants` retains a tenant's documents until break-glass removal and stops
    publishing them to any runtime;
  - break-glass writes need MFA authenticated within `break_glass_max_session_seconds` (default
    and maximum 1 hour) on the table, anchor secret and revocation secret policies;
  - an EventBridge alarm fires on every assumption of the break-glass role.
- **Restored backups** cannot reactivate revoked keys (key revocation is independent of the
  table) or revoked records (`reconcile-restore`, run before the redirect).
- **Redirect to a restored table:** runbook §4. It is a reviewed Terraform change that updates
  `/panasa/<env>/platform/activation_table_arn`, followed by a pipeline redeploy. No manual edits
  are allowed; the guard denies them.

## 5. Real-AWS acceptance preparation (W5, not run)

- **Gate (`tests/f6_live_config.py`):**
  - region allowlist in code (`eu-west-2`);
  - exact `expected_roles`, checked against each profile's STS ARN at run time
    (`role_identity_mismatch` stops the run);
  - approval file with account, region, scope and `expires_at`. It is stated everywhere as
    tracking, **not authorisation**;
  - resource scope: bucket and table patterns, `acceptance-` tenants, run-scoped keys,
    production names refused, re-checked before every mutating call;
  - evidence directory required.
- **Run outputs:** a cleanup manifest written after every entry, plus `f6_live_cleanup.py`
  (dry-run by default, deletes only after retention, records stay REVOKED). Denial evidence
  records error code, HTTP status, request id, `x-amz-id-2` and principal ARN.
- **Criteria:** 8 → 11:
  - 9: revocation propagation;
  - 10: ECS environment-override probe;
  - 11: Terraform replacement and decommission plan check.
- **Local result:** 112 passed; all 11 live tests skipped with `not_enabled`.

## 6. Security toolchain (W6)

- **Lint-based security rules (ruff `S`)** now gate **all 11** non-legacy Python projects:
  - **newly gated:** decision-authority, langgraph-adapter, model-gateway, providers-local,
    providers-postgres, rag-engine, runtime-core, agent-harness, providers-aws, runtime;
  - control-plane already gated.
  - Source findings are fixed (16 production `assert`s became explicit raises) or carry a
    per-line reason. Test-only rules are listed per project with a justification.
  - Before/after outputs: `evidence/d16f/f7_toolchain/ruff_s/`.
  - **This is not complete SAST** (`docs/security/SAST_COVERAGE.md`).
- **Inactive CI** (still `workflow_dispatch` only; `@PIN_REQUIRED` kept and never guessed):
  - Trivy config/IaC scan and a secondary Trivy image scan (grype remains the gate of record);
  - trufflehog (verified-only) beside gitleaks;
  - buildx with `--provenance=mode=max --sbom=true`;
  - `cosign attest` of the SBOM;
  - a `verify-images` job (`cosign verify` and `verify-attestation`) that `apply` now depends on;
  - per-job least-privilege `permissions`;
  - repository-root `trivy.yaml`.
- **CVE review input** (`evidence/d16f/f7_toolchain/high_findings_review.md`):
  - 19 distinct CVEs behind the 61 HIGH findings;
  - 2 fixable (`zlib1g`, base-image refresh N-1);
  - 59 Debian `wont-fix`;
  - nothing approved.
- **Plans** (not executed): `docs/security/DAST_PLAN.md`, `docs/security/PENTEST_SCOPE.md`.
  Network approvals are listed in `docs/security/TOOLCHAIN_NETWORK_APPROVALS.md`.

## 7. Performance (W7)

See `D16F_PERFORMANCE_TEST_PLAN.md`, `deploy/local/load/` and `evidence/d16f/f7_performance/`.

- **Coverage:** 7 of 9 scenarios ran locally against real tenant-runtime processes with the
  deterministic mock model. 3 tenants shared one **disposable** database, dropped afterwards;
  the persistent databases were never touched.
- **Database saturation testing is distinct from workload testing.** Local numbers decide
  nothing: there is no sizing and no RDS Proxy decision.

**Local results (indicative only):**

- **Throughput:** one tenant runtime is CPU-bound on one core at about 14–18 requests/s, and
  uses 73–93 MiB RSS.
- **Single agent:** p50 123 ms with one client; 2.1 s with 32 clients.
- **Three tenants on one database:** 26 ok/s, p95 693 ms. Each tenant stayed within its 4-
  connection budget.
- **Restart outage:** about 6.2 s.

**Not run:**

- orchestrator (H-6);
- checkpoint resume (needs signed operator decisions);
- RAG on pgvector;
- ECS task replacement.

**Findings left in the runtime for review (not fixed in F7):**

1. When the whole PostgreSQL cluster has no free connection slot, requests get 500 instead of
   503 `runtime_busy`.
2. `PoolExhaustedError` raised during a checkpoint save after the run has started is unhandled
   (500 or a dropped connection); the interrupted run's state needs review.
3. For about 2.5 s after a restart, agent routes return 404 instead of 503 with `Retry-After`.

## 8. Verification

Evidence lives under `docs/architecture/evidence/d16f/`.

| Check | Result |
|---|---|
| Full project gate (`gate_f7/`, `gate_f7_console.txt`) | **ALL GATES PASSED on the first run, including tracing-on.** runtime-core 1615, rag-engine 65, agent-harness 668 (3 skipped), model-gateway 109, providers-local 108, providers-aws 658 (42 skipped; 11 are the live tests, refused by design), langgraph-adapter 42, runtime 335 (1 skipped), decision-authority 312, control-plane 362 (1 skipped), providers-postgres 657. Harness on LangGraph: 671 passed. Tracing-on: 336 failures, all explained by refusal, 0 unexplained |
| AWS Emulator suite (`emulator_f7/`) | providers-aws 676 passed, 24 skipped; runtime end-to-end suite 22/22 (signed activation, S3 retrieval and the three new revocation tests on emulated Secrets Manager/KMS). **Emulator results do not validate real AWS IAM, KMS boundaries, Object Lock compliance or VPC isolation** |
| Terraform (`terraform_f7.txt`) | 10 stacks validate; module tests: activation_trust 11, agent_runtime 3, artifact_store 5, audit_bucket 2, deployment_guard 6, ecr 2, ecs_service 12, network 4, tenant_runtime 24 (all mocked, nothing applied); `fmt -check` clean |
| Dependency locks (`lock_check_f7.txt`) | All 11 consistent offline; no `uv.lock` changed |
| Persistent databases (`db_fingerprint_f7.txt`) | Unchanged: `panasa` empty; `panasa_devact_0019` 23 migrations, 55 tables, 89 rows, fingerprint `5cead44c…2052`; no leftover disposable database |
| Code tree (`tree_f7_*.txt`) | `bb9adb96…a7be` (1,365 files), identical before and after the emulator run. The gate ran on `cbbb9087…0855` (1,389 files). The difference: 24 performance evidence files moved from a top-level `evidence/` folder to `docs/` (excluded from the digest), 3 Terraform lock files re-pinned to 6.73.0 (§9), and reason comments added to two `deploy/local/load` tools. None of these is a gate input |
| Secret scan (`secret_scan_f7.txt`) | 152 changed or added files: 0 matches. Pattern scan only (gitleaks and trufflehog are not available offline) |
| New negative tests | Harness revocation 30; runtime F7 invariant 37 plus 3 new end-to-end revocation tests (moto and emulator); providers-aws revocation source 10, revocation tool 15, F7 static IaC 2, live-suite refusals (W5) |

**Container (`f7_container/`):**

- **Full rebuild:** the offline attempt failed in the builder stage (locked wheels need the
  package index). The failure is kept as evidence.
- **Evaluation image** `panasa/agent-runtime:f7-eval-profile`, image id `sha256:ca03aae8…eb9a`:
  the F6 image plus exactly the new final-stage profile step.
  - `/etc/panasa/image-profile` is `aws`, root-owned `0444` (directory `0555`).
  - The runtime user cannot overwrite it (`Permission denied`).
  - `PANASA_IMAGE_PROFILE=prod` fails the build.
- **Scan:** grype 0.120.1, offline, database v6.1.10 built **2026-11-16** (8 days old at scan
  time; `grype_db_status.txt`). Critical 0, High 61 (2 fixable), Medium 71, Low 17,
  Negligible 50, Unknown 16. All findings come from the Debian base image and 8 binaries; no
  Python package findings. **Identical to F6** (`grype_comparison_vs_f6.txt`: none added or
  removed).
- **Gate:** `vuln_gate` **FAILS** as before (59 `high_no_fix_without_valid_exception`, 2
  `high_fix_available_never_exceptable`). The deployment security gate stays BLOCKED. Nothing
  was approved or signed.
- **Limits:**
  - the scanner database is 8 days old;
  - the evaluation image does not contain the F7 Python code;
  - CI must rebuild from a clean checkout and rescan with a current database.

## 9. Deviations and limitations (recorded, not hidden)

1. **Terraform provider download.** The first `terraform init` in the three new module test
   directories had no lock file and downloaded `hashicorp/aws` 6.74.0 from the registry.
   - Remediation: the locks were replaced with the committed 6.73.0 lock, the downloaded files
     were deleted, and the modules were re-initialised offline (`-plugin-dir`) and re-tested.
   - Evidence: `terraform_f7.txt`.
2. **No full runtime image rebuild.** It needs network access to fetch the locked wheels
   (`f7_container/build_attempt1_network_none.log`), which is not approved.
   - An **evaluation image** (`f7-eval-profile`) was built instead: the F6 image plus exactly
     the new profile step. It does not contain the F7 Python code; see §8.
3. **Tree digest.** It covers `deploy/`. Three Terraform lock files and the moved performance
   evidence changed while the gate ran (none is a gate input); see §8.
4. **Earlier tests changed, none weakened:**
   - the tenant-host test environment now sets `PANASA_TENANT_ACTIVATION=pin-only` explicitly;
   - signed-mode fixtures add the revocation reference and document;
   - the F6 static checks follow the moved resources (same assertions);
   - three Terraform exact-list assertions include exactly the new revocation parameter;
   - the live-suite skip count is now 11.
   - The local tenant supervisor (control-plane) sets the mode explicitly.

## 10. Remaining risks and external approvals

**Still gated:**

- N-1 base-image refresh (zlib1g) and the full release rebuild with network access;
- N-2 action SHA pinning;
- N-3/N-4 scanner tools and databases (current grype DB, Trivy, trufflehog, gitleaks, cosign,
  syft packages);
- N-5 CI activation;
- N-6 live acceptance (criteria 1–11);
- N-7 DAST;
- N-8 penetration test;
- N-9 workload measurement;
- N-10 any vulnerability exception.

**Open:** K-1, K-2, C-1, PV-K1, O1, DB-A, H-6, TS-1, container security, CI/CD activation,
real-AWS validation, and the three runtime error-handling findings in §7. The AI security
coverage review (Data, Model, LLM Application, Agent, Supply Chain, Runtime) is separate.
