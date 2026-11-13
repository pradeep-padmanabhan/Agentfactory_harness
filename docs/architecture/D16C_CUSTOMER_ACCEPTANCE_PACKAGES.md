# Customer acceptance packages (draft for review)

**Date:** 2026-11-13. **Status:** preparation only. Nothing here has been executed in a customer environment. Every package needs explicit customer approval before execution.

**Audience:**
- the customer's platform, security and database owners, who execute these packages;
- Panasa's delivery lead and the architecture reviewers.

**Common rules for every package:**
1. **Non-production first.** Run in a non-production customer account or environment before anything else. Production execution is a separate approval.
2. **No Panasa access.** Panasa holds no customer credentials and has no runtime access (F0/R03/R04). The customer runs every command; Panasa provides scripts and reviews the evidence.
3. **Stop on any unexpected result.** Do not work around it. Record it, run the rollback, and report.
4. **Evidence leaves only as sanitised reports.** The customer keeps logs and data in their account. Evidence is a signed or hashed report listing commands, outcomes and identifiers, with no secrets, prompts, payloads or customer data (R30).
5. **Status vocabulary.**
   - **Local:** done and tested on the local stack.
   - **Customer acceptance:** this package passed in the customer's environment.
   - **Production readiness:** acceptance, plus the production blockers listed per package.

| # | Package | Local status | Blocks production until |
|---|---|---|---|
| 1 | PV-K1 real KMS | Validator emulated | Package passed + K-1 signer wired |
| 2 | D-1 non-production Terraform apply | IaC validated, never applied | Package passed + K-2 cut-over |
| 3 | K-2 trust distribution and emergency reset | Local proof (K2-E1, K2-E2 F1–F4) | Package passed + DB-A + external audit store provisioned |
| 4 | C-1 checkpoint delivery | Local, DB-backed | Package passed over the real transport |
| 5 | F-3T customer identity integration | Local, disposable only | Package passed + persistent enablement decision |
| 6 | T12 backup and restore | Local dump/restore proof | Package passed with customer KMS and retention |
| 7 | Real-VPC validation | Not started | Package passed |

---

## 1. PV-K1 — real KMS signing validation

**Purpose.** Prove in the customer's account that:
- the customer KMS keys sign exactly as the Factory and Decision Authority expect: Ed25519 for `pa1`, and DIGEST single-hash for customer-signed items;
- the key policies match `deploy/aws/k1_signing/policies/signing_key_policy.json.tpl`.

**Owners.**

| Role | Responsibility |
|---|---|
| Customer KMS administrator | Executes |
| Customer security reviewer | Approves |
| Panasa | Provides the validator and reads the report |

**Prerequisites.**
- A non-production target account and region.
- Three credential profiles: key administrator, signer role, verifier (read-only).
- Approval to create the keys described in `deploy/aws/k1_signing`.
- The PV-K1 validator (`test_pv_k1.py` procedure; `D16C_K1_K2_C1_ACCEPTANCE_MILESTONE.md` §2.7).

**Execution.**
1. Create the keys from the reviewed policy template. Record each key ARN and its policy digest.
2. Run the validator in `analyse` mode against the key policies. It must report no wildcard principal and no `kms:*`, and the signer must hold `kms:Sign` only.
3. Run the validator in `sign` mode:
   - golden vectors signed with the real keys;
   - verified locally with the published public keys;
   - DIGEST mode confirmed as single-hash.
4. Negative checks:
   - the verifier profile cannot sign;
   - the signer cannot change the policy;
   - a disabled key refuses to sign.

**Rollback.** Disable the keys (`DisableKey`; reversible). Never schedule deletion during acceptance. Remove the role bindings.

**Evidence required.**
- The validator report (pass/fail per check, key ARNs, policy digests, vector digests);
- CloudTrail event ids for the sign calls and the refused calls;
- the reviewer's sign-off.

## 2. D-1 — non-production Terraform apply

**Purpose.** Apply the validated IaC (`deploy/aws/k2_trust` and the operator-identity pieces) once, in a non-production customer account, and prove it destroys cleanly.

**Owners.**

| Role | Responsibility |
|---|---|
| Customer platform engineer | Executes |
| Customer cloud security | Approves the plan |
| Panasa | Reviews the plan and outputs |

**Prerequisites.**
- A non-production account with a Terraform state bucket and lock table (customer-owned; R24).
- A CI/CD role with the least privilege documented (S-15 open: never `AdministratorAccess` in a customer account).
- An SSM VPC endpoint if workloads are VPC-only (R17).
- Approval of the exact `terraform plan` output.

**Execution.**
1. `terraform init` against the customer backend, then `terraform plan -out=plan.bin`. Review the plan with the customer security owner, and attach the plan JSON digest.
2. `terraform apply plan.bin`.
3. Post-apply checks:
   - the IAM deny on `ssm:PutParameter` for workload roles;
   - `GetParameterHistory` not granted to workloads;
   - the parameter is encrypted with the customer key.
4. `terraform plan` again: no changes (drift-free).
5. `terraform destroy` once, in non-production only, to prove clean removal. Re-apply if the environment is kept.

**Rollback.** `terraform destroy` (non-production), or apply the previous plan.

**Evidence required:**
- plan and apply digests;
- the post-apply IAM checks (simulated policy results);
- the empty second plan;
- the destroy log summary.

## 3. K-2 — trust distribution and emergency reset

**Purpose.** Prove in a non-production customer environment:
- signed trust distribution through the customer SSM parameter;
- the durable floor (gated 0025) under the separately registered trust-update login;
- one full emergency-reset rehearsal, as in `D16C_K2_E2_EMERGENCY_RESET_RUNBOOK.md`.

**Owners.**

| Role | Responsibility |
|---|---|
| Customer security operations | Executes the reset rehearsal |
| Customer identity governance | Registers the individual administrators (F4) |
| Customer DBA | DB-A activation in non-production |
| Customer logging owner | The immutable audit destination (F3) |
| Panasa | Reviews |

**Prerequisites.**
- **DB-A for non-production.** Activate 0024/0025 on the non-production customer database: backup first, rehearsal, allowlisted operator. This is the separate DB-A approval.
- **Identity governance:**
  - individual, IdP-federated security-administration logins for at least two named people, MFA enforced at the IdP;
  - registered by `panasa_provisioner` (`register_security_administrator`, with IdP issuer and subject, MFA method and verification time, tenant and environment);
  - the shared bootstrap login is never registered.
- **Server authentication logging** (`log_connections`, `log_disconnections`) retained in the customer's log store. Every history row carries the backend process id that links to those lines.
- **The external immutable audit destination:**
  - an S3 bucket in a separate customer logging account;
  - Object Lock in **compliance** mode, versioning on;
  - the exporter role can only `PutObject` and `HeadObject` (no delete, no lifecycle change);
  - the exporter login registered (`register_trust_audit_exporter`).
- **The trust-update login** registered by an individual administrator. The SSM parameter and the KMS root keys exist (package 1).
- **K2-G1 and K2-D1 decisions recorded.**

**Execution.**
1. **Distribution.**
   - Publish signed document version N.
   - The trust-update job verifies and raises the floor.
   - A workload (Decision Authority, behind a flag) reads the floored trust.
   - Restore an older SSM version: the workload refuses it.
2. **Exporter.**
   - Run the exporter.
   - Verify the objects in the bucket: key, digest, `COMPLIANCE` mode, retain-until.
   - Try to delete one: it must be refused.
3. **Reset rehearsal** (runbook §3):
   - containment;
   - request by administrator A;
   - approval attempted **before** export: it must be refused with `evidence_not_exported`;
   - export;
   - approval by administrator B, after a refused self-approval by A;
   - `awaiting_new_document`: workloads refuse everything;
   - a new document above the target raises only after the approval evidence is exported.
4. **Cancellation drill.**
   - Request, then cancel by an in-scope administrator.
   - A second request while one is pending must be refused.
   - Cancelling an approved request must be refused.
5. **Identity drill.**
   - The shared bootstrap login cannot request.
   - An out-of-scope administrator cannot cancel.
   - A deregistered administrator cannot act.

**Rollback.**
- The floor is never lowered. Recovery is the runbook's path forward: a new document above the target.
- DB-A rollback is its own procedure: restore the pre-activation backup in non-production.
- Remove the test administrators with `deregister_security_administrator`.

**Evidence required:**
- the history and outbox export (digests), and the bucket object listing with lock metadata;
- the refused-action list with error codes;
- the IdP MFA logs for both administrators;
- the server connection log lines matching the backend process ids;
- the sign-off.

## 4. C-1 — checkpoint delivery

**Purpose.** Prove signed checkpoint manifests are delivered over the customer's real transport, and that the Decision Authority refuses decisions without a fresh, complete checkpoint.

**Owners.**

| Role | Responsibility |
|---|---|
| Customer integration engineer | Transport (C1-D1) |
| Customer approval-system owner | Publication cadence (C1-D2) |
| Panasa | Reviews |

**Prerequisites.**
- The transport chosen and built by the customer (mirror bucket or sync job).
- The publication cadence agreed.
- A non-production Decision Authority deployment reading from the mirror.

**Execution.**
1. Publish three checkpoints on the agreed cadence. The relay ingests them, and the Decision Authority decides.
2. Stop publication past the freshness window: decisions must be refused (503).
3. Replay an old manifest: refused (cursor bound to the tenant).
4. Conflicting manifest: refused and audited.
5. Restart the relay mid-delivery: the cursor resumes with no duplicate.

**Rollback.** Stop the sync job. The Decision Authority stays fail-closed, which is the safe state.

**Evidence required:**
- the delivery log (manifest ids, digests, cursor positions);
- the refused-decision counts;
- the conflict audit event ids.

## 5. F-3T — customer identity integration for recovery

**Purpose.** Replace the local `LocalPrincipalStatus` with a customer adapter for the `CurrentAuthorizationSource` contract (the IdP or credential registry). Then prove recovery behaviour in a **disposable** customer test environment only: automatic recovery stays disabled outside disposable environments.

**Owners.**

| Role | Responsibility |
|---|---|
| Customer identity engineer | Builds the adapter: active, may-invoke for the agent version, current scopes |
| Customer application owner | Approves |
| Panasa | Contract tests |

**Prerequisites.**
- The adapter implemented against the contract: read-only, tenant-scoped, and failing closed (an error means unavailable).
- An availability target agreed.
- A disposable customer test database with 0024 activated and the test marker.

**Execution.**
1. Run the Harness contract tests against the adapter (the `test_standard_recovery.py` cases with the adapter in place of the test double).
2. Run the F3T-E1 process suite in the disposable environment with the adapter: the eight cases and the revocation-after-check case.
3. Revoke a real test user in the IdP between the crash and the restart: nothing is sent.

**Rollback.** Unset `PANASA_RECOVER_STANDARD_RUNS` (the default is off) and drop the disposable database.

**Evidence required:**
- contract test results;
- process-suite results, with full logs kept (`PANASA_TEST_EVIDENCE_DIR`);
- the external system's received-call log, showing no duplicate and nothing after revocation.

**Not in scope:** enabling automatic recovery in a persistent environment. That is a separate decision.

## 6. T12 — backup and restore

**Purpose.** Prove `D16C_T12_BACKUP_SECURITY.md` controls 1–10 in the customer environment.

**Owners.**

| Role | Responsibility |
|---|---|
| Customer DBA | Executes |
| Customer security | KMS and retention |
| Customer DPO | Retention and GDPR procedure |

**Prerequisites.**
- Customer KMS keys for storage, snapshots and dumps.
- The backup bucket with SSE-KMS and a TLS-only policy.
- Retention agreed.
- An isolated restore environment.
- Superuser (RDS master) custody documented.

**Execution.**
1. Take a backup with the backup role (TLS, `verify-full`). Confirm encryption on the stored object.
2. Restore into the isolated environment as the master user, then re-apply database grants.
3. Run the local T12 checks against the restore:
   - schema;
   - audit event count;
   - tenant isolation;
   - expiry at read;
   - tombstones;
   - the backup role is read-only.
4. Compare trust floors per tenant and environment with production. A restored floor below the live one is never cut over.
5. Let a test backup expire under the retention rule, and confirm its deletion.

**Rollback.** Drop the isolated restore. Production is untouched.

**Evidence required:**
- encryption metadata;
- the restore log summary;
- check results;
- the floor comparison;
- the retention deletion record.

## 7. Real-VPC validation

**Purpose.** Validate the runtime, Decision Authority and Factory in a real customer VPC:
- default-deny egress;
- VPC endpoints (SSM, KMS, DynamoDB, S3);
- mTLS identity between services;
- Decision Authority isolation;
- the delivery transport.

**Owners.**

| Role | Responsibility |
|---|---|
| Customer network engineer | Executes |
| Customer platform engineer | Supports |
| Panasa | Supplies the test plan and reads the reports |

**Prerequisites.**
- A non-production VPC account.
- Packages 1, 2, 4 and 6 passed.
- A separate approval.

**Execution.**
1. Deploy through the customer pipeline (no manual apply).
2. **Egress:** every non-allowlisted destination refused (attempt list from the egress guard tests).
3. **Endpoints:** SSM, KMS, DynamoDB and S3 reached only through VPC endpoints. No NAT path for workloads.
4. **mTLS:** the Decision Authority refuses a client without a valid certificate. Certificates rotate without downtime.
5. **Isolation:** the runtime cannot reach the Decision Authority's database or keys.
6. **The delivery transport** works over the endpoints.

**Rollback.** The customer pipeline's previous release, or a destroy in non-production.

**Evidence required:**
- reachability matrix results;
- flow-log samples for refused egress;
- certificate rotation log;
- the pipeline run ids.

---

## What remains open after these packages

- **K-1 and K-2 wiring** into services behind flags (separate approvals).
- **H-6 and O1.** O1 needs the UI owner's authorisation for the protected UI.
- **DB-A for production.**
- **Persistent enablement of F-3T recovery:** not requested; stays disabled.
- **S-15:** least-privilege deploy role.
