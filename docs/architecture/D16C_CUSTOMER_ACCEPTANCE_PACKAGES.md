# Customer acceptance packages (handoff draft for review)

**Date:** 2026-11-13 (updated for the final local security closure). **Status:** preparation only. Nothing here has been executed in a customer environment. Every package needs explicit customer approval before execution.

**Audience:**
- the customer's platform, security, identity, database, logging, network and UI owners, who execute and sign off these packages;
- Panasa's delivery lead and the architecture reviewers.

**Common rules for every package:**
1. **Non-production first.** Run in a non-production customer account or environment first. Production execution is always a separate approval.
2. **No Panasa access.** Panasa holds no customer credentials and has no runtime access (F0/R03/R04). The customer runs every command; Panasa provides scripts and test plans and reviews the evidence.
3. **Stop on any unexpected result.** Do not work around it. Record it, run the rollback, and report.
4. **Evidence leaves only as sanitised reports.** Logs and data stay in the customer's account. A report lists commands, outcomes, identifiers and digests, signed or hashed by the customer, with no secrets, prompts, payloads or customer data (R30).
5. **Acceptance is binary.** A package is accepted only when every acceptance criterion is met and the named customer approver has signed. A partial pass is a fail.
6. **Status vocabulary.**
   - **Local:** done and tested on the local stack only.
   - **Customer acceptance:** this package passed in the customer's environment.
   - **Production readiness:** acceptance, plus the production blockers listed per package.

| # | Package | Local status | Blocks production until |
|---|---|---|---|
| 1 | PV-K1 real KMS | Validator emulated | Package passed + K-1 signer wired |
| 2 | D-1 Terraform apply | IaC validated, never applied | Package passed + K-2 cut-over |
| 3 | K-2 trust distribution and emergency reset | Local proof (K2-E1; K2-E2 F1–F4, N1, F3a, F4a) | Packages 3 and 7 passed + Object Lock destination and IdP integration provisioned |
| 4 | C-1 checkpoint publication and mirror | Local, DB-backed | Package passed over the real transport |
| 5 | F-3T current-authorisation integration | Local, disposable only | Package passed + a persistent-enablement decision (not requested) |
| 6 | T12 backup encryption and restore | Local dump/restore proof | Package passed with customer KMS and retention |
| 7 | DB-A migration readiness (0024/0025) | Gated; disposable databases only | Package passed (non-production, then production) |
| 8 | Real-VPC validation | Not started | Package passed |
| 9 | H-6 / O1 UI ownership and acceptance | API path only; H-6 refusal enabled | O1 authorised + package passed + H-6 lift approved |

---

## 1. PV-K1 — real KMS signing validation

**Purpose.** Prove in the customer's account that the customer KMS keys sign exactly as the Factory and Decision Authority expect (Ed25519 for `pa1`; DIGEST single-hash for customer-signed items), and that the key policies match `deploy/aws/k1_signing/policies/signing_key_policy.json.tpl`.

**Customer owner:** KMS administrator (executes). **Approver:** customer security reviewer. **Panasa:** provides the validator, reads the report.

**Prerequisites.**
- A non-production target account and region.
- Three credential profiles held by the customer: key administrator, signer role, verifier (read-only).
- Approval to create the keys described in `deploy/aws/k1_signing`.
- The PV-K1 validator (`packages/providers-aws` `pv_k1`; procedure in `D16C_K1_K2_C1_ACCEPTANCE_MILESTONE.md` §2.7).

**Execution.**
1. Create the keys from the reviewed policy template. Record each key ARN and its policy digest.
2. Run the validator in `analyse` mode against the key policies.
3. Run the validator in `sign` mode: golden vectors signed with the real keys, verified locally with the published public keys; DIGEST mode confirmed as single-hash.
4. Negative checks: the verifier profile cannot sign; the signer cannot change the policy; a disabled key refuses to sign.

**Rollback.** Disable the keys (`DisableKey`, reversible). Never schedule deletion during acceptance. Remove the role bindings.

**Evidence.** The validator report (pass/fail per check, key ARNs, policy digests, vector digests); CloudTrail event ids for the sign calls and the refused calls; the reviewer's sign-off.

**Acceptance criteria.**
- [ ] Every golden vector verifies with the published public key; DIGEST mode is single-hash.
- [ ] The policy analysis reports no wildcard principal, no `kms:*`, and `kms:Sign` only for the signer.
- [ ] All three negative checks are refused, and CloudTrail shows the refusals.
- [ ] No key is scheduled for deletion.

## 2. D-1 — Terraform apply (non-production)

**Purpose.** Apply the validated IaC (`deploy/aws/k2_trust` and the operator-identity pieces) once in a non-production customer account, prove it is drift-free, and prove it destroys cleanly.

**Customer owner:** platform engineer (executes). **Approver:** customer cloud security (approves the exact plan). **Panasa:** reviews the plan and outputs.

**Prerequisites (all required before `terraform apply`).**
- Customer-owned Terraform state bucket (versioned, encrypted with a customer key) and lock table (R24).
- A CI/CD deploy role with documented least privilege. Never `AdministratorAccess` in a customer account (S-15 is open for the Panasa bootstrap role).
- Customer KMS keys from package 1, if the plan references them.
- An SSM VPC endpoint if workloads are VPC-only (R17).
- The exact `terraform plan` output reviewed and approved in writing, with its JSON digest.
- A named change window and an on-call owner.

**Execution.**
1. `terraform init` against the customer backend; `terraform plan -out=plan.bin`; attach the plan JSON digest to the approval.
2. `terraform apply plan.bin` (the approved plan only).
3. Post-apply checks: IAM deny on `ssm:PutParameter` for workload roles; `GetParameterHistory` not granted to workloads; the parameter encrypted with the customer key.
4. `terraform plan` again: no changes.
5. `terraform destroy` once (non-production only) to prove clean removal; re-apply if the environment is kept.

**Rollback.** `terraform destroy` (non-production) or apply the previous approved plan.

**Evidence.** Plan and apply digests; simulated-policy results for the post-apply IAM checks; the empty second plan; the destroy log summary.

**Acceptance criteria.**
- [ ] The applied plan is byte-identical (digest) to the approved plan.
- [ ] All post-apply IAM checks pass in the policy simulator.
- [ ] The second plan is empty.
- [ ] Destroy removes every resource; nothing remains in the state.

## 3. K-2 — trust-root distribution and emergency-reset rehearsal

**Purpose.** Prove in a non-production customer environment: signed trust distribution through the customer SSM parameter; the durable floor (gated 0025) under the separately registered trust-update login; the immutable audit export to the customer's Object Lock destination; and one full emergency-reset rehearsal (`D16C_K2_E2_EMERGENCY_RESET_RUNBOOK.md`).

**Customer owners.**

| Role | Responsibility |
|---|---|
| Security operations | Executes the reset rehearsal (two named administrators) |
| Identity governance | IdP integration and registration of individual administrators (contract below) |
| Logging owner | The Object Lock destination, exporter and verifier roles, the scheduled verifier |
| DBA | DB-A activation in non-production (package 7) |
| Approver | Customer security lead |
| Panasa | Reviews |

**Prerequisites.**
- **Package 7 passed for non-production** (0024/0025 active on the non-production database).
- **Identity-provider integration (K2E2-F4a contract, `panasa_providers_postgres.security_admin_identity`).**
  - The customer IdP issues a signed assertion (ES256 or RS256, OIDC ID-token shape) for each administrator, from an interactive sign-in on which the IdP enforced MFA.
  - Claims: `iss`, `aud` (the configured audience), `exp`, `iat`, `jti`, `sub`, `auth_time` (at most 10 minutes old at registration; the database refuses more than 15), `amr` (an MFA value the customer maps to `webauthn`, `totp`, `smartcard` or `push`), optional `acr`, a person claim (an HR or employee id, not an e-mail alias), an `account_type` of `individual`, and a scope claim listing `<tenant>/<environment>` values.
  - The customer supplies the contract: issuer, audience, the IdP's public signing keys, the `amr` mapping, required `acr`, and the shared-account deny list.
  - Registration runs only through `PgSecurityAdminProvisioner`, as `panasa_provisioner`, with a VERIFIED assertion. It cannot take a manual MFA flag. Each assertion is single-use; one IdP subject is one person with at most one active login.
  - At least two named people, in different reporting lines for `root_compromise`.
- **Server authentication logging** (`log_connections`, `log_disconnections`) retained in the customer's log store; IdP sign-in logs retained for the same period.
- **Immutable audit destination (K2E2-F3a, `panasa_providers_aws.trust_audit_s3`).**
  - An S3 bucket in a separate customer logging account (not the workload account), Object Lock enabled with default retention in **COMPLIANCE** mode, versioning on, default encryption SSE-KMS with a customer key in the logging account.
  - The exporter and verifier IAM policies and the bucket policy from `iam_policies()`, reviewed and applied by the customer: the exporter writes once under `panasa-trust-audit/` and reads back; the verifier only lists and reads; nobody may delete, bypass retention or change lock, encryption, lifecycle or policy configuration; TLS only; customer key only.
  - The exporter login registered (`register_trust_audit_exporter`); the verifier scheduled in the logging account (for example EventBridge Scheduler), with alerts routed to security operations.
  - The retention period approved by the customer (Panasa default 7 years).
- **The trust-update login** registered by an individual administrator. The SSM parameter and KMS root keys exist (packages 1 and 2).
- **K2-G1 and K2-D1 decisions recorded.**

**Execution.**
1. **Destination preflight.** Run `S3ObjectLockAuditStore.preflight()`. It must pass. Then point it at a deliberately misconfigured test bucket (GOVERNANCE default) and confirm it is refused.
2. **Identity.**
   - Register administrator A and B from real IdP assertions.
   - Replay A's assertion: refused. Register A's IdP subject to a second login: refused.
   - An assertion without MFA, with a stale `auth_time`, or for a shared account: refused.
   - The shared bootstrap login holds no EXECUTE on the reset functions (`has_function_privilege` false, K2E2-N1).
3. **Distribution.** Publish signed document version N; the trust-update job verifies and raises the floor; a workload (Decision Authority, behind a flag) reads the floored trust; restore an older SSM version: the workload refuses it.
4. **Export and verification.** Run the exporter (`drain`). In the bucket, verify key, digest, `COMPLIANCE` mode, retain-until and customer KMS key. Attempt to delete a version: refused. Run the verifier: `ok`. Stop the exporter mid-run and restart it: no duplicate, nothing skipped.
5. **Reset rehearsal (runbook §3).** Containment; request by A; approval attempted before export: refused (`evidence_not_exported`); export; self-approval by A refused; approval by B; `awaiting_new_document`: workloads refuse everything; a new document above the target raises only after the approval evidence is exported.
6. **Cancellation drill.** Request, then cancel by an in-scope administrator; a second request while one is pending is refused; cancelling an approved request is refused.
7. **Detection drill.** In the non-production bucket, the logging owner writes a second version to one key (with a temporary test principal). The verifier must report `conflicting` (shadowed). Remove the test principal.

**Rollback.**
- The floor is never lowered; recovery is the runbook's path forward.
- DB-A rollback is package 7's procedure.
- Deregister the test administrators (`deregister_security_administrator`; EXECUTE is revoked with the registration).
- Objects under compliance retention cannot be deleted. Use a short approved retention for the non-production rehearsal bucket.

**Evidence.**
- Preflight results (pass and refused).
- The identity refusals with reason codes; the `trust_identity_assertions` rows (assertion ids and digests) matched to the IdP sign-in log entries.
- History and outbox digests; the bucket object and version listing with lock and encryption metadata; verifier reports (`ok`, then the detection finding).
- The refused-action list with error codes; the server connection log lines matching history `backend_pid`s.
- The sign-off.

**Acceptance criteria.**
- [ ] Preflight passes on the real destination and refuses the misconfigured one.
- [ ] Every registration traces to a signed IdP assertion and an IdP sign-in log entry with MFA. No registration without one exists.
- [ ] Replay, ambiguous subject, stale authentication, missing MFA and shared accounts are all refused.
- [ ] The shared bootstrap login has no effective EXECUTE on request, approve, cancel or register_trust_updater.
- [ ] Approval before export is refused; requester self-approval is refused; the floor stays in `awaiting_new_document` until the approval evidence is exported.
- [ ] Every acknowledged outbox row exists in the bucket, COMPLIANCE-locked, customer-KMS-encrypted, and the verifier reports `ok`.
- [ ] Deleting a locked version is refused; the shadowing drill is detected.
- [ ] An interrupted export resumes without a duplicate or a gap.

## 4. C-1 — checkpoint publication and mirror validation

**Purpose.** Prove signed checkpoint manifests are published by the customer approval system, delivered through the customer's mirror or sync transport, ingested by the relay, and that the Decision Authority refuses decisions without a fresh, complete checkpoint.

**Customer owners:** integration engineer (transport, C1-D1); approval-system owner (publication cadence, C1-D2). **Approver:** customer application security. **Panasa:** reviews.

**Prerequisites.**
- The transport chosen and built by the customer (mirror bucket or sync job), in the customer account.
- The publication cadence and freshness window agreed.
- A non-production Decision Authority deployment reading from the mirror; the relay login provisioned (D3).
- Mirror integrity controls: the mirror is write-only for the publisher and read-only for the relay.

**Execution.**
1. Publish three checkpoints on the agreed cadence. Validate the mirror: every published manifest appears with the same digest. The relay ingests them; the Decision Authority decides.
2. Stop publication past the freshness window: decisions are refused (503).
3. Replay an old manifest into the mirror: refused (cursor bound to the tenant).
4. Place a conflicting manifest: refused and audited.
5. Restart the relay mid-delivery: the cursor resumes with no duplicate.
6. Remove one manifest from the mirror: the gap is detected and decisions stay refused.

**Rollback.** Stop the sync job. The Decision Authority stays fail-closed, which is the safe state.

**Evidence.** The publication log (manifest ids, digests); the mirror listing with digests; the relay delivery log (cursor positions); refused-decision counts; conflict audit event ids.

**Acceptance criteria.**
- [ ] Every published manifest reaches the mirror with an identical digest, and is ingested exactly once.
- [ ] Staleness, replay, conflict and gaps each refuse decisions; conflict is audited.
- [ ] A relay restart neither duplicates nor skips a manifest.

## 5. F-3T — current-authorisation integration

**Purpose.** Replace the local `LocalPrincipalStatus` with a customer adapter for the `CurrentAuthorizationSource` contract (the IdP or credential registry). Prove recovery behaviour in a **disposable** customer test environment only. Automatic recovery stays disabled outside disposable environments.

**Customer owner:** identity engineer (builds the adapter: active, may-invoke for the agent version, current scopes). **Approver:** customer application owner. **Panasa:** contract tests.

**Prerequisites.**
- The adapter: read-only, tenant-scoped, fails closed (an error means unavailable, never "allowed").
- An availability target agreed, and the behaviour on unavailability (refusal) accepted.
- A disposable customer test database with 0024 activated and the disposable-test marker.

**Execution.**
1. Run the Harness contract tests against the adapter (`test_standard_recovery.py` cases, adapter in place of the test double).
2. Run the F3T-E1 process suite in the disposable environment with the adapter (the eight cases, the revocation-after-check case, the start-up check cases).
3. Revoke a real test user in the IdP between the crash and the restart: nothing is sent.
4. Make the adapter unavailable: recovery is refused with its error class logged.

**Rollback.** Unset `PANASA_RECOVER_STANDARD_RUNS` (the default is off) and drop the disposable database.

**Evidence.** Contract test results; process-suite results with full logs (`PANASA_TEST_EVIDENCE_DIR`); the external system's received-call log (no duplicate, nothing after revocation).

**Acceptance criteria.**
- [ ] All contract and process tests pass with the real adapter.
- [ ] After revocation, the external system receives nothing, and the recovered run is audited as an error.
- [ ] Adapter unavailability refuses recovery; it never allows it.
- [ ] Automatic recovery is not enabled anywhere persistent.

**Not in scope:** enabling automatic recovery in a persistent environment.

## 6. T12 — backup encryption and restore

**Purpose.** Prove `D16C_T12_BACKUP_SECURITY.md` controls 1–10 in the customer environment.

**Customer owners:** DBA (executes); security (KMS and retention); DPO (retention and GDPR procedure). **Approver:** customer security lead.

**Prerequisites (requirements).**
- Customer KMS keys for storage, snapshots and dumps; key policies that deny Panasa principals.
- The backup bucket with SSE-KMS (customer key), a TLS-only policy, versioning, and access only for the backup and restore roles.
- The backup role: read-only (`pg_read_all_data` + BYPASSRLS, default read-only transactions), TLS `verify-full`.
- Retention agreed and configured; the GDPR erasure procedure for backups agreed.
- An isolated restore environment with no network path to production.
- Superuser (RDS master) custody documented: who holds it, how it is logged.

**Execution.**
1. Take a backup with the backup role. Confirm SSE-KMS with the customer key on the stored object.
2. Restore into the isolated environment as the master user, then re-apply database grants.
3. Run the T12 checks on the restore: schema; audit event count; tenant isolation; expiry at read; tombstones; the backup role is read-only.
4. Compare trust floors per tenant and environment with the source. A restored floor below the live one is never cut over.
5. Let a test backup expire under the retention rule, and confirm its deletion.

**Rollback.** Drop the isolated restore. Production is untouched.

**Evidence.** Encryption metadata; the restore log summary; check results; the floor comparison; the retention deletion record.

**Acceptance criteria.**
- [ ] Every stored backup is encrypted with the customer key, and access requires TLS.
- [ ] The restore passes every T12 check, and tenant isolation holds after the grants are re-applied.
- [ ] No restored floor is lower than the source's.
- [ ] Expiry deletes the test backup as configured.

## 7. DB-A — migration readiness (0024/0025)

**Purpose.** Activate the gated migrations 0024 (run recovery identities) and 0025 (trust version floor) on a persistent customer database, first non-production, then production, each as its own approval. The same controlled procedure was used for 0023 locally.

**Customer owner:** DBA (executes). **Approvers:** customer database owner and security lead. **Panasa:** supplies the allowlist and reviews.

**Prerequisites.**
- The accepted release commit, and its pinned gated checksums (`migrations.GATED`) recorded in the change ticket. 0025 was revised in place before any persistent activation; the checksum at the accepted commit is authoritative.
- The database at exactly the expected schema (0001–0023), every checksum matching.
- No Panasa process connected during activation; a change window.
- A verified backup (package 6 procedure) and an isolated rehearsal copy.
- The allowlist of expected privilege and data changes, from the local privilege inventory (`deploy/local/privilege_inventory_0024_0025.py`; evidence `n1_privileges_before_after.txt`).
- The roles referenced by 0025 exist (`panasa_secadmin`, `panasa_provisioner`, `panasa_runtime`, `panasa_decider`, `panasa_migrator`, `panasa_ops`).

**Execution.**
1. Preflight: schema and checksums; release compatibility (the current release refuses an unmigrated schema if applicable, the previous release still starts).
2. Full privilege inventory (effective, inherited, direct ACLs, policies, default privileges).
3. Backup, verified by restoring it into a disposable copy.
4. Rehearsal: `panasa-db migrate --activate run_recovery_identities --activate trust_version_floor` on the restored copy; diff privileges and data against the allowlist. Anything outside it stops the procedure.
5. Apply the same command on the target. The post-apply privilege diff must equal the rehearsal's.
6. Post-checks: history 1–25; existing records unchanged; tenant isolation; `has_function_privilege` false for the shared security-administration login on all reset functions; no administrator registered yet (registration is package 3).

**Rollback.** Restore the verified pre-activation backup (non-production). For production, the rollback plan is the restore plus a release pin, approved in advance. 0024 and 0025 are additive, so the previous release keeps working on an activated schema only if the compatibility check in step 1 showed it.

**Evidence.** The preflight, inventory, rehearsal diff and apply diff (digests); the post-check results; the backup verification record.

**Acceptance criteria.**
- [ ] Checksums at activation equal the accepted commit's pinned values.
- [ ] The apply diff equals the rehearsal diff, and both are inside the allowlist.
- [ ] Post-checks pass: unchanged records, tenant isolation, no inherited reset EXECUTE.
- [ ] Automatic recovery remains disabled (0024 active does not enable F-3T).

## 8. Real-VPC validation

**Purpose.** Validate the runtime, Decision Authority and Factory in a real customer VPC: default-deny egress; VPC endpoints (SSM, KMS, DynamoDB, S3); mTLS identity between services; Decision Authority isolation; the delivery transport.

**Customer owner:** network engineer (executes), platform engineer (supports). **Approver:** customer cloud security. **Panasa:** supplies the test plan, reads the reports.

**Prerequisites.**
- A non-production VPC account; packages 1, 2, 4 and 6 passed; a separate approval.
- VPC flow logs enabled and retained.
- The egress allowlist agreed (R17).

**Execution.**
1. Deploy through the customer pipeline (no manual apply).
2. **Egress:** every non-allowlisted destination refused (attempt list from the egress guard tests).
3. **Endpoints:** SSM, KMS, DynamoDB and S3 reached only through VPC endpoints; no NAT path for workloads.
4. **mTLS:** the Decision Authority refuses a client without a valid certificate; certificates rotate without downtime.
5. **Isolation:** the runtime cannot reach the Decision Authority's database or keys.
6. **The delivery transport** works over the endpoints.

**Rollback.** The customer pipeline's previous release, or a destroy in non-production.

**Evidence.** Reachability matrix results; flow-log samples for refused egress; the certificate rotation log; pipeline run ids.

**Acceptance criteria.**
- [ ] Every attempt outside the allowlist is refused, and flow logs show it.
- [ ] AWS APIs are reached only through VPC endpoints.
- [ ] mTLS refusal and zero-downtime rotation are demonstrated.
- [ ] The runtime cannot reach the Decision Authority's data or keys.

## 9. H-6 / O1 — UI ownership and orchestrator acceptance

**Purpose.**
- **O1:** add orchestrator support to the existing (protected) Factory Console UI. This needs the UI owner's explicit authorisation; Panasa makes no protected-UI change without it.
- **H-6:** the runtime refusal of orchestrator agents stays enabled (D11-8) until the orchestrator passes the acceptance gates on a production-grade composition. Lifting it is a separate approval.

**Owners.**

| Role | Responsibility |
|---|---|
| Customer UI / product owner | Authorises O1, reviews the design, signs off the walkthrough |
| Customer application security | Approves the H-6 lift |
| Panasa | Implements O1 after authorisation; runs the acceptance gates |

**Prerequisites.**
- Written O1 authorisation naming the screens in scope (wizard Step 1 role, Step 3 sub-agent panel, Step 6 orchestration, Step 9 test, the run trace view).
- Packages 1, 2 and 7 passed; the orchestrator API path (already implemented) available in the non-production environment.
- The acceptance gates O1–O10 agreed (`DECISIONS_AND_CONFLICTS.md`, H-6 and Stage C decisions).

**Execution.**
1. Panasa implements the authorised UI changes only; no redesign (CLAUDE.md frontend rule).
2. Playwright end-to-end tests plus a recorded manual walkthrough by the UI owner: create, test and deploy one orchestrator with two specialists; the routing decision and delegation trace are visible; auditors are read-only; delegation acceptance is never granted automatically.
3. Run the orchestrator acceptance gates on the production-grade composition (LangGraph engine, Bedrock after preflight, PostgreSQL stores).
4. Only then request the H-6 lift as a separate approval.

**Rollback.** Revert the UI release (the customer pipeline's previous release). H-6 stays enabled, so orchestrators remain refused at runtime whatever the UI shows.

**Evidence.** The O1 authorisation; Playwright results; the walkthrough recording reference; the gate results; the H-6 lift approval (if requested).

**Acceptance criteria.**
- [ ] O1 authorisation is on file before any protected-UI change.
- [ ] The walkthrough and Playwright tests pass and are signed off by the UI owner.
- [ ] All orchestrator acceptance gates pass on the production-grade composition.
- [ ] H-6 is lifted only by a separate, recorded approval.

---

## What remains open after these packages

- **K-1 and K-2 wiring** into services behind flags (separate approvals). Trust v2 stays disconnected until then.
- **DB-A for production** (package 7, second approval).
- **Persistent enablement of F-3T recovery:** not requested; stays disabled.
- **S-15:** the least-privilege Panasa deploy role.
- **Signature verification inside the database:** not possible. The IdP assertion and log are the evidence (K2E2-F4a).
