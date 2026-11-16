# Customer acceptance plan (consolidated, for review)

**Date:** 2026-11-14. **Status:** plan only. Nothing in it has been executed in a customer environment, and nothing may be executed without the named customer approval. This document supersedes `D16C_CUSTOMER_ACCEPTANCE_PACKAGES.md`.

**Audience:**
- the customer's KMS, platform, cloud security, identity, database, logging, network, integration, application and UI owners, who execute and sign off;
- Panasa's delivery lead and the architecture reviewers.

## Rules for every item

1. **Non-production first.** Production execution is always a separate approval.
2. **No Panasa access.** Panasa holds no customer credentials and has no runtime access (F0/R03/R04). The customer runs every command; Panasa supplies scripts and test plans and reviews evidence.
3. **Stop on anything unexpected.** Record it, roll back, report. Never work around a failed check.
4. **Evidence is sanitised.** Reports carry commands, outcomes, identifiers and digests, signed or hashed by the customer. No secrets, prompts, payloads or customer data (R30).
5. **Acceptance is binary.** Every criterion met, and the named approver signed. A partial pass is a fail.
6. **Restrictions stay in force** until separately approved: automatic recovery disabled; trust v2 disconnected from production services; H-6 refusal enabled.

## Execution order

```
Wave 1   1 PV-K1 real KMS ───────────────┐
         6 T12 backup and restore ───────┤ (independent; both needed later)
Wave 2   2 D-1 Terraform (non-production) ◄── 1
         7 DB-A non-production ◄────────── 6
Wave 3   3 K-2 trust distribution + reset ◄── 1, 2, 7  (+ S3 destination, IdP integration)
         4 C-1 checkpoint delivery ◄──────── 2
         5 F-3T authorisation integration ◄── 7 (0024, disposable environment)
Wave 4   8 Real-VPC end to end ◄──────────── 1, 2, 4, 6
Wave 5   9 H-6 / O1 ◄──────────────────────── 1, 2, 7, 8 (+ O1 authorisation)
Then     production approvals: DB-A production, K-1/K-2 wiring, H-6 lift (each separate)
```

| # | Item | Customer owner (executes) | Customer approver | Local status | Blocks production until |
|---|---|---|---|---|---|
| 1 | PV-K1 real KMS | KMS administrator | Security reviewer | Validator emulated | Passed + K-1 signer wired |
| 2 | D-1 Terraform (non-production) | Platform engineer | Cloud security | IaC validated, never applied | Passed + K-2 cut-over |
| 3 | K-2 trust distribution and emergency reset | Security operations | Security lead | Local proof (K2-E1; K2-E2 F1–F4, N1, N2, F3a, F4a) | 3 and 7 passed; S3 destination and IdP integrated |
| 4 | C-1 checkpoint delivery | Integration engineer | Application security | Local, DB-backed | Passed over the real transport |
| 5 | F-3T authorisation integration | Identity engineer | Application owner | Local, disposable only | Passed + a persistent-enablement decision (not requested) |
| 6 | T12 backup and restore | DBA | Security lead (+ DPO) | Local proof | Passed with customer KMS and retention |
| 7 | DB-A migrations 0024/0025 | DBA | Database owner + security lead | Gated, disposable only | Passed (non-production, then production) |
| 8 | Real-VPC end to end | Network engineer | Cloud security | Not started | Passed |
| 9 | H-6 / O1 | UI / product owner | Application security | API only; H-6 enabled | O1 authorised + passed + H-6 lift approved |

---

## 1. PV-K1 — real KMS validation

**Prerequisites:** a non-production target account and region; three customer-held profiles (key administrator, signer, read-only verifier); approval to create the keys in `deploy/aws/k1_signing`; the PV-K1 validator (`providers-aws` `pv_k1`; `tests/test_pv_k1_live.py`, run with `PANASA_PV_K1_CONFIG`).

**Steps:**
1. Create the keys from the reviewed policy template; record ARNs and policy digests.
2. Validator `analyse` mode: no wildcard principal, no `kms:*`, signer holds `kms:Sign` only.
3. Validator `sign` mode: golden vectors signed by the real keys verify locally; DIGEST is single-hash; Ed25519 raw 64 bytes.
4. Negative checks: the verifier cannot sign; the signer cannot change the policy; a disabled key refuses.

**Rollback:** `DisableKey` (reversible); never schedule deletion during acceptance; remove role bindings.

**Evidence:** `pv_k1_report.json` (PASS/FAIL per check, ARNs, digests); CloudTrail ids of the sign and refused calls; sign-off.

**Accepted when:** every vector verifies; analysis clean; all negative checks refused and visible in CloudTrail; no key scheduled for deletion.

## 2. D-1 — non-production Terraform deployment

**Prerequisites:**
- customer-owned state bucket (versioned, customer-key encrypted) and lock table (R24);
- a least-privilege CI/CD deploy role (never `AdministratorAccess`; S-15 open for the Panasa bootstrap role);
- package 1 keys if referenced; an SSM VPC endpoint if workloads are VPC-only (R17);
- the exact `terraform plan` approved in writing with its JSON digest; a change window and on-call owner.

**Steps:**
1. `terraform init` (customer backend); `terraform plan -out=plan.bin`; attach the digest to the approval.
2. `terraform apply plan.bin` (the approved plan only).
3. Post-apply checks: IAM deny on `ssm:PutParameter` for workload roles; no `GetParameterHistory` for workloads; the parameter encrypted with the customer key.
4. A second `terraform plan`: no changes.
5. `terraform destroy` once (non-production) to prove clean removal; re-apply if kept.

**Rollback:** `terraform destroy` (non-production) or the previous approved plan.

**Evidence:** plan and apply digests; policy-simulator results; the empty second plan; the destroy summary.

**Accepted when:** applied plan digest equals the approved one; IAM checks pass; second plan empty; destroy leaves nothing in state.

## 3. K-2 — trust distribution and emergency reset

**Owners:** security operations (executes the rehearsal with two named administrators); identity governance (IdP integration, registrations); logging owner (Object Lock destination, exporter and verifier roles, schedule, alerts); DBA (package 7); approver: security lead.

### 3.1 Prerequisites

- **Package 7 passed in non-production.**
- **Migration-role boundary (K2E2-N2):**
  - the database migration credentials are held by the DBA and used only by the migration job; they are separate from every runtime, Factory, exporter, verifier and administrator credential;
  - the migration job's IAM role is neither the exporter nor the verifier, is not in the logging account, and is denied every S3 action on the audit bucket (`custody_findings()` empty; bucket policy `MigrationRoleNoAccess`);
  - the evidence-integrity baseline (`EvidenceIntegrityMonitor.baseline()`, run as the read-only operations login right after activation) is written to the immutable logging bucket, outside the migration role's reach;
  - the integrity monitor is scheduled (as the operations login) with alerts to security operations.
- **S3 destination (K2E2-F3a):** a bucket in a separate customer logging account; Object Lock with default COMPLIANCE retention; versioning; default SSE-KMS with a customer key in the logging account; the IAM and bucket policies from `iam_policies(..., migration_role_arn=...)` reviewed and applied; the verifier scheduled in the logging account; an SNS alert topic subscribed by security operations; an approved retention (short for the non-production rehearsal bucket).
- **IdP integration (K2E2-F4a):** the checklist in §3.3 completed by identity governance.
- **Server and IdP logging** retained for the same period: PostgreSQL `log_connections`/`log_disconnections`; IdP sign-in logs.
- **The trust-update login** registered by an individual administrator; the SSM parameter and KMS roots exist (packages 1 and 2); K2-G1 and K2-D1 decisions recorded.

### 3.2 S3 acceptance tests (prepared, never run)

`packages/providers-aws/tests/test_trust_audit_s3_live.py`, run by the logging owner with `PANASA_F3A_LIVE_CONFIG` (format in the module docstring). Writes a 3-record chain under a per-run acceptance tenant and produces `f3a_live_report.json` (names, ARNs, keys, version ids, PASS/FAIL).

| Requirement | Test(s) | Pass condition |
|---|---|---|
| Object Lock compliance mode | `test_01`, `test_02` | Preflight passes; `ObjectLockMode=COMPLIANCE`; version delete and retention shortening (with governance bypass) refused for the exporter, verifier and an outsider |
| Cross-account bucket-owner enforcement | `test_03` | A request expecting the workload account as owner is refused |
| Customer KMS key permissions | `test_04` | A write with another key refused; the verifier cannot write; the outsider cannot read; the migration role can neither read nor list |
| Object version integrity | `test_05` | The adapter refuses a second write; the bucket policy refuses a write without `If-None-Match` (this also verifies the assumed `s3:if-none-match` condition key); exactly one version per key |
| Retention enforcement | `test_06` | Every object COMPLIANCE with retain-until at least the requested date |
| Scheduled verification | `test_07` | The read-only verifier role verifies the chain |
| Alert delivery and recovery | `test_07` | A failing chain alerts via SNS to the queue; the recovery notice follows |

### 3.3 IdP integration checklist (identity governance)

Completed against the contract in `security_admin_identity` (validated locally with fixtures, `test_security_admin_identity.py`).

| # | Item | Customer action | Accepted when |
|---|---|---|---|
| 1 | Trusted issuer and audience | Supply the exact `iss` (https) and a dedicated audience for Panasa security administration | Assertions with another issuer or audience are refused |
| 2 | Signature and permitted algorithms | Sign with ES256 (P-256) or RS256 (≥ 2048-bit) | `none`, HMAC, other curves, weak RSA and type/algorithm mismatches are refused |
| 3 | Signing-key rotation | Publish keys as a JWKS with `kid`, `use=sig`; document the rotation overlap | During overlap both keys verify; after removal the old `kid` is refused (`keys_from_jwks`); private material or encryption keys in the set are refused |
| 4 | Expiry and replay | Short-lived assertions (`exp`), unique `jti` per assertion | Expired (beyond 60 s skew) refused; a reused assertion refused by the database (single-use record) |
| 5 | MFA assurance mapping | Map IdP `amr` values to `webauthn`/`totp`/`smartcard`/`push`; set required `acr` | No mapped MFA value or insufficient `acr` refused; `auth_time` at most 10 minutes old (database: 15) |
| 6 | Individual identity | Emit a person claim (HR/employee id), `account_type=individual`; supply the shared-account deny list | Shared, ambiguous or deny-listed identities refused; one IdP subject is one person with one active login |
| 7 | Tenant/environment authorisation | Emit the scope claim `<tenant>/<environment>` per administrator | Registration only for a granted scope; actions only in scope |
| 8 | Provisioning separation of duties | Run registration only as `panasa_provisioner` (identity governance), never by security administration | The provisioner cannot request or approve; administrators cannot register, deregister or register exporters |
| 9 | Audit correlation | Retain IdP sign-in logs and PostgreSQL connection logs | Each `trust_identity_assertions` row matches an IdP sign-in entry with MFA |

### 3.4 Steps

1. **Destination preflight.** `preflight()` passes; a deliberately misconfigured test bucket (GOVERNANCE default) is refused.
2. **S3 acceptance tests (§3.2).** All PASS.
3. **Migration-role boundary.** `custody_findings()` empty; record the integrity baseline in the bucket; run the monitor: clean.
4. **Identity (§3.3).** Register administrators A and B from real assertions; replay, second login for one subject, missing MFA, stale `auth_time` and shared accounts refused; the shared bootstrap login has no EXECUTE on the reset functions.
5. **Distribution.** Publish document N; the trust-update job verifies and raises; a workload (Decision Authority, behind a flag) reads the floored trust; an older SSM version is refused.
6. **Export.** `drain`; objects COMPLIANCE-locked and customer-encrypted; an interrupted export resumes without duplicate or gap; the verifier reports `ok`.
7. **Reset rehearsal** (runbook §3): request by A; approval before export refused (`evidence_not_exported`); export; A's self-approval refused; B approves; `awaiting_new_document` refuses everything; a new document above the target raises only after the approval evidence is exported.
8. **Cancellation drill.** Cancel in scope; a second pending request refused; cancelling an approved request refused.
9. **Detection drills (non-production only):** a temporary test principal writes a second version to one key → the verifier reports `conflicting`; the DBA, with the migration credentials, disables and re-enables one evidence trigger → the integrity monitor reports it at its next run. Remove the test principal.

### 3.5 Rollback

The floor is never lowered (recovery is forward, runbook). DB-A rollback is item 7's. Deregister test administrators (EXECUTE revoked with the registration). Compliance-locked objects cannot be deleted: hence the short non-production retention.

### 3.6 Evidence

`f3a_live_report.json`; preflight results; custody findings (empty); the integrity baseline object key and monitor reports; identity refusals with reason codes and the assertion-to-IdP-log matches; history and outbox digests; the bucket object and version listing; verifier and alert messages; the refused-action list; connection-log lines matching history `backend_pid`s; sign-off.

### 3.7 Accepted when

- [ ] All §3.2 tests PASS, including the bucket-policy write-once check.
- [ ] Custody separated; integrity baseline stored externally; both detection drills detected.
- [ ] Every registration traces to a signed assertion with MFA and an IdP log entry; every §3.3 refusal observed.
- [ ] The shared bootstrap login has no effective EXECUTE on the reset functions.
- [ ] The rehearsal's refusals and fail-closed states all occur as specified.
- [ ] Every acknowledged outbox row is in the bucket, locked and customer-encrypted; the verifier reports `ok`.

## 4. C-1 — checkpoint delivery

**Prerequisites:** the customer transport (mirror bucket or sync job) and cadence (C1-D1, C1-D2); the freshness window agreed; a non-production Decision Authority reading from the mirror with the relay login provisioned; the mirror write-only for the publisher and read-only for the relay.

**Steps:**
1. Publish three checkpoints; every manifest reaches the mirror with the same digest; the relay ingests; decisions are made.
2. Stop publication past the window: decisions refused (503).
3. Replay an old manifest: refused (tenant-bound cursor).
4. A conflicting manifest: refused and audited.
5. Restart the relay mid-delivery: no duplicate, no skip.
6. Remove one manifest from the mirror: the gap is detected; decisions stay refused.

**Rollback:** stop the sync job; the Decision Authority stays fail-closed.

**Evidence:** publication log (ids, digests); mirror listing with digests; relay cursor log; refused-decision counts; conflict audit ids.

**Accepted when:** every manifest delivered once with an identical digest; staleness, replay, conflict and gaps refuse decisions (conflict audited); a restart neither duplicates nor skips.

## 5. F-3T — customer authorisation integration

**Prerequisites:** a customer adapter for `CurrentAuthorizationSource` (read-only, tenant-scoped, fails closed); an availability target and acceptance of refusal on unavailability; a disposable customer test database with 0024 active and the disposable marker.

**Steps:**
1. Harness contract tests against the adapter (`test_standard_recovery.py` cases).
2. The F3T-E1 process suite in the disposable environment (eight cases, revocation-after-check, start-up checks).
3. Revoke a real test user between crash and restart: nothing is sent.
4. Make the adapter unavailable: recovery refused, error class logged.

**Rollback:** `PANASA_RECOVER_STANDARD_RUNS` unset (default off); drop the disposable database.

**Evidence:** contract and process results with full logs (`PANASA_TEST_EVIDENCE_DIR`); the external system's received-call log.

**Accepted when:** all tests pass with the real adapter; nothing reaches the external system after revocation and the recovered run is audited as an error; unavailability refuses; automatic recovery is not enabled anywhere persistent.

## 6. T12 — backup and restore

**Prerequisites:** customer KMS keys for storage, snapshots and dumps (policies deny Panasa principals); the backup bucket (SSE-KMS customer key, TLS-only, versioned, backup/restore roles only); the read-only backup role (`verify-full` TLS); retention and the GDPR backup procedure agreed; an isolated restore environment; superuser custody documented.

**Steps:**
1. Back up with the backup role; confirm SSE-KMS with the customer key.
2. Restore into the isolated environment as the master user; re-apply grants.
3. T12 checks on the restore: schema; audit event count; tenant isolation; expiry at read; tombstones; the backup role is read-only.
4. Compare trust floors per tenant and environment with the source; a lower restored floor is never cut over.
5. Run the evidence-integrity monitor on the restore against the stored baseline (if 0025 is active).
6. Let a test backup expire; confirm deletion.

**Rollback:** drop the isolated restore.

**Evidence:** encryption metadata; restore summary; check results; floor comparison; monitor report; retention deletion record.

**Accepted when:** every backup customer-key encrypted and TLS-only; all checks pass; no restored floor lower than the source's; expiry deletes as configured.

## 7. DB-A — migrations 0024 and 0025

**Prerequisites:**
- the accepted release commit and its pinned gated checksums (`migrations.GATED`) in the change ticket; 0025 was revised in place before any persistent activation, and the checksum at the accepted commit is authoritative;
- schema exactly 0001–0023 with matching checksums; no Panasa process connected; a change window;
- item 6 passed (verified backup procedure) and an isolated rehearsal copy;
- the allowlist of expected privilege and data changes (`deploy/local/privilege_inventory_0024_0025.py`; evidence `n1_privileges_before_after.txt`);
- the migration credentials held by the DBA, used only by the migration job (N2).

**Steps:**
1. Preflight: schema and checksums; release compatibility.
2. Full privilege inventory (effective, inherited, direct ACLs, policies, default privileges).
3. Backup, verified by restore into a disposable copy.
4. Rehearsal on the copy: `panasa-db migrate --activate run_recovery_identities --activate trust_version_floor`; diff against the allowlist; anything outside it stops the procedure.
5. Apply on the target; the post-apply diff must equal the rehearsal's.
6. Post-checks: history 1–25; records unchanged; tenant isolation; no effective reset EXECUTE for the shared security-administration login; no administrator registered yet.
7. Capture the evidence-integrity baseline (operations login) and store it in the immutable logging bucket (item 3 destination; until it exists, a customer-controlled write-once store).

**Rollback:** restore the verified pre-activation backup (non-production); for production, restore plus a release pin, approved in advance.

**Evidence:** preflight, inventory, rehearsal and apply diffs (digests); post-checks; backup verification; the baseline digest and its storage location.

**Accepted when:** checksums equal the accepted commit's; apply diff equals rehearsal diff and both are within the allowlist; post-checks pass; baseline stored outside the database; automatic recovery still disabled.

## 8. Real-VPC end to end

**Prerequisites:** a non-production VPC account; items 1, 2, 4 and 6 passed; VPC flow logs; the egress allowlist agreed (R17); a separate approval.

**Steps:**
1. Deploy through the customer pipeline (no manual apply).
2. Egress: every non-allowlisted destination refused (attempt list from the egress guard tests).
3. Endpoints: SSM, KMS, DynamoDB and S3 only through VPC endpoints; no NAT path for workloads.
4. mTLS: the Decision Authority refuses a client without a valid certificate; certificates rotate without downtime.
5. Isolation: the runtime cannot reach the Decision Authority's database or keys; the migration role's network path is limited to the database.
6. The delivery transport (item 4) and the audit export (item 3) work over the endpoints.

**Rollback:** the pipeline's previous release, or destroy in non-production.

**Evidence:** reachability matrix; flow-log samples of refused egress; certificate rotation log; pipeline run ids.

**Accepted when:** every non-allowlisted attempt refused and logged; AWS APIs only through endpoints; mTLS refusal and zero-downtime rotation shown; isolation holds.

## 9. H-6 and O1

**Prerequisites:** written O1 authorisation from the UI owner naming the screens in scope (wizard role, sub-agent panel, orchestration, test, run trace); items 1, 2, 7 and 8 passed; the orchestrator acceptance gates agreed (`DECISIONS_AND_CONFLICTS.md`, H-6 and Stage C).

**Steps:**
1. Panasa implements only the authorised UI changes (no redesign).
2. Playwright end-to-end tests plus a recorded walkthrough by the UI owner: one orchestrator with two specialists created, tested and deployed; routing and delegation trace visible; auditors read-only; delegation acceptance never automatic.
3. The orchestrator acceptance gates on the production-grade composition (LangGraph, Bedrock after preflight, PostgreSQL stores).
4. Only then, request the H-6 lift as a separate approval.

**Rollback:** the previous UI release; H-6 stays enabled, so orchestrators remain refused at runtime.

**Evidence:** the O1 authorisation; Playwright results; walkthrough reference; gate results; the H-6 lift approval (if requested).

**Accepted when:** O1 authorisation on file before any protected-UI change; walkthrough and tests signed off; all gates pass; H-6 lifted only by a separate recorded approval.

---

## Local pre-check (optional)

Before items 1, 2 and 3, the AWS-dependent adapters can be exercised locally against the official AWS Emulator (`D16C_AWS_EMULATOR_LOCAL_TESTING.md`). Emulator results are never acceptance evidence for any item in this plan.

## Remaining after this plan

- K-1 and K-2 wiring into services behind flags (separate approvals); trust v2 stays disconnected until then.
- DB-A for production (item 7, second approval).
- Persistent enablement of F-3T recovery: not requested.
- S-15: the least-privilege Panasa deploy role.
- Migration-role ownership of the evidence objects: unchanged; any change needs its own architecture decision (K2E2-N2).
