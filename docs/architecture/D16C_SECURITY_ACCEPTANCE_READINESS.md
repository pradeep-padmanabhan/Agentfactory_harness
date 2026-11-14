# Final security acceptance readiness

**Date:** 2026-11-14. **Base:** `5c2429c`. **Branch:** `p0/runtime-delegation-slice` (local commits only).

**Instruction:** "Final Security Acceptance Readiness", priorities 1–4 and validation.

**Not done, as instructed:**
- no push, merge, release, AWS apply, persistent migration, protected UI change or customer integration;
- the real-AWS acceptance tests were written and are skipped without customer configuration; they were **not run**;
- IdP work used local fixtures only;
- automatic recovery stays disabled; trust v2 stays disconnected;
- migration ownership is unchanged.

**No migration change this round:** 0024 and 0025 are byte-identical to `5c2429c`.

**Still open:** K-1, K-2, C-1, PV-K1, H-6, O1, DB-A and real-VPC validation. **Not claimed:** production readiness.

---

## 1. P1 — K2E2-N2: the migration-role boundary

### 1.1 The boundary as it is

`panasa_migrator` owns the `panasa` schema objects, including every 0025 evidence table and function. As owner it can disable or drop triggers, TRUNCATE (row triggers do not fire), alter tables, add rules or policies, replace functions and grant privileges. PostgreSQL offers no way to prevent this for the owner (or a superuser) from inside the database, and changing ownership needs a separate architecture decision. **So the boundary is: prevent what the database can prevent for everyone else; detect what the owner can do; keep independently verifiable evidence outside its reach.**

| Requirement | How it is met | Tested by |
|---|---|---|
| Migration credentials separate from runtime credentials | `panasa_migrator` is a LOGIN of its own (no superuser, CREATEROLE or BYPASSRLS; connection limit 2), member of no runtime, Factory, decider, relay, security-administration, provisioning or operations group; no other non-superuser role can act as it | `test_the_migration_role_holds_no_runtime_admin_or_exporter_capability` |
| No access from the migration role to external immutable audit administration | Database: it cannot acknowledge outbox rows (exporter only), register exporters or administrators (provisioning only), or request resets (individual administrators only). AWS: `custody_findings()` requires the migration IAM role to be neither exporter nor verifier and outside the logging account, and the bucket policy statement `MigrationRoleNoAccess` denies it every S3 action on the bucket | Same test; `test_custody_separates_the_migration_role_from_audit_custody`; `test_the_bucket_policy_denies_the_migration_role_everything`; live `test_04` (prepared) |
| Detect unauthorised trigger changes | Live check: every evidence trigger exists and is enabled; the fingerprint includes each trigger's definition and enabled state | disabled trigger; dropped trigger; added trigger |
| Detect table truncation | No row-level trace exists, so it is detected by consequence: history ↔ outbox cross-checks, floors/requests/revocations without history, and continuity against the external copy (missing records; identity reset) | outbox truncation; `RESTART IDENTITY`; history truncation; complete wipe of all evidence tables |
| Detect schema modifications | A structural fingerprint compared with a baseline captured after activation: columns, constraints, indexes, RLS flags and policies, rules, ownership, function definitions, SECURITY DEFINER flags and settings, grants (normalised to principal classes, so legitimate registrations do not alarm; a grant to any other principal is `unexpected_grantee`) | `ALTER FUNCTION`, `CREATE OR REPLACE` of a guard, `ADD COLUMN`, `NO FORCE ROW LEVEL SECURITY`, `CREATE RULE`, a grant to an unregistered principal |
| Detect a hidden update (disable trigger, update, re-enable) | `history_diverges_from_outbox`: each history row's `to_jsonb` text must equal its outbox body | `test_an_update_hidden_by_re_enabling_the_trigger_is_detected` (the ONLY finding is the divergence: structure is back to baseline) |
| Preserve independently verifiable external evidence | The outbox chain in the customer's Object Lock bucket (F3), plus the integrity baseline stored there at activation; both are outside the migration role's reach; the verifier re-derives the chain from the bucket alone | `test_complete_wipe_is_still_detected_by_the_external_copy`; F3a tests |

**Module:** `packages/providers-postgres/src/panasa_providers_postgres/evidence_integrity.py` (`EvidenceIntegrityMonitor`, run as the read-only operations login; reports subjects and codes, never row content).

**Tests:** `tests/test_evidence_integrity.py`, 19 on disposable databases (a fresh database per destructive test), evidence `n2_tamper_detection_tests.txt`. They also prove:
- an untouched trail is clean, and a registration after the baseline does not alarm;
- the fingerprint is the same on two fresh databases, apart from grantee classes added by registrations;
- the monitor's login cannot write;
- the baseline round-trips through its external form.

### 1.2 Limits (stated, not hidden)

- **Detection is periodic.** Disabling a trigger and re-enabling it with no data change in between leaves nothing to detect; any data change made meanwhile is detected (divergence or external continuity).
- **The baseline must stay outside the database.** If an attacker can rewrite both the database and the stored baseline, structural changes can be hidden. This is why the plan stores it in the immutable bucket (item 7 step 7).
- **The monitor trusts the operations login's view.** It is read-only. Its results can be reproduced independently: the verifier works from the bucket, and the fingerprint is recomputable by any read-only login.
- **PostgreSQL upgrades** can change catalog rendering (for example `pg_get_functiondef`). Recapture the baseline after an approved upgrade, with the diff reviewed.

## 2. P2 — S3 acceptance readiness (prepared, not executed)

**Prepared tests:** `packages/providers-aws/tests/test_trust_audit_s3_live.py`, seven tests, skipped without `PANASA_F3A_LIVE_CONFIG`.
- They use customer credential profiles for the exporter, verifier, migration role, an outsider and an alert reader, through `_sdk.acceptance_client_for_profile`, which only allows s3, kms, sns, sqs and sts.
- They write a three-record chain under a per-run acceptance tenant.
- They write `f3a_live_report.json`, with PASS/FAIL per criterion and no bodies.

The mapping from requirement to test is in `D16C_CUSTOMER_ACCEPTANCE_PLAN.md` §3.2:
- Object Lock compliance: `test_01`, `test_02`;
- cross-account bucket-owner enforcement: `test_03`;
- customer KMS key permissions: `test_04`;
- object version integrity: `test_05`;
- retention enforcement: `test_06`;
- scheduled verification, alert delivery and recovery: `test_07`.

**New this round, tested locally on moto:**
- **`ScheduledVerification`:** one run over every chain; a sanitised SNS alert (codes, sequence numbers and counts, no bodies) when a chain fails; a `recovered` notice when it is clean again; quiet when healthy. An undeliverable alert raises and is not recorded as sent, so the next run alerts again. Tests: SNS→SQS delivery, repeat alerting, recovery, then silence; delivery failure.
- **Bucket policy `RequireWriteOnce`:** denies any `PutObject` without `If-None-Match`, so even the exporter role cannot add a shadowing version. **Assumption:** the `s3:if-none-match` condition key (AWS conditional-write enforcement). moto cannot check bucket policies; the live `test_05` verifies it, and acceptance must not pass without it.
- **`custody_findings()` and `MigrationRoleNoAccess`** (§1).

**Local results:** `test_trust_audit_s3.py`, 21 passed. The live module shows 7 skipped (`f3a_s3_local_and_live_prepared_tests.txt`). IAM templates including the migration deny: `f3a_iam_policy_templates.json`.

## 3. P3 — identity-provider acceptance readiness (local fixtures)

**Checklist:** `D16C_CUSTOMER_ACCEPTANCE_PLAN.md` §3.3, nine items for the customer's identity governance.

**New:** `keys_from_jwks` turns the IdP's published JSON Web Key Set into the contract's keys, so signing-key rotation is a contract update with the new set. It refuses:
- private key material;
- encryption-use keys;
- other key types or curves;
- RSA keys below 2048 bits;
- a key whose `alg` doesn't match its type;
- duplicate `kid`s.

| Item | Validated by (`test_security_admin_identity.py`, 51 passed) |
|---|---|
| Trusted issuer and audience | Wrong issuer and wrong audience refused; contract requires https and a non-empty audience |
| Signature and permitted algorithms | ES256 and RS256 accepted; bad signature, `none`, HS256, key/algorithm mismatch, weak RSA in the contract, tampered payload, `crit` header refused |
| Signing-key rotation | Overlap: old and new `kid` both verify; after rotation the old `kid` is refused; RSA set accepted; 11 JWKS refusal cases |
| Token expiry and replay protection | `exp` within 60 s skew accepted, beyond refused; `nbf` boundary; future `iat`; stale or missing `auth_time`; missing `jti`; database single use of an assertion (replay refused, even for the same login) |
| MFA assurance mapping | Unmapped `amr` (including a generic `mfa`) refused; first mapped value chosen; missing or insufficient `acr` refused; contract refuses mapping to a non-database method and an age above the database limit |
| Individual identity | Shared or missing account type, missing or multiple person values, deny-listed person or subject refused; database refuses one subject for two logins or people and a login re-bound to another subject |
| Tenant/environment authorisation | Missing or invalid scope claim refused; the provisioner refuses an ungranted scope |
| Provisioning separation of duties | The provisioner is not a security-administration member and cannot request or approve; an administrator cannot deregister administrators or register exporters; only the provisioner registers (earlier tests); the provisioner accepts only a verified identity object |

## 4. P4 — consolidated customer acceptance plan

`D16C_CUSTOMER_ACCEPTANCE_PLAN.md` replaces the packages document. For all nine items it gives the customer owner and approver, prerequisites, steps, rollback, evidence and acceptance criteria. Execution order:

1. **Wave 1:** PV-K1 and T12.
2. **Wave 2:** D-1 (needs PV-K1) and DB-A non-production (needs T12).
3. **Wave 3:**
   - K-2 (needs PV-K1, D-1 and DB-A, plus the S3 destination and the IdP integration);
   - C-1 (needs D-1);
   - F-3T (needs DB-A's 0024, in a disposable environment).
4. **Wave 4:** real-VPC (needs PV-K1, D-1, C-1 and T12).
5. **Wave 5:** H-6/O1 (needs PV-K1, D-1, DB-A, real-VPC and O1 authorisation).
6. **Then** the production approvals, each separate.

## 5. Findings

| Id | Finding | Status |
|---|---|---|
| K2E2-N2 | The migration role owns the evidence objects and can tamper | **Detected, not prevented**, as instructed. Monitor, external baseline and immutable copy; custody separated on AWS. Ownership change needs a separate decision. Limits in §1.2 |
| K2E2-F3a | Customer bucket, IAM, schedule; real `ExpectedBucketOwner` enforcement | Acceptance tests prepared, not run |
| F3a-A1 (new) | `RequireWriteOnce` assumes the `s3:if-none-match` bucket-policy condition key | Verified only by live `test_05`; acceptance must not pass without it |
| K2E2-F4a | The database cannot verify signatures; the evidence is the assertion and the IdP log | Checklist ready; customer integration open |
| N2-L1 (new) | The integrity baseline must be recaptured after a PostgreSQL upgrade | Documented in the plan (item 7) and §1.2 |
| P5-R1 | Class of the transient start-up exception in the first F3T-E1 run | Open (unchanged) |

## 6. Validation

### 6.1 Focused security tests

| Suite | Result |
|---|---|
| providers-postgres: evidence integrity, identity, reset governance, recovery identity and floor, audit export, migrations | 135 passed |
| providers-aws: full suite | 320 passed, 12 skipped (the 7 new live tests plus 5 earlier opt-in live tests) |
| decision-authority: `test_trust_updater_pg.py` | 12 passed |
| Static checks for touched packages | Clean |

### 6.2 Failures preserved

Development-time, fixed before the evidence runs:
- `tgenabled` came back as bytes, so every trigger looked disabled (fixed in the monitor by casting to text);
- a test helper parsed the store's file names wrongly (the key ends in `.json` and the file adds `.json`), which made every external record look replaced;
- the live-test sequence base had 13 digits against the 12-digit key field, and reruns would have reused one tenant chain (fixed: an 11-digit base, a per-run tenant);
- lint (line length, import order, list concatenation);
- my first evidence-capture command failed on an unquoted path with spaces.

Gate attempt 1 (invalid, host stall): see §6.3.

### 6.3 Gate

`deploy/local/run_gate.py`, attempt 2: **ALL GATES PASSED (including tracing-on)**. Started 2026-11-14T18:04:11Z; cleanup before and after dropped nothing. Evidence: `evidence/d16c_security_acceptance_readiness/gate/` and `gate_console.txt`.

| Package | Result |
|---|---|
| runtime-core | 1608 passed |
| rag-engine | 65 passed |
| agent-harness | 638 passed, 3 skipped |
| model-gateway | 109 passed |
| providers-local | 107 passed |
| providers-aws | 320 passed, 12 skipped (7 new live acceptance tests skipped by design) |
| langgraph-adapter | 42 passed |
| runtime | 144 passed |
| decision-authority | 311 passed |
| control-plane | 200 passed, 1 skipped |
| providers-postgres | 637 passed (+35: N2 integrity, IdP checklist) |
| harness-on-LangGraph, tracing off | 641 passed; 585 graph invocations, 0 outbound attempts |
| harness-on-LangGraph, tracing on | 332 failed, all explained by refusal (0 unexplained); 309 passed |

Static checks (ruff check, ruff format --check, mypy) passed for every package.

**Attempt 1 was declared INVALID by the runner** (host stall of 370 s from 2026-11-14T17:30:32Z): its only failure, `test_parent_crash_is_recovered_without_re_execution_on_postgres[local]`, was a database timeout inside the stall, in code this round did not touch. Preserved under `failed_attempts/gate_attempt1_host_stall_*`.

## 7. Remaining approval dependencies

1. **Item 7 (DB-A):** approval, backup and rehearsal; the migration credentials in DBA custody; the integrity baseline stored externally.
2. **Item 3 (K-2):**
   - the logging-account bucket with COMPLIANCE default retention, versioning and a customer KMS key;
   - the reviewed IAM and bucket policies, including `MigrationRoleNoAccess` and `RequireWriteOnce`;
   - the verifier and integrity-monitor schedules with SNS alerting;
   - credential profiles for the live S3 tests;
   - the IdP checklist (issuer, audience, JWKS, `amr`/`acr` mapping, person and scope claims, deny list, log retention);
   - two named administrators;
   - the K2-G1 and K2-D1 decisions.
3. **Item 5 (F-3T):** the customer `CurrentAuthorizationSource` adapter.
4. **Unchanged:**
   - item 1, the PV-K1 target account;
   - item 2, the D-1 plan approval and S-15;
   - item 4, the C-1 transport, cadence and mirror;
   - item 6, T12 KMS, retention, GDPR and custody;
   - item 8, a real-VPC account;
   - item 9, the O1 authorisation and the H-6 lift decision.
5. **Separate architecture decision, if wanted:** a change of evidence-object ownership (for example a dedicated owner role distinct from the migration login).
