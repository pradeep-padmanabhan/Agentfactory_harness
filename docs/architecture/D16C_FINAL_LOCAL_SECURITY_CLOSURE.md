# Final local security closure and customer acceptance handoff

**Date:** 2026-11-13/14. **Base:** `35d6a28`. **Branch:** `p0/runtime-delegation-slice` (local commits only).

**Instruction:** "Final Local Security Closure and Customer Acceptance Handoff", priorities 1–5.

**Not done, as instructed:**
- no push, merge, release, AWS apply, persistent database migration, protected UI change or live customer integration;
- 0024 and 0025 applied only to **disposable** databases;
- automatic recovery not enabled; trust v2 not connected to services;
- no AWS contact: the S3 adapter and verifier were exercised against in-process emulation (moto) only.

**Still open:** K-1, K-2, C-1, PV-K1, H-6, O1, DB-A and real-VPC validation. **Not claimed:** production readiness.

**Migration 0025 was revised in place again and re-pinned** (`migrations.GATED`, sha256 `7d635fb84cc5…`, computed by the loader over normalised line endings). 0025 is gated and has never been applied outside disposable databases; the precedent is recorded in `D16C_F3T_K2_FINAL_LOCAL_HARDENING.md`. 0024 is unchanged (`37b7370bc340…`).

---

## 1. P1 — K2E2-N1: no inherited reset EXECUTE for the shared login

**Review.** Effective EXECUTE on the four reset functions (request, approve, cancel, `register_trust_updater`) was checked for direct grants, PUBLIC and inherited role grants:
- **PUBLIC:** already revoked in 0025, and the schema's default privileges revoke function EXECUTE from PUBLIC (0001).
- **Direct grants:** none before this change, other than the owner.
- **Inherited:** 0025 granted the four functions to the group `panasa_secadmin`. The shared bootstrap login `panasa_secadmin_login` is a member (`initdb/10_roles.sh`), so it inherited EXECUTE. The SECURITY DEFINER bodies refused it at runtime (`_secadmin_person`), but the privilege existed.

**Change (gated 0025 only):**
- The four functions are no longer granted to `panasa_secadmin`.
- `register_security_administrator` (provisioner only) grants them to the registered individual login. `deregister_security_administrator` revokes them.
- The identity check in the SECURITY DEFINER bodies is kept as a second barrier: EXECUTE granted outside registration (for example by a superuser) is still refused (`not an individually registered security administrator`).

**Not changed:**
- `initdb/10_roles.sh`. The shared login keeps its group membership, its K-2a functions (`set_decision_enforcement`, `decision_authority_readiness`) and read access to the evidence tables. Those are existing, separately approved capabilities.
- Provisioning and migrations: the provisioner keeps exactly its three functions; the migration owner is unchanged.

**Evidence** (`evidence/d16c_final_closure/`):
- `n1_privileges_before_after.txt`: every principal's effective privileges on the 0024/0025 objects, before (`35d6a28`) and after, from a real disposable database. The only EXECUTE change is that `panasa_secadmin_login` lost request, approve, cancel and `register_trust_updater`. The registered individual administrator keeps all four.
- `privilege_inventory_before_n1.json`, `privilege_inventory_after_n1.json` (role names redacted).

**Tests** (`test_trust_reset_governance.py`, real disposable PostgreSQL):
- the shared login, the group and PUBLIC have no effective EXECUTE; every direct grantee is the owner or an active registered login;
- registration grants and deregistration revokes;
- a direct grant alone is still refused by the identity check;
- the shared login's legitimate K-2a functions and evidence reads are unchanged;
- existing refusals now fail with `InsufficientPrivilege` instead of the row check.

## 2. P2 — K2E2-F3a: S3 Object Lock adapter and scheduled verifier

**Module:** `packages/providers-aws/src/panasa_providers_aws/trust_audit_s3.py` (prepared, not wired, `production_ready = False`). It receives an S3 client from the caller and never contacts AWS itself.

| Requirement | As built |
|---|---|
| Object Lock compliance mode | Every `PutObject` sets `ObjectLockMode=COMPLIANCE` and a retain-until date. `preflight` refuses a bucket whose Object Lock is disabled or whose default retention is not COMPLIANCE. Read-back reports the real lock mode, and the exporter refuses anything but COMPLIANCE |
| Customer-controlled retention and encryption | `AuditDestination` takes the customer's retention minimum (at least one day; exporter default 7 years) and KMS key, which must be in the logging account. Every write uses SSE-KMS with that key; preflight requires it as the bucket default; read-back refuses an object under any other key |
| Idempotent naming and content verification | Key `panasa-trust-audit/<tenant>/<env>/<seq:012d>-<digest>.json`. Before writing, the adapter checks that the key digest equals the digest and that `sha256(prev_digest ‖ body)` equals it. Writes are `If-None-Match: *` with a SHA-256 checksum. Read-back recomputes content checksum, chain digest and key digest |
| Retention confirmed before acknowledgement | The exporter acknowledges only after read-back shows COMPLIANCE and a retain-until at least one day ahead (unchanged rule, now fed by the real object metadata) |
| Missing, conflicting or altered records | Verifier findings: `missing` (acknowledged but absent; delete marker), `altered` (content or chain mismatch), `conflicting` (two digests for one sequence; a shadowing second version), `chain_gap` (broken link; missing genesis), `not_locked`, `retention_insufficient`, `encryption_mismatch`, `unexpected_key` |
| Durable retry and recovery | The durable state is the database outbox. `drain` repeats passes with exponential backoff for transient alerts only (`outbox_unavailable`, `destination_unavailable`, `acknowledgement_failed`). Integrity alerts stop at once for a person to decide. A restart resumes from the first unacknowledged row without duplicates |
| Independent audit custody | Every request carries `ExpectedBucketOwner` (the logging account). `AuditDestination` refuses a logging account equal to the workload account. `iam_policies()` gives the exporter write-once and read-back only, the verifier read only, and denies both any delete, retention bypass, legal hold, or lock, versioning, encryption, lifecycle or policy change. The bucket policy allows writes by the exporter role only, over TLS only, and with the customer key only |
| Fail-closed reset approval | Unchanged database policy: no approval and no exit from `awaiting_new_document` without acknowledged evidence. The adapter runs preflight before its first write or read, so a misconfigured destination raises `destination_misconfigured` and nothing is acknowledged |

**Exporter changes** (`trust_audit_export.py`):
- `prev_digest` is stored with every object, so the verifier can recheck the chain from the bucket alone;
- store calls run off the event loop;
- a store may name `destination_misconfigured`;
- `drain` was added.

**Found and fixed while testing:** a store configured with the wrong customer key still wrote, because preflight was optional. Preflight is now mandatory before first use.

**Tests:**
- `tests/test_trust_audit_s3.py`: 17 tests on moto (`f3a_s3_adapter_verifier_tests.txt`), covering custody and key validation, preflight, write-once, compliance deletion refusal, checksum and encryption, refusal of inconsistent evidence before writing, shadowing detection, every verifier finding, tenant separation, IAM least privilege, and three end-to-end runs of the **real exporter** against the adapter (interruption, retry and recovery; conflict and misconfiguration; outage with backoff).
- The end-to-end tests load the exporter from its source file. Its two database imports, unused by the exporter class, are stubbed because `providers-aws` does not depend on asyncpg; the same exporter is tested against the real PostgreSQL outbox in `providers-postgres`.
- The chain rule copy is pinned by the same vector in both packages.
- **Emulation limit:** moto does not enforce `ExpectedBucketOwner`. The tests assert it is sent on every adapter call; enforcement is verified in acceptance package 3.

IAM templates as data: `f3a_iam_policy_templates.json` (example account ids).

## 3. P3 — K2E2-F4a: identity-provider integration contract

**Module:** `packages/providers-postgres/src/panasa_providers_postgres/security_admin_identity.py` (optional extra `identity`: cryptography 50.0.0, the version the Harness and `providers-aws` already pin). Tested with locally generated keys only.

**The contract (customer-owned values):**

| Requirement | Enforcement |
|---|---|
| Individual administrator identity | Person claim required (an HR or employee id), exactly one value; `account_type` must be `individual`; customer deny list for shared persons or subjects |
| MFA enforced by the IdP | `amr` must contain a customer-mapped MFA value. The database's MFA method comes only from that mapping. `acr` required when configured. `auth_time` at most 10 minutes old (contract) and at most 15 (database) |
| Distinct requester and approver | Database: approval refuses the requester's login and person, and one IdP subject has at most one active login, so a second login for the same subject is refused |
| Tenant/environment binding | Scope claim `<tenant>/<environment>`; the provisioner registers only a granted scope |
| Trusted identity claims | ES256/RS256 signature with the customer IdP's keys; `none`, HMAC, unknown `kid` and `crit` refused; exact issuer; audience; expiry, issued-at and not-before with 60 s skew; `jti` required |
| Shared or ambiguous identities rejected | The cases above, plus database refusal of: a subject already bound to another login or person; a login re-bound to another subject; a reused assertion |
| Audit correlation | `trust_identity_assertions` (append-only, single use): issuer, assertion id, sha256 of the assertion, subject, login, scope, auth time. History records the assertion id. Correlate with the IdP sign-in log (assertion id, `sid`) and with the PostgreSQL connection log (history `backend_pid`) |

**No manual MFA flags:**
- `PgSecurityAdminProvisioner.register` accepts only a `VerifiedAdminIdentity`, which only `verify_admin_assertion` creates; a forged object is refused.
- The database requires an assertion id, a well-formed sha256 and a fresh authentication time, and refuses a reused assertion.
- The database still cannot verify a signature. Production evidence is the retained assertion plus the IdP's sign-in log (finding K2E2-F4a stays open for acceptance).

**Database changes (gated 0025):**
- `register_security_administrator` takes two more parameters (assertion id and sha256);
- new table `trust_identity_assertions` (append-only trigger, RLS, read by security administration);
- unique active (issuer, subject);
- a freshness check (15 minutes).

**Tests:** `tests/test_security_admin_identity.py`, 35 tests:
- valid ES256 and RS256 assertions;
- 24 refusal cases (signature, key, algorithm, issuer, audience, expiry, future issue, stale or missing `auth_time`, missing `jti`, no MFA, insufficient `acr`, shared or missing account type, missing or ambiguous person, deny-listed person or subject, missing or invalid scope, malformed);
- tampered payload; critical header; contract validation;
- on a real disposable database: registration and correlation, an ungranted scope, single use, one subject versus two logins or people, a stale or missing assertion reference, the append-only assertion record, and a forged identity object.

## 4. P4 — customer acceptance handoff

`D16C_CUSTOMER_ACCEPTANCE_PACKAGES.md` was rewritten as nine packages. Each has customer owner and approver, prerequisites, execution steps, rollback, evidence and **acceptance criteria**:

1. PV-K1 real KMS test procedure;
2. D-1 Terraform apply prerequisites;
3. K-2 trust-root distribution and emergency-reset rehearsal (now with destination preflight, IdP registration drills, export interruption and the shadowing detection drill);
4. C-1 checkpoint publication and mirror validation;
5. F-3T current-authorisation integration;
6. T12 backup encryption and restore requirements;
7. **DB-A migration readiness** (new);
8. real-VPC validation;
9. **H-6/O1 UI ownership and acceptance** (new).

## 5. Updated acceptance matrix

| Item | Local status | Customer dependency | Remaining before production | Status |
|---|---|---|---|---|
| **F3T-D3** effective authorisation | Done (`e95613a`) | Customer `CurrentAuthorizationSource` adapter and availability target | Package 5 | Local complete; acceptance open |
| **F3T-E1** local recovery wiring | Done; disposable only | Persistent enablement (not requested) | DB-A; package 5; a separate enablement decision | Local complete; persistent not approved |
| **K2-E1** trust updater | Done | SSM parameter, IAM, trust-update login, KMS roots | K-2 cut-over; DB-A; package 3 | Local complete; acceptance open |
| **K2-E2** emergency reset | F1, F2, F3, F4, N1 closed locally; F3a and F4a implemented | Object Lock destination, IAM, schedule; IdP integration and MFA; two named administrators | Packages 3 and 7 | **Local complete; acceptance open** |
| **K2E2-N1** shared login EXECUTE | **Closed locally** | none | Confirmed in package 7 post-checks | Closed locally |
| **K2E2-F3a** S3 adapter and verifier | **Implemented; emulation only** | Bucket in a separate logging account, KMS key, IAM, schedule | Package 3 | Acceptance open |
| **K2E2-F4a** identity contract | **Implemented; local keys only** | Customer IdP claims, keys, `amr` mapping, deny list; IdP log retention | Package 3 | Acceptance open |
| **DB-A** 0024/0025 persistent | Gated; disposable only | Approval; backup; rehearsal | Package 7 (non-production, then production) | OPEN |
| **T12** backup | Local proof | KMS, retention, GDPR procedure, superuser custody | Package 6 | Conditionally approved; open |
| **PV-K1** real KMS | Emulated validator | Target account, profiles, key approval | Package 1 | OPEN |
| **D-1** Terraform apply | IaC validated | State backend, deploy role (S-15), plan approval | Package 2 | OPEN |
| **C-1** checkpoint delivery | Local, DB-backed | Transport, cadence, mirror | Package 4 | OPEN |
| **H-6** orchestrator refusal | Enabled | Approval of the lift after the gates | Package 9 | OPEN (H-6 stays enabled) |
| **O1** orchestrators in the UI | API only | UI owner's authorisation | Package 9 | OPEN (blocked) |
| **Real-VPC** | Not started | Non-production VPC account; approval | Package 8 | OPEN |

## 6. Findings

| Id | Finding | Status |
|---|---|---|
| K2E2-N1 | Shared login inherited reset EXECUTE | **Closed locally** |
| K2E2-F3a | S3 Object Lock adapter and verifier | **Implemented, emulation only.** Open for acceptance: the customer bucket, IAM, schedule, and real enforcement of `ExpectedBucketOwner` |
| K2E2-F4a | MFA and person attested, not database-verifiable | **Contract implemented.** Open for acceptance: the customer IdP integration. The database still cannot verify signatures; the evidence is the assertion and the IdP log |
| K2E2-N2 (new) | The evidence tables are append-only against every role except the owner (`panasa_migrator`) and superusers. The owner can disable its own triggers or TRUNCATE (row triggers do not fire on TRUNCATE) | **Open, documented.** The same class as "not superuser-proof". Mitigation: the migration login is used only by the migration job (connection limit 2, customer DBA custody); detection by the exporter's chain check and the external immutable copy. A TRUNCATE guard would add little while the owner can drop triggers; not changed without a decision |
| P5-R1 | Class of the transient start-up exception in the first F3T-E1 run | Open (unchanged) |

## 7. Validation

### 7.1 Focused security tests (before the gate)

| Suite | Result |
|---|---|
| providers-postgres: reset governance, recovery identity and floor, audit export, identity contract, migrations | 100 passed |
| decision-authority: `test_trust_updater_pg.py` (K2-E1 with N1 and F4a) | 12 passed |
| providers-aws: full suite (includes `test_trust_audit_s3.py`, 17) | 316 passed, 5 skipped (live tests, opt-in) |
| Static checks for the touched packages (ruff, format, mypy) | Clean |

### 7.2 Failures preserved (`evidence/d16c_final_closure/failed_attempts/`)

1. **Development-time, fixed before evidence runs:**
   - the wrong-key store that still wrote (§2);
   - two test bugs: an assertion over my own direct S3 calls, and a helper ignoring the tenant;
   - a drain test fake that ran past its script;
   - lint (raw-string match, exception naming, `__all__` order);
   - my first privilege summary parsed the inventory JSON wrongly; it was regenerated from the correct fields.
2. **Gate attempt 1** (`gate_attempt1_*`): `providers-local` `test_the_postgres_backend_is_never_imported_by_default` failed with exit code 3221226091 (`0xC000026B`, STATUS_DLL_INIT_FAILED) from a bare `python -c` subprocess, with empty output. Re-run in isolation: 3 of 3 passed. Environmental, during the end of the previous session.
3. **Gate attempt 2** (`gate_attempt2_database_down/`): no test ran; the local PostgreSQL was unreachable because Docker Desktop was not running after a host restart. Docker was started; the local stack restarted healthy.

### 7.3 Gate

`deploy/local/run_gate.py`, attempt 3: **ALL GATES PASSED (including tracing-on)**. Started 2026-11-14T15:57:50Z; no host stall; cleanup before and after dropped nothing. Evidence: `evidence/d16c_final_closure/gate/` and `gate_console.txt`.

| Package | Result |
|---|---|
| runtime-core | 1608 passed |
| rag-engine | 65 passed |
| agent-harness | 638 passed, 3 skipped |
| model-gateway | 109 passed |
| providers-local | 107 passed |
| providers-aws | 316 passed, 5 skipped (+17 F3a) |
| langgraph-adapter | 42 passed |
| runtime | 144 passed (31 min) |
| decision-authority | 311 passed |
| control-plane | 200 passed, 1 skipped |
| providers-postgres | 602 passed (+43 for N1, F3a exporter and F4a) |
| harness-on-LangGraph, tracing off | 641 passed; 585 graph invocations, 0 outbound attempts |
| harness-on-LangGraph, tracing on | 332 failed, all explained by refusal (0 unexplained); 309 passed |

Static checks (ruff check, ruff format --check, mypy) passed for every package.

## 8. Remaining customer dependencies

1. **DB-A:** approval, backup and rehearsal for 0024/0025 (package 7), non-production then production.
2. **F3a:**
   - a bucket in a separate logging account (Object Lock COMPLIANCE default, versioning, SSE-KMS customer key);
   - review and application of the IAM and bucket policies;
   - the verifier schedule and alert routing;
   - an approved retention period.
3. **F4a:**
   - the IdP issuing signed assertions with the contract claims;
   - its public signing keys, `amr` mapping, `acr` and deny list;
   - IdP and PostgreSQL connection log retention;
   - two named administrators.
4. **K-2 rehearsal** (package 3), after packages 1, 2 and 7.
5. **F-3T:** the customer `CurrentAuthorizationSource` adapter (package 5).
6. **Unchanged:**
   - PV-K1 target account (package 1);
   - D-1 apply approval and S-15 (package 2);
   - C-1 transport, cadence and mirror (package 4);
   - T12 KMS, retention, GDPR and custody (package 6);
   - a real-VPC account (package 8);
   - the O1 UI owner authorisation and the H-6 lift decision (package 9).
