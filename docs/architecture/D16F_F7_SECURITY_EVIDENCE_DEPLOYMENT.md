# D16F F7 — Security evidence: deployment integration, exporter and provisioning procedure

> **Status:** IMPLEMENTED LOCALLY AND PREPARED FOR DEPLOYMENT (2026-11-27). Nothing was applied:
> migration 0028 was activated only on disposable local databases; no IAM role was created; no
> Terraform apply; no AWS call. Basis: AR-1124-13 (F7 closure section 4) and AR-1124-14
> (Option A — per-tenant exporter roles; audit exporter worker).
>
> **Emulator vs real AWS:** the end-to-end evidence-delivery test runs on moto and on the AWS
> Emulator. Neither enforces cross-account IAM, KMS key policies or S3 Object Lock COMPLIANCE
> the way AWS does; those are verified only in the customer-account acceptance package.

## 1. Placement and ownership

| Resource | Stack | Owner (applies it) | Protection from the workload pipeline |
|---|---|---|---|
| Immutable audit evidence bucket + KMS key + verifier | `environments/nonprod/logging` (`modules/audit_bucket`) | Logging-account pipeline role, **creation only** | The bucket policy (`ProtectRetentionControls`) denies every principal except the named retention admin any deletion, Object Lock/versioning/encryption/lifecycle change or policy change. The workload pipeline cannot reach the logging account (its apply role cannot assume roles). **Accepted** (AR-1124-13) |
| Revocation ledger | `environments/nonprod/security-evidence` (`modules/revocation_ledger`) | Customer **security-bootstrap** role only | `apply_logging.json.tpl` denies the logging pipeline every ledger change (`RevocationLedgerOnlyBySecurityBootstrap`, `RevocationLedgerKeyOnlyBySecurityBootstrap`) |
| Evidence alarms (export lag, export failures, reconciliation findings, per tenant) | `security-evidence` (`modules/evidence_monitoring`) | Security-bootstrap role | `EvidenceMonitoringAlarmsOnly`: only `panasa-<env>-evidence-*` alarms, never `DeleteAlarms`/`DisableAlarmActions`; the logging pipeline is denied them |
| Per-tenant exporter identity policies | `security-evidence` **outputs** (`tenant_exporter_policy_json`) | Customer IAM administrator attaches each to that tenant's role | The security-bootstrap role holds no IAM permission (NoEscalation) |
| Per-tenant exporter principals in the bucket and key policies | `logging` (`tenant_exporter_role_arns`) | At creation: logging pipeline; afterwards: **retention admin** (policy changes are reserved to it) | `ProtectRetentionControls` denies `PutBucketPolicy` to every other principal |
| Exporter database identity | PostgreSQL (`tenancy.provision(…, "exporter")` + gated 0028) | Customer platform administrator / provisioning workload | `register_tenant_role` accepts the kind only after 0028 and refuses a login with any other privilege; RLS confines it to its tenant |

## 2. Option A — per-tenant exporter roles (implemented)

One exporter IAM role **per tenant**, in the workload account. Generator, Terraform template,
KMS key policy, identity policy, custody checks and tests were changed together:

| Control | Where | Effect |
|---|---|---|
| Write once / read back only under `panasa-trust-audit/<tenant>/run-audit.*` | bucket policy `TenantExporterWrite<i>` (resource side) **and** identity policy `WriteOnceAndReadBackOwnTenantOnly` | A tenant's exporter can neither write nor read another tenant's evidence, nor its own tenant's trust-audit (reset) stream. Cross-account access needs both allows; the identity policy also denies everything else (`NeverAnotherTenant`, `NotResource`) |
| Explicit cross-account authorization | every writer is named: the trust-audit exporter plus each tenant role; `OnlyTheExporterWrites` denies writes by any principal not in that exact list | No wildcard principal anywhere (tested) |
| KMS only through the evidence path | key policy `TenantExportersEncryptViaS3`; identity policy `CustomerKeyThroughS3ForThisBucketOnly`: `kms:ViaService = s3.<region>` and `kms:EncryptionContext:aws:s3:arn = <bucket ARN>` | The key is usable only via S3 for this bucket. **Correction:** the F7.2 identity policy used the OBJECT ARN as encryption context; with S3 Bucket Keys enabled (as here) the context is the BUCKET ARN, so that condition could never have matched. Fixed; confirm in the customer-account acceptance |
| Never alter evidence | identity policy `NeverAlterEvidence`; bucket `ProtectRetentionControls`; COMPLIANCE Object Lock; write-once (`RequireWriteOnce`) | Exporters cannot delete, shorten retention, change lock/encryption/lifecycle or the bucket policy |
| One role per tenant | Terraform validations (workload account, distinct roles), `custody_findings(..., tenant_exporter_role_arns=...)` | A role shared by tenants, in another account, or equal to the trust-audit exporter/verifier/migration role is refused |
| Live policy custody | `bucket_policy_findings(s3, destination, iam_policies(...)["bucket"])` | Any missing or changed expected statement, any unexpected Allow, or a policy above 20 KB is a finding |
| Drift | `test_iac_nonprod.py` (template renders and matches the generator; evidence-stack policy matches `tenant_exporter_policy`), `audit_bucket` tftest (same literals as `test_tenant_exporters.py`) | Template, HCL and generator cannot diverge silently |

**Policy size.** An S3 bucket policy is limited to 20 KB, a KMS key policy to 32 KB. Each tenant
adds one Allow statement and two principal entries (about 0.6 KB with long tenant ids). Measured:
25 tenants with 43-character ids → 17.2 KB. Therefore **at most 25 tenant exporters per evidence
bucket** (Terraform validation; generator refuses more; a Terraform precondition refuses a
rendered policy above 20 KB). More tenants are **sharded** onto further evidence buckets (one
`audit_bucket` module instance per tenant cohort, each with its own key and verifier). No
wildcard principal or tag-based shortcut is used to save space.

## 3. Who creates what

| Step | Terraform (stack) | Customer IAM administrator | Customer platform/database administrator |
|---|---|---|---|
| Audit evidence bucket, KMS key, verifier role, alert topic | ✓ logging | — | — |
| Tenant exporter principals in bucket and key policies (at creation) | ✓ logging (`tenant_exporter_role_arns`) | provides the role ARNs | — |
| Revocation ledger, evidence alarms, exporter identity policy documents | ✓ security-evidence | — | — |
| **Exporter IAM role per tenant** (workload account), trust to that tenant's exporter task, attach `tenant_exporter_policy_json[tenant]` | — | ✓ | — |
| NOLOGIN group `panasa_audit_exporter` (cluster) | — | — | ✓ `initdb/10_roles.sh` or `add_audit_exporter_role.sql` |
| Migration 0028 activation (per database) | — | — | ✓ approved environment only |
| Database CONNECT for the group | — | — | ✓ `provision_audit_exporter_database.sql` |
| Exporter login per tenant | — | — | ✓ `tenancy.provision(conn, tenant, "exporter")` (2 connections, 10 s / 15 s limits, watchdog-enforced) |
| Exporter credentials (database password, role assumption) | — | ✓ secret readable only by that tenant's exporter task | — |
| Exporter schedule (existing scheduled-task mechanism) | — | ✓ per tenant, with the tenant's role and login | — |

## 4. Tenant onboarding and offboarding

**Onboarding** (in order): (1) provision the exporter login (`tenancy.provision(..., "exporter")`);
(2) the IAM administrator creates the tenant's exporter role and attaches
`tenant_exporter_policy_json[tenant]`; (3) add the role to `tenant_exporter_role_arns` — before the
bucket exists, by the logging pipeline; afterwards, a **retention-admin** bucket- and key-policy
change (the only principal allowed to change them); (4) add the tenant to `synthetic_tenants`
(or the customer tenant list) of the security-evidence stack so its alarms exist; (5) schedule the
exporter; (6) verify: `custody_findings` and `bucket_policy_findings` empty, first export
reconciles (`TrustAuditVerifier`).

**Offboarding:** (1) stop the tenant's exporter schedule and run a final export and verification;
(2) deprovision the exporter login (`tenancy.deprovision(conn, tenant, "exporter")`: logins
blocked, sessions ended, binding removed); (3) the IAM administrator detaches the policy and deletes
the role; (4) the retention admin removes the tenant's statement and principal entries from the
bucket and key policies. **Retained evidence is never deleted** by any of these steps: objects
stay under COMPLIANCE Object Lock until their retention date, readable by the verifier; removing
access only stops new writes.

## 5. The audit exporter worker (implemented)

`packages/providers-postgres/src/panasa_providers_postgres/run_audit_export.py`.

**Reuse check (before implementation):** no worker or scheduler exists for run audit; the only
exporter is the trust-audit outbox drain (`trust_audit_export.py`). The run-audit exporter reuses
its destination contract (`ImmutableAuditStore`), the customer's `S3ObjectLockAuditStore`, the
`LocalObjectLockStore` stand-in, the existing chain rule (`event_hash = sha256(previous_hash ||
event)`, identical to the trust-audit rule) and the existing independent verifier
(`TrustAuditVerifier`, extended only to accept the run-audit genesis of 64 zeros). A pass is one
call (`run_once` / `drain`) scheduled by the customer's existing scheduled-task mechanism; no new
service or orchestration platform.

| Requirement | Implementation |
|---|---|
| Incremental export of committed mandatory audit records | reads `panasa.audit_events` after the durable cursor, in sequence order, through the tenant's read-only exporter login (own tenant only, RLS) |
| Durable export progress | `ExportProgress` (`FileExportProgress`: atomic replace, monotonic); advanced only after verified delivery; checked against the store before being trusted (`progress_not_in_store`) |
| Tenant-scoped identities | database: per-tenant exporter login; AWS: per-tenant exporter role (§2) |
| Deterministic evidence identity | `panasa-trust-audit/<tenant>/run-audit.<env>/<sequence:12>-<event_hash>.json`, body = committed event, previous digest stored |
| Idempotent export and duplicates | write-once (`If-None-Match`); an existing object with the same digest is `already_present` (crash between write and progress, or a concurrent instance); a different object is `destination_conflict`, never overwritten |
| No skipped or late records | sequences commit in order under the chain-head lock; the exporter still exports strictly `cursor+1…` and stops at a gap (`sequence_gap`) or broken link (`chain_broken`) |
| Not marked exported before delivery | progress saved only after write + read-back (digest, COMPLIANCE, retention) |
| Never modifies execution or audit records | read-only login; tests compare the audit chain before and after |
| Recovery after partial failure | a later pass resumes from the cursor; delivered-but-unrecorded objects are recognised; transient alerts back off (`drain`) |
| Concurrent instances | write-once makes the store the arbiter; the login's 2-connection limit bounds instances; a refused instance stops harmlessly |
| Export-lag monitoring | `ExportLagSeconds` and `ExportFailures` per pass through a metrics callback (published to the evidence-monitoring namespace) |
| Missing-record detection and custody | `acknowledged(source, watermark)` feeds `TrustAuditVerifier.verify(tenant, "run-audit.<env>", …)`: committed records missing, altered or conflicting in the store, chain gaps, unlocked objects |
| Exactly-once | **not claimed**: delivery is at-least-once with idempotent persistence and reconciliation |

## 6. Executable procedure (local, disposable database)

```bash
export PANASA_PG_PORT=55532
python deploy/local/audit_exporter/provision_and_verify.py --self-test
python deploy/local/audit_exporter/provision_and_verify.py \
    --out docs/architecture/evidence/d16f/f7_closure/audit_exporter_evidence_delivery
```

Result (2026-11-27): **passed** — 0028 applied on the disposable database only; 2 exporter logins
through `tenancy.provision`; group privileges exactly `audit_chain_heads:SELECT`,
`audit_events:SELECT`, `schema_migrations:SELECT`; own-tenant reads only, foreign and
unnamed-tenant reads 0, all writes refused; index usability: exporter read uses
`audit_events_pkey`, the run-state sweep uses 0028's `checkpoints_saved_at`; the product exporter
delivered 5/5 records per tenant and 0 on rerun; database and logins dropped, nothing left.

**In an approved environment** (not authorised now): the same order with the database steps run by
the customer's provisioning workload and the IAM steps by the IAM administrator, then
`custody_findings`, `bucket_policy_findings` and a first verified export per tenant.

## 7. Evidence

| Test | What it shows | Environment |
|---|---|---|
| `PA/tests/test_tenant_exporters.py` | generator per-tenant statements, cross-tenant denial, identity policy, 25-tenant size limit and 26th refusal, custody refusals, live-policy custody findings, run-audit chain through the store and verifier | unit + moto |
| `PA/tests/test_iac_nonprod.py` | template renders and matches the generator (existing drift tests retained), evidence-stack policy matches the generator | static |
| `deploy/aws/modules/audit_bucket` tftest | tenant statements, exact writer list, KMS condition, no wildcard Allow, 25 tenants under 20 KB, 26th/other-account/shared role refused | mocked provider |
| `PP/tests/test_run_audit_export.py` | export, idempotency, partial failure, crash recovery, concurrency, connection limit, tenant isolation, progress check, gaps, chain breaks, conflicts, lag metrics, reconciliation input | real disposable PostgreSQL |
| `RT/tests/test_run_audit_export_pg.py` | runtime-committed audit → exporter → S3 Object Lock store → verifier ok; second instance idempotent (one version per record); unexported record reported missing then reconciled; live policy custody | real PostgreSQL + moto / AWS Emulator |
