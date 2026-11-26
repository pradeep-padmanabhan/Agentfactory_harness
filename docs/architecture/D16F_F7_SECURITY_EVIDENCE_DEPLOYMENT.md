# D16F F7 closure — Security evidence: deployment integration and provisioning procedure

> **Status:** PREPARED (2026-11-26). Nothing here was applied. Migration 0028 was activated only
> on disposable local databases; no IAM role was created; no Terraform apply; no AWS call.
> Basis: the F7.2 acceptance instruction, section 4 (AR-1124-13).

## 1. Accepted placement and ownership

| Resource | Stack | Owner (applies it) | Protection from the workload pipeline |
|---|---|---|---|
| Immutable audit evidence bucket + its KMS key | `environments/nonprod/logging` (`modules/audit_bucket`) | Logging-account pipeline role, **creation only** | The bucket policy (`ProtectRetentionControls`) denies every principal except the named retention admin any deletion, Object Lock/versioning/encryption/lifecycle change or policy change, so the pipeline that creates it cannot weaken it afterwards. The workload pipeline cannot reach the logging account (its apply role cannot assume roles). **Accepted** (F7.2 acceptance §4) |
| Revocation ledger | `environments/nonprod/security-evidence` (`modules/revocation_ledger`) | Customer **security-bootstrap** role only | `apply_logging.json.tpl` denies the logging pipeline every ledger change (`RevocationLedgerOnlyBySecurityBootstrap`, `RevocationLedgerKeyOnlyBySecurityBootstrap`); workload pipeline has no path into the logging account |
| Evidence alarms (export lag, export failures, reconciliation findings, per tenant) | `security-evidence` (`modules/evidence_monitoring`) | Security-bootstrap role | `apply_security_bootstrap.json.tpl` `EvidenceMonitoringAlarmsOnly`: may manage only `panasa-<env>-evidence-*` alarms and is denied `DeleteAlarms` and `DisableAlarmActions`; the logging pipeline is denied them |
| Per-tenant exporter identity policies | `security-evidence` **outputs** (`tenant_exporter_policy_json`) | Customer IAM administrator attaches them | The security-bootstrap role holds no IAM permission (NoEscalation), so no pipeline can create or widen an exporter role |
| Exporter database identity | PostgreSQL (`tenancy.provision(…, "exporter")` + migration 0028) | Customer platform administrator / provisioning workload | Registered by `panasa.register_tenant_role` (only after 0028), which refuses a login holding any other privilege; RLS confines it to its own tenant |

Evidence: `cicd_roles` and `evidence_monitoring` Terraform tests (mocked), `test_iac_nonprod.py`
(policy matchers), `deploy/aws/environments/nonprod/security-evidence/main.tf` header.

## 2. Who creates what

| Step | Created by Terraform (which stack) | Requires the customer IAM administrator | Requires the customer platform/database administrator |
|---|---|---|---|
| Audit evidence bucket, KMS key, verifier Lambda role, alert topic | ✓ logging | — | — |
| Revocation ledger, evidence alarms, exporter policy documents | ✓ security-evidence | — | — |
| **Exporter IAM role per tenant** (workload account), trust to the exporter task, attach `tenant_exporter_policy_json[tenant]` | — | ✓ | — |
| Cross-account principal grant on the bucket and key for the exporter role(s) | partly (one exporter role: `exporter_role_arn`) | ✓ (see §5 — open decision for per-tenant roles) | — |
| NOLOGIN group `panasa_audit_exporter` (cluster) | — | — | ✓ (`initdb/10_roles.sh` on a fresh cluster; `add_audit_exporter_role.sql` on an existing one) |
| Migration 0028 activation (per database) | — | — | ✓ only in an approved environment (`migrate(activate={"audit_evidence_export"})`) |
| Database CONNECT for the group | — | — | ✓ `provision_audit_exporter_database.sql` |
| Exporter login per tenant | — | — | ✓ `tenancy.provision(conn, tenant, "exporter")` (2 connections, 10 s statement / 15 s idle-in-transaction limits, watchdog-enforced) |
| Exporter credentials | — | ✓ stored in the customer secret store for the exporter task only | — |

## 3. Executable procedure (local, disposable database)

`deploy/local/audit_exporter/provision_and_verify.py` performs steps 1–9 end to end on a NEW
disposable database and drops it afterwards. It refuses persistent databases, writes tenant
passwords only to a private temporary directory, and stores a codes-only summary.

```bash
export PANASA_PG_PORT=55532
python deploy/local/audit_exporter/provision_and_verify.py --self-test     # reconciliation unit tests
python deploy/local/audit_exporter/provision_and_verify.py \
    --out docs/architecture/evidence/d16f/f7_closure/audit_exporter
```

Result (2026-11-26, evidence `evidence/d16f/f7_closure/audit_exporter/summary.json`): **passed**.

| Check | Result |
|---|---|
| 0028 applied on the disposable database only | `applied: [28]` |
| Exporter logins via the production provisioning path | 2 |
| Exporter group privileges, exact | `audit_chain_heads:SELECT`, `audit_events:SELECT`, `schema_migrations:SELECT` |
| Own-tenant read (after naming its tenant in `app.tenant_id`) | 5 of 5 events, 1 chain head, for each tenant |
| Foreign tenant rows / heads; rows without naming a tenant | 0 / 0; 0 |
| Refused: INSERT, UPDATE, DELETE, `append_audit_event`, `checkpoints`, `reviews` | all refused |
| Reconciliation on a clean listing | clean |
| Reconciliation on an injected faulty listing | missing `[1]`, harmless duplicate `[2]`, conflicting duplicate `[3]`, unknown `[105]` |
| Cleanup | database and both exporter logins dropped; no leftover |

Also in the gate: `providers-postgres/tests/test_f72_migration_0028.py` (provisioning through
`tenancy.provision`, refusal where 0028 is not active, read-only and tenant-isolation tests).

**In an approved environment** (not authorised now) the same order applies, with the database
steps run by the customer's provisioning workload and the IAM steps by the IAM administrator.
Verification there adds the Terraform outputs (`terraform output -json tenant_exporter_policy_json`)
compared with the attached role policy, and the S3 verifier's custody check.

## 4. Export monitoring and reconciliation

- **Delivery** reuses the existing trust-audit exporter design (`trust_audit_export.py`): read in
  order, re-verify the hash chain, write once under a deterministic key with COMPLIANCE
  retention, read back (digest and retention), acknowledge. The S3 key format
  `panasa-trust-audit/<tenant>/<environment>/<seq:12>-<sha256>.json` (`trust_audit_s3.KEY_PATTERN`)
  maps one-to-one onto the run audit chain's `(sequence, event_hash)`.
- **Reconciliation** (`reconcile()` in the procedure): missing records up to the allowed-lag
  watermark, harmless duplicates (same hash, idempotent re-delivery: counted), conflicting
  duplicates and unknown objects (integrity alerts, never overwritten), chain breaks. Hash
  values only; no event content.
- **Monitoring:** the evidence verifier publishes `ExportLagSeconds`, `ExportFailures` and
  `ReconciliationFindings` (namespace `Panasa/EvidenceVerification`); missing lag data
  breaches the alarm (`evidence_monitoring`).
- **Not built:** a run-audit exporter *service* (the process that drains `audit_events` to S3).
  The design, database identity, permissions, key format, reconciliation and monitoring are
  prepared; the drain loop itself is a follow-up (it reuses `TrustAuditExporter`'s structure).

## 5. Open decision found during this work: cross-account principal for per-tenant exporters

**Finding.** The F7.2 security-evidence stack outputs **per-tenant** exporter identity policies,
but the audit bucket policy (`modules/audit_bucket/bucket_policy.json.tpl`) and its key policy
allow exactly ONE exporter principal (`exporter_role_arn`) and deny writes by any other
(`OnlyTheExporterWrites`). Per-tenant exporter roles would therefore be refused at the bucket.

This template is pinned statement by statement to the Python generator
`trust_audit_s3.iam_policies()` (drift test `test_audit_bucket_policy_contains_every_generated_statement`),
which the runtime custody verifier also uses against the live bucket. A correct change has to
update the generator, the template, the custody verifier and their tests together. A prototype
template change was made, failed the drift tests (as it should), and was **reverted**; no
assertion was weakened.

**Options:**

| Option | Isolation | Change |
|---|---|---|
| A (recommended) — per-tenant exporter roles | IAM confines each tenant's exporter to its own prefix and encryption context (defence in depth beyond database RLS) | Generator `iam_policies(…, tenant_exporters)`, bucket/key policy templates, custody verifier, Terraform module variable, tests. Adding a tenant after creation is a retention-admin action (policy changes are reserved to it) |
| B — one exporter role per environment | Tenant confinement by the database (each tenant's exporter login sees only its tenant) and by key validation and reconciliation; IAM does not separate tenants | None to the bucket; the tenant exporter policies are reduced to the single role |

Decision required from architecture review. Until then the cross-account path supports the
existing single exporter role only.
