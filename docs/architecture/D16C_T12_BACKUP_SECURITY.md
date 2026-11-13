# T12 — Backup security for recovery identities and trust-floor evidence

**Status:** complete-backup model conditionally approved (2026-11-13). Local evidence is on disposable databases only. Gated migrations 0024 and 0025 are **not** applied to any persistent database.

**Audience:** customer security and database operations; the architecture reviewers.

## 1. The decision

Logical backups stay **complete**. The backup role `panasa_ops` has `BYPASSRLS` and `pg_read_all_data`. It therefore reads every row, including:
- the short-lived recovery identities of gated migration 0024 (who started a run, with which scopes);
- the trust-floor history and revocations of gated migration 0025.

Excluding these tables from backups was the alternative (`D16C_F3T_K2_FINAL_LOCAL_HARDENING.md` §7). It was rejected because:
- a restore without them breaks two guarantees:
  - a restored recovery identity table without its tombstones could let a retired run be re-recorded;
  - a restored trust floor without its history and revocations could silently re-trust a revoked root;
- the identities hold no secrets, prompts or payloads: principal ids, subject ids, scopes, a digest, an agent version and an expiry.

What follows are the controls that make a complete backup acceptable, each marked as **local evidence** (tested here) or **customer control** (the customer's account; not testable locally).

## 2. Controls

| # | Control | Requirement | Evidence or owner |
|---|---|---|---|
| 1 | Encryption at rest | Database storage, snapshots and every logical dump encrypted with a customer KMS key. Dumps in S3 use SSE-KMS with a key separate from the database's | **Customer control.** RDS storage encryption and the backup bucket policy. Local Docker volumes are not encrypted and are disposable |
| 2 | Encryption in transit | The backup job connects with TLS (`sslmode=verify-full`) and uploads over TLS only (`aws:SecureTransport`) | **Customer control.** Local tests use loopback without TLS |
| 3 | Restricted access to identity records | Only the backup role (and the superuser, and the schema owner `panasa_migrator`, which holds every privilege on what it owns and is a deploy-time migration login only) can read `run_recovery_identities` directly. Workloads use SECURITY DEFINER functions scoped to their own tenant; Factory, decider and security administration have no access | **Local evidence:** `test_only_the_backup_role_can_read_recovery_identities_directly`; privilege inventory JSON |
| 4 | Backup role is read-only | `panasa_ops` can never write, truncate, create objects, record or retire identities, raise or reset the floor, even after turning off `default_transaction_read_only` | **Local evidence:** `test_the_backup_role_can_never_restore_or_write`; `test_the_backup_role_reads_but_can_never_write_or_reset` |
| 5 | Restore permissions | A restore runs as the bootstrap superuser into a new database. Database-level grants are not in a logical dump; they are re-applied by provisioning (`20_provision_database.sql`). No workload or backup login can restore | **Local evidence:** restore procedure in `test_a_restored_backup_keeps_isolation_expiry_and_evidence`. **Customer control:** who holds the superuser (RDS master) credential |
| 6 | Tenant isolation after restore | Each tenant still sees only its own records; direct table access is still refused to tenant logins | **Local evidence:** same test (isolation assertions) |
| 7 | Expiry and retirement survive restore | An expired identity is unreadable at read time, whatever the restored copy holds. Pruning still deletes with audit evidence. A run retired before the backup can never be re-recorded from the restored copy (tombstone) | **Local evidence:** same test (expiry, prune, tombstone assertions) |
| 8 | Audit evidence | Audit events are restored completely (count matches). Every retire and prune in the restored database is audited in the same transaction | **Local evidence:** same test. **Customer control:** the external immutable audit copy (`D16C_K2_E2_EMERGENCY_RESET_RUNBOOK.md` §5) |
| 9 | Retention and deletion | Identities live at most 24 hours in the database (table CHECK; default 6 hours), but a backup keeps them as long as the backup is kept. Backup retention must be set by the customer's data-retention policy. The identity rows are personal data (principal and subject ids) for GDPR purposes: deletion requests are handled by backup expiry, not by editing backups | **Customer control:** backup retention period, S3 lifecycle and Object Lock for audit; the deletion-request procedure |
| 10 | Restore of an old backup | A restore never re-enables recovery of old runs: expired identities are unreadable, and recovery also requires a live lease and a current authorisation check (F3T-D3). Restoring trust-floor history never lowers a floor that a newer document raised elsewhere: the customer must restore into an isolated environment and compare floors before cut-over | **Local evidence:** expiry at read. **Customer control:** the restore runbook (isolated restore, floor comparison) |

## 3. Restore procedure (summary)

1. Restore into a **new, isolated** database as the bootstrap superuser (`pg_restore --single-transaction --exit-on-error`).
2. Re-apply database-level grants (`20_provision_database.sql`).
3. Verify the schema (`verify_schema`; with the gates if they were active in the source).
4. Compare:
   - the audit event count and the chain head;
   - the trust floor per tenant and environment against the live system. A restored floor **below** the live one must not be cut over.
5. Only then point workloads at the restored database.

## 4. Residual risk (accepted, documented)

- **T12 itself.** Anyone with the backup role's credential, or with access to an unencrypted dump, can read every tenant's recovery identities. Mitigations: controls 1, 2 and 9, and storing the backup credential in Secrets Manager with access only for the backup job's role.
- **The superuser** can read and change everything, including disabling append-only triggers. Mitigation: the external immutable audit copy (K2-E2 runbook §5). There is no in-database protection against a superuser.

## 5. Customer approval dependencies

- **KMS keys** for database, snapshot and dump encryption, and their key policies.
- **Backup retention period**, and the GDPR deletion-request procedure for backups.
- **Superuser and RDS master credential custody**; who may restore.
- **Isolated restore environment**, and the floor-comparison step before cut-over.
- **The external immutable audit store** (shared with K2-E2).
