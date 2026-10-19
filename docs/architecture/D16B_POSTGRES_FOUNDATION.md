# D16-B: PostgreSQL + pgvector foundation

**Gate:** D16-B (schema, migrations, container environment, secure storage foundation).

**Date:** 2026-10-19. **Branch:** `p0/runtime-delegation-slice` (nothing pushed or merged).

**Status:** implemented and tested against the real local container (production-equivalent tested, PET, for the scope in §1). **Not** production-validated. Phase 1 is not production-ready.

**Unchanged constraints:**
- H-6 remains enabled; O1 remains open.
- The UI and legacy repositories are untouched.
- Both execution engines are preserved.
- No semantic model was installed, and the Evaluation Engine was not started.

## 1. Scope delivered

| # | Authorised work | Delivered |
|---|---|---|
| 1 | Production-equivalent Docker Compose | `deploy/local/compose.yaml`: pinned image by digest, persistent volume, health check, loopback-only port, secrets as files, `no-new-privileges` |
| 2 | PostgreSQL + pgvector | PostgreSQL 17.11 and pgvector 0.8.7, with extensions in a dedicated `extensions` schema |
| 3 | Versioned migrations | `panasa-providers-postgres` migrations `0001_foundation`, `0002_knowledge_index`; runner with checksums, advisory lock, forward-only, transactional failure handling; `panasa-db migrate/verify/status` |
| 4 | Application, migration and administrative roles | `panasa_migrator`, `panasa_factory`, `panasa_runtime`, `panasa_ops` (plus the bootstrap superuser, used only for provisioning and restore) |
| 5 | FORCE RLS policies | Tenant isolation on every tenant table; restrictive document-access policy for the runtime role |
| 6 | Tenant context with pooled connections | `connection.scoped()`: transaction-local settings; pool tests |
| 7 | `providers-postgres` behind existing interfaces | `PgKnowledgeIndex` implements the RAG engine's (now async) `KnowledgeIndex`; selected at runtime with `PANASA_KB_BACKEND=postgres` |
| 8 | Restart, persistence, backup, restore | Docker-driven tests (§5) |
| 9 | Real database integration tests | 66 tests in `providers-postgres` + 4 both-engine process tests in `runtime` (§7) |
| 10 | Configuration differences | §6 |

**Not in D16-B:**
- the HNSW index and ANN optimisation, which must follow the security tests (authorization item);
- ClamAV;
- a production object store;
- moving the Factory's KB administration and ingestion onto PostgreSQL;
- the other runtime stores;
- semantic models;
- the Evaluation Engine.

## 2. Pinned versions

| Item | Version / digest |
|---|---|
| Container image | `pgvector/pgvector:0.8.7-pg17-trixie@sha256:7a7e9f22015b67edb4bef5c59daeebcd7e74bfa570df6ce60ae01237c8648a84` |
| PostgreSQL | 17.11 (Debian 17.11-1.pgdg13+2) |
| pgvector | 0.8.7 (schema `extensions`) |
| pg_stat_statements | 1.11 |
| Base OS | Debian 13.7 (OpenSSL 3.5.7) |
| `asyncpg` | 0.31.0 (SHA-256-pinned wheel) |
| Docker engine / Compose | 29.4.2 / v5.1.3 (local machine) |
| Packages | `panasa-providers-postgres` **0.1.0** (new); `panasa-rag-engine` **0.3.0** (async `KnowledgeIndex`, `DocumentStore`); `panasa-providers-local` **0.11.0** (`PANASA_KB_BACKEND`, `postgres` extra); `panasa-runtime-api` **0.4.3** (`postgres` extra). All other packages are unchanged |

Reviews and the vulnerability decision: `D16_DEPENDENCY_REGISTER.md`.

## 3. Architecture and data model

```text
            ┌──────────── Factory (panasa_factory) ─────────────┐
 upload ──► │ IngestionPipeline → PgKnowledgeIndex (admin)      │──► DocumentStore (original bytes,
            └───────────────┬───────────────────────────────────┘    private, tenant-scoped keys)
                            │ one transaction per change
                            ▼
                ┌──────── PostgreSQL 17 + pgvector ───────┐
                │ schema panasa (owner panasa_migrator)   │
                │  knowledge_bases  kb_documents          │
                │  kb_chunks (vector + tsvector + ACL)    │
                │  kb_object_tombstones schema_migrations │
                │ FORCE RLS on every tenant table         │
                └────────────────▲────────────────────────┘
                                 │ SELECT only, restrictive ACL policy
            ┌──── Runtime (panasa_runtime), both engines ──┐
 chat ────► │ Harness → RetrievalService → PgKnowledgeIndex │
            └───────────────────────────────────────────────┘
```

| Table | Purpose | Key columns |
|---|---|---|
| `knowledge_bases` | KB record and embedding identity | PK (tenant_id, kb_id); status; embedding model/version/dimension; chunking; `allowed_agents text[]` |
| `kb_documents` | Document metadata, version, ACL, object key | PK (tenant_id, document_id); FK to the KB; status; `acl_principals text[]`, `acl_scopes text[]`; `object_key` (the original lives in the object store, D16-3) |
| `kb_chunks` | Chunk text, embedding, full-text vector and **denormalised ACL** | PK (tenant_id, chunk_ref); `embedding extensions.vector` with a dimension CHECK; `content_tsv` generated (English); `active`, `acl_open`, `acl_principals`, `acl_scopes` (CHECK: `acl_open` ⇔ both arrays empty); GIN index on `content_tsv` |
| `kb_object_tombstones` | Committed object deletions awaiting confirmation | PK (tenant_id, object_key), attempts |
| `schema_migrations` | Migration ledger | version, name, sha256, applied_at, applied_by, duration_ms |

**Lifecycle:**
- **Activation** writes the original to the object store first. In one transaction it then locks the document row, checks the version has not changed concurrently, replaces all chunks, updates the document and tombstones the previous object. The new object is removed if the transaction fails.
- **Deletion and ACL changes** update the document and all of its chunks in one transaction.
- **Tombstoned objects** are deleted after commit and retried until the store confirms.

**Vector search** in D16-B is exact: inner product over the authorised rows, ties broken by chunk reference. HNSW is not created yet.

## 4. Security design as implemented

### 4.1 Roles

| Role | Attributes | Privileges |
|---|---|---|
| `postgres` (bootstrap) | Superuser | Provisioning and restore only; never used by a service. Local logins are peer-only; TCP requires a password |
| `panasa_migrator` | LOGIN, no superuser, no CREATEDB/CREATEROLE, **no BYPASSRLS**, 2 connections | Owns the `panasa` schema and objects. No RLS policy applies to it, so under FORCE it reads **zero** tenant rows |
| `panasa_factory` | LOGIN, NOBYPASSRLS, 40 connections, 60 s statement timeout | CRUD on the KB tables; tenant policy only |
| `panasa_runtime` | LOGIN, NOBYPASSRLS, 80 connections, 10 s statement timeout | SELECT on `knowledge_bases` and `kb_chunks` only; tenant policy **and** a restrictive document-access policy |
| `panasa_ops` | LOGIN, **BYPASSRLS**, `pg_read_all_data`, `pg_read_all_stats`, default read-only transactions | Backup and audit reads; cannot write (no write privilege) |

### 4.2 Defence in depth for retrieval

1. **Database, tenant:** `tenant_id = current_setting('app.tenant_id', true)` on every table (`USING` and `WITH CHECK`), FORCE'd.
2. **Database, document:** a restrictive `SELECT` policy for `panasa_runtime` on row-local columns: `active AND (acl_open OR acl_principals && app.principals OR acl_scopes && app.scopes)`.
3. **Application:** the same predicates in every candidate query (`lexical`, `vector`, `load`, `authorised`), plus the KB `allowed_agents` check.
4. **Response:** citations are re-verified at finish through `CitationVerifier` (`authorised`).

### 4.3 Tenant context and pooling

- `scoped()` opens one transaction per request.
- Its first statement sets `app.tenant_id`, `app.principals` and `app.scopes` with `set_config(…, true)` (transaction-local).
- The values come only from the verified security context (`Requester`) or the Factory's verified principal.
- `search_path` is fixed by the client (`panasa, extensions`).

## 5. Migration, backup and recovery evidence

| Evidence | Test | Result |
|---|---|---|
| Fresh migration applies 0001..0002 once; a re-run is a no-op; the ledger matches the files | `test_fresh_migration_applies_every_file_once` | Pass |
| Two concurrent runners: each migration applied once (advisory lock) | `test_concurrent_runners_apply_each_migration_once` | Pass |
| A modified applied migration stops both migrate and the service start check | `test_a_modified_applied_migration_stops_everything` | Pass |
| A database ahead of the release is refused | `test_a_database_ahead_of_the_release_is_refused` | Pass |
| A failing migration rolls back its objects and leaves no ledger row; the lock is released | `test_a_failing_migration_leaves_no_partial_state` | Pass |
| An unmigrated database is refused at service start | `test_service_start_refuses_an_unmigrated_database` | Pass |
| Service roles can verify the schema but cannot migrate | `test_service_roles_can_verify_but_not_migrate` | Pass |
| A runtime process with a tampered schema ledger fails closed (`rag_error`), on both engines | `test_a_runtime_refuses_a_database_with_the_wrong_schema` | Pass |
| **Backup:** `pg_dump --format=custom` as `panasa_ops`. **Restore:** `pg_restore --single-transaction` as bootstrap into a new database, then re-provision. Checked afterwards: identical row counts, identical policies, RLS flags and table ACLs, schema verified, document ACL behaviour identical | `test_backup_and_restore_preserve_data_and_security` | Pass |
| **Restart:** `docker compose restart`, then the data is intact and RLS behaviour is unchanged | `test_data_survives_a_database_restart` | Pass (container start time confirmed) |
| Secret files are not tracked by git | `test_secret_files_are_not_tracked_by_git` | Pass |

**Restore procedure notes:**
- A logical dump does not carry database-level grants, so `20_provision_database.sql` is re-applied after a restore; it is idempotent.
- `COPY` into tables with forced RLS needs a role that bypasses RLS, so restore is a break-glass bootstrap or DBA operation.
- Point-in-time recovery is the responsibility of the managed service or the DBA (D16-E).

## 6. Configuration differences (same code and schema everywhere)

| Setting | Local Docker | Panasa VPC | Customer VPC |
|---|---|---|---|
| Database | Compose service, image pinned by digest | Managed PostgreSQL 17 + pgvector ≥ 0.8 (or the reviewed image) | Customer-managed or self-managed, same versions |
| Roles and grants | `initdb/10_roles.sh` + `20_provision_database.sql` | The same SQL through IaC / DBA | The same SQL through the customer DBA |
| Extensions | Created in `extensions` by the bootstrap superuser | Created by the provider admin role (e.g. `rds_superuser`) | Customer DBA |
| `PANASA_DB_HOST/PORT/NAME/USER` | `127.0.0.1:55432/panasa/<role>` | Private endpoint | Private endpoint |
| `PANASA_DB_PASSWORD_FILE` | `deploy/local/secrets/pg_*` (generated, ignored by git) | Secret-manager mount (IAM authentication where available) | Customer secret manager |
| `PANASA_DB_SSLMODE` | `disable` (loopback only; enforced in code) | `verify-full` (required for any non-loopback host; enforced in code) | `verify-full` |
| `PANASA_DB_SSLROOTCERT` | n/a | Provider CA bundle | Customer CA |
| Migration job | `panasa-db migrate` with the migrator role | One-shot job in the deployment pipeline, migrator credentials only | Same |
| Backups | Logical dump tests | Managed snapshots + PITR + logical dumps | Customer policy |
| `PANASA_KB_BACKEND` | `postgres` (`sqlite` for unit tests) | `postgres` | `postgres` |

**Extension compatibility:**
- Migration 0001 refuses PostgreSQL < 17, pgvector < 0.8.0, or pgvector outside the `extensions` schema.
- Version 0.8 is required for iterative index scans (D16-C).
- Major managed offerings ship pgvector 0.8.x on PostgreSQL 17. The exact provider version is recorded at deployment.

## 7. Test results

The gate run is in `evidence/d16b/gate_run.txt`.

| Suite | Result |
|---|---|
| providers-postgres (real database: settings, migrations, security, index, operations) | **66 passed** (incl. 3 Docker restart/backup tests) |
| runtime (includes 4 both-engine PostgreSQL process tests) | **32 passed** (28 existing + 4 new) |
| Other packages | runtime-core 1515, rag-engine 29, agent-harness 517, model-gateway 108, providers-local 96, providers-aws 170 (+3 skipped), langgraph-adapter 42, control-plane 112: all pass. Harness on LangGraph 517 passed, 0 outbound attempts. Tracing-on 242 failed / 275 passed (expected refusal pattern, unchanged) |

**Security tests** (`tests/test_security.py`, real database):
- RLS is enabled and forced on every tenant table (catalog check).
- Role attributes are least privilege. The application roles cannot create objects in `panasa`, `public` or `extensions`, cannot disable or unforce RLS, drop policies, create schemas or `SET ROLE`.
- The runtime role cannot write anything or read documents or tombstones.
- The migration role reads zero tenant rows.
- The administrative role cannot write.
- No context, or an ended context (`''`), sees no rows.
- Cross-tenant reads, updates, deletes and moves are blocked; `WITH CHECK` blocks inserting another tenant's rows.
- **The database alone** enforces document ACLs (raw SQL, no application predicate), for principal, scope, open and empty cases.
- **The application alone** enforces tenant and ACL (through the RLS-bypassing role, with a control proving it bypasses RLS).
- **Negative control:** dropping the restrictive policy makes the ACL leak, proving the DB-only test detects a missing policy.
- Pooled connections never carry context (a pool of size 1, interleaved tenants, a failed transaction).
- Revocation takes effect on the next query, and citations drop.
- Deletion removes chunks from both indexes and the original object.
- A failed object deletion is retried until confirmed.
- Atomic activation under concurrent readers (with a check that readers ran).
- Object keys are tenant-scoped; path traversal is refused.

**Both engines** (`runtime/tests/test_processes_postgres_rag.py`, real runtime processes, reference and LangGraph):
- Answers cite PostgreSQL chunks only.
- The document ACL is enforced by the runtime role (Bob does not see the board document; Alice does).
- Revoking in the database takes effect on the next request without a restart.
- A wrong schema fails closed.

**These are PARTIAL.** These processes' run state, HITL, quota, delegation, run-tree budget, audit and recovery are still SQLite/JSONL, and the embeddings are test adapters.

## 8. Remaining local-only or test dependencies

| Component | Current | Needed for |
|---|---|---|
| Run state / checkpoints, HITL, quota, memory, delegation ledger and nonces, run-tree budgets (Harness and G-O1 ledger), specialist waits, audit, recovery queue, alerts | SQLite / JSONL | **D16-C completion** (authorisation correction) |
| Factory registry, accounts and KB administration/ingestion | SQLite (Factory `KnowledgeService` is synchronous SQLite) | D16-C |
| Object store for originals | `LocalFileDocumentStore` (not production-ready, not encrypted) | D16-C decision (§9) |
| Malware scanning | Test scanners | D16-C (ClamAV) |
| Embeddings / reranker | Deterministic test adapters | D16-D |
| Guardrails, tools, authentication, keys, telemetry, deployment adapter, runtime↔runtime TLS | Local development implementations | Before any VPC readiness claim |
| Database TLS | Disabled on loopback locally | Enforced `verify-full` off loopback; a TLS-enabled local profile is an optional addition |
| Migration job container | Run from the host with uv (same code, same role) | A containerised job needs a reviewed Python base image |

## 9. Risks and decisions needed before D16-C

| # | Item | Recommendation |
|---|---|---|
| 1 | **Shared-role RLS trusts the session settings.** Any session of `panasa_runtime` can set `app.tenant_id`. RLS therefore protects against application bugs (missing predicates), but **not** against a compromised runtime process holding the shared runtime credential, which could select another tenant's rows | Decide for multi-tenant Panasa VPCs: (a) **per-tenant database roles** (policies keyed to `current_user`), (b) a short-lived signed tenant token verified in SQL, or (c) database per customer, which removes cross-tenant exposure, as in customer VPCs. Recommended: (c) for customer VPCs and (a) for the multi-tenant Panasa VPC |
| 2 | Base image: 1 Critical (libxml2 DoS, won't fix) and 86 High in Debian packages | Managed PostgreSQL in VPCs, or a rebuilt and patched image with a scan gate (dependency register §1.1) |
| 3 | Private object store for originals (D16-3) | Choose the S3-compatible provider and the local equivalent (MinIO AGPL review vs SeaweedFS Apache-2.0); encryption with KMS keys, private buckets, tenant-prefixed keys |
| 4 | Order of D16-C work given the correction | (1) PostgreSQL stores for state/HITL/quota/delegation/run-tree/audit/recovery behind the existing Core kits; (2) Factory KB administration on PostgreSQL + ClamAV; (3) HNSW with exact fallback and filtered-recall tests; (4) the full D16 §2.6 security list on both engines |
| 5 | HNSW on a dimension-agnostic column | Use expression indexes per dimension (`(embedding::vector(384))`) or one column per model dimension; decide with the embedding choice |
| 6 | Text already sent to the model cannot be recalled after revocation | Documented residual (unchanged) |
