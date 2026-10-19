# D16 decision record: production-first PostgreSQL + pgvector

**Gate D16-A: reviewed 2026-10-19** ("D16-B Authorization and Revised Architecture Decisions").

| Decision | Outcome |
|---|---|
| D16-1, D16-5, D16-6, D16-7 | APPROVED |
| D16-2, D16-8 | CONDITIONALLY APPROVED (conditions listed in the authorization) |
| D16-3 | REVISED: original uploads go to a pluggable private object store; PostgreSQL keeps metadata, chunks, embeddings, indexing state and permissions |
| D16-4 | REVISED: separately deployable inference workers are the preferred baseline, subject to review |

**Sequence correction:** durable production-equivalent storage for the state used in D16-C workflows (authorisation, run-tree budgets, HITL, delegation, recovery) is required before D16-C is declared complete. Implementation status: `D16B_POSTGRES_FOUNDATION.md`.

**Date:** 2026-10-19. **Baseline:** branch `p0/runtime-delegation-slice` at `e279717`.

**Authorization:** "D16 Production-First Implementation Authorization". That authorization approves the direction: PostgreSQL + pgvector HNSW as the preferred production RAG storage, and a controlled implementation phase. Each decision below needs its own sign-off: **approve**, **amend** or **reject**.

**Restrictions that apply throughout:**
- H-6 stays enabled; O1 stays open.
- The UI and legacy repositories are untouched.
- Nothing is pushed or merged.
- Both execution engines and all existing tests are preserved.
- No unreviewed model or native dependency is installed.
- Phase 1 is not declared production-ready.

## 0. Scope of this phase

**In scope:** the RAG storage path.
- Knowledge bases, documents, versions, ACLs, chunks and embeddings.
- HNSW and full-text search.
- Hybrid retrieval and reranking.
- Deletion, reindexing and activation.
- Citation verification.
- The migration framework, database roles and the Compose environment it needs.

The Factory and the runtime both use the PostgreSQL knowledge index, selected through configuration.

**Out of scope (proposed for a follow-on phase):** the other runtime and Factory stores. These are state/checkpoints, HITL, quota, memory, delegation, run trees, audit, recovery, the Factory registry and accounts. They stay on their current implementations; the readiness review (`PRODUCTION_FIRST_VPC_READINESS.md` §3) classifies them as requiring replacement. Moving them now would widen the change beyond what this authorization describes.

## 1. Decisions

### D16-1: System of record

> **Decision.**
> - PostgreSQL is the system of record for all production stores, in every environment (local Docker, the Panasa VPCs and customer VPCs).
> - This phase moves only the RAG knowledge index (§0).
> - The DynamoDB, S3 and SNS store mappings in `P0_PRODUCTION_PROVIDER_PLANS.md` are superseded.
> - The existing DynamoDB activation adapter (`providers-aws`) is kept as an optional AWS adapter. It is not the default and will not be extended.
> - SNS may still serve as an alert destination.
> - SQLite implementations are kept for unit tests and fast local development only. They are never used as evidence for production-equivalent acceptance.

### D16-2: Tenancy and authorization model

> **Decision.**
> - One shared schema. Every tenant-owned row carries `tenant_id`.
> - Row-level security is enabled and `FORCE`d on every tenant-owned table.
> - The application database roles do not own the tables and do not have `BYPASSRLS`.
> - Every database access runs inside an explicit transaction. That transaction sets the tenant, principal identities and scopes from the **verified security context**, using `set_config(…, true)` (transaction-local).
> - Policies read these settings with `current_setting(…, true)`. A missing setting therefore matches no rows.
> - **Document ACLs are also enforced by a restrictive RLS policy, not only by the application's SQL.** See §2.
> - A database per customer (same schema, same code, RLS still on) is a supported deployment option for customer VPCs.
> - Schema-per-tenant is rejected because it multiplies migrations and indexes.

### D16-3: Payload and document-body storage

> **Decision.**
> - In this phase, uploaded document bodies (current limit 2 MB, text formats only) are stored in PostgreSQL.
> - No object store (S3/MinIO) is added.
> - The storage call sits behind the index interface, so an S3-compatible adapter can be added when larger or binary formats are approved.
> - Checkpoint payloads are out of scope (§0).

### D16-4: Embedding and reranking models

> **Decision.**
> - The embedding and reranker models run in-process through `onnxruntime`, behind the existing `EmbeddingProvider` and `Reranker` interfaces.
> - Weights are loaded read-only from a mounted, SHA-256-pinned model directory. They are never fetched at runtime.
> - Candidate models:
>   - embedding: `BAAI/bge-small-en-v1.5` (MIT, 384 dimensions);
>   - reranker: `cross-encoder/ms-marco-MiniLM-L-6-v2` (Apache-2.0).
> - Python dependencies are `onnxruntime` 1.20.1, `tokenizers` 0.23.1 and `numpy` 2.4.6. They are cached locally but **not installed until Gate D16-D**, after an OSV and license review.
> - Downloading the weights needs a separate network approval.
> - Ingestion (Factory) and query embedding (runtime) must use the same model identity. The existing `EmbeddingIdentity` check enforces this, and a mismatch makes a KB `REINDEX_REQUIRED`.
> - A separate model-server container is deferred until capacity needs it. The interface makes that a configuration change.

### D16-5: Model used for end-to-end latency

> **Decision.**
> - End-to-end chatbot latency is measured only against a real model endpoint reached through the Model Gateway. That means Bedrock in a Panasa dev account, or a customer-approved endpoint. Both need credential and endpoint approval at Gate D16-D.
> - No local LLM server is introduced in this phase.
> - The mock model is used for functional tests only. Its latency is never reported as chatbot latency.
> - Retrieval latency is always reported separately from end-to-end latency.
> - Functional and security tests need no AWS access.
> - The 2–3 s end-to-end target is not claimed without the real-model run.

### D16-6: Package layout and the index interface

> **Decision.**
> - **New package** `packages/providers-postgres` (`panasa_providers_postgres`). It contains:
>   - the migration runner and the SQL migrations;
>   - the connection and transaction helper that sets tenant context;
>   - the pgvector knowledge index;
>   - the ClamAV `clamd` scanner adapter (standard-library socket, INSTREAM).
> - It depends on `runtime-core`, `rag-engine` and `asyncpg`.
> - **In `rag-engine`:** the methods `SqliteKnowledgeIndex` already exposes are extracted into a `KnowledgeIndex` protocol, and that protocol becomes **async**.
>   - Today the synchronous SQLite calls run on the event loop and block it during retrieval.
>   - `SqliteKnowledgeIndex` keeps its behaviour, wrapped through `asyncio.to_thread`.
>   - This is internal to `rag-engine`. The Core `RAGProvider` contract, the Harness and agent definitions do not change.
> - The Factory and runtime choose an index through configuration: `PANASA_KB_BACKEND=sqlite|postgres`, plus a DSN read from a secret file.
> - **Wording note:** the earlier rule "Do not create new packages… during this review" applied to that review. Approving D16-6 lifts it for this one package.

### D16-7: Schema migrations

> **Decision.**
> - Plain, forward-only, versioned SQL files (`NNNN_<name>.sql`).
> - A small `asyncpg` runner applies them as a one-shot migration job, using the **migration role**.
> - Applied migrations are recorded in `schema_migrations(version, name, sha256, applied_at)`.
> - If an already-applied file's checksum changes, the job fails.
> - Each migration runs in one transaction. Steps that cannot run in a transaction (`CREATE INDEX CONCURRENTLY`) are declared explicitly and run alone.
> - Services verify the expected schema version at startup and refuse to start on a mismatch. Services never create or alter tables.
> - Alembic is rejected because it pulls in SQLAlchemy, Mako and greenlet while no ORM is used. This reverses the earlier "Alembic candidate" in the readiness review.

### D16-8: Environment and dependency approvals

> **Decision.** Approve, each pinned and recorded in a dependency register (`docs/architecture/D16_DEPENDENCY_REGISTER.md`):
> 1. Start the Docker Desktop engine. It is currently not running.
> 2. **Gate D16-B:** pull `pgvector/pgvector` for PostgreSQL **17**, with pgvector **≥ 0.8.0** (needed for iterative index scans).
>    - The tag is chosen at pull time and pinned by digest.
>    - The PostgreSQL and pgvector versions are recorded from inside the database.
>    - PostgreSQL 17 is chosen because managed services (RDS/Aurora, Cloud SQL, Azure Flexible Server) support it with pgvector ≥ 0.8.
> 3. **Gate D16-B:** `asyncpg` 0.31.0 (Apache-2.0, compiled extension) from the local cache, after an OSV check.
>    - The pgvector Python package is **not** needed: vectors are passed as `'[…]'::vector` text.
> 4. **Gate D16-C:** the ClamAV image (current LTS, pinned by digest).
>    - It is a separate GPL-2.0 container and nothing is linked into our code.
>    - Signature downloads (`freshclam`) need network approval.
> 5. **Gate D16-D:** the D16-4 model dependencies and weights.

## 2. Security design (must be accepted before ANN retrieval is enabled)

### 2.1 Visibility rule

This is the current SQLite semantics, now stated exactly. A chunk is visible to requester R only if **all** of the following hold:

1. `chunk.tenant_id = R.tenant_id`.
   - R comes from the verified security context.
   - It never comes from model output, tool arguments or the query text.
2. The chunk's KB is the requested KB, and that KB's `allowed_agents` contains R's agent or `*`.
   - The KB id comes from the pinned agent definition.
3. The chunk belongs to the document's **current active** version: document status `ACTIVE` and `doc_version = document.version`.
4. The document ACL is **open** (no principals and no scopes, meaning every authenticated principal of the tenant), **or** R's identities intersect the ACL principals, **or** R's scopes intersect the ACL scopes.

Everything else is denied. Model-generated query text only affects ranking. It never widens or narrows the authorized set.

### 2.2 Enforcement layers

| Layer | Mechanism |
|---|---|
| Database (tenant) | `PERMISSIVE` RLS: `tenant_id = current_setting('app.tenant_id', true)` |
| Database (ACL and active version) | `RESTRICTIVE` RLS on the chunk table over **denormalised, row-local columns**: `active`, `acl_open`, `acl_principals text[]`, `acl_scopes text[]`. The policy is `active AND (acl_open OR acl_principals && app.principals OR acl_scopes && app.scopes)`. Row-local predicates avoid a per-row subquery and can be evaluated during HNSW iterative scans |
| Application | The same predicates are kept in the candidate SQL (defence in depth), plus the KB `allowed_agents` check |
| Ranking and response | The reranker, fusion and context assembly receive only rows from authorized SQL. Citations are limited to supplied evidence and re-verified against current state at finish (`CitationVerifier`) |

**Updates stay consistent:** ACL changes, activation, deletion and reindexing update the denormalised chunk columns **in the same transaction** as the document row.

### 2.3 Connection pooling

- Context is set only with `set_config(…, true)` inside the request's transaction.
- Context is never set at session level.
- `asyncpg` runs `RESET ALL` on release. If PgBouncer is used, it runs in transaction mode with `statement_cache_size=0`.

Tests:
- Two tenants alternate on a pool of size 1.
- A query outside a transaction returns zero rows.
- A failed or rolled-back transaction leaves no context behind.

### 2.4 Revocation and deletion

- An ACL change or deletion takes effect for the next query; ACLs are not cached.
- Evidence already retrieved in a running turn is re-checked at finish, so revoked chunks are dropped from citations.
- **Residual risk:** text already sent to the model in that turn cannot be recalled. This is the same as today; it is documented, not hidden.

### 2.5 HNSW filtering

**The risk:** HNSW yields nearest neighbours first, and filters (RLS and WHERE) are applied afterwards. Unauthorized rows are never returned. However, a selective filter can leave fewer than `k` results, so **recall drops silently**.

Plan:

| Step | Behaviour |
|---|---|
| 1 | Count the authorized active chunks for (tenant, KB, ACL), using an indexed count |
| 2 | Below a threshold (initially 20,000 rows, tuned at D16-D): **exact search** with the same predicates. This is the secure fallback |
| 3 | Otherwise HNSW with `hnsw.iterative_scan = strict_order`, `hnsw.ef_search ≥ candidate_limit`, `hnsw.max_scan_tuples` set |
| 4 | If HNSW returns fewer than `min(candidate_limit, authorized count)` rows, rerun with exact search and record `ann_fallback` in the trace |

**Partitioning:** none in this phase. Partitioning by tenant hash is evaluated at D16-D if filtered recall or latency requires it. A database per customer removes cross-tenant HNSW interaction in customer VPCs.

### 2.6 Security tests at Gate D16-C

Any failure stops the phase.

1. Cross-tenant leakage at the API, at retrieval, and in raw SQL as each application role.
2. Cross-user leakage with principal-only and scope-only ACLs.
3. RLS alone: with the application predicate removed, no leakage.
4. The application predicate alone: verified by a test that runs as the owner role.
5. A missing or empty context returns zero rows.
6. Revocation takes effect on the next query, and citations are dropped at finish.
7. Deleted and superseded versions are never returned.
8. Concurrent ingestion, ACL changes and retrieval: no torn state.
9. A spy reranker and model confirm that every chunk received is authorized.
10. Pool context isolation (§2.3).
11. Filtered HNSW returns no unauthorized rows, and falls back when results are under-filled.
12. Role privileges:
    - the application roles have no DDL, no `BYPASSRLS` and cannot change table ownership;
    - the runtime role has no write access to KB tables;
    - the migration role is not used by any service.
13. EICAR is refused by real ClamAV; a ClamAV outage fails closed.
14. Both execution engines pass end to end on PostgreSQL.

## 3. Benchmark comparability (Gate D16-D)

**Conditions held constant across configurations A–E:**
- The same generated dataset (fixed seed) at 10,000 and 100,000 documents.
- The same 300 queries and concurrency 4.
- The same machine with Docker CPU and memory limits recorded.
- Warm and cold runs reported separately.
- A system kept otherwise idle (no concurrent gate runs, unlike the earlier 10k "before" run).

**What is measured:**
- p50/p95/p99 per stage.
- Index build time and size.
- CPU and memory (`docker stats`), and database I/O (`pg_stat_io`, `pg_stat_statements`).
- Recall@5, MRR and nDCG.
- ANN recall versus exact search at ACL selectivities of 100 %, 10 % and 1 %.
- Throughput.
- Chatbot end-to-end latency (D16-5), reported separately.

**Baseline A (SQLite)** is re-run with the current code (after `c924cfb`). The 100,000-document SQLite run now in progress uses code from **before** the fix. It is kept as evidence only and is not comparable.

## 4. Implementation sequence

| Gate | Work | Exit criteria |
|---|---|---|
| **D16-A** | This record; dependency and security review | Signed off: each decision approved or amended |
| **D16-B** | Start Docker. Compose: pinned PostgreSQL, persistent volume, health check, one-shot migration job, secrets from untracked files generated by a script. Roles: `panasa_owner` (owns objects, used by migrations only), `panasa_factory`, `panasa_runtime`. Migrations: `0001` extensions and roles/grants, `0002` KB schema with RLS. Runner and startup schema-version check. Extension compatibility document | Migration tests (fresh, re-run, checksum tamper), readiness, role-privilege tests, backup/restore (`pg_dump`/`pg_restore`), restart persistence. Existing gates still pass |
| **D16-C** | Async `KnowledgeIndex` protocol (SQLite unchanged in behaviour). `PgKnowledgeIndex` with exact search, HNSW, full-text search, hybrid fusion, deletion, reindexing, atomic activation. `ClamdScanner`. Factory and runtime selection by configuration | All §2.6 tests pass, the RAG suites pass on both backends, both engines pass end to end, existing gates still pass. **Stop on any security failure** |
| **D16-D** | Review and install the model dependencies; download the weights (approval needed). Benchmarks A–E. Evaluation dataset v1 with semantic models. Real-model end-to-end latency (D16-5) | Report with all §3 metrics. Thresholds met, or gaps stated |
| **D16-E** | Readiness review: managed versus self-managed PostgreSQL, networking, TLS (`sslmode=verify-full`), backups and PITR, monitoring, extensions, disaster recovery, capacity | Review document. Phase 1 is **not** declared production-ready |

## 5. Findings recorded while preparing this record

- **The SQLite index is synchronous but is called from async code** (`RetrievalService.retrieve`, `IngestionPipeline`). It blocks the event loop, which affects concurrent throughput and makes the SQLite benchmarks pessimistic under concurrency. D16-6 addresses this.
- **The 100,000-document SQLite benchmark** had indexed 70,000 documents after 5,282 s. It uses code from before `c924cfb`.
