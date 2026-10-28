# Production-first VPC readiness

**Status:** review and design only. **No technology change has been made.** Stopped for approval before any major architectural replacement.

**Updated:** 2026-10-19. **Baseline:** branch `p0/runtime-delegation-slice` at `dfaf55d`.

**Directives covered:**
- "Mandatory Production-First Architecture Decision"
- "D16 Production-First Implementation Authorization"
- "Mandatory Production Architecture & Quality Gates"

**Exact D16 decisions:** `D16_DECISION_RECORD.md`, awaiting sign-off.

**Unchanged constraints:**
- H-6 enabled; O1 open.
- The legacy and UI repositories are untouched.
- Nothing pushed or merged.
- Phase 1 is **not** production-ready.

## 0. Compliance summary

### 0.1 Maturity levels used in this document

| Level | Meaning |
|---|---|
| **I** (implemented) | The code exists |
| **LT** (locally tested) | Tests pass using local implementations (SQLite, JSONL, mock model, test embeddings, local auth) |
| **PET** (production-equivalent tested) | Tests pass on the production technologies in the local Docker environment (PostgreSQL + pgvector, ClamAV, reviewed semantic models, real model endpoint) |
| **PV** (production-validated) | Tests pass in a Panasa or customer VPC deployment |

**Current state (updated 2026-10-27):** several components are **PET** (production-equivalent tested locally): see §21. **No component is PV.** The original 2026-10-18 statement ("no component is at PET or PV; the highest level anywhere is LT") applied before D16-B.

### 0.2 Does the architecture comply?

**Contracts and logic: largely yes.**
- Execution contracts, the Harness controls, delegation, budgets, recovery and RAG logic sit behind provider interfaces. They do not need rewriting to move environments.
- Both SINGLE_AGENT and ORCHESTRATOR_AGENT run on both execution engines.

**Implementations: no.** The directive is not met yet because:
1. Every durable store is SQLite or JSONL. This includes run state, HITL, quota, memory, delegation, run trees, audit, recovery, the Factory registry and accounts, and the RAG index.
2. Guardrails, tools, authentication, key storage and the runtime launcher are development implementations.
3. The RAG path runs on test embeddings and a test reranker, and production ingestion has no malware scanner.
4. The evaluation capability is a module inside `rag-engine`, not a reusable engine, and has no RAGAS adapter.
5. Encryption in transit between services is absent (loopback HTTP only), and the local stores are not encrypted at rest.
6. No production-equivalent (PET) or deployed (PV) evidence exists.

**Spec-only packages.** Ten packages contain specifications only, with no code: `context-engine`, `evaluation-engine`, `guardrail-engine`, `hitl`, `memory-engine`, `observability`, `planning-engine`, `recovery-engine`, `state-engine`, `tool-runtime`. Their functions are implemented inside the Harness and the provider packages (§12). Per the directive, **no placeholder code will be added to them** just to raise completion counts.

## 1. Consequences for work already reported

| Earlier claim | Status under this decision |
|---|---|
| Step 6 RAG "verified locally" (SQLite index, hashing test embedding, lexical test reranker, mock model) | **Not production-equivalent RAG validation.** It remains valid as unit and integration evidence for authorisation, provenance, citations, ingestion refusals and Harness wiring. Acceptance must be repeated on PostgreSQL + pgvector with reviewed semantic models (§9) |
| Step 6 evaluation (failed quality thresholds; all safety checks passed) | Stands as the non-semantic baseline. Quality acceptance moves to the production-equivalent stack |
| Step 6 benchmark (exact vector scan: p95 ≈ 1.2 s at 10,000 documents / 14,495 chunks) | Confirms the scan does not scale. pgvector HNSW replaces it (§4.4). The 100,000-document run is in progress and is reported as evidence only |
| G-O1, D13-11, recovery identity, retention (SQLite stores) | Logic and contracts stand. The stores need PostgreSQL implementations of the same interfaces (§3) |

## 2. Technology baseline

| Concern | Production technology (all environments) | Local equivalent (Docker Compose) | Notes |
|---|---|---|---|
| Relational persistence | **PostgreSQL** (16 or 17) | `postgres` container (same major version, same extensions) | Managed in a VPC (e.g. Aurora PostgreSQL / RDS / Cloud SQL) or self-hosted; the application is identical |
| Vector search | **pgvector, HNSW** | Same image with pgvector | One embedding model per index; dimension fixed per column |
| Lexical search | **PostgreSQL full-text search** (`tsvector`, GIN) | Same | Replaces SQLite FTS5 |
| Hybrid retrieval | Reciprocal-rank fusion over the two SQL candidate sets | Same | The RAG engine's fusion code is reused |
| Schema migrations | **One migration set** for every environment | Applied at container start | D16-7: plain versioned SQL + `asyncpg` runner (Alembic rejected) |
| DB driver | Async driver | Same | `asyncpg` 0.31.0 is in the local cache (review §6) |
| Object storage (large payloads, uploads) | S3-compatible API (S3 / customer object store) | MinIO container | Decision D16-3: PostgreSQL `bytea` vs object storage for checkpoint payloads |
| Malware scanning | **ClamAV** (`clamd`, INSTREAM over a socket) | `clamav` container with a local signature mirror | Required before indexing; fail closed |
| Embeddings | Reviewed semantic model (§6) behind `EmbeddingProvider` | Same model, as a container or in-process from a mounted model volume | No fake embeddings in acceptance |
| Reranking | Reviewed cross-encoder behind `Reranker` | Same | A metered external reranker goes through the Model Gateway |
| LLM | Customer-approved model behind the Model Gateway (Bedrock or another adapter) | Decision D16-5: a local model server vs the mock | The mock stays for unit tests only |
| Orchestration | Harness + LangGraph adapter (unchanged) | Same | Tracing stays off |
| RAG quality evaluation | **RAGAS** (optional, reviewed) + deterministic metrics | Same | RAGAS needs an evaluator LLM, via the Model Gateway |
| Identity | OIDC (customer IdP) for people; workload identity for services | A local OIDC provider container (e.g. Keycloak, under review) or the existing local codec in development | Local auth stays refused in production |
| Secrets | Secret manager (AWS Secrets Manager / Vault / customer KMS) | Docker secrets / `.env` outside source control | Never in source |
| Keys and signing | KMS-backed subject-key ring and delegation signer | Local key files (development only) | KMS signer already exists (`providers-aws/kms_signing.py`) |
| Observability | OpenTelemetry exporter → customer collector | OTel collector container (optional) | Same redaction rules |
| Containers and infrastructure | Versioned images (scanned, SBOM, signed) + versioned IaC | Docker Compose | Compose is not production orchestration; ECS/EKS/Kubernetes manifests come from the same images |

## 3. Portability gap matrix

**Classification:**
- **P** = production-capable as-is.
- **U** = unit/local-test only (keep, never used for acceptance).
- **R** = requires a production implementation behind the SAME interface.
- **D** = design decision needed.

### 3.1 Runtime execution path

| Component | Current implementation | Class | Target | Interface preserved |
|---|---|---|---|---|
| Core contracts, definition model, validation | `runtime-core` | **P** | – | – |
| Harness (loops, controls, delegation, budgets, recovery, citations, timings) | `agent-harness` | **P** | – | – |
| LangGraph adapter | `langgraph-adapter` | **P** (pending MPL-2.0 legal sign-off and image scan) | – | – |
| Runtime HTTP API | `runtime/app.py` | **P** | – | – |
| Runtime composition | `runtime/composition.py` builds only the local provider family | **R** | Provider-family selection by configuration (`local` / `postgres` / `aws`) | Composition only |
| State store + payload store (checkpoints, CAS) | SQLite (`providers-local/state.py`) | **R** | PostgreSQL: CAS by `UPDATE … WHERE sequence = $expected`; payloads per D16-3 | `StateProvider`, `PayloadStore` (+ Core kits) |
| HITL provider | SQLite | **R** | PostgreSQL conditional updates (single use, expiry) | `HITLProvider` |
| Quota provider | SQLite | **R** | PostgreSQL transaction with `SELECT … FOR UPDATE` on the budget row; idempotent reservation rows | `QuotaProvider` |
| Memory provider | SQLite | **R** | PostgreSQL (tenant/agent/subject/session keys, TTL purge job) | `MemoryProvider` |
| Delegation ledger, nonce cache, issuer registry | SQLite | **R** | PostgreSQL (unique constraints for single-use nonces and keys) | Core delegation protocols (+ kits) |
| Run-tree budget ledger, specialist waits, round-robin cursor | SQLite | **R** | PostgreSQL | `TreeBudgetLedger`, `SpecialistWaitStore`, `RoundRobinCursor` |
| Audit sink | JSONL file | **R** | PostgreSQL append-only table (no UPDATE/DELETE grant, hash chain) + optional WORM export | `AuditSink` |
| Reconciliation recovery queue, alerts | JSONL | **R** | PostgreSQL table + alert adapter (SNS / webhook / pager) | Harness protocols |
| Telemetry | Local logger | **R** | OTel exporter | `TelemetryProvider` |
| Guardrails | Deterministic rules (`RulesGuardrailProvider`) | **U** + **R** | Reviewed production classifier (e.g. a local ONNX model or a cloud guardrail); rules kept as an additional layer | `GuardrailProvider` |
| Tools | Synthetic local executors | **U** + **R** | HTTP executor with connection-time SSRF validation; per-connector credentials from the secret manager | `ToolProvider` |
| Authentication (runtime) | Local developer token; Factory principal tokens (HMAC) | **U** | OIDC/JWT validation (customer IdP); the Factory forwards the user's token or uses token exchange | `Authenticator` |
| Subject key ring, delegation signer | Local key files, Ed25519 file key | **U** + **R** | KMS-backed signer (exists for AWS) / Vault transit | `SubjectKeyRing`, `DelegationSigner` |
| Activation source | File definitions + pin-only | **U** + **R** | DynamoDB adapter exists (AWS). Decision D16-1: PostgreSQL activation table as the neutral default | Activation protocols |
| Recovery principal | In-process local context | **R** | Workload identity of the recovery worker → same `run:recover` context shape | Core draft.14 contract |

### 3.2 Model Gateway

| Component | Current implementation | Class | Target | Interface preserved |
|---|---|---|---|---|
| Gateway service, catalog, retries, pricing, pinning | `model-gateway` | **P** | – | – |
| Mock adapter | `mock.py` | **U** | – | `ModelProviderAdapter` |
| Bedrock adapter | `providers-aws` | **P** (AWS) | Further adapters per customer model choice | `ModelProviderAdapter` |
| Spend ledger | SQLite, refused in production by design | **U** | Production spend is the Harness quota provider (PostgreSQL) | – |
| Run-tree ledger (G-O1) | SQLite, refused in production | **R** | PostgreSQL implementation of `TreeSpendLedger` (same transaction rules) | Gateway constructor parameter |

### 3.3 RAG engine

| Component | Current implementation | Class | Target | Interface preserved |
|---|---|---|---|---|
| Retrieval pipeline (authorise, retrieve, fuse, rerank, select, insufficient evidence) | `retrieval.py` | **P** (logic) | – | `RAGProvider`, `CitationVerifier` |
| Knowledge index | `SqliteKnowledgeIndex` (concrete class used directly) | **R** | Extract a `KnowledgeIndex` protocol from the current methods; PostgreSQL + pgvector HNSW + `tsvector` implementation (§4) | New protocol, same method set |
| Ingestion pipeline (validation, scan, screen, chunk, embed, activate) | `ingestion.py` | **P** (logic) | Runs against the protocol | – |
| Chunking, fusion, metrics | | **P** | – | – |
| Hashing embedding, lexical reranker, trusted-fixture scanner | `adapters.py` | **U** | Reviewed semantic embedding + cross-encoder; `ClamdScanner` | `EmbeddingProvider`, `Reranker`, `MalwareScanner` |
| Phrase injection screen | `adapters.py` | **P** (first layer) | May add a classifier | `ContentScreen` |
| Evaluation | Deterministic metrics + extractive faithfulness | **P** / **U** | + RAGAS (optional, reviewed) | – |

### 3.4 Factory (control plane)

| Component | Current implementation | Class | Target | Interface preserved |
|---|---|---|---|---|
| Factory API (routes, contracts, policy, KB API) | `control-plane` | **P** | – | API unchanged |
| Factory database, accounts | SQLite | **R** | PostgreSQL, same tables, migrations | Data access layer |
| Local auth (scrypt + HMAC codec) | `local_auth.py` | **U** | OIDC; roles and runtime scopes from IdP groups or the Factory account mapping | `principal()` dependency |
| Supervisor (spawns runtime processes) | `supervisor.py` | **U** | A deployment adapter: ECS/EKS/Kubernetes API applying versioned manifests of the SAME runtime image, with pins and env | Deployer → supervisor interface |
| Egress guard | Development-only file | **U** | Network policy / security groups (default deny) | – |

### 3.5 Classification summary

| Class | Components |
|---|---|
| **P** | Contracts, Harness, LangGraph adapter, Runtime API, Gateway service, RAG logic, Factory API |
| **R** | Every SQLite/JSONL store (about 15 tables' worth), the knowledge index, the tree ledger, telemetry, the activation source, tools, auth, keys, the supervisor |
| **U** | Mocks and test adapters (kept for unit tests) |

## 4. PostgreSQL + pgvector migration design

### 4.1 Principles

- **One schema and one migration set** for every environment. Applied by a migration job before the services start; services never create tables at runtime (today's SQLite `CREATE TABLE IF NOT EXISTS` goes away).
- **The same queries everywhere.** No SQLite dialect branches.
- **New implementations sit beside the SQLite ones,** behind the existing protocols, and must pass the same Core contract kits. The SQLite implementations stay for fast unit tests.

### 4.2 Tenancy and authorisation (defence in depth)

Two layers, both mandatory:

1. **Application layer (unchanged):** every query carries `tenant_id`, plus KB, document status and document-ACL predicates in the WHERE clause, so candidates are filtered before ranking.
2. **Database layer (new):** Row-Level Security on every tenant table.
   - Policy: `USING (tenant_id = current_setting('app.tenant_id'))`.
   - The service sets `SET LOCAL app.tenant_id` in each transaction from the VERIFIED security context.
   - Service roles have no `BYPASSRLS`.
   - Migration and maintenance roles are separate.

**Isolation options (D16-2):**
- Shared tables + RLS (recommended, Panasa multi-tenant VPC);
- schema per tenant;
- database per tenant (a common choice in single-customer VPCs).

The code is the same in all three; only provisioning differs.

**Least privilege per service:**

| Service | Access |
|---|---|
| Factory | KB administration and agent registry tables |
| Runtime | Its run-state tables plus SELECT on the KB index |
| Recovery worker | Run-state tables only |
| Migration role | DDL only |

### 4.3 Store mapping (semantics preserved)

| Store | PostgreSQL design |
|---|---|
| Checkpoints | `runs(tenant_id, agent_id, run_id, sequence, definition_hash, payload_ref, …)`; CAS by `UPDATE … SET sequence = sequence + 1 … WHERE sequence = $expected RETURNING`; claim with `FOR UPDATE SKIP LOCKED` for recovery leases |
| HITL | `reviews` with status transitions as conditional updates (`WHERE status = 'PENDING' AND expires_at > now()`) |
| Quota | `budgets(tenant, agent, period)` + `reservations(reservation_id PK)`; reserve in one transaction with `SELECT … FOR UPDATE` |
| Delegation | `delegations(key PK)`, `nonces(nonce PK, expires_at)` (unique insert = single use), purge job |
| Trees (Harness and G-O1) | `trees`, `tree_slices`, `tree_attempts(attempt_id PK)`; holds checked inside the same transaction (`SELECT SUM … FOR UPDATE` on the tree row) |
| Audit | `audit_events` insert-only (no UPDATE/DELETE privilege), per-tenant hash chain, partitioned by month |
| Factory | Same tables as the SQLite schema with real types (`timestamptz`, `jsonb`), foreign keys and constraints |

### 4.4 Knowledge index on pgvector

```sql
CREATE TABLE kb_chunks (
  tenant_id text NOT NULL, kb_id text NOT NULL, document_id text NOT NULL,
  doc_version int NOT NULL, ordinal int NOT NULL, chunk_ref text NOT NULL,
  section text, content text NOT NULL,
  content_tsv tsvector GENERATED ALWAYS AS (to_tsvector('english', content)) STORED,
  embedding vector(384) NOT NULL,          -- dimension of the KB's embedding model
  PRIMARY KEY (tenant_id, chunk_ref)
);
CREATE INDEX ON kb_chunks USING hnsw (embedding vector_cosine_ops) WITH (m = 16, ef_construction = 64);
CREATE INDEX ON kb_chunks USING gin (content_tsv);
CREATE INDEX ON kb_chunks (tenant_id, kb_id, document_id);
```

**Model changes:**
- A different embedding model or dimension uses a new table/column per `(model, dimension)`.
- The KB is `REINDEX_REQUIRED` until it is rebuilt; the current behaviour is preserved.

**Filtered approximate search: an important correctness point.**
- HNSW returns nearest neighbours **before** the WHERE filter is applied. A restrictive tenant/KB/ACL filter can therefore return fewer than `k` authorised candidates.
- Unauthorised rows are still never returned (the filter is in the same query and enforced by RLS), but recall can drop.

Mitigations, to be evaluated:
- pgvector ≥ 0.8 iterative index scans (`SET hnsw.iterative_scan = relaxed_order`, `hnsw.max_scan_tuples`);
- partial or partitioned indexes per tenant (or per large KB);
- `ef_search` tuning;
- an exact fallback below a size threshold.

Acceptance requires recall measured **with** realistic ACL filters (§9).

**Hybrid query:**
- Two CTEs (vector top-N, lexical top-N), both with the same tenant/KB/status/ACL predicates.
- RRF in SQL or in the existing `fuse()`; the existing deterministic tie-break is kept.

**BM25 statistics:** `ts_rank` is per-row, so there are no cross-tenant corpus statistics, which removes the FTS5 shared-statistics issue.

## 5. Production-equivalent Docker Compose (definition, not yet created)

| Service | Image (pinned by digest after review) | Purpose |
|---|---|---|
| `postgres` | PostgreSQL 16/17 with pgvector ≥ 0.8 | All stores and the KB index |
| `migrate` | The Factory/runtime image, migration command | Applies the single migration set, then exits |
| `clamav` | ClamAV with `freshclam` from a configured mirror | INSTREAM scanning on a private network |
| `minio` | S3-compatible object storage (if D16-3 chooses objects) | Uploads, large payloads |
| `embedder` | ONNX Runtime model server or in-process (D16-4) | Reviewed embedding and reranker models from a mounted, checksum-verified volume |
| `factory` | Factory image | Control plane |
| `runtime-*` | ONE runtime image, started per pinned agent version by the local deployment adapter | Execution |
| `model` | D16-5: local OpenAI-compatible model server, or the mock for non-acceptance runs | LLM |
| `otel-collector` | Optional | Telemetry |
| `idp` | Optional local OIDC provider | Identity |

**Network:**
- A private Compose network; only the Factory and runtime ports are published.
- Egress is denied except to configured endpoints (mirrors the VPC security groups).
- Secrets come from Docker secrets or an untracked `.env`.

**Current machine:** Docker Desktop and Compose v5.1.3 are installed, but **the Docker engine is not running**, and image pulls need network approval (PyPI was unreachable earlier, while the npm registry was reachable).

## 6. Dependency reviews (decisions needed; nothing installed)

| Dependency | License | Offline | Resources | Status here | Recommendation |
|---|---|---|---|---|---|
| PostgreSQL 16/17 | PostgreSQL License | Yes | Small/medium | Image not present | Approve |
| pgvector ≥ 0.8 | PostgreSQL License | Yes | Memory for HNSW (about `n × dim × 4 B × ~1.5`) | Image not present | Approve (iterative scans needed) |
| `asyncpg` 0.31.0 | Apache-2.0 | Yes | – | **In the local uv cache** | Review OSV and pin |
| `psycopg` 3 (alternative) | LGPL-3.0 | Yes | – | Not cached | Only if `asyncpg` is rejected |
| Alembic 1.19.1 + SQLAlchemy 2.0.52 (migrations only) | MIT | Yes | – | **Cached** | **Rejected** by D16-7 proposal (pulls SQLAlchemy, Mako and greenlet; no ORM in use) |
| ClamAV (`clamd`) | GPL-2.0 (separate container; stdlib socket adapter, nothing linked) | Yes, with a signature mirror | About 1–1.5 GB RAM | Not present | Approve with a signature-freshness alarm |
| Embedding: `BAAI/bge-small-en-v1.5` (MIT, 384-d) or `all-MiniLM-L6-v2` (Apache-2.0) | as listed | Yes (weights on a volume) | CPU, about 100 MB | Weights not present | Choose one; pin the checksum |
| Reranker: `cross-encoder/ms-marco-MiniLM-L-6-v2` | Apache-2.0 | Yes | CPU | Not present | Approve |
| Model runtime: `onnxruntime` 1.20.1 (MIT), `tokenizers` 0.23.1 (Apache-2.0), `numpy` 2.4.6 (BSD) | as listed | Yes | – | **Cached** | OSV check, then pin |
| RAGAS | Apache-2.0 | Partly (needs an evaluator LLM and embeddings) | Heavy dependency tree (LangChain components) | Not cached | Review the dependency tree; run in a separate evaluation environment, not in the runtime image |
| Local LLM server (D16-5), e.g. vLLM / llama.cpp server | Apache-2.0 / MIT | Yes | GPU or a large CPU budget | Not present | Decide whether local acceptance needs a real model |

## 7. Deployment differences

| Aspect | Local (Compose) | Panasa dev/test VPC | Panasa production VPC | Customer VPC |
|---|---|---|---|---|
| Images | Same | Same (from the registry, signed) | Same | Same, mirrored into the customer registry, verified by digest |
| Schema / migrations | Same | Same | Same | Same |
| PostgreSQL | Container | Managed or self-hosted | Managed HA + PITR | Customer-managed or self-hosted |
| Tenancy | Shared + RLS | Shared + RLS | Shared + RLS | Often DB-per-customer (D16-2) |
| Identity | Local IdP or the local codec (dev only) | Panasa IdP | Panasa IdP | Customer IdP (OIDC) |
| Service identity | Compose service accounts | Workload identity (IRSA / pod identity) | Same | Customer workload identity |
| Secrets | Docker secrets / untracked `.env` | Secret manager | Secret manager | Customer secret manager / KMS |
| Malware scanning | ClamAV container | ClamAV service | ClamAV service | ClamAV or a customer scanner adapter |
| Models | Reviewed embedding/reranker; LLM per D16-5 | Configured endpoints | Configured endpoints | Customer-approved endpoints only |
| Egress | Denied except configured | Security groups | Security groups | Customer policy (default deny) |
| Observability | Optional collector | Panasa collector | Panasa collector | Customer collector (never Panasa) |
| Deployment adapter | Local process/container adapter | Kubernetes/ECS adapter | Same | Same (customer pipeline) |

Only the right-hand columns' configuration values change. Code, queries, contracts and agent definitions are identical.

## 8. Infrastructure diagram

```mermaid
flowchart LR
  user[User / UI] -->|OIDC| factory[Factory API]
  factory -->|deploy pinned version| runtime[Agent runtime(s)\nHarness + LangGraph adapter]
  factory --> pg[(PostgreSQL\n+ pgvector + FTS\nRLS per tenant)]
  factory -->|uploads| scan[ClamAV]
  scan -->|clean only| factory
  factory -->|chunks + embeddings| pg
  runtime -->|state, HITL, quota, audit,\ndelegation, trees| pg
  runtime -->|retrieval (filtered in SQL)| pg
  runtime --> emb[Embedding + reranker\nmodels]
  runtime --> gw[Model Gateway]
  gw --> llm[(Approved LLM endpoint)]
  runtime -->|signed delegation| runtime2[Specialist runtime]
  runtime --> otel[OTel collector\n(customer-owned)]
  subgraph VPC [Panasa or customer VPC — default-deny egress]
    factory
    runtime
    runtime2
    pg
    scan
    emb
    gw
    otel
  end
```

## 9. Security requirements and acceptance tests (production-equivalent stack)

### 9.1 Security requirements

| Requirement | Enforcement |
|---|---|
| Tenant isolation | App predicates **and** RLS. Cross-tenant tests at the API, the SQL and retrieval |
| Document-level authorisation | ACL predicates in candidate SQL; citations re-checked at response time |
| Harness enforcement mandatory | No path to retrieval, tools or models except through the Harness (existing import-boundary tests) |
| Workload identity, least privilege | Separate DB roles per service; no superuser at runtime; no `BYPASSRLS` |
| No hardcoded credentials | Secret scanning in CI; configuration only from env/secret manager |
| Malware scan before indexing | `ClamdScanner`, fail closed |
| Audit, HITL, checkpoints, budgets, recovery preserved | Contract kits against the PostgreSQL implementations |

### 9.2 Acceptance tests

All against Compose with real PostgreSQL + pgvector, ClamAV and the reviewed models:

1. **Contract kits:** every Core contract kit (state CAS, HITL single use, quota atomicity, delegation single use, tree budget, memory scope, audit) against every PostgreSQL implementation.
2. **RLS:** connecting as each service role with the wrong `app.tenant_id` returns nothing; direct SQL without the setting returns nothing; the service roles cannot `UPDATE`/`DELETE` audit rows.
3. **Ingestion:** EICAR is refused by real ClamAV; a ClamAV outage fails closed; injection documents are refused; nothing reaches `kb_chunks`.
4. **Retrieval:** filtered HNSW recall with realistic ACL selectivity (with and without iterative scans) against exact search on the same rows; zero unauthorised rows in any candidate set; hybrid results deterministic.
5. **Evaluation:** dataset v1 thresholds with the semantic models (and RAGAS where approved); cross-tenant and ACL leakage 0.
6. **End to end, both engines:** the existing Factory → runtime → Harness → RAG → Gateway scenarios (single agent, orchestrator with a KB specialist, HITL across restarts, G-O1 tree cap, D13-11 HIGH-risk delegation, crash recovery with the recovery principal) re-run with PostgreSQL providers.
7. **Concurrency and recovery:** concurrent CAS, quota and tree holds across processes; kill/restart of runtimes and the database during runs (no double execution, no lost holds).
8. **Performance:** realistic chunk counts (e.g. 1 M chunks); p50/p95/p99 per stage with real models, documented hardware; 2–3 s compliance claimed only from these runs.
9. **Portability:** the same images and migrations deployed to a second environment profile (Panasa dev VPC) with only configuration changes, verified by an image-digest and migration-version check.

## 10. Migration plan (incremental; interfaces preserved; nothing discarded)

| Stage | Work | Exit criteria |
|---|---|---|
| M0 | Approvals: §6 dependencies, D16-1..6; start the Docker engine; image-pull and network permission | Decisions recorded |
| M1 | Compose environment (PostgreSQL + pgvector, migration job), migration set for the existing tables, a `providers-postgres` package (or a `postgres` family in `providers-local`, D16-6) implementing state, HITL, quota, memory, delegation, trees, waits, cursor, audit | All Core kits pass on PostgreSQL; the SQLite kits still pass |
| M2 | Runtime/Factory composition selects the provider family by configuration; Factory DB on PostgreSQL; RLS and roles | Factory and runtime suites pass on both families; RLS tests |
| M3 | `KnowledgeIndex` protocol extracted; pgvector + FTS implementation; `ClamdScanner`; reviewed embedding/reranker adapters | RAG suites pass on pgvector; filtered-recall tests |
| M4 | Production-equivalent acceptance (§9) on both engines; evaluation with semantic models (+ RAGAS if approved) | Thresholds met or documented gaps; Step 6 re-validated |
| M5 | Deployment adapter for ECS/EKS/Kubernetes; IaC; OIDC; workload identity; secret manager; OTel | Same images and migrations in the Panasa dev VPC |

The SQLite implementations remain as unit-test providers throughout; nothing working is discarded.

## 11. Conflicts and decisions needed

The proposed wording for each item is in `D16_DECISION_RECORD.md`. The table below is the original problem statement.

| ID | Item | Options |
|---|---|---|
| D16-1 | Earlier production plans (`P0_PRODUCTION_PROVIDER_PLANS.md`) map stores to DynamoDB/S3, and a DynamoDB activation adapter exists | PostgreSQL as the neutral default for every store; keep the DynamoDB activation adapter as an optional AWS adapter, or retire it |
| D16-2 | Tenancy model | Shared + RLS (recommended for Panasa VPCs) / schema per tenant / DB per tenant (customer VPCs) |
| D16-3 | Checkpoint payloads and uploads | PostgreSQL `bytea`/TOAST (simplest, one dependency) vs S3-compatible object storage (MinIO locally) |
| D16-4 | Embedding/reranker hosting | In-process ONNX in the runtime image vs a separate model-server container |
| D16-5 | LLM for local production-equivalent acceptance | A local model server (resource cost) vs a configured customer endpoint in the Panasa dev VPC; the mock never counts as acceptance |
| D16-6 | Package layout | New `providers-postgres` package vs a `postgres` family inside the existing providers |
| D16-7 | Migration tool | Proposed: plain versioned SQL files with an `asyncpg` runner (see `D16_DECISION_RECORD.md`) |
| D16-8 | Environment readiness | Start the Docker engine; approve image pulls (PostgreSQL/pgvector, ClamAV, MinIO, model weights) |

## 12. Component responsibilities, trust boundaries and status

Key to the status columns:
- **Level:** I / LT / PET / PV (see §0.1).
- **Prod-capable logic:** the code that must survive into production is already in place.
- **Local/test parts:** what must be replaced or added behind the existing interface.

| Module (directive §2) | Responsibility | Trust boundary | Where it is implemented | Level | Prod-capable logic | Local/test parts |
|---|---|---|---|---|---|---|
| Agent Harness + execution engines | Run loop, controls, budgets, checkpoints, delegation, recovery | Only path to models, tools, memory and RAG (import-boundary tests) | `agent-harness`, `langgraph-adapter` | LT (both engines) | Yes | LangGraph MPL-2.0 legal sign-off and image scan outstanding |
| Single-agent and orchestrator | Routing, specialist delegation, signed delegation tokens, run-tree budgets | Runtime↔runtime: signed, audience-bound, single-use assertions; no credential forwarding | Harness `orchestration.py`, providers-local `orchestrator.py`/`http_delegation.py` | LT | Yes | Delegation over loopback HTTP only (no TLS, no service identity); local Ed25519 file key (KMS signer exists for AWS) |
| Model Gateway | Catalog, pinning, retries, pricing, adapters | Runtime → model endpoint | `model-gateway`, `providers-aws/bedrock_adapter.py` | LT (Bedrock adapter tested against stubs) | Yes | SQLite spend and tree ledgers; mock adapter |
| RAG Engine + KB | Ingestion, index, hybrid retrieval, citations | Factory (admin) → index ← runtime (read); document ACLs | `rag-engine`, Factory `knowledge.py`, providers-local `rag.py` | LT | Retrieval/ingestion logic yes | SQLite index, test embedding and reranker, no production malware scanner |
| Evaluation Engine | Offline quality, safety and latency evaluation | Offline only, never in the request path | `rag-engine/evaluation.py`, `metrics.py` | LT | Metrics yes | Not a reusable engine; no generation-quality metrics with a judge; no RAGAS adapter; no version-regression store |
| Guardrail Engine | Input/output/retrieved-content checks | Applied by the Harness before and after the model | providers-local `guardrails.py` (deterministic rules) | LT | Interface yes | Rules only; no reviewed classifier; prompt-injection resistance is pattern-based plus structural placement |
| Context and Memory | Context assembly, session/persistent memory | Memory scoped by tenant/agent/subject | Harness context assembly; providers-local `memory.py` | LT | Assembly yes | SQLite memory store |
| Tool Executor | Tool calls with risk levels, HITL for HIGH/DESTRUCTIVE | Runtime → external systems | Harness tool controls; providers-local `tools.py` (synthetic) | LT | Policy yes | No real HTTP executor, SSRF guard or per-connector secrets in this repository |
| HITL | Approvals, single use, expiry, resume as initiator | Factory user → runtime resume | providers-local `hitl.py`, Harness | LT | Yes | SQLite store |
| State and Recovery | Checkpoints, CAS, recovery leases, recovery principal | Recovery worker identity (`run:recover`) | providers-local `state.py`, Harness | LT | Yes | SQLite store; JSONL recovery queue |
| Observability, audit, cost | Metrics, stage timings, audit events, spend | No customer data in telemetry | Harness telemetry, providers-local `audit.py`/`telemetry.py`, gateway pricing | LT | Event model yes | JSONL audit without tamper evidence (no hash chain); local logger; no OTel export |
| Factory API / Agent Builder | Agent registry, versions, deploy, KB admin, accounts | User → Factory (local auth); Factory → runtime (principal tokens) | `control-plane` | LT | API contracts yes | SQLite registry; scrypt/HMAC local auth; process supervisor instead of a deployment adapter |
| Runtime API | Chat, resume, admin | Caller → runtime | `runtime` | LT | Yes | Local auth; composition only builds the local provider family |

## 13. Production technology stack and version policy

| Item | Policy |
|---|---|
| Images | Pinned by digest; scanned, SBOM and signed before promotion; the same digest in every environment |
| PostgreSQL | Major 17 (D16-8); minor upgrades follow the managed-service cadence; pgvector ≥ 0.8.0 |
| Python dependencies | Exact pins in `uv.lock`; OSV check and license review before adding; upgrades in their own commits with the full gate |
| Models | Pinned identity and version, with weights SHA-256 pinned. A change of embedding model forces `REINDEX_REQUIRED`; a change of LLM version goes through the Gateway catalog |
| Contracts | Core contract version increments; additive and hash-neutral changes only, unless reviewed |
| Schema | Forward-only migrations with checksums; services refuse to start on a schema mismatch |
| New dependencies | Reviewed against the 10 criteria of the dependency policy (directive §7), recorded in `D16_DEPENDENCY_REGISTER.md` before installation |

## 14. Local versus production configuration matrix

Only these values differ between environments. Code, schema, contracts and agent definitions do not.

| Setting | Local Docker | Panasa VPC | Customer VPC |
|---|---|---|---|
| `PANASA_KB_BACKEND` and other store selectors | `postgres` (`sqlite` for unit tests only) | `postgres` | `postgres` |
| Database DSN / TLS | Compose service, TLS optional on the private network | Managed endpoint, `sslmode=verify-full` | Customer endpoint, `verify-full` |
| Database credentials | Secret files generated outside source control | Secret manager, IAM auth where available | Customer secret manager |
| Identity provider | Local codec (dev) or a local OIDC container | Panasa IdP | Customer IdP |
| Signing keys | Local key files | KMS | Customer KMS |
| Malware scanner endpoint | `clamav` container | ClamAV service | ClamAV or a customer scanner adapter |
| Embedding/reranker model directory | Mounted volume | Mounted from image or volume | Customer-approved mirror |
| Model endpoint | Real endpoint for acceptance; mock for functional tests | Bedrock / configured | Customer-approved only |
| Telemetry exporter | Off or a local collector | Panasa collector | Customer collector |
| Sizing | Docker limits | Autoscaling | Customer capacity plan |

## 15. RAG and evaluation architecture

**RAG.** Pipeline: ingestion (validate → ClamAV → injection screen → chunk → embed → atomic activate) into PostgreSQL. Retrieval then runs authorized exact/HNSW vector search plus full-text search → RRF fusion → reranker → threshold and budget → evidence. Citations are re-verified at finish.
- Details: `D16_DECISION_RECORD.md` §2 and §4.4 of this document.
- Deletion, revocation, versioned embeddings and reindexing are designed in.
- Backup and recovery come from PostgreSQL itself (`pg_dump`, PITR on managed services).

**Evaluation Engine (proposed, not built).**
- **Location:** extract the existing `rag-engine` evaluation and metrics into `packages/evaluation-engine`. That package already exists as a specification and is where its spec puts this. The move happens only once there is real capability to put there.
- **Datasets:** versioned (`dataset_v1.json`, …), with pre-registered thresholds stored next to each dataset. Thresholds are never lowered to pass.

| Metric class | CI (deterministic, every run) | Offline (judge model, scheduled) |
|---|---|---|
| Retrieval | Recall@K, Precision@K, MRR, nDCG, ANN recall versus exact | – |
| Safety | Cross-tenant/ACL leakage, injection refusal, citation correctness | Adversarial injection suites |
| Answer quality | Extractive faithfulness, incorrect-refusal rate | Answer relevancy, faithfulness/groundedness, context precision/recall, unsupported-answer detection (RAGAS adapter, optional) |
| Regression | Per model, prompt, embedding and index version, compared with the stored previous result | Same, with judge metrics |
| Latency and cost | Stage timings (non-semantic runs labelled as such) | Real-model p50/p95/p99 and cost |

- RAGAS is an optional adapter in a separate evaluation environment. It calls its judge model through the Model Gateway, and runs only after dependency review. It is never in the production request path.

## 16. Security, latency and quality risks (unresolved)

| Risk | Area | Status / mitigation |
|---|---|---|
| ANN filtering silently reduces recall for selective ACLs | Security/quality | Exact-search fallback and short-result detection (D16 §2.5); measured at D16-D |
| Text already sent to the model cannot be recalled after revocation | Security | Documented residual; citations are revalidated at finish |
| Guardrails are pattern-based only | Security | A reviewed classifier is needed; the structural trust boundary already exists |
| No TLS or service identity on runtime↔runtime delegation | Security | Required before any multi-host deployment (mTLS or workload identity) |
| Audit has no tamper evidence | Security | Insert-only PostgreSQL table with a hash chain (follow-on phase) |
| Local stores not encrypted at rest | Security | PostgreSQL storage encryption / managed KMS; local Docker volume encryption is host-level |
| Orchestrator makes sequential model calls (route → specialist → synthesis) | Latency | Highest risk to the 2–3 s p95 target. Options: rules/embedding routing for clear intents, skipping synthesis when one specialist answers, streaming. Measure first |
| Authentication/authorization and orchestrator overhead not timed separately | Latency | Add runtime-API and delegation spans (small change) |
| No CPU, memory or cost aggregation in benchmarks | Latency | `docker stats`, `pg_stat_*`, Gateway pricing at D16-D |
| Recall@5 0.79 versus the 0.85 threshold; incorrect refusal about 21 % | Quality | Open; expected to need semantic embeddings and reranking; thresholds unchanged |
| Synchronous SQLite index blocks the event loop | Latency | Async `KnowledgeIndex` (D16-6) |

## 17. Prioritised roadmap and evidence required to close each gap

| # | Work | Evidence that closes it |
|---|---|---|
| 1 | Finish the 100k SQLite benchmark (historical, pre-fix code) | Result file archived with conditions noted |
| 2 | D16-A sign-off | Signed decision record and dependency register |
| 3 | D16-B: Compose, roles, migrations | Migration, role-privilege, readiness, backup/restore and restart tests (PET) |
| 4 | D16-C: pgvector index, ClamAV, RLS/ACL/HNSW security | All D16 §2.6 tests; RAG suites on both backends; both engines end to end (PET) |
| 5 | Semantic embeddings | Dependency review; evaluation dataset v1 recall/MRR/nDCG with real embeddings (PET) |
| 6 | Reranking | Same, with the reranker; incorrect-refusal rate measured |
| 7 | Evaluation Engine + optional RAGAS | Engine package with CI deterministic metrics; RAGAS adapter run offline after review |
| 8 | Real retrieval and model benchmarks | Benchmarks A–E; end-to-end p50/p95/p99 with a real model, per-stage timings, CPU/memory/cost |
| 9 | Remaining stores to PostgreSQL (state, HITL, quota, memory, delegation, trees, audit, Factory) | Core contract kits pass on PostgreSQL; crash/recovery and concurrency tests (PET) |
| 10 | Service identity and TLS, OIDC, KMS, OTel, deployment adapter | Security tests; deployment to the Panasa dev VPC from the same digests (PV) |
| 11 | Reviewed guardrail classifier and real tool executor (SSRF, secrets) | Adversarial and SSRF test suites (PET, then PV) |
| 12 | Acceptance review | All of the above. Production readiness is declared only after PV evidence |

## 18. Benchmark evidence status

| Run | Code | Status | Comparability |
|---|---|---|---|
| 10k "before" | Before the `c924cfb` fix, concurrent with a gate run | Archived | Historical only |
| 10k "after" | After `c924cfb` | Archived | Historical SQLite baseline |
| 100k | Before the `c924cfb` fix | **Completed and archived** (`evidence/phase6_step6/benchmark_100k_before_c924cfb.json`): 100,000 documents, 145,267 chunks, build 8,027 s; retrieval p50 / p95 / p99 6.1 / 13.5 / 37.6 s at concurrency 4 (test embedding, exact scan) | Historical only; not comparable |
| A–E | – | Planned (controlled conditions per `D16_DECISION_RECORD.md` §3). Model-only CPU latency is measured (`D16D_EVALUATION_RESULTS.md` §5); end-to-end with a real LLM is not | – |

## 19. Status after Gate D16-B (2026-10-19)

Details: `D16B_POSTGRES_FOUNDATION.md`. Maturity levels are defined in §0.1.

| Component | Before D16-B | After D16-B | Next |
|---|---|---|---|
| Relational foundation (roles, RLS, migrations, backup/restore) | – | **PET**: real container, real roles, forced RLS, checksummed migrations, backup/restore and restart tests | D16-E managed vs self-managed review |
| RAG knowledge index | LT (SQLite) | **PET (partial)**: PostgreSQL index with DB-enforced tenant + document ACL, exact vector search, PostgreSQL full-text search, atomic activation, deletion with object tombstones; both engines read it through the runtime role | D16-C: HNSW + exact fallback, Factory ingestion on PostgreSQL, ClamAV |
| Original document storage | Stored in SQLite | Interface (`DocumentStore`) + local file store (**LT**, not production-ready) | D16-C: private, encrypted S3-compatible provider |
| Run state, HITL, quota, delegation, run-tree budgets, audit, recovery | LT (SQLite/JSONL) | Unchanged (LT) | **Required before D16-C completes** (authorisation correction) |
| Embeddings / reranking | LT (test adapters) | Unchanged in the product. Isolated evaluation done (`D16D_EVALUATION_RESULTS.md`): Granite-311M-r2 is the embedding candidate; no reranker passes all pre-registered checks; reranker CPU latency 12–45 s | GPU benchmark; cross-lingual reranking and citation precision; integration design (versioned embedding profile, workers in their own images) |
| Everything else in §12 | LT | Unchanged | Roadmap §17 |

**No component is production-validated (PV).** The D16-C security acceptance gate stays open: the both-engine PostgreSQL tests are marked PARTIAL until the stores in the fourth row are production-equivalent.

## 20. Status during D16-C (2026-10-21)

Details: `D16C_TENANT_ISOLATION.md` and `D16C_PROGRESS.md`.

| Component | After D16-B | Now | Next |
|---|---|---|---|
| Tenant isolation | Shared runtime credential, session variable | **PET**: per-tenant login roles bound through a protected mapping; adversarial and catalogue tests (ACL-based); rotation and deprovisioning end sessions; resource watchdog. **Provisional** (decision 1, 2026-10-21) pending final review | Final review; scheduling the watchdog in the VPC; managed-database rotation |
| Run state, HITL, quota, memory, delegation, nonces, run-tree budgets, waits, recovery, alerts | LT (SQLite/JSONL) | **PET**: PostgreSQL stores; all Core contract kits; both engines in real processes with no local store. C4 scenarios done. Ambiguous commits: platform writes take effect exactly once; tool attempts are journalled and unknown outcomes go to human reconciliation (`D16C_RECOVERY_AMBIGUOUS_COMMIT.md`) | Idempotency keys for external tools (Core contract change, needs approval) |
| Audit | LT (JSONL) | **PET (partial)**: append-only, hash-chained in PostgreSQL | Independent WORM export |
| Factory registry, KB administration, Factory audit | LT (SQLite) | **PET**: PostgreSQL through the tenant's own Factory role; 112 Factory tests | Async Factory with the deployment adapter (M5) |
| Factory accounts, token key, original documents | LT | Unchanged (development-only; refused in production) | OIDC; C2 object store |
| Knowledge index | PET (partial) | Unchanged | C3 HNSW (blocked on isolation review) |
| Factory database bridge | – | **PET**: no blocking work on the event loop (enforced), cross-process atomicity, server-enforced timeouts, bounded pool, p95/p99 measured (`D16C_PROGRESS.md` §2.1) | Per-tenant write throughput limit, by design |
| Human-review approval authority | Role-based | **PET**: explicit per-agent/version grants, no self-approval, decisions bound to run/version/operation and verified by the runtime | – |
| Malware scanning (ClamAV) | Fail-closed stub | **LT (integrated locally)**: reviewed image in the isolated local environment, required in the gate; not promoted | Signature mirror design ready for review (`D16C2_SIGNATURE_MIRROR_DESIGN.md`); VPC network control; licence review |
| Original document storage | LT (local file store) | Unchanged; SeaweedFS **rejected for now** (decision 5) | Upstream fixed release, then full re-review; AWS: S3 + KMS |

Still **no component is production-validated (PV)**.

## 21. Status after D16-C and the D16-D evaluation (2026-10-27)

Details: `D16C_PROGRESS.md` §0–§0.9 and the documents it names.

### 21.1 Roadmap (§17) progress

| # | Work | Status | Remaining |
|---|---|---|---|
| 1 | 100k SQLite benchmark (historical) | **Done**: archived (§18) | – |
| 2 | D16-A sign-off | **Done** | – |
| 3 | D16-B: Compose, roles, migrations | **Done** (PET) | – |
| 4 | D16-C: pgvector index, ClamAV, RLS/ACL/HNSW | **Mostly done**: tenant-bound roles and forced RLS, document ACLs, the knowledge index (exact search), Factory on PostgreSQL, recovery and ambiguous-commit handling (PET); ClamAV integrated locally | C3 HNSW (blocked on the final isolation sign-off); production object store (AWS S3 + KMS); ClamAV signature mirror (designed) and VPC network control |
| 5 | Semantic embeddings | **Evaluated**: Granite-311M-r2 recommended; integration designed (`D16D_GRANITE_EMBEDDING_INTEGRATION_DESIGN.md`) | Integration (worker image, side-by-side index generations), after approval |
| 6 | Reranking | **Evaluated** (v1/v2 and pre-registered v3): no candidate passes; bge dropped; Qwen3 + instruction strongest | Answer-metric decision, v4 pre-registration, GPU benchmark |
| 7 | Evaluation Engine + optional RAGAS | **Not started** (evaluation harness only) | Engine package; RAGAS adapter after review |
| 8 | Real retrieval and model benchmarks A–E | **Not started** (model-only CPU latency measured) | End-to-end with a real model on target hardware |
| 9 | Remaining stores to PostgreSQL | **Done** (PET) | Independent WORM audit export; Factory accounts (OIDC) |
| 10 | Service identity and TLS, OIDC, KMS, OTel, deployment adapter | **Not started** | All |
| 11 | Reviewed guardrail classifier; real tool executor (SSRF, secrets) | **Not started.** Tool idempotency: contract **reviewed and planned only** (`D16C_TOOL_IDEMPOTENCY_REVIEW_AND_PLAN.md`, revision 3, 2026-10-28). Design decisions: D1, D3, D6, D7, N1, N3–N7 approved; D2, D4, N2, N8 conditionally approved, with the conditions applied; D5 revised. The finalised plan awaits the final review. **Not implemented**; design approval is not implementation | All; idempotency implementation after the final review. No production external tool adapter exists yet |
| 12 | Acceptance review (PV) | **Not started** | Requires items 4–11 and a VPC deployment |

Summary by item count, not weighted by effort: 4 done, 1 mostly done, 2 evaluated but not integrated, 5 not started. **No component is production-validated (PV).**

### 21.2 Component status changes since §20

| Component | Now | Next |
|---|---|---|
| Embeddings / reranking | Unchanged in the product (test adapters). Isolated evaluation done: Granite is the embedding candidate; no reranker passes; reranker CPU latency 12–45 s | §21.1 items 5–6 |
| Tool execution after a crash | Write-ahead journal; unknown outcomes after a **crash** go to human reconciliation (PET). **Known gap (F-1, 2026-10-27):** a provider exception during a call (for example a timeout after sending) is recorded as a definite error and returned to the model, which may call the tool again; no reconciliation item is opened | Idempotency plan revision 3 fixes F-1 (three failure classes, unclassified = unknown). **Also known (F-10, 2026-10-28):** an operator's reconciliation resolution is audited best-effort after it commits. Both **still open, not implemented** |
| Dependency security | All 10 product lockfiles: 0 OSV findings after the certifi and werkzeug updates (2026-10-23). Legacy snapshot: 47 distinct advisories, assessed, not changed (`LEGACY_ADVISORY_ASSESSMENT.md`) | Re-scan on every lock change |

### 21.3 Decisions pending

1. Final tenant-isolation sign-off (unblocks C3 HNSW).
2. GPU host for the reranker benchmark.
3. Granite design decisions (profile, side-by-side generations, mTLS, fail-closed default).
4. Answer-grounding metric (language-aware measure or an LLM-based check) and the reranker v4 pre-registration.
5. Tool idempotency: final review of `D16C_TOOL_IDEMPOTENCY_REVIEW_AND_PLAN.md` revision 3 (all decisions have a status; no open decision) before implementation.
