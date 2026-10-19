# panasa-providers-postgres

PostgreSQL providers for the Panasa Agent Factory (decisions D16-1, D16-2, D16-6, D16-7). The same code runs in local Docker, the Panasa VPC and customer VPCs; only configuration differs.

| Module | Purpose |
|---|---|
| `settings` | Connection settings from `PANASA_DB_*`. The password comes only from a file. TLS `verify-full` is required for any non-loopback host |
| `connection` | Role-specific pools; `scoped()` runs one transaction with transaction-local tenant, principal and scope settings for row-level security |
| `migrations` | Forward-only, checksummed SQL migrations with an advisory lock; `verify_schema` at service start |
| `knowledge_index` | `PgKnowledgeIndex`: the RAG engine's `KnowledgeIndex` (exact vector search, PostgreSQL full-text search, atomic activation, deletion with object tombstones) |
| `cli` | `panasa-db migrate | verify | status` (run with the migration role) |

**Roles:**

| Role | Purpose |
|---|---|
| `panasa_migrator` | Schema owner, migrations only |
| `panasa_factory` | KB administration and ingestion |
| `panasa_runtime` | Read-only retrieval, with a restrictive document-access policy |
| `panasa_ops` | Read-only backup and audit |

**Local environment and tests:** see `deploy/local/compose.yaml` and `docs/architecture/D16B_POSTGRES_FOUNDATION.md`.

```text
python deploy/local/make_secrets.py
docker compose -f deploy/local/compose.yaml up -d --wait
cd packages/providers-postgres && uv run pytest        # integration tests against the container
```

**Not in this release:** the HNSW index, ANN filtering and exact fallback (Gate D16-C), a production object store, the ClamAV scanner and the other runtime stores.
