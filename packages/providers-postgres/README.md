# panasa-providers-postgres

PostgreSQL providers for the Panasa Agent Factory (decisions D16-1, D16-2, D16-6, D16-7). The same code runs in local Docker, the Panasa VPC and customer VPCs; only configuration differs.

| Module | Purpose |
|---|---|
| `settings` | Connection settings from `PANASA_DB_*`. The password comes only from a file. TLS `verify-full` is required for any non-loopback host |
| `connection` | Role-specific pools; `scoped()` runs one transaction with transaction-local tenant, principal and scope settings for row-level security |
| `migrations` | Forward-only, checksummed SQL migrations with an advisory lock; `verify_schema` at service start |
| `knowledge_index` | `PgKnowledgeIndex`: the RAG engine's `KnowledgeIndex` (exact vector search, PostgreSQL full-text search, atomic activation, deletion with object tombstones) |
| `tenancy` | Tenant role provisioning, binding and removal |
| `pools` | `TenantPools`: each tenant's transactions run on a pool that logs in with that tenant's own role (`SingleTenantPools` for a runtime) |
| `runtime_stores` | `PgStateProvider`, `PgPayloadStore`, `PgHITLProvider`, `PgQuotaProvider`, `PgMemoryProvider` |
| `coordination_stores` | `PgNonceCache`, `PgDelegationLedger`, `PgAgentRegistry`, `PgTreeBudgetLedger`, `PgSpecialistWaitStore`, `PgRoundRobinCursor` |
| `audit_stores` | `PgAuditSink` (append-only, hash-chained through a definer function; `verify_chain`), `PgReconciliationRecovery`, `PgAlerts` |
| `cli` | `panasa-db migrate | verify | status` (run with the migration role) |

**Roles** (tenant isolation: `docs/architecture/D16C_TENANT_ISOLATION.md`):

| Role | Purpose |
|---|---|
| `panasa_migrator` | Schema owner, migrations only; reads no tenant rows |
| `panasa_factory`, `panasa_runtime` | NOLOGIN privilege groups |
| `pt_<hash>_factory`, `pt_<hash>_runtime` | Per-tenant login roles (inherit a group, cannot `SET ROLE` to it), bound to one tenant in the protected `panasa.tenant_roles` mapping; row-level security follows the authenticated login |
| `panasa_provisioner` | Creates and binds tenant roles (`tenancy.provision`); administrative only |
| `panasa_ops` | Read-only backup and audit |

**Local environment and tests:** see `deploy/local/compose.yaml` and `docs/architecture/D16B_POSTGRES_FOUNDATION.md`.

```text
python deploy/local/make_secrets.py
docker compose -f deploy/local/compose.yaml up -d --wait
cd packages/providers-postgres && uv run pytest        # integration tests against the container
```

**Not in this release:** the HNSW index, ANN filtering and exact fallback (Gate D16-C), a production object store, the ClamAV scanner and the other runtime stores.
