# D16-C progress and decisions needed

**Date:** 2026-10-21. **Branch:** `p0/runtime-delegation-slice` (nothing pushed or merged).

**Unchanged constraints:**
- H-6 enabled; O1 open.
- No UI or legacy changes.
- Phase 1 is not production-ready.

**Still waiting for review:** the tenant-isolation design (`D16C_TENANT_ISOLATION.md`). C3 (HNSW) stays blocked until it passes.

## 1. Delivered

| Step | Commit | Content | Evidence |
|---|---|---|---|
| Decision 1: tenant-bound roles | `42235f0` | Migration 0003; per-tenant login roles; protected role→tenant mapping; policies bound to the authenticated login; provisioner | 64+ adversarial tests: a compromised tenant credential running arbitrary SQL cannot reach another tenant |
| C1a: runtime stores | `3d48071` | Migration 0004 (checkpoints, payloads, reviews, quota, memory, delegation, approvals, run trees, waits, cursors, recovery, alerts, tamper-evident audit) | All Core contract kits on PostgreSQL; cross-process concurrency; restart durability; audit tamper tests |
| C1b: G-O1 tree ledger | `7bba88b` | Gateway 0.4.0 `TreeLedger`; `PgTreeSpendLedger` (0005) | Concurrent holds from 6 pools never exceed the cap |
| C1c: runtime composition | `cfeaf6d` | `PANASA_STORE_BACKEND=postgres` for every durable runtime store | Both engines, real processes, no SQLite or JSONL file created (10/10) |
| **C1d: Factory on PostgreSQL** | `7c1cf43` | Migration 0006 (registry, versions, pins, tenant connectors, deployments, runtimes, decisions, KB metadata, parent waits, playground runs; a read-only global connector catalogue) and 0007 (reviews scoped to a runtime version). Factory data layer on PostgreSQL through the tenant's own Factory role. KB administration and ingestion on the pgvector index. Factory audit on the tenant's hash chain. The supervisor approves pins with the Factory credential and gives each runtime only its own tenant's runtime credential. `panasa-db provision-tenant` writes credential files | **All 112 Factory tests on PostgreSQL** (API, boundaries, delegation policy, KB, RAG end to end and process tests on both engines, Factory restart with adoption) |

## 2. Implementation decisions taken in C1d (please review)

| # | Decision | Reason |
|---|---|---|
| a | **Synchronous bridge over `asyncpg`** (one dedicated event-loop thread), not the async rewrite recommended earlier | Discovered constraints: the deployer runs in worker threads, the supervisor and Core's projection resolvers are synchronous, and check-then-write sequences rely on whole-transaction atomicity. A faithful async rewrite is a control-flow redesign, not a data-layer change. The bridge keeps the same behaviour (routes already blocked the loop with SQLite) and adds no dependency. An async rewrite remains possible later |
| b | **Per-tenant transaction-scoped advisory lock** on every Factory write transaction | Same atomicity as SQLite's `BEGIN IMMEDIATE` for every check-then-write sequence (all Factory invariants are within one tenant), across threads and processes |
| c | **Global connector catalogue** in its own table (no tenant data), read-only to Factory roles, seeded by migration; changed only by the schema owner | A global row cannot live under tenant-bound row-level security |
| d | **Pre-authentication events** (failed logins, no tenant known) go to a platform security log (local append-only file, codes only), not the tenant audit chain | There is no tenant to bind them to; the identity provider's log is the production equivalent |
| e | **Reviews and the runtime's audit view are scoped to the runtime's pinned version** (0007 and a storage-level `runtime_version`) | Matches the per-version isolation of the local stores; without it, two running versions of one agent saw each other's pending reviews |
| f | **Development-only, still SQLite or local:** Factory accounts (to be replaced by OIDC), the local document store (to be replaced by object storage in C2) and the token key file | Declared; refused in production with the rest of local authentication |

## 3. Remaining D16-C work

| Item | Status |
|---|---|
| C2: object store (SeaweedFS evaluation), ClamAV, upload validation | Not started: dependency reviews first |
| C3: HNSW | **Blocked until the isolation design passes review** |
| C4: remaining security scenarios | Database restart during runs, concurrent Factory updates, malicious ingestion with real ClamAV, nonce replay across processes, end-to-end citation prevention after revocation |
| Independent WORM audit export | Designed; exporter not built |

## 4. Decisions needed

| # | Decision | Recommendation |
|---|---|---|
| 1 | Isolation design review (`D16C_TENANT_ISOLATION.md`) | Approve. The main residual is within-tenant user ACLs |
| 2 | Accept the synchronous bridge (§2a) for this phase | Accept; revisit an async Factory with the deployment adapter (M5) |
| 3 | Approvals are tenant-wide in PostgreSQL (written by the deployer). A specialist still accepts only the orchestrators named in its signed definition and its trust files | Accept |
