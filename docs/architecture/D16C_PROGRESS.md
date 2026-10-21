# D16-C progress and decisions needed

**Date:** 2026-10-19. **Branch:** `p0/runtime-delegation-slice` (nothing pushed or merged).

**Unchanged constraints:**
- H-6 enabled; O1 open.
- No UI or legacy changes.
- Phase 1 is not production-ready.

**Stopped here for:**
1. review of the tenant-isolation design, which ANN work waits on;
2. the Factory data-layer decision (§3), before migrating the Factory.

## 1. Delivered

| Step | Commit | Content | Evidence |
|---|---|---|---|
| Decision 1: tenant-bound roles | `42235f0` | Migration 0003; per-tenant login roles; protected role→tenant mapping; policies bound to the authenticated login; provisioner; TEMP and plpgsql revoked | 64 adversarial tests: a compromised tenant credential running arbitrary SQL cannot reach another tenant. Threat model: `D16C_TENANT_ISOLATION.md` |
| C1a: runtime stores | `3d48071` | Migration 0004: checkpoints, payloads, reviews, quota, memory, delegation nonces and ledger, approved agents, run trees, specialist waits, cursors, recovery, alerts, tamper-evident audit (writes only through a SECURITY DEFINER hash-chain function) | All Core contract kits pass on PostgreSQL; cross-process concurrency (budget never over-committed, single HITL claim winner); restart durability; audit tamper tests |
| C1b: G-O1 tree ledger | `7bba88b` | Gateway 0.4.0 `TreeLedger` protocol; `PgTreeSpendLedger` (migration 0005) | Concurrent holds from 6 independent pools never exceed the cap; gateway end to end; tenant isolation |
| C1c: runtime composition | *(this step)* | `PANASA_STORE_BACKEND=postgres` replaces every durable store of the runtime (and the gateway tree ledger) with the PostgreSQL implementations under the runtime's own tenant credential. Approvals are written by the Factory credential only (runtimes read them) | **Both engines, real processes:** HITL exactly-once across crashes; orchestrator + specialists on one PostgreSQL tree; tree cap refuses before any call; parent crash recovered without re-execution; specialist HITL across restarts of both runtimes. 10/10 pass; **no SQLite or JSONL file created by any process** (asserted); audit chain verified |

## 2. Remaining D16-C work

| Item | Status |
|---|---|
| C1d: Factory registry and KB administration on PostgreSQL | **Decision needed (§3)** |
| C2: object store (SeaweedFS evaluation), ClamAV, upload validation, Factory KB on PostgreSQL | Not started; dependency reviews first |
| C3: HNSW | **Blocked until the isolation design passes review** |
| C4: full both-engine security and recovery suite | Partly delivered (§1). Remaining: KB chatbot plus orchestrator with a KB specialist on full PostgreSQL, database restart during runs, concurrent Factory updates, malicious ingestion, nonce-replay refusal across processes, citation prevention end to end |
| Independent WORM audit export | Designed (append-only + hash chain + export); exporter not built |

## 3. Decisions needed

| # | Decision | Options | Recommendation |
|---|---|---|---|
| 1 | **Isolation design review** (`D16C_TENANT_ISOLATION.md`) | Approve / amend | Approve. The main residual is within-tenant user ACLs: a compromised runtime can read ALL documents of its OWN tenant, never another tenant's |
| 2 | **Factory data layer.** About 3,000 lines of synchronous `sqlite3` code (agents, deployer, proxies, knowledge, accounts), called from async routes (they already block the event loop today) | (a) async rewrite on `asyncpg`, behind a repository interface; (b) a synchronous facade running `asyncpg` on a dedicated event-loop thread; (c) approve `psycopg` 3 (LGPL-3.0) as a second, synchronous driver | **(a).** It is the production-grade option, removes event-loop blocking, and needs no new dependency. Largest effort |
| 3 | **Factory accounts and the process supervisor.** Local scrypt accounts and a process launcher are development implementations (identity → OIDC; launcher → deployment adapter) | Keep them on SQLite as development-only (declared, refused in production) / move them too | Keep as development-only and declared; migrate the registry, versions, pins, deployments, decisions, KB metadata, playground runs and parent waits |
| 4 | **Tenant credential delivery for the Factory** (multi-tenant control plane) | Secret-manager path per tenant (VPC); locally a provisioning CLI writing per-tenant secret files | As listed; a Factory compromise affects administration of all its tenants (residual T13) |
| 5 | **Approvals are now tenant-wide in PostgreSQL** (they were per process in SQLite). A specialist still accepts only the orchestrators named in its signed definition (`accept_delegation_from`) and the trust files | Accept / require per-agent approval rows | Accept. Defence comes from the definition and the trust domain |
