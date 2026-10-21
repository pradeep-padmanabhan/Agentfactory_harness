# D16-C progress and decisions needed

**Date:** 2026-10-21. **Branch:** `p0/runtime-delegation-slice` (nothing pushed or merged).

**Constraints, unchanged:**
- H-6 enabled; O1 open; C3 (HNSW) blocked.
- No UI or legacy changes.
- Phase 1 is not production-ready.

## 1. Delivered

| Step | Commit | Content |
|---|---|---|
| Decision 1: tenant-bound roles | `42235f0` | Migration 0003; per-tenant login roles; protected mapping; policies bound to the authenticated login |
| C1a: runtime stores | `3d48071` | Migration 0004; all Core contract kits on PostgreSQL |
| C1b: G-O1 tree ledger | `7bba88b` | `PgTreeSpendLedger` (0005) |
| C1c: runtime composition | `cfeaf6d` | Every durable runtime store on PostgreSQL; both engines |
| C1d: Factory on PostgreSQL | `7c1cf43` | 0006/0007; Factory registry, KB administration and audit through each tenant's Factory role |
| **C1d review and C2 review** | `9d4be89` (code), `78f6f01` (docs) | §2 below |

## 2. "C1d Review and C2 Authorization": results by item

### 2.1 Synchronous bridge (§1): verified, with fixes

| Requirement | Finding | Result |
|---|---|---|
| No blocking DB work on the event loop | **Failed initially:** every async route called synchronous services on the server loop | Fixed. All blocking work now runs on a dedicated, bounded worker pool (`offload.off`, 48 threads). The bridge **refuses** any call made on a running loop (`BlockingDatabaseCallError`), so a missed call site fails the tests instead of stalling. A test holds a service call for 0.6 s and shows the loop keeps ticking (≥ 20 ticks) |
| Check-and-write atomicity across replicas and processes | Advisory lock plus row state | Four separate OS processes (separate pools) race one deploy claim: exactly one wins, three get `deployment_in_progress`, one row exists. **Database-enforced**: no process-local lock exists across processes |
| Database-enforced concurrency, not only process-local locks | — | `pg_advisory_xact_lock` is the authority. A per-tenant in-process **write gate** was added in front of it **only to queue writers before they take a connection** (see the benchmark). Correctness does not depend on it |
| Pool limits and timeouts | Server-enforced | Statement (30 s), lock wait (10 s, which also covers the advisory lock) and idle-in-transaction (30 s) limits are tested: a runaway statement is cancelled, a waiting writer gets `LockNotAvailable` within the limit, and an abandoned open transaction is ended by the server and its lock released. Acquiring a connection from an exhausted pool times out (bounded). Pool close is bounded and terminates stuck connections. Everything is configurable via `PANASA_DB_*`; it can only be **tighter** than the role defaults |
| p95/p99 | Measured (`evidence/d16c2/factory_bridge_benchmark.json`) | See the table below |

Benchmark: in-process ASGI calls, local Docker PostgreSQL, one tenant, 400 mixed requests per concurrency level, no TLS or network hop.

| Concurrency | Throughput | List p95 / p99 | Detail p95 / p99 | Update (new version) p95 / p99 | Loop lag p99 |
|---|---|---|---|---|---|
| 1 | 48 rps | 17 / 19 ms | 11 / 14 ms | 56 / 77 ms | 12 ms |
| 8 | 65 rps | 62 / 320 ms | 31 / 233 ms | 439 / 587 ms | 12 ms |
| 16 | 44 rps | 85 / 105 ms | 72 / 181 ms | 1,762 / 1,783 ms | 13 ms |

- **Before the write gate**, concurrency 16 collapsed to 3 rps with read p95 of **9.7 s**. Queued writers held pooled connections while waiting for the tenant lock.
- **Design limit:** writes within one tenant are serialised (about 40 ms each, roughly 25 per second per tenant across all replicas). Writes of different tenants run in parallel.
- **Recommendation:** retain the synchronous bridge. The remaining limit is per-tenant write serialisation, which is the atomicity model, not the bridge.

### 2.2 Tenant isolation (§2): evidence extended; review still pending

`D16C_TENANT_ISOLATION.md` §3a–3d now contains:
- the exact role mapping and policy predicate;
- every workload with its credential: runtime, runtime recovery, Factory API, Factory background deployer, restore and supervisor, KB ingestion, migrations, onboarding, operators;
- the credential lifecycle;
- the arbitrary-SQL negative tests.

New `test_isolation_catalog.py` (10 tests) asserts the invariants **from the database catalogue**, so a new table or grant cannot slip through. The dump is in `evidence/d16c2/isolation_catalogue.json`: 39 tables, 36 with RLS forced plus 3 declared global tables; 39 policies; 4 SECURITY DEFINER functions.

New database-level attacks:
- `SET [LOCAL] row_security = off` is an **error**, never a bypass;
- role and identity resets leave the bound tenant unchanged;
- rotation kills the old password at once;
- deprovisioning removes the role and the mapping.

| Correction found during review | Fix |
|---|---|
| The client-side limits added in this step overrode the stricter **role** defaults: the runtime statement timeout went 10 s → 30 s, and the Factory idle limit 30 s → 60 s | Client-side limits are now opt-in, and the Factory's are bounded to be no looser than its role's. New residuals: R6 (a tenant can raise its own role-default timeouts; bounded by its connection limit) and R7 (sessions opened before a rotation stay valid until terminated) |

### 2.3 Approval authority (§3): implemented

- **Migration 0008:** `review_grants` (tenant, reviewer, agent, version or all versions, granted by; the database refuses `granted_by = user_id`), under forced RLS. `hitl_decisions` now records the run, tool, requester and reviewer.
- **Factory:**
  - Tenant-wide **visibility** is unchanged.
  - A decision requires an explicit grant covering the agent **and** version.
  - The reviewer must not be the run's requester (`self_approval_refused`).
  - Admins grant through `PUT /api/v1/admin/accounts/{id}/review-grants`. Self-grants are refused, other-tenant accounts and agents get 404, and every change is audited.
- **Runtime:** the operator decision must carry its binding: `run_id`, `agent_version`, `tool_name`, `reviewer_id`. An unbound decision is a 422. Any mismatch with the stored review is a 409 `approval_binding_mismatch`, and the review stays pending.
- **Tests:**

  | Attempt | Result |
  |---|---|
  | No grant | 403 |
  | Grant for another agent (cross-agent) | 403 |
  | Grant on the orchestrator, applied to the specialist's review | 403 |
  | Grant for v2 applied to v1's review (cross-version) | 403 |
  | The requester approving their own run | 403 |
  | Decision bound to another run, version or tool (cross-run, at the runtime) | 409; nothing decided |
  | Valid grant | Decision recorded with its full binding |

- Specialist acceptance, signed definitions and HIGH-risk rules are unchanged.
- **Changed existing tests:**
  - Approvals in `test_e2e_processes.py` now go through a granted `reviewer` account, not the requester.
  - Runtime tests send bound decisions (`Cluster.decide`).

  Every original assertion is kept.

### 2.4 C2 dependency review (§4): done; nothing promoted

Full report in `D16C2_DEPENDENCY_REVIEW.md`.

| Service | Result |
|---|---|
| **ClamAV 1.5.4** | 0 critical, 0 high. Detection, limits, freshness and fail-closed behaviour are verified against the real daemon, offline, through the new `ClamdScanner`. **F-C2-2:** clamd silently trims ZIP members to `MaxFileSize`, so EICAR past 27 MiB in a ZIP is missed. This is mitigated because Panasa refuses archives before scanning (14 tests). **F-C2-1:** a private signature mirror is required; offline signatures go stale |
| **SeaweedFS 4.48** | **Not approved:** unresolved **critical** GO-2026-6612 (Go HTTP/2 server). Its S3 compatibility and tenant isolation are 24/24, offline |
| Licences | GPL-2.0 redistribution (source offer) and the ClamAV signature-database terms need legal review; the SeaweedFS Go-module licences need a source scan |

### 2.5 Tracing-on gate (§5): classified and asserted

- **Classification:** the guard records, per test, whether the engine's production refusal ("LangSmith tracing must be disabled in production") fired.
  - **All 242 failures are that refusal; 0 are unexplained.**
  - 13 more tests passed although a run was refused.
  - Outbound attempts: 0.
  - The tracing-on session now passes **only** under that condition (`evidence/d16c2/tracing_on_classification.json`).
- **Dedicated negative tests** (`agent-harness/tests/security/test_production_tracing_refusal.py`, run on LangGraph in the normal gate):
  - a production run with tracing on is refused before any model call, tool call or review;
  - the same run executes once tracing is off.
- **No tracing was disabled to pass the gate.** LangSmith is third-party SaaS egress (R30/R45). Panasa's own tracing is unaffected.

### 2.6 Gate

`evidence/d16c2/gate_run.txt`: every package passes; the tracing-on classification passes.

| Package | Result |
|---|---|
| runtime-core | 1515 |
| rag-engine | 65 |
| agent-harness | 517 (+3 skipped: the LangGraph-only negative tests) |
| model-gateway | 109 |
| providers-local | 96 |
| providers-aws | 170 |
| langgraph-adapter | 42 |
| runtime | 42 |
| control-plane | 128 |
| providers-postgres | 183 |
| Harness on LangGraph | 520 |

## 3. Decisions needed

| # | Decision | Recommendation |
|---|---|---|
| 1 | Isolation design review (`D16C_TENANT_ISOLATION.md` §1–4) | Approve. The main residuals are within-tenant ACLs (R1) and per-tenant resource governance (R6) |
| 2 | Retain the synchronous bridge with the per-tenant write gate | Retain. Per-tenant write serialisation is the stated limit |
| 3 | Approval-authority model (§2.3) | Accept |
| 4 | ClamAV for local integration; open items F-C2-1 and F-C2-3, and the licence review | Approve local integration only |
| 5 | SeaweedFS path: wait for an upstream release built with Go ≥ 1.26.9, or a reviewed source build | Wait for upstream and re-scan; AWS stays on S3 + KMS |
