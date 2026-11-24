# D16F F7 W7 — local workload performance runs (2026-11-24)

Plan: `docs/architecture/D16F_PERFORMANCE_TEST_PLAN.md`. Driver:
`deploy/local/load/run_load.py`. Fixture: `deploy/local/load/local_tenant.py`.

> **Local numbers decide nothing.** These runs prove the driver, the fixture, the metrics
> collection and a few failure modes. They are NOT capacity figures. No instance sizing and no
> RDS Proxy decision may be taken from them; sizing stays configurable. Connection-admission
> testing (`pg_capacity.py`) is not workload testing, and these results do not replace an
> approved-environment run.

## Environment

- Windows 11 Enterprise workstation (shared with other concurrent work), Python 3.12
  (`runtime/.venv`), Docker Desktop PostgreSQL container `panasa-local-postgres-1`
  (`127.0.0.1:55532`, `max_connections=100`, `superuser_reserved_connections=3`).
- Real tenant runtime processes: `python -m panasa_runtime_api` with
  `PANASA_RUNTIME_MODE=tenant-host`, `RUNTIME_ENVIRONMENT=development`,
  `PANASA_DEPLOYMENT_TARGET=local`, `PANASA_TENANT_ACTIVATION=pin-only` (development only),
  control delivery, default limits 64 tenant / 16 per-agent in flight, uvicorn, one process
  per tenant, reference (local) engine.
- Model: deterministic LOCAL_MOCK (`PANASA_MODEL_MODE=mock`, `adapter: mock`). No model
  provider, no AWS, no network. Every runtime had a loopback-only egress guard
  (`PANASA_EGRESS_GUARD_FILE`); no egress attempt was recorded (no guard file was created).
- Agents: the synthetic example agent (`example_definition`) with its definition quotas
  raised (rate limit, monthly budget) so they do not shape the load; a RAG agent on a seeded
  SQLite knowledge index (synthetic documents, the RAG engine's deterministic test embedding).
- Stores: `sqlite/` = local SQLite/JSONL stores; `postgres/` = every durable store on ONE
  disposable PostgreSQL database `panasa_f_837598d2582a` (marked disposable, routine
  migrations only — gated 0024–0027 NOT activated), three synthetic tenants each with its own
  runtime login and pool. The database and its three roles were dropped afterwards
  (`pg-drop`). The persistent databases `panasa` and `panasa_devact_*` were never connected
  to. PostgreSQL runs were made only while no other test runner held the shared local
  cluster (checked read-only through `pg_locks`); the fixture does not take the shared-cluster
  advisory lock because that lock lives in the `panasa` database.
- Driver: closed loop (each worker sends its next request when the previous one returns),
  unique session per request, httpx without keep-alive limits below the concurrency,
  nearest-rank percentiles over successful (200/202) requests, warm-up excluded. Sampling
  every 1 s: `/control/resources` (control token read from a file), `pg_stat_activity` /
  `pg_locks` via `docker exec psql` (read-only), RSS/CPU of the listening runtime process.
- Self-test: `runtime/.venv/Scripts/python.exe deploy/local/load/run_load.py --self-test` —
  6 tests, OK. Lint: `ruff check` and `ruff format` with `runtime/pyproject.toml`: clean.

## Results

Latency columns are successful requests only (ms). "Busy" = responses with
`detail=runtime_busy` / of those carrying `Retry-After`. "Pool wait/exh" = peak
`database.waiting` / peak cumulative `database.exhausted` from `/control/resources`. "Conns"
= peak client backends on the database (whole cluster for `postgres/` runs; not sampled for
SQLite). RSS/CPU = max over runtime processes (CPU as a fraction of one core).

| Scenario | File | Conc. | Req. | OK/s | p50 | p95 | p99 | Error rate | Statuses | Busy | Pool wait/exh | Conns | RSS MiB | CPU |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| S1 steady | sqlite/steady-c1 | 1 | 154 | 7.7 | 123 | 161 | 343 | 0 | 200×154 | 0 | – | – | 73 | 0.15 |
| S1 steady | sqlite/steady-c8 | 8 | 439 | 14.5 | 527 | 799 | 899 | 0 | 200×439 | 0 | – | – | 79 | 0.78 |
| S1 steady | sqlite/steady-c32 | 32 | 436 | 13.9 | 2106 | 2818 | 3156 | 0.005 | 200×434, 429×2 | 2/2 | – | – | 88 | 0.91 |
| S1 burst (100 ×3) | sqlite/burst-b100 | 100 | 300 | 7.0 | 2174 | 2524 | 2755 | 0.68 | 200×96, 429×204 | 204/204 | – | – | 91 | 0.36 |
| S3 3 tenants (SQLite, separate stores) | sqlite/tenants-3t-quiet | 6 | 222 | 10.8 | 488 | 799 | 1136 | 0 | 200×222 | 0 | – | – | 74 | 0.27 |
| S3 noisy tenant t1 (respects Retry-After) | sqlite/tenants-3t-noisy-t1 | 32 | 602 | 7.8 | 1677 | 3675 | 4453 | 0.66 | 200×202, 429×400 | 400/400 | – | – | 85 | 0.43 |
| S3 quiet t2+t3 during noise | sqlite/tenants-3t-quiet-under-noise | 4 | 154 | 7.6 | 437 | 659 | 2327 | 0 | 200×154 | 0 | – | – | 85 | 0.46 |
| S3 3 tenants, one DB | postgres/tenants-3t-c12 | 12 | 659 | 26.1 | 439 | 693 | 799 | 0 | 200×659 | 0 | 1/0 | 13 | 82 | 0.31 |
| S1 one tenant, pool budget 4 | postgres/steady-1t-c16-budget4 | 16 | 337 | 16.5 | 943 | 1140 | 1239 | 0 | 200×337 | 0 | 12/0 | 13 | 86 | 0.22 |
| S1 one tenant, pool budget 4 | postgres/steady-1t-c32-budget4 | 32 | 383 | 17.8 | 1651 | 2211 | 2378 | 0 | 200×383 | 0 | 28/0 | 13 | 92 | 0.25 |
| S4 pool exhaustion (budget 1, acquire 50 ms) | postgres/steady-1t-c16-budget1-acq50ms | 16 | 396 | 7.9 | 312 | 451 | 646 | 0.68 | 200×127, 503×178, **500×72**, **ReadError×19** | 178/178 | 6/421 | 2 | 86 | 0.07 |
| S4 workload + 88 background clients | postgres/saturation-3t-c12-bg88 | 12 | 421 | 13.7 | 700 | 1741 | 2115 | 0 | 200×421 | 0 | 0/0 | (sampler refused) | 80 | 0.32 |
| S4 cluster full before workload (100 clients) | postgres/saturation-3t-c12-cluster-full | 12 | 2166 | 0 | – | – | – | **1.0** | **500×2166** | 0 | 0/0 | (sampler refused) | 82 | 0.25 |
| S4 after pressure removed | postgres/tenants-3t-c12-after-cluster-full | 12 | 277 | 27.0 | 401 | 807 | 922 | 0 | 200×277 | 0 | 3/0 | 13 | – | – |
| S5 RAG | sqlite/rag-c8 | 8 | 149 | 7.2 | 1062 | 1507 | 1634 | 0 | 200×149 | 0 | – | – | 89 | 0.63 |
| S6 tool (`lookup`) | sqlite/tool-c8 | 8 | 150 | 7.3 | 1035 | 1405 | 1527 | 0 | 200×150 | 0 | – | – | 89 | 1.04 |
| S7 checkpoint (HITL pause, 202) | sqlite/checkpoint-c8 | 8 | 216 | 10.5 | 724 | 1008 | 1156 | 0 | 202×216 | 0 | – | – | 88 | 0.99 |
| S7 checkpoint (HITL pause, 202) | postgres/checkpoint-1t-c8 | 8 | 256 | 12.5 | 624 | 734 | 783 | 0 | 202×256 | 0 | 4/0 | 13 | 93 | 0.26 |
| S8 audit | sqlite/audit-c8 | 8 | 217 | 10.6 | 718 | 1055 | 1126 | 0 | 200×217 | 0 | – | – | 90 | 1.06 |
| S8 audit | postgres/audit-3t-c12 | 12 | 613 | 30.3 | 387 | 494 | 548 | 0 | 200×613 | 0 | 1/0 | 13 | 90 | 0.40 |
| S9 recovery (restart at ~10 s) | sqlite/recovery-c2 | 2 | 1444 | – | 311 | 456 | 509 | (window) | 200×177, 404×1262, ConnectError×2, ReadError×3 | 0 | – | – | – | – |

Additional measurements:

- **S8 audit rate:** SQLite/JSONL 259 events in 23.5 s wall (11.0 events/s, 1.0 per
  successful request); PostgreSQL, 3 tenants, 700 events in 23.2 s (30.1 events/s, 1.0 per
  successful request).
- **S9 phases** (`sqlite/recovery-restart-phases.json`): kill → port free 2.05 s; → health
  3.59 s; → agents re-activated (control re-publish) 6.07 s; → first 200 chat 6.41 s. The
  driver saw an outage window of 6.2 s (first failure → next success), recovered without
  manual steps beyond the re-publish.
- **S5:** `stage_ms.retrieval` p95 73 ms (SQLite index, test embedding).
- **S6:** `stage_ms.tools` p95 4.5 ms (local executor).
- **Tokens/cost (mock model):** recorded per run in `summary.tokens` (deterministic
  over-count, ⌈characters/4⌉; synthetic prices from the mock catalog).
- **Tenant isolation:** every request in every multi-tenant run was answered by its own
  tenant runtime with its own agent credential; per-tenant connections never exceeded the
  tenant's budget (4 of 4 per runtime login in every sample). Per-tenant latency was even
  under equal load (p50 426–443 ms across 6 agents on one database). With one tenant driven
  hard (SQLite fixture, same machine), the quiet tenants' p50 stayed at ~437 ms (vs 488 ms
  under equal load) but one quiet tenant's p99 rose to 3.5 s: interference on a shared
  workstation CPU, which is exactly what local runs cannot attribute.

## Findings (implementation level, surfaced for review; no source was changed)

1. **Cluster-wide connection exhaustion returns 500, not 503 `runtime_busy`.** When the
   PostgreSQL cluster had no free slots before the runtime pools opened (100 background
   clients), every agent request returned `500 Agent execution failed` (2166/2166). The
   architecture's intent (D16F-F2-R4/R5, AR-1120-1) is backpressure: 503 `runtime_busy` with
   `Retry-After`, so callers can retry. Only the pool's own budget exhaustion is classified
   as busy (`_connection_budget_exhausted`). The runtimes recovered by themselves once the
   pressure ended.
2. **Pool exhaustion after a run has started escapes as an unhandled exception.** With a
   budget of 1 and a 50 ms acquire timeout, 178 refusals were the designed 503
   `runtime_busy` + `Retry-After`, but 72 requests failed with 500 and 19 with a dropped
   connection (`ReadError`): `PoolExhaustedError` raised from the run-state checkpoint save
   inside the engine (`reference_engine._save` → `PgRunStore.save` → `tenant_tx`) was not
   mapped and reached uvicorn as "Exception in ASGI application". Needs a review of where an
   in-run exhaustion is classified and what state the interrupted run is left in (recovery
   sweep).
3. **Between a host restart and agent re-activation, callers get 404.** For ~2.5 s after the
   restarted host was healthy, agent routes answered 404 (agent not active) rather than 503
   with `Retry-After`. With control delivery the Factory must re-publish; callers cannot tell
   "not yet active" from "does not exist".
4. **One tenant runtime is CPU-bound on one core.** Throughput plateaus at ~14–18 req/s per
   runtime with the mock model (CPU ≈ 1.0 core at concurrency 8 on SQLite); higher
   concurrency only adds queueing (p50 grows linearly). Stage timings (`stage_ms.model`) grow
   with concurrency because they include event-loop wait, not model cost. Whether this holds
   on approved task sizes, with a real model (I/O-bound), is for the approved run.
5. **Admission limits behave as designed.** Every refusal above the in-flight limits was
   429 `runtime_busy` with `Retry-After: 1` (204/204 in the burst, 400/400 for the noisy
   tenant); no request was queued beyond the limits.

## Scenarios not run, and why

- **S2 orchestrator:** not run. H-6 is open; an orchestrator in a tenant host needs the
  development test switch plus delegation trust, specialist endpoints and keys that exist
  only in runtime test support (`runtime/tests/cluster.py`). The driver supports the scenario
  for loopback targets only and refuses non-loopback orchestrator targets.
- **S7 resume:** only the pause (checkpoint + review write) was measured. Resume needs a
  signed operator decision per review; on SQLite the decision store refuses decisions (D-1),
  and issuing assertions would need test-only signing keys in the driver.
- **S5 on PostgreSQL + pgvector:** not run; the RAG run used the SQLite index (the PostgreSQL
  KB requires ingestion as the tenant's Factory role, out of scope for this pass).
- **S9 with reconcile delivery / ECS task replacement:** not possible locally.

## Limitations

- One workstation for driver, runtimes, Docker and PostgreSQL; other work ran concurrently
  between runs. Single short runs (15–30 s), no repetitions, no confidence intervals.
- Mock model (no network latency, trivially cheap), local reference engine, SQLite or a
  local container database, Windows process scheduling, no ALB/TLS, no signed activation.
- Closed-loop driver: offered load adapts to latency. The noisy-tenant run used
  `--respect-retry-after`; the other runs retry refusals immediately.
- RSS/CPU are sampled from the listening process every second via PowerShell.

## Files

`sqlite/*.json`, `postgres/*.json`: one JSON per run (config, environment, summary,
per-target breakdown, sampled resources/connections/processes). `sqlite/recovery-c2.json`
includes per-request samples (numbers only). `postgres/saturation-full-pgbench.json`: the
background `pg_capacity.py saturate` result of the cluster-full run. No file contains request
or response content or credential values.
