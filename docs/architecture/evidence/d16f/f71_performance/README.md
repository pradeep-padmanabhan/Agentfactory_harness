# D16F F7.1 (F71-D10) — local performance and isolation runs (2026-11-24)

Plan: `docs/architecture/D16F_PERFORMANCE_TEST_PLAN.md` (§2 metrics, S10–S15, §6 DRAFT
criteria). Driver: `deploy/local/load/run_load.py`. Fixture: `deploy/local/load/local_tenant.py`.
Basis: AR-1124-9 (F71-D10: draft criteria only).

> **Local numbers decide nothing.** These runs prove the driver, the identity and isolation
> checks, and the failure modes after the F7.1 runtime fixes. They are NOT capacity figures:
> no instance sizing, no ECS task size and no RDS Proxy decision may be taken from them.

## Environment

- Same workstation and runtime set-up as F7 (`../f7_performance/README.md`): Windows 11, Python
  3.12 (`runtime/.venv`), real `python -m panasa_runtime_api` tenant hosts
  (`PANASA_RUNTIME_MODE=tenant-host`, development, pin-only activation, control delivery,
  64/16 in-flight limits), deterministic LOCAL_MOCK model, loopback-only egress guard.
- Runtime fixes present in the tested tree (checked before measuring): D1
  (`cluster_exhausted` in `providers_postgres/pools.py`), D2/D3 (`run_interrupted` in
  `runtime_api/app.py`), D4 (`agent_initializing` in `runtime_api/tenant_host.py`).
- `sqlite/`: SQLite/JSONL stores, three tenants; the RAG runs use ONE shared SQLite knowledge
  index holding all three tenants' knowledge bases (`--shared-kb`), each with a canary
  document whose title is the tenant's marker.
- `postgres/`: ONE disposable database (`pg-create`, routine migrations only — gated
  0024–0027 not activated), dropped afterwards (`pg-drop.json`). `panasa` and
  `panasa_devact_*` were never connected to. PostgreSQL runs started only after
  `local_tenant.py cluster-check` reported no runner holding the shared-cluster lock
  (`cluster-check-before*.json`). Three sessions, three databases: `panasa_f_a87294e4dcc4`, `panasa_f_a9311af1a729`, `panasa_f_8c3089434263`.
- Self-test: `run_load.py --self-test` — 15 tests, OK. `ruff check` / `ruff format`
  (`runtime/pyproject.toml`, S rules on): clean.

## Results

Latency: successful (200/202) requests only, ms. **Unexp. 5xx** = any 5xx without an intended
fixed code. **Controlled** = 429/503 with `runtime_busy`, `agent_initializing`,
`run_interrupted` or `dependency_unavailable` (counted separately, by `detail`). **RA viol.**
= retry-safe refusals without `Retry-After` / post-side-effect refusals with it. **Id.
mism.** = session echo mismatches + missing run ids + citations from a foreign knowledge base
(the unresolved-run column is reported separately, see finding 3). **Leaks** = foreign canary
citations + run ids visible to another tenant + negative probes not refused. **Conns** = peak
client backends on the whole cluster. **Pool** = peak waiting / cumulative budget exhaustions /
cumulative cluster exhaustions (`/control/resources`, summed over hosts).

| Scenario | File | Req. | OK/s | p50 | p95 | p99 | Unexp. 5xx | Controlled | Transport | RA viol. | Id. mism. | Unresolved OK runs | Leaks (probes) | Conns | Pool | RSS MiB / CPU |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| S3 3 tenants | sqlite/tenants-3t-c12 | 400 | 19.4 | 569 | 889 | 1149 | 0 | 0 | 0 | 0/0 | 0 | 0 | 0 (36) | – | – | 76 / 0.66 |
| S3 3 tenants, one DB | postgres/tenants-3t-c12 | 669 | 33.2 | 345 | 473 | 646 | 0 | 0 | 0 | 0/0 | 0 | 0 | 0 (36) | 13 | 3/0/0 | 80 / 0.43 |
| S10 noisy t1 c48, t2/t3 c2 | sqlite/noisy-t1-c48-quiet-c2 | 1064 | 20.9 | 194 | 1972 | 2676 | 0 | 429 `runtime_busy` ×626 | 0 | 0/0 | 0 | 0 | 0 (36) | – | – | 82 / 0.68 |
| S10 noisy, one DB | postgres/noisy-t1-c48-quiet-c2 | 1111 | 23.6 | 922 | 1360 | 1490 | 0 | 429 `runtime_busy` ×617 | 0 | 0/0 | 0 | 0 | 0 (36) | 13 | 12/0/0 | – |
| S5 RAG, 3 tenants, ONE shared KB index | sqlite/rag-3t-shared-kb-c6 | 317 | 15.6 | 362 | 506 | 552 | 0 | 0 | 0 | 0/0 | 0 | 0 | 0 (36) | – | – | 82 / 0.62 |
| S1 burst 100 ×3 | sqlite/burst-b100 | 300 | 4.8 | 1041 | 1265 | 1287 | 0 | 429 `runtime_busy` ×252 | 0 | 0/0 | 0 | 0 | 0 (20) | – | – | – |
| S8 audit | postgres/audit-3t-c12 | 474 | 31.0 | 371 | 518 | 572 | 0 | 0 | 0 | 0/0 | 0 | 0 | 0 (36) | 13 | – | – |
| **S11 A: cluster full before any pool exists** | postgres/saturation-A-fresh-fill-0to15s | 1240 | 22.2 | 276 | 383 | 1017 | **500 ×222** | 503 `runtime_busy` ×305 | 0 | 0/0 | 0 | 8 | 0 (36) | 96 | 3/0/640 | – |
| S11 B: pools open (1 conn), must grow into a full cluster | postgres/saturation-B-warm1-fill-0to15s | 929 | 19.9 | 318 | 521 | 2704 | **0** | 503 `runtime_busy` ×288 | 0 | 0/0 | 0 | 16 | 0 (36) | 96 | 3/0/634 | – |
| S12 interrupt, budget 1, acquire 50 ms | postgres/interrupt-budget1-acq50ms-c16 | 1871 | 0.05 | 229 | 229 | 229 | 0 | 429 ×10, 503 `runtime_busy` ×1860 | 0 | 0/0 | 0 | 1 | – | 2 | 16/3410/0 | – |
| S12 interrupt, budget 2, acquire 100 ms | postgres/interrupt-budget2-acq100ms-c32 | 4724 | 3.0 | 519 | 665 | 914 | 0 | 429 ×3510, 503 `runtime_busy` ×1153 | 0 | 0/0 | 0 | 27 | – | 3 | 14/1792/0 | – |
| S12 exploration (same settings, earlier run) | postgres/interrupt-explore-budget2-acq100ms-c32 | 4200 | 9.7 | 1033 | 1913 | 2046 | 0 | 429 ×3749, 503 `runtime_busy` ×298, **503 `run_interrupted` ×2** | 0 | 0/0 | 0 | 27 | – | 3 | – | – |
| S12 exploration, acquire 200 ms | postgres/interrupt-explore-budget2-acq200ms-c32 | 4398 | 7.7 | 2154 | 2382 | 2450 | 0 | 429 ×4273, 503 `runtime_busy` ×1, **503 `run_interrupted` ×1** | 0 | 0/0 | 0 | 0 | – | 3 | – | – |
| S12 exploration, budget 4, acquire 10 ms | postgres/interrupt-explore-budget4-acq10ms-c16 | 1510 | 0 | – | – | – | 0 | 429 ×367, 503 `runtime_busy` ×1142, 503 `dependency_unavailable` ×1 | 0 | **1**/0 | 0 | 0 | – | 1 | 8/2024/0 | – |
| S13 2 replicas, budget 4 | postgres/replicas-2r-budget4-c8 | 251 | 12.3 | 636 | 830 | 972 | 0 | 0 | 0 | 0/0 | 0 | 0 | – | 9 | 0/0/0 | 80 / 0.38 |
| S13 2 replicas, budget 1, acquire 50 ms | postgres/replicas-2r-budget1-acq50ms-c16 | 1545 | 0.05 | 361 | 361 | 361 | 0 | 503 `runtime_busy` ×1544 | 0 | 0/0 | 0 | 1 | – | 3 | 8/2944/0 | – |
| S13 2 replicas, budget 2, acquire 100 ms | postgres/replicas-2r-budget2-acq100ms-c32 | 2548 | 0.35 | 470 | 538 | 538 | 0 | 429 ×33, 503 `runtime_busy` ×2508 | 0 | 0/0 | 0 | 6 | – | 5 | 15/4083/0 | – |
| S14 restart under load | sqlite/recovery-c8-under-load | 472 | 10.9 | 562 | 1083 | 1485 | 0 | 503 `agent_initializing` ×16 | Connect ×8, Read ×8 | 0/0 | 0 | 0 | 0 (20) | – | – | – |
| S14 restart under load | postgres/recovery-pg-c8-under-load | 737 | 17.5 | 379 | 498 | 598 | 0 | 503 `agent_initializing` ×16 | Connect ×8, Read ×8 | 0/0 | 0 | 0 | – | – | – | – |

"–" in Leaks: single-tenant manifest (no cross-tenant pair to probe).

### Identity and cross-tenant isolation

- **Identity mismatches: 0** in every run (session echo, run id present, citations' knowledge
  base). Every run id that resolved, resolved ONLY in its own tenant's operator run view.
- **Cross-tenant leaks: 0.** RAG on ONE shared SQLite index holding all three tenants'
  knowledge bases: 1101 citations, 0 from a foreign knowledge base, 0 foreign canary titles,
  every answer cited its own tenant's canary (367/367). Run ids: 0 visible in another tenant's
  view (all PostgreSQL runs share one database). Negative probes: 36 per three-tenant run
  (20 in the burst/restart runs on the 3-tenant SQLite fixture), **all refused** — foreign
  agent token on the same agent route 401, foreign control token 401, foreign operator token
  401, own operator token asking for a foreign run 404.
- **Noisy neighbour:** quiet tenants saw no refusals and no errors while the loud tenant got
  617–626 controlled 429s, all with `Retry-After`. Quiet p50/p95/p99 ≈ 151/231/353 ms
  (SQLite) and 191/285/460 ms (PostgreSQL) vs. the loud tenant's 1.1–1.6 s p50 (its own
  queueing). One CPU-bound workstation: interference cannot be attributed locally.

### Restart (S14) and saturation (S11)

- **D4 confirmed:** between the restarted host being healthy and its agents re-activated,
  callers got 16 × 503 `agent_initializing`, all with `Retry-After` — no 404 (F7 saw 1262 ×
  404). Phases (`*/recovery-restart-phases.json`): kill → port free 2.1 s → health 3.6 s →
  agents active 4.7–5.1 s → first 200 5.0–5.2 s. Outage window seen by the driver 5.9–6.2 s.
  The 16 transport errors are the 8 requests in flight at the hard kill (`ReadError`) and
  connection attempts while no process listened (`ConnectError`).
- **D1 confirmed for pool GROWTH (B):** with a pool already open and the cluster filled by 92
  superuser clients, every refused growth was 503 `runtime_busy` + `Retry-After` (288), the
  `cluster_exhausted` counters rose (634), **zero unexpected 5xx**, first success 0.1 s after
  the pressure ended.
- **Not covered by D1 (A): pool CREATION under a full cluster → 500** (finding 1).

### Checkpoint interruption (S12) and replicas (S13)

- Every post-side-effect refusal seen (3 × 503 `run_interrupted`, exploration runs) carried
  `retry_safe=false`, its run id and NO `Retry-After`. Pool pressure produces them rarely:
  almost every request is refused BEFORE its first side effect (`runtime_busy`, retry-safe,
  `Retry-After` 100 %). A deterministic mid-run fault needs a test hook, not load (see
  limitations).
- **Duplicate tool executions: 0.** Tool journal (`panasa.tool_attempts`, disposable DB):
  0 duplicate (run, tool) rows and 0 rows with more than one attempt across all interrupt and
  replica runs (404 journal rows in session 2). Replicas, budget 4: 275 runs, 275 journal
  rows, 125/126 requests per replica, `replica_view_gaps` 0 (each replica's operator view
  showed every run of the tenant).
- Rows left `started` (finding 4) were later settled by the recovery/reconciliation sweep of
  the next hosts on the same database (16 → 14 → 0) without a second attempt.
- The driver never re-sent a refused request (each request is a new session).

### Revocation during execution (S15)

Not run as a load scenario: local tenant hosts are pin-only, revocation polling exists only in
signed mode (approved environment). Covered by automated tests, run for this report:
`packages/agent-harness/tests/security/test_trust_revocation_poll.py` — 38 passed (its own
venv); `runtime/tests/test_tenant_f7_invariant.py` — 52 passed.

## Findings (implementation level, surfaced for review; no source was changed)

1. **Pool creation under cluster exhaustion returns 500.** Saturation A: the tenant whose pool
   did not exist yet when the cluster filled got 222 × `500 Agent execution failed` (its
   `cluster_exhausted` stayed 0); the two tenants whose pools were created a moment earlier got
   503 `runtime_busy`. `ResolvedTenantPools.pool()` creates the pool (`create_pool`,
   `providers_postgres/pools.py:147`) outside the `_BudgetedPool._acquire` classification
   (`CLUSTER_REFUSED`), so a refused FIRST connection is not mapped to
   `cluster_connections_exhausted`. Recovered by itself when the pressure ended.
2. **Operator run view returns 500 under pool exhaustion.** `GET .../operator/runs` →
   `PoolExhaustedError` unhandled (`app.py` `_runs` → `audit_events` → `tenant_tx`), seen
   after the budget-1/2 runs (`run_verification.operator_view_errors: {"500": 1}`). Operator
   route only; not counted in the agent-route tables.
3. **Successful runs missing from the operator run view under pool pressure.** 200 responses
   whose run id is not in ANY tenant's view: 27 of 61 (interrupt), 6 of 7 (replicas), 8 and 16
   (saturation A/B); 0 in every run without pool pressure. Never visible to another tenant
   (not a leak), but either the run's audit events were not written or the view is
   incomplete — to be checked against "a missing audit refuses the operation"
   (`audit_unavailable`).
4. **Tool journal entries left `started` after a 200.** 16 runs in the exploration run: the
   tool executed and the caller got 200, but the journal entry was not finished (the finish
   write met the exhausted pool). No duplicate execution; the sweep settled them later. Worth
   confirming the intended classification (success already delivered vs. in-doubt item).
5. **`dependency_unavailable` is retry-safe without `Retry-After`** (1 occurrence). Intended by
   `app.py` `_interrupted` ("no hint"), but conflicts with draft criterion AC-4 as worded; one
   of the two needs adjusting.
6. **Very short acquire timeouts starve the pool.** Acquire 10–50 ms produced 0–1 successes
   and a storm of `connection was closed in the middle of operation` (a connection being
   opened is cancelled by the timeout). Configuration interplay, not necessarily a defect;
   bounds for `PANASA_TENANT_DB_ACQUIRE_TIMEOUT_SECONDS` may deserve validation.
7. **Per-run tool counting from the audit is not possible:** `tool.invoked` events are not
   attributed to a run in the operator run view (`runs_with_tool_invoked` 0 in every run
   although the journal shows executions). The journal is the evidence used.

## Scenarios not run, and why

- **S15 revocation during execution under load:** needs signed mode (approved environment);
  covered by automated tests (above). Not faked locally.
- **S2 orchestrator:** unchanged from F7 (H-6 open; loopback only).
- **Deterministic checkpoint-save fault under load:** not available without a runtime test
  hook (the driver may not change `src`); S12 relies on pool pressure, which reaches the
  post-side-effect path only rarely (3 occurrences).
- **S7 resume, S5 on pgvector, ECS/ALB behaviour:** as F7.

## Limitations

- One workstation for driver, runtimes, Docker and PostgreSQL; short single runs (10–40 s),
  no repetitions; other work ran on the machine between sessions. Mock model, reference
  engine, pin-only activation, no TLS/ALB.
- The shared-cluster check (`cluster-check`) and the runs are not atomic; no other runner was
  seen during the three sessions (before/after checks in `postgres/`).
- Exploration runs used the same disposable database as later runs (journal counts are
  cumulative; deltas are reported per run).
- Run-id resolution reads the operator run view, which is built from audit events; it is
  only as complete as the audit (finding 3).

## Files

`sqlite/*.json`, `postgres/*.json`: one JSON per run (config, options, environment, summary
with `controls`, `identity`, `per_tenant`, `per_target`; `samples_summary`;
`run_verification`; `isolation_probes`; `tool_journal`; `saturation_phases`). `pg-create*.json`
/ `pg-drop*.json`: the three disposable databases and their removal. `cluster-check-*.json`:
read-only shared-cluster checks. `recovery-c8-under-load.json` contains per-request samples
(status, latency, run ids — no content). No file contains request or response content or
credential values.
