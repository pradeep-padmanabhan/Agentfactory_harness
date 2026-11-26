# D16F F7.2 (P1-8, F72-D6, F72-D7) — local performance, timeout sweep and integrity runs (2026-11-26)

> **Superseded (kept for comparison):** this session ran on the tree BEFORE the gate-attempt-2 fix
> (`../gate_f72_attempt2_failed/ROOT_CAUSE.md`). The final-tree session is `../f72_performance/`.
> Paths below that say `f72_performance` refer to this folder as it was named at run time.

Plan: `docs/architecture/D16F_PERFORMANCE_TEST_PLAN.md` §6 (AC-1..AC-11). Driver:
`deploy/local/load/run_load.py` (self-test 16/16, `load_selftest.txt`). Fixture:
`deploy/local/load/local_tenant.py`. Session scripts: the two shell sessions recorded in
`session.log` and `postgres-ac6/session.log`.

> **Local numbers decide nothing.** They show the failure modes and the integrity properties
> after the F7.2 changes. They are NOT capacity figures: no instance sizing, ECS task size or
> RDS Proxy decision may be taken from them (AC-7/AC-8 stay baseline-gated).

## Environment

Same workstation and set-up as F7.1 (`../f71_performance/README.md`): Windows 11, Python 3.12,
real `python -m panasa_runtime_api` tenant hosts (tenant-host mode, development, pin-only,
control delivery, sweeps every 5 s), deterministic LOCAL_MOCK model, loopback-only egress guard.
PostgreSQL: TWO disposable databases (`pg-create` / `pg-drop`, routine migrations only; gated
0024–0028 never activated). `panasa` and `panasa_devact_*` were never connected to.
`cluster-check` before and after each session.

## Results

Latency: successful (200/202) requests only, ms. Census = the read-only F7.2 integrity census on
the disposable database at the end of each run (cumulative over the session's database).

| Scenario | File | Req. | OK/s | p50 | p95 | p99 | Unexp. 5xx | Controlled | RA viol. | Id. mism. / leaks | Final audit missing (AC-9) | False items (AC-10) | Unattributed tool events (AC-11) | Journal `started` after | Dup. tool rows (AC-5) |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| S11 sweep, admission 0.5 s | postgres/saturation-sweep-acq0.5s | 832 | 21.2 | 289 | 395 | 807 | 0 | 503 `runtime_busy` ×144, `dependency_unavailable` ×6 | 0/0 | 0 / 0 | 0 | 0 | 0 | – | – |
| S11 sweep, admission 1 s | postgres/saturation-sweep-acq1s | 740 | 20.0 | 314 | 411 | 1874 | 0 | `runtime_busy` ×91, `dependency_unavailable` ×7 | 0/0 | 0 / 0 | 0 | 0 | 0 | – | – |
| **S11 sweep, admission 2 s (default)** | postgres/saturation-sweep-acq2s | 730 | 19.0 | 318 | 497 | 1399 | 0 | `runtime_busy` ×105, `dependency_unavailable` ×10 | 0/0 | 0 / 0 | 0 | 0 | 0 | – | – |
| S11 sweep, admission 5 s | postgres/saturation-sweep-acq5s | 609 | 14.9 | 412 | 613 | 1830 | 0 | `runtime_busy` ×113, `dependency_unavailable` ×12 | 0/0 | 0 / 0 | 0 | 0 | 0 | – | – |
| S11 admission 0.25 s | postgres/up-sweep-acq0.25s | – | – | – | – | – | – | host refused to start: `tenant_host_db_budget_invalid` (below the 0.5 s minimum) | – | – | – | – | – | – | – |
| S12 interrupt, budget 2, reserve 1, admission 0.5 s | postgres/interrupt-interrupt-budget2-res1-acq0.5s | 7240 | 5.0 | 3218 | 3607 | 3664 | 0 | 429 `runtime_busy` ×7128 | 0/0 | 0 / – | 0 | 0 | 0 | **0** | 0 |
| S6 tool, 3 tenants | postgres/tool-tool-3t-c12 | 438 | 21.5 | 532 | 691 | 767 | 0 | 0 | 0/0 | 0 / 0 | 0 | 0 | 0 | – | 0 |
| S13 2 replicas, budget 4 | postgres/replicas-replicas-2r-budget4 | 270 | 13.3 | 571 | 809 | 956 | 0 | 0 | 0/0 | 0 / – | 0 | 0 | 0 | **0** | **0** (923 rows, 923 runs) |
| S8 audit, 3 tenants | postgres/audit-audit-3t-c12 | 498 | 32.6 | 350 | 581 | 649 | 0 | 0 | 0/0 | 0 / 0 | 0 | 0 | 0 | – | – |
| AC-6 interrupt then wait past the lease | postgres-ac6/interrupt-interrupt-load + steady-after-sweep | 7326 + 33 | – | – | – | – | 0 | 429 `runtime_busy` ×7206 | 0/0 | 0 / – | 0 | 0 | 0 | **0** | 0 |

Every run id of every 200/202 response resolved in its OWN tenant's operator run view (S8: 596/596,
S6: 498/498, S11: 682/642/615/484); 0 in any other tenant's view; every negative isolation probe
refused. Recovery after the 15 s full-cluster window: first success 0.05–0.23 s after the window,
outage 1.8–4.0 s, no manual step (AC-6).

### Against the F7.1 findings

| F7.1 finding | F7.1 result | F7.2 result |
|---|---|---|
| 3 — successful runs missing from the operator view under pool pressure | 8–27 unresolved OK runs per saturation/interrupt run | **0** in every run (final audit committed with the final state; view also reads durable state) |
| 4 — journal entries left `started` after a 200 | present after interrupt runs | **0** after S12, S13 and AC-6 |
| 6 — very short acquire timeouts starve the pool | starvation at 10–50 ms | values below 0.5 s refused at start-up; 0.5–5 s all serve under saturation |
| 7 — `tool.invoked` not attributed to a run | unattributed | **0** unattributed tool events (run id, tool call id, request id, tenant on all 610–923) |

### Admission-timeout sweep (F72-D6)

Under full-cluster saturation, shorter admission timeouts refused sooner and served slightly
more (21.2 / 20.0 / 19.0 / 14.9 successful req/s at 0.5 / 1 / 2 / 5 s) with no unexpected 5xx at
any value; 5 s held requests longest (highest p50/p95). The provisional 2 s default sits inside
the band where behaviour is stable and leaves margin above the 0.5 s floor that avoids F7.1's
starvation. Final values remain baseline-gated (approved environment).

### Census note (AC-6)

The first session's census used a 90 s threshold (`--integrity-lease` default) while the
runtime's own lease is the agent's 120 s timeout plus the 30 s recovery margin; it therefore
counted 8–22 runs that were still inside their lease (not yet eligible for settlement). The
dedicated AC-6 session waited past the lease (175 s, sweeps every 5 s) and used a 160 s
threshold: **0** non-final runs past their lease. The sweep's settlement itself (an abandoned
`RUNNING` run → `failed` / `run_abandoned`, exactly once, with its final audit event) is proven
on real PostgreSQL in `runtime/tests/test_f72_runtime_integrity.py`.
