# D16F F7.2 (P1-8, F72-D6, F72-D7) — local performance, timeout sweep and integrity runs on the FINAL tree (2026-11-26)

Plan: `docs/architecture/D16F_PERFORMANCE_TEST_PLAN.md` §6 (AC-1..AC-11). Driver:
`deploy/local/load/run_load.py` (self-test 16/16, `load_selftest.txt`). Fixture:
`deploy/local/load/local_tenant.py`. Sessions: `session.log` and `postgres-ac6/session.log`.

This session ran on the final, gate-passed code tree (digest in `../f72/code_tree_digest_tested.txt`).
An earlier session on the tree *before* the last gate fix (best-effort pre-boundary interruption
audit; cluster-only retry in `retry_exhausted`) is preserved unchanged in
`../f72_performance_prefinal_tree/` for comparison.

> **Local numbers decide nothing.** They show the failure modes and the integrity properties.
> They are NOT capacity figures: no instance sizing, ECS task size or RDS Proxy decision may be
> taken from them (AC-7/AC-8 stay baseline-gated).
>
> **Throughput caveat:** this session ran at the same time as the offline Terraform module tests
> (`../terraform_f72.txt`) on the same workstation, so OK/s and latency are lower than in the
> pre-final session. The integrity counters are not affected by machine load.

## Environment

Same workstation and set-up as F7.1 (`../f71_performance/README.md`): Windows 11, Python 3.12,
real `python -m panasa_runtime_api` tenant hosts (tenant-host mode, development, pin-only,
control delivery, sweeps every 5 s), deterministic LOCAL_MOCK model, loopback-only egress guard.
PostgreSQL: two disposable databases (`pg-create` / `pg-drop`, routine migrations only; gated
0024–0028 never activated). `panasa` and `panasa_devact_*` were never connected to.
`cluster-check` before and after each session. Host credential directories were moved out of the
evidence tree after the session (they are not committed).

## Results (final tree)

Latency: successful (200/202) requests only, ms. Census = the read-only F7.2 integrity census on
the disposable database at the end of each run (cumulative over the session's database).

| Scenario | File | Req. | OK/s | p50 | p95 | p99 | Unexp. 5xx | Controlled | RA viol. | Id. mism. / leaks | Final audit missing (AC-9) | Interrupted w/o event | False items (AC-10) | Unattributed tool events (AC-11) | Journal `started` after | Dup. tool rows (AC-5) |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| S11 sweep, admission 0.5 s | postgres/saturation-sweep-acq0.5s | 1015 | 16.8 | 366 | 520 | 864 | 0 | 503 `runtime_busy` ×462, `dependency_unavailable` ×10 | 0/0 | 0 / 0 | 0 | 0 | 0 | 0 | – | – |
| S11 sweep, admission 1 s | postgres/saturation-sweep-acq1s | 831 | 14.6 | 411 | 639 | 1320 | 0 | `runtime_busy` ×356, `dependency_unavailable` ×4 | 0/0 | 0 / 0 | 0 | 0 | 0 | 0 | – | – |
| **S11 sweep, admission 2 s (default)** | postgres/saturation-sweep-acq2s | 670 | 13.4 | 418 | 782 | 1577 | 0 | `runtime_busy` ×233, `dependency_unavailable` ×3 | 0/0 | 0 / 0 | 0 | 0 | 0 | 0 | – | – |
| S11 sweep, admission 5 s | postgres/saturation-sweep-acq5s | 788 | 15.0 | 387 | 615 | 1233 | 0 | `runtime_busy` ×294, `dependency_unavailable` ×8 | 0/0 | 0 / 0 | 0 | 0 | 0 | 0 | – | – |
| S11 admission 0.25 s | postgres/up-sweep-acq0.25s | – | – | – | – | – | – | host refused to start: `tenant_host_db_budget_invalid` (below the 0.5 s minimum) | – | – | – | – | – | – | – | – |
| S12 interrupt, budget 2, reserve 1, admission 0.5 s | postgres/interrupt-interrupt-budget2-res1-acq0.5s | 4446 | 3.2 | 4463 | 5547 | 6976 | 0 | 429 `runtime_busy` ×4358, 503 `runtime_busy` ×8, `run_interrupted` ×6, `dependency_unavailable` ×1 | 0/0 | 0 / – | 0 | **0 of 6** | 0 | 0 | **0** | 0 |
| S6 tool, 3 tenants | postgres/tool-tool-3t-c12 | 302 | 14.8 | 773 | 1013 | 1061 | 0 | 0 | 0/0 | 0 / 0 | 0 | 0 | 0 | 0 | – | 0 |
| S13 2 replicas, budget 4 | postgres/replicas-replicas-2r-budget4 | 206 | 10.1 | 727 | 1019 | 1082 | 0 | 0 | 0/0 | 0 / – | 0 | 0 | 0 | 0 | **0** | **0** (648 rows, 648 runs) |
| S8 audit, 3 tenants | postgres/audit-audit-3t-c12 | 296 | 19.2 | 614 | 854 | 932 | 0 | 0 | 0/0 | 0 / 0 | 0 | 0 | 0 | 0 | – | – |
| AC-6 interrupt then wait past the lease | postgres-ac6/interrupt-interrupt-load + steady-after-sweep | 3742 + 15 | – | – | – | – | 0 | 429 `runtime_busy` ×3664 | 0/0 | 0 / – | 0 | 0 | 0 | 0 | **0** | 0 |

"RA viol." = `retry_safe_without_retry_after` / `post_side_effect_with_retry_after` (AC-4).
Every run id of every 200/202 response resolved in its OWN tenant's operator run view (S8 378/378,
S6 339/339, S13 237/237, S12 79/79, S11 543/471/434/486); 0 in any other tenant's view; every
negative isolation probe refused. Every `run_interrupted` reply (S12: 6) named a run with an
interruption event (`interrupted_without_event` = 0). Recovery after the 15 s full-cluster
window: first success 0.06–0.21 s after the window, outage 3.7–8.0 s, no manual step (AC-6).
Peak client backends: 97–98 during saturation (pgbench fill), 3 for the budget-2 host (budget
plus the census connection), 16 for three default-budget tenants.

### Census note (AC-6)

The main session's census uses a 90 s threshold (`--integrity-lease` default) while the
runtime's own lease is the agent's 120 s timeout plus the 30 s recovery margin; it therefore
counts runs still inside their lease as `nonterminal_abandoned` (5–10 in some runs, not yet
eligible for settlement). The dedicated AC-6 session waited past the lease (175 s, sweeps every
5 s) with a 160 s threshold: **0** non-final runs past their lease and **0** journal attempts
left `started`. The sweep's settlement itself is proven on real PostgreSQL in
`runtime/tests/test_f72_runtime_integrity.py`.

### Against the F7.1 findings

| F7.1 finding | F7.1 result | F7.2 result (final tree) |
|---|---|---|
| 3 — successful runs missing from the operator view under pool pressure | 8–27 unresolved OK runs per saturation/interrupt run | **0** in every run |
| 4 — journal entries left `started` after a 200 | present after interrupt runs | **0** after S12, S13 and AC-6 |
| 6 — very short acquire timeouts starve the pool | starvation at 10–50 ms | values below 0.5 s refused at start-up; 0.5–5 s all serve under saturation |
| 7 — `tool.invoked` not attributed to a run | unattributed | **0** unattributed tool events |

### Admission-timeout sweep (F72-D6)

Under full-cluster saturation every value in 0.5–5 s served with no unexpected 5xx and recovered
without a manual step. On this (concurrently loaded) run the differences between values are
within noise; on the unloaded pre-final session shorter values refused sooner and served slightly
more (21.2 / 20.0 / 19.0 / 14.9 OK/s). The provisional 2 s default stays inside the stable band
with margin above the 0.5 s floor. Final values remain baseline-gated.
