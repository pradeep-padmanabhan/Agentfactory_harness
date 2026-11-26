# D16F F7 closure (section 7) — isolated local performance session (2026-11-27)

> **Local numbers decide nothing.** No RDS, ECS or RDS Proxy sizing and no SLA may be derived
> from them. AC-7 and AC-8 stay gated by an approved-environment baseline. The provisional
> timeouts (admission 2 s, critical 5 s, reserve `min(2, budget/2)`) are retained.

**Isolation:** run on the final closure code tree (digest in `../code_tree_digest_before_gate.txt`,
unchanged after the gate) with **nothing else running** on the workstation (gate, emulator
suite and Terraform tests had finished; `cluster-check` before: not busy, no other sessions).
This replaces, for any comparison, the F7.2 final-tree session that ran concurrently with
Terraform testing (`../../f72_performance/`, recorded as unusable for sizing).

Same set-up as F7.2: Windows 11, Python 3.12, real `python -m panasa_runtime_api` tenant hosts,
deterministic LOCAL_MOCK model, loopback-only egress, two disposable PostgreSQL databases
(routine migrations only), `panasa` / `panasa_devact_*` never connected to. New in this session:
resource sampling (`--sample-resources`: pool waiting callers and exhaustion) and a
`/control/resources` snapshot per scenario (cumulative critical-acquire and audit counters).
Host credentials were kept outside the evidence tree.

## Results

Latency: successful requests only, ms. Pool wait = peak number of callers waiting for a tenant
connection (sampled). Critical refusals = cumulative `critical_exhausted` across the scenario's
hosts. Mandatory audit = cumulative `audit_mandatory_failed` / committed through the confirming
path (final events committed with the final state are not in this counter; AC-9 covers them).

| Scenario | Req. | OK/s | p50 | p95 | p99 | Unexp. 5xx | Controlled refusals | Pool wait peak | Critical refusals | Mandatory failed / committed | Best-effort (pre-admission) |
|---|---|---|---|---|---|---|---|---|---|---|---|
| S11 full-cluster saturation, admission 0.5 s | 1246 | 21.4 | 277 | 434 | 1577 | 0 | 503 `runtime_busy` ×543, `dependency_unavailable` ×13 | 3 | 64 | 3 / 0 | 544 |
| … admission 1 s | 1137 | 18.4 | 332 | 517 | 1969 | 0 | `runtime_busy` ×533, `dependency_unavailable` ×11 | 4 | 51 | 1 / 1 | 534 |
| … **admission 2 s (default)** | 934 | 20.9 | 294 | 370 | 1230 | 0 | `runtime_busy` ×259, `dependency_unavailable` ×4 | 3 | 30 | 1 / 2 | 260 |
| … admission 5 s | 914 | 19.2 | 317 | 434 | 1966 | 0 | `runtime_busy` ×289, `dependency_unavailable` ×6 | 3 | 42 | 1 / 0 | 293 |
| … admission 0.25 s | – | – | – | – | – | – | host refused to start: `tenant_host_db_budget_invalid` | – | – | – | – |
| S12 interrupt, budget 2 / reserve 1 / 0.5 s | 5426 | 3.8 | 4165 | 4592 | 4715 | 0 | 429 `runtime_busy` ×5345 | 16 | **0** | **0 / 81** | 0 |
| S6 tool, 3 tenants | 418 | 20.5 | 565 | 685 | 763 | 0 | 0 | 4 | 0 | 0 / 478 | 0 |
| S13 two replicas, budget 4 | 281 | 13.8 | 562 | 675 | 713 | 0 | 0 | 2 | 0 | 0 / 321 | 0 |
| S8 audit, 3 tenants | 552 | 36.2 | 322 | 401 | 437 | 0 | 0 | 3 | 0 | 0 / 0 | 0 |
| AC-6 interrupt, then past the lease | 5295 + 23 | 4.0 | 4099 | 4311 | 4408 | 0 | 429 `runtime_busy` ×5213 | 16 | 0 | 0 / 82 | 0 |

Integrity (every run): identity mismatches 0; every sampled run id resolved in its own tenant's
view (S11 690/593/671/619, S12 81/81, S6 478/478, S13 321/321, S8 652/652, AC-6 82 + 23);
cross-tenant leaks 0; `Retry-After` violations 0/0; `terminal_audit_missing` 0;
`final_event_duplicates` 0; `false_unknown_items` 0; `unattributed_tool_events` 0 (of
81–880 tool events); journal `started_not_finished` 0 and duplicate tool rows 0 (S12, S13,
AC-6). Recovery after the 15 s saturation window: first success 0.12–0.30 s after it, outage
2.2–2.9 s, no manual step.

**AC-6:** after waiting past the lease (175 s), `nonterminal_abandoned` = 0 and
`open_started_past_lease` = 0. The 13–21 `nonterminal_abandoned` in S11 (2 s, 5 s) and S12 are
the main session's 90 s census threshold counting runs still inside their 150 s lease (see the
F7.2 census note), not settlement failures.

## Critical-write availability — what the numbers show

- **Tenant-budget pressure** (S12, AC-6: budget 2, reserve 1, 32 concurrent callers, 98 % of
  requests refused `runtime_busy`): **0 critical refusals** and **0 mandatory failures** — every
  mandatory write and every final commit went through the reserve. This is the case the
  reserve is designed for.
- **Full-cluster saturation** (S11: pgbench holds every server connection slot for 15 s): the
  reserve is inside the tenant budget, so it cannot obtain a server connection the cluster
  refuses. 30–64 critical acquisitions were refused per run and 1–3 mandatory interruption
  events per run were counted as failed (`audit_mandatory_failed`, alerted). Those requests were
  answered retry-safe (`runtime_busy`/`dependency_unavailable`, never `run_interrupted`), and
  every successful run still had its final event (`terminal_audit_missing` 0). An admitted run
  whose interruption event failed stays visible from its checkpoint and is settled by the
  terminal sweep after its lease (AC-6). **No persistence is claimed while the cluster refuses
  connections** (F72-D2).

## Admission-timeout observations (F72-D6, informational)

Under full-cluster saturation every value from 0.5 s to 5 s served with no unexpected 5xx and
recovered without a manual step. Shorter values refused more requests during the window (0.5 s:
556 refusals; 2 s: 263) without improving throughput materially (21.4 vs 20.9 OK/s); 2 s gave the
lowest p95 (370 ms) and p99 (1230 ms) in this isolated run. The provisional 2 s default is
retained; final values remain baseline-gated.
