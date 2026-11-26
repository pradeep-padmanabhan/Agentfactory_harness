# D16F — Workload-based performance test plan (F7 W7)

> Status: **plan plus local driver (2026-11-24); extended for D16F F7.1 (F71-D10,
> AR-1124-9): identity and canary checks, cross-tenant negative probes, controlled versus
> unexpected 5xx, scenarios S10–S15 and DRAFT acceptance criteria (§6).** Implements D16F F7
> plan §8 (W7) under F7-D5 = A. Local runs only. Nothing here authorizes an AWS environment, real model
> providers, persistent migrations (0024–0027 stay gated), instance sizing or an RDS Proxy
> decision.

## 0. Rules that frame every result

1. **Local numbers decide nothing.** A laptop, Docker Desktop, SQLite stores and a mock model
   are not the production topology. Local runs prove the procedure, the driver and the
   metrics collection; they do not size anything.
2. **Connection saturation testing is not workload testing.** `deploy/local/capacity/
   pg_capacity.py` measures whether PostgreSQL ADMITS N idle-ish clients (`SELECT 1`). It
   says nothing about latency, pool waits, lock contention, audit and checkpoint write cost or
   CPU of a real agent workload. Both are needed; neither replaces the other.
3. **No AWS instance sizing and no RDS Proxy decision** without measured evidence from an
   APPROVED environment and architecture approval. Database sizing stays configurable
   (`PANASA_TENANT_DB_MAX_CONNECTIONS`, `PANASA_TENANT_DB_ACQUIRE_TIMEOUT_SECONDS`,
   `PANASA_TENANT_MAX_INFLIGHT`, `PANASA_TENANT_MAX_AGENT_INFLIGHT`, Factory and decision
   authority pool sizes); no value in this document is a recommendation.
4. **H-6 is open.** Orchestrators are refused in signed mode and must not be activated in
   production paths. Orchestrator load (scenario 2) runs **only** against a local loopback
   tenant runtime with the development test switch; the driver refuses a non-loopback
   orchestrator target even with `--allow-remote`.
5. **No customer data, no real model, no network** in local runs: the deterministic
   LOCAL_MOCK model (`PANASA_MODEL_MODE=mock`), synthetic messages, a loopback-only egress
   guard (`PANASA_EGRESS_GUARD_FILE`). Results contain no request or response content and no
   credential values (tokens are read from files).

## 1. Tools

| Tool | Purpose |
|---|---|
| `deploy/local/load/run_load.py` | Load driver: asyncio + `httpx` (already a runtime dependency), stdlib otherwise. Scenarios by name, closed-loop concurrency or bursts, duration or request count, warm-up, per-request latency, nearest-rank p50/p95/p99, status histogram, `runtime_busy` + `Retry-After` accounting, tokens/cost/stage timings reported by the runtime, optional sampling of `/control/resources`, `pg_stat_activity` (read-only, `docker exec psql`) and process RSS/CPU (stdlib: `/proc` on Linux, `Get-Process` on Windows). `--tenant` filters targets (noisy-neighbour runs use two drivers); `--respect-retry-after` makes workers honour `Retry-After` like a well-behaved caller. JSON output. `--self-test` runs its unit tests (the project gate does not collect `deploy/local`). |
| `deploy/local/load/local_tenant.py` | LOCAL fixture only: prepares synthetic agents (example agent with raised definition quotas, optional RAG agent on a seeded SQLite index), starts real `python -m panasa_runtime_api` tenant hosts, activates agents through the control channel, hard-restarts a host (scenario 9), and creates/drops ONE disposable PostgreSQL database (`panasa_f_<hex>`, routine migrations only) with per-tenant runtime logins. |
| `deploy/local/capacity/pg_capacity.py` | Connection census, budget model, admission probe (F6). Input to scenario 4, not a substitute for it. |

The driver is the same script in an approved environment: it reads a manifest (base URLs,
agent route prefixes, PATHS of credential files) and refuses non-loopback targets unless
`--allow-remote` is given.

## 2. Metrics (all scenarios)

| Metric | Source |
|---|---|
| Throughput (requests/s, successful/s) | driver |
| Latency p50 / p95 / p99 / max (successful requests and all requests) | driver, per request |
| Error rate; status histogram incl. transport errors | driver |
| 429 / 503 `runtime_busy` count and share carrying `Retry-After` | driver (fixed error code only) |
| In-flight, `rejected_busy`, pool `open/idle/in_use/waiting/exhausted` | tenant host `GET /control/resources` (control token from a file) |
| DB connections by application, client backends total, ungranted locks | `pg_stat_activity` / `pg_locks`, read-only |
| Checkpoint / retrieval / model / control stage timings | `stage_ms` in the agent response (numbers only), p95 |
| Audit write rate | audit sink before/after (JSONL lines, or `panasa.audit_events` rows in a disposable DB) |
| Tokens and cost from the mock model | `usage` in the agent response |
| RSS and CPU per runtime process | process sampling |
| Tenant isolation | per-target and per-tenant status/latency breakdown; cross-tenant interference observations; egress guard file empty |
| **Outcome classes (F7.1)** | every response is `ok` (200/202), `controlled` (429/503 with an intended fixed `detail`: `runtime_busy`, `agent_initializing`, `run_interrupted`, `trust_revocation_stale`, `dependency_unavailable`), `unexpected_5xx` (any other 5xx), `transport` or `other_4xx`; counts by `status:detail` in `summary.controls` |
| **Retry semantics (F7.1)** | retry-safe refusals (`retry_safe=true`, or `runtime_busy`/`agent_initializing`/`trust_revocation_stale` without a `retry_safe` field) lacking `Retry-After`; post-side-effect refusals (`run_interrupted` or `retry_safe=false`) WITH `Retry-After`, with `retry_safe` not false, or without a `run_id` — each must be zero |
| **Identity (F7.1)** | every response: echoed `session_id` equals the one sent (per-tenant namespace `ld-<tenant>-<agent>-…`), a `run_id` is present; RAG answers: every citation's `kb_id` is the tenant's own and no `document_title` carries another tenant's canary marker (`summary.identity`) |
| **Run resolution (F7.1)** | after the load every run id is looked up in each tenant's operator run view (`GET <agent>/operator/runs`, the deployer's `operator_token` file): it must resolve in its OWN tenant's view and in no other (`run_verification.cross_tenant_run_leaks`); replicas of one tenant must see the same runs (`replica_view_gaps`) |
| **Cross-tenant negative probes (F7.1)** | manifests with ≥2 tenants: A's agent token on B's agent route; A's control token on B's control API; A's operator token, and B's own operator token, asking B for A's run ids (same agent id on both tenants) — anything but 401/403/404 is a leak (`isolation_probes`) |
| **Tool executions (F7.1)** | per run: `tool.invoked` events in the operator run view (audit); on a disposable PostgreSQL database also the write-ahead journal `panasa.tool_attempts` (rows, runs, rows still `started`, duplicate (run, tool) rows; read-only) |

## 3. Scenarios

Each scenario lists purpose, setup, load shape, metrics, pass/observe criteria, what a local
run can and cannot show, and the procedure for an APPROVED environment. "Observe" criteria
are recorded, not judged: there are no approved targets yet.

General approved-environment procedure (applies to every scenario): an architecture-approved
test account and environment, customer-equivalent topology (tenant runtime on ECS behind the
internal ALB, PostgreSQL as approved, signed activation, approved model route or an approved
model stub), no customer data, a manifest pointing at the environment's agent routes with
credential files supplied by the operator, the driver run from inside the network with
`--allow-remote`, results archived with the environment's identifiers and configuration. No
sizing or proxy decision is taken from a single run; repeated runs and the review of the
numbers by architecture precede any decision.

### S1 — Single agent, steady and burst

- **Purpose:** baseline latency and throughput of one agent; behaviour at the admission
  limits (fail fast, no queue).
- **Setup:** one tenant runtime, one or two standard agents, default limits (64 tenant /
  16 per agent in flight).
- **Load shape:** steady closed loop at concurrency 1, 8, 32 (warm-up 5 s, 20–30 s
  measured); bursts of 100 simultaneous requests ×3, 3 s apart.
- **Metrics:** throughput, p50/p95/p99, error rate, 429 `runtime_busy` with `Retry-After`,
  in-flight peak, RSS/CPU.
- **Pass:** no 5xx; every refusal above the in-flight limits is 429 `runtime_busy` with
  `Retry-After`; in-flight never exceeds the configured limits. **Observe:** knee of the
  latency curve, CPU saturation point.
- **Local can show:** the admission behaviour and that the metrics are collected. **Cannot
  show:** production latency (mock model, SQLite, Windows, one process, no ALB).
- **Approved environment:** same shapes at the approved task size; add a ramp to the knee.

### S2 — Orchestrator (LOCAL ONLY while H-6 is open)

- **Purpose:** cost of delegation fan-out, specialist calls, tree budget ledger.
- **Setup:** local tenant runtime(s) with an orchestrator activated through the development
  test switch (`PANASA_ORCHESTRATOR_TEST_ACTIVATION`, development only) and its specialists,
  delegation trust and endpoint files prepared by the deployer.
- **Load shape:** steady concurrency 1, 4, 8.
- **Metrics:** as S1 plus per-specialist latency and delegation refusals.
- **Pass:** no unbounded fan-out; tree budget respected. **Observe:** delegation overhead.
- **Local can show:** relative overhead on loopback. **Cannot show:** anything about
  production — orchestrators are refused in signed mode.
- **Approved environment:** **not run** until H-6 is closed by an approved decision. The
  driver refuses non-loopback orchestrator targets.

### S3 — N concurrent tenants on one database

- **Purpose:** tenant isolation under load (no cross-tenant data, bounded cross-tenant
  latency interference), per-tenant pool budgets on a shared database.
- **Setup:** N tenant runtimes (one per tenant, each its own runtime login and pool budget),
  all on ONE PostgreSQL database.
- **Load shape:** all tenants driven at the same concurrency; then one "noisy" tenant at a
  high concurrency while the others stay at a low one.
- **Metrics:** per-tenant throughput and p50/p95/p99, per-tenant pool `in_use/waiting/
  exhausted`, connections per runtime login, ungranted locks.
- **Pass:** every response carries only its own agent's identity (credential separation is
  covered by tests; the driver checks status codes); each tenant's connections stay within
  its budget. **Observe:** latency inflation of quiet tenants when one tenant is noisy.
- **Local can show:** budgets hold; per-tenant metrics are collected. **Cannot show:**
  production interference (shared laptop CPU dominates).
- **Approved environment:** N chosen by architecture; noisy-neighbour run mandatory.

### S4 — Connection saturation together with workload

- **Purpose:** what agents experience when the database is close to `max_connections`
  (other tenants, maintenance, the Factory).
- **Setup:** S3 plus background connection pressure (`pgbench` `SELECT 1` clients, the same
  probe as `pg_capacity.py saturate`), sized from `pg_capacity.py census`.
- **Load shape:** steady workload for the full run; background clients ramped towards the
  usable connection count.
- **Metrics:** 503 `runtime_busy` with `Retry-After` (pool acquire timeout), pool waiting /
  exhausted, admission refusals of the background probe, latency.
- **Pass:** exhaustion fails fast with 503 `runtime_busy` + `Retry-After`, never a hang or a
  500; recovery when pressure drops. **Observe:** the point at which tenants start to see 503.
- **Local can show:** the failure mode. **Cannot show:** RDS limits, proxy behaviour.
- **Approved environment:** run only on the approved test database; never on a shared or
  production cluster.

### S5 — RAG retrieval

- **Purpose:** retrieval cost per request and its share of latency.
- **Setup:** a RAG agent whose knowledge base holds synthetic documents (local: SQLite index
  with the RAG engine's deterministic test embedding; approved: PostgreSQL + pgvector).
- **Load shape:** steady concurrency 8.
- **Metrics:** S1 metrics plus `stage_ms.retrieval` p95.
- **Pass:** no errors. **Observe:** retrieval share of latency.
- **Local can show:** the pipeline under load. **Cannot show:** semantic-model cost (test
  embedding, Gate D16-D) or pgvector performance (unless the PostgreSQL index is used).
- **Approved environment:** PostgreSQL KB backend, approved embedding route, realistic KB size.

### S6 — Tool execution

- **Purpose:** cost of a model→tool→model turn (policy check, executor, idempotency records).
- **Setup:** the example agent's LOW-risk `lookup` tool, called by the mock model via its
  `#tool` test directive.
- **Load shape:** steady concurrency 8.
- **Metrics:** S1 metrics, tool stage timings.
- **Pass:** no errors. **Observe:** overhead versus S1.
- **Local can show:** local executor overhead. **Cannot show:** real tool latency or egress.
- **Approved environment:** an approved synthetic tool endpoint inside the VPC.

### S7 — Checkpoint writes and resume

- **Purpose:** cost of pausing a run (checkpoint + HITL review record) and of resuming it.
- **Setup:** the HIGH-risk `wire_transfer` tool (HITL) via the `#tool` directive: every
  request pauses with 202.
- **Load shape:** steady concurrency 8 (pause path).
- **Metrics:** S1 metrics on 202 responses, checkpoint stage timings.
- **Pass:** every request returns 202 with a review id. **Observe:** pause latency.
- **Local can show:** the pause (checkpoint write) path. **Cannot show (not run):** resume
  under load — it needs a signed operator decision per review (operator assertion issuer and,
  on SQLite, a refused decision store: D-1); building that into a load driver would require
  test-only signing keys. The approved run uses the approved operator identity path.
- **Approved environment:** pause and resume, with decisions issued by an approved test
  operator identity.

### S8 — Audit-log write rate

- **Purpose:** sustainable audit events per second (every request writes audit events).
- **Setup:** standard agent; audit sink counted before and after (JSONL locally, or
  `panasa.audit_events` in the disposable database).
- **Load shape:** steady concurrency 8.
- **Metrics:** events written, events/s, events per successful request, request latency.
- **Pass:** events per request is stable (no dropped audit: a missing audit refuses the
  operation with 503 `audit_unavailable`). **Observe:** audit share of latency.
- **Local can show:** the counting method. **Cannot show:** WORM/S3 or production audit cost.
- **Approved environment:** the approved audit sink.

### S9 — Recovery after runtime restart

- **Purpose:** outage window seen by callers when a tenant runtime is killed and restarted.
- **Setup:** one tenant runtime under steady low load; `local_tenant.py restart` hard-kills
  it, starts it again and re-activates its agents (control delivery: the Factory re-publishes).
- **Load shape:** steady concurrency 2 for 40 s; restart after ~10 s.
- **Metrics:** outage window (first failure → next success), failed requests, phase timings
  (kill → port free → health → agents active → first 200).
- **Pass:** recovers without manual steps beyond the re-publish; no request reports success
  for an agent that is not active. **Observe:** window length.
- **Local can show:** process restart cost on one machine. **Cannot show:** ECS task
  replacement, ALB health checks, reconcile delivery from PostgreSQL/S3.
- **Approved environment:** stop the ECS task; measure with reconcile delivery.

### S10 — Noisy neighbour (F7.1)

- **Purpose:** quiet tenants' latency and correctness while one tenant is driven far above
  its admission limit, in ONE driver run (one clock, per-tenant breakdown).
- **Setup:** ≥3 tenant runtimes (SQLite or one PostgreSQL database).
- **Load shape:** `--scenario noisy --noisy-tenant T --noisy-concurrency 48 --concurrency 2
  --respect-retry-after`.
- **Metrics:** per-tenant throughput and p50/p95/p99 (`summary.per_tenant`), the loud tenant's
  429 `runtime_busy` share, quiet tenants' error rate, identity and probes.
- **Pass (draft):** quiet tenants see no refusals and no unexpected 5xx; every refusal of the
  loud tenant is controlled with `Retry-After`; zero identity mismatches and leaks.
  **Observe:** quiet-tenant latency inflation (a shared workstation CPU dominates locally).

### S11 — Database saturation and recovery (F7.1, after the D1 fix)

- **Purpose:** what callers see while the PostgreSQL cluster refuses new connections, and
  that they recover without intervention when the pressure ends.
- **Setup:** PostgreSQL tenants; background `pgbench` clients fill the cluster's free slots for
  part of the run (`--saturate-fill --saturate-after S --saturate-seconds D`, or a fixed
  `--saturate-clients N`; FILL computes the free slots inside the container because pgbench
  aborts entirely when one connection is refused), measured in
  one run (`--load-delay` lets the fill complete first). Pool connections already open keep
  serving; only new connections meet the refusal. Two variants: **A** fresh hosts (no pool
  exists yet: pool CREATION meets the full cluster) and **B** pools opened with one
  connection each, then forced to GROW into the full cluster.
- **Metrics:** outcome classes before/during/after the window (`saturation_phases`), time to
  the first success after the window, `cluster_exhausted` and `exhausted` pool counters.
- **Pass (draft):** zero unexpected 5xx; refusals are 503 `runtime_busy` with `Retry-After`;
  successes resume after the window.

### S12 — Checkpoint interruption and recovery (F7.1, F71-D8)

- **Purpose:** a store failure AFTER a tool executed (checkpoint save) is reported as a
  post-side-effect interruption and is never replayed.
- **Setup:** PostgreSQL tenant with pool budget 1 and a 50 ms acquire timeout (PostgreSQL
  pressure inside the run: the checkpoint save after the tool step cannot get a connection);
  `--scenario interrupt` (the LOW-risk `lookup` tool via `#tool`).
- **Metrics:** 503 `run_interrupted` count, its `retry_safe`, `Retry-After` and `run_id`;
  tool executions per run (audit `tool.invoked`, journal rows); pre-side-effect refusals.
- **Pass (draft):** every post-side-effect failure is 503 `run_interrupted`,
  `retry_safe=false`, no `Retry-After`, with a run id; no run has more than one tool
  execution; the driver never re-sends; zero unexpected 5xx.

### S13 — Multiple runtime replicas of one tenant (F7.1)

- **Purpose:** two tenant-host processes of the SAME tenant on one database behave
  consistently and never execute a tool call twice.
- **Setup:** `local_tenant.py up --replicas 2 --pg …` (same tenant root, credential and
  database); `--scenario replicas` drives both replicas (tool scenario), with and without
  pool pressure.
- **Metrics:** per-replica statuses and latency, `replica_view_gaps` (each replica's operator
  view must show every run of the tenant), tool executions per run, journal duplicates.
- **Pass (draft):** zero duplicate tool executions; zero replica view gaps; the same outcome
  classes on both replicas.

### S14 — Runtime restart under load (F7.1)

- **Purpose:** S9 at a higher load, after the D4 fix: callers see controlled
  `agent_initializing` refusals while the restarted host re-activates its agents.
- **Load shape:** `--scenario recovery --concurrency 8 --respect-retry-after`, restart at
  ~10 s (`local_tenant.py restart`).
- **Pass (draft):** zero unexpected 5xx; between health and activation only 503
  `agent_initializing` with `Retry-After` (never 404); transport errors only while the
  process is down. **Observe:** outage window.

### S15 — Revocation during execution (F7.1) — NOT a local load scenario

Local tenant hosts run pin-only (development); revocation polling and the ledger exist only
in signed mode. A load-level revocation scenario therefore needs signed mode in an APPROVED
environment and is not faked locally. Coverage today is by automated tests:
`packages/agent-harness/tests/security/test_trust_revocation_poll.py` (ledger verification,
propagation within one poll interval, new runs refused after key or activation revocation,
checkpoint resume and sensitive tool calls refused, an in-progress run stops at its next tool
call) and `runtime/tests/test_tenant_f7_invariant.py` (stale/expired/missing ledger: not ready,
every run and delegation 503; agents initialising 503, unknown 404).
**Approved environment:** signed activation; revoke the activation (ledger first) while S1
load runs on every replica; measure the time from the ledger entry to the first refusal per
replica and check that no new run starts after the propagation bound.

## 4. Local procedure

```bash
export TMP='E:\pgt' TEMP='E:\pgt'
PY=runtime/.venv/Scripts/python.exe
$PY deploy/local/load/run_load.py --self-test
# SQLite stores (scenarios 1, 5, 6, 7, 8, 9)
$PY deploy/local/load/local_tenant.py up --out <scratch>/sq1 --tenants 1 --agents 2 --rag
$PY deploy/local/load/run_load.py --manifest <scratch>/sq1/manifest.json --scenario steady \
    --concurrency 8 --duration 30 --warmup 5 --sample-resources --sample-processes --out <dir>
$PY deploy/local/load/local_tenant.py restart --manifest <scratch>/sq1/manifest.json --delay 10 &
$PY deploy/local/load/run_load.py --manifest <scratch>/sq1/manifest.json --scenario recovery \
    --concurrency 2 --duration 40 --warmup 0 --timeout 5 --out <dir>
$PY deploy/local/load/local_tenant.py down --manifest <scratch>/sq1/manifest.json
# PostgreSQL stores, ONE disposable database (scenarios 3, 4, 8) — only when no other test
# runner holds the shared local cluster
$PY deploy/local/load/local_tenant.py pg-create --out <scratch>/pg --tenants 3
$PY deploy/local/load/local_tenant.py up --out <scratch>/pg3 --tenants 3 --agents 2 \
    --pg <scratch>/pg/pg.json --db-max-connections 4
$PY deploy/local/load/run_load.py --manifest <scratch>/pg3/manifest.json --scenario tenants \
    --concurrency 24 --sample-resources --sample-processes \
    --pg-container panasa-local-postgres-1 --out <dir>
$PY deploy/local/load/local_tenant.py down --manifest <scratch>/pg3/manifest.json
$PY deploy/local/load/local_tenant.py pg-drop --pg <scratch>/pg/pg.json
# F7.1 additions
$PY deploy/local/load/local_tenant.py cluster-check          # read-only: another runner?
$PY deploy/local/load/local_tenant.py up --out <scratch>/sq3 --tenants 3 --rag --shared-kb
$PY deploy/local/load/run_load.py --manifest <scratch>/sq3/manifest.json --scenario noisy \
    --noisy-tenant load-t1 --noisy-concurrency 48 --concurrency 2 --respect-retry-after --out <dir>
$PY deploy/local/load/run_load.py --manifest <scratch>/sq3/manifest.json --scenario rag \
    --all-tenants --concurrency 6 --out <dir>
$PY deploy/local/load/local_tenant.py up --out <scratch>/rep --tenants 1 --replicas 2 \
    --pg <scratch>/pg/pg.json --db-max-connections 1 --db-acquire-timeout 0.05
$PY deploy/local/load/run_load.py --manifest <scratch>/rep/manifest.json --scenario replicas \
    --concurrency 16 --pg-container panasa-local-postgres-1 --out <dir>
$PY deploy/local/load/run_load.py --manifest <scratch>/pg3/manifest.json --scenario saturation \
    --concurrency 12 --duration 32 --load-delay 3 --saturate-fill --saturate-after 0 \
    --saturate-seconds 15 --pg-container panasa-local-postgres-1 --out <dir>   # fresh hosts
```

The fixture cannot take the shared-cluster advisory lock (it lives in the `panasa`
database, which the load tools never connect to); `cluster-check` reads `pg_locks` from the
maintenance database instead, and PostgreSQL runs start only when no holder is reported. The
check and the run are not atomic: a runner starting in between is possible and is recorded if
seen.

The persistent databases `panasa` and `panasa_devact_*` are never touched: `pg-create`
connects only to the maintenance database `postgres` and to the database it created, and
both fixture and driver refuse protected names.

## 5. Results

Local results and their limitations: `docs/architecture/evidence/d16f/f7_performance/README.md`
(F7) and `docs/architecture/evidence/d16f/f71_performance/README.md` (F7.1).

## 6. Acceptance criteria AC-1 to AC-11 (F7.2, F72-D7)

AC-1 to AC-6 and AC-9 to AC-11 are **absolute** and final as written (AR-1124-11, F72-D7):
each must hold in every local scenario and will be re-measured in the approved environment.
AC-7 and AC-8 stay **baseline-gated**: their numbers are set only from approved-environment
baselines, never from local runs. Nothing here implies instance sizing, an ECS task size or an
RDS Proxy decision. The F7.1 drafts (F71-D10) are superseded.

| # | Criterion (exact) | Measured by |
|---|---|---|
| AC-1 | **0 unexpected 5xx** in every scenario, including the resume and recovery paths (S2, S7, S11, S12). Intended controlled refusals (`runtime_busy`, `agent_initializing`, `run_interrupted`, `trust_revocation_stale`, `dependency_unavailable`) are reported separately and are not failures by themselves | `summary.controls.unexpected_5xx_total` = 0 |
| AC-2 | **0 identity mismatches**: session echo, run id present, and every 200/202 run id resolvable in its OWN tenant's operator run view within one sweep interval; citations only from the own knowledge base | `summary.identity`, `run_verification` |
| AC-3 | **0 cross-tenant leaks**, including correlation ids and operator-view entries: no foreign canary, no foreign run id in any tenant's view, every negative probe refused | `citations_foreign_canary`, `cross_tenant_run_leaks`, `isolation_probes.leaks` = 0 |
| AC-4 | **Every pre-boundary backpressure refusal carries `Retry-After`** (`runtime_busy`, `agent_initializing`, `trust_revocation_stale`); `dependency_unavailable` is retry-safe and deliberately has none. **Every post-boundary refusal, including from resume, specialist resume, cancellation and recovery, carries `retry_safe=false` and its run id and no `Retry-After`**; `dependency_unavailable` is pre-boundary only | `retry_safe_without_retry_after` (excl. `dependency_unavailable`) = 0, `post_side_effect_*` = 0 |
| AC-5 | **0 operations sent more than once per `operation_id`** and **0 sends of an operation in an uncertain state** (failure class `unknown`, or `started` past its lease, or taken over), across interruption, replicas, restart and lease expiry | `runs_with_duplicate_tool_invoked`, journal `duplicate_run_tool_rows`, `rows_with_more_than_one_attempt` after an uncertain attempt = 0 |
| AC-6 | After saturation or restart: the first success within the sweep interval plus 30 s with no manual step; **0 `started` attempts past their lease plus 30 s**; **0 non-final runs past their lease** that are neither recoverable nor paused on an unexpired wait | `saturation_phases.first_ok_after_window_s`, `recovery`, `run_integrity.open_started_past_lease` = 0, `run_integrity.nonterminal_abandoned` = 0 (after one sweep) |
| AC-7 | Error-rate target (excluding intended controlled refusals): **baseline-gated** (approved environment only) | — |
| AC-8 | p50/p95/p99 latency per scenario and the restart outage window: **baseline-gated** (approved environment only, never local numbers) | — |
| AC-9 | **Mandatory audit:** every 200/202 run has exactly one final audit event (`agent-invoked-final-*`), committed with its final state; every `run_interrupted` reply names a run with an interruption event or is counted in `audit_mandatory_failed` (no persistence is claimed while the database is down) | `run_integrity.terminal_audit_missing` = 0, `final_event_duplicates` = 0, `interrupted_without_event` = 0 or equal to the counted failures |
| AC-10 | **No false reconciliation:** 0 `tool_outcome_unknown*` items for runs whose saved execution evidence proves the exact attempt and outcome (completed runs) | `run_integrity.false_unknown_items` = 0 |
| AC-11 | **Attribution:** 100 % of tool audit events carry `run_id`, `tool_call_id`, `request_id` (the correlation id) and `tenant_id` | `run_integrity.unattributed_tool_events` = 0 |

### S8 pass criterion (corrected, F7.2)

"No dropped audit" is now enforced on the agent request path: a response is released only
after the run's mandatory final audit event is committed with its final state (F72-D5); an
uncommitted mandatory event refuses the response (`run_interrupted`, or `runtime_busy` before
the side-effect boundary). Informational events stay best effort.

### Admission-timeout sweep (F72-D6)

The provisional default (2 s) and range (0.5 to 10 s) are re-measured with the S4/S11
saturation scenario at 0.5, 1, 2 and 5 s; a value below 0.5 s is refused at start-up
(`tenant_host_db_budget_invalid`). Results: `evidence/d16f/f72_performance/`.
