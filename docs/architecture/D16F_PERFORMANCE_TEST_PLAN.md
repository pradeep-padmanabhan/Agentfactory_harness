# D16F — Workload-based performance test plan (F7 W7)

> Status: **plan plus local driver (2026-11-24).** Implements D16F F7 plan §8 (W7) under
> F7-D5 = A. Local runs only. Nothing here authorizes an AWS environment, real model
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
| Tenant isolation | per-target status/latency breakdown; cross-tenant interference observations; egress guard file empty |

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
```

The persistent databases `panasa` and `panasa_devact_*` are never touched: `pg-create`
connects only to the maintenance database `postgres` and to the database it created, and
both fixture and driver refuse protected names.

## 5. Results

Local results and their limitations: `docs/architecture/evidence/d16f/f7_performance/README.md`.
