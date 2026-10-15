# Phase 6 — Local product path (LangGraph, Runtime API, Factory API, UI): implementation plan

Status: **PLAN ONLY — for architecture review.** Nothing in this document is implemented.

Requested 2026-10-14 (MG-B1..B4 review). The goal is one repository-based workflow:

```
existing React Agent Builder UI → Factory API (control plane) → local deploy (definition artifact + pin)
   → Runtime HTTP API → Agent Harness → execution engine (LangGraph adapter) → model gateway
   → MockAdapter (LOCAL_MOCK) | Bedrock (LOCAL_BEDROCK)
```

It has to run end to end in LOCAL_MOCK first, then in LOCAL_BEDROCK with no code change, only configuration.

**Scope correction (2026-10-15): both single agents and orchestrator agents are in the first MVP** — see §10, which supersedes every deferral of orchestrators in this plan and in `P0_PHASE6_UI_API_COMPATIBILITY.md`.

## 1. Verified starting point

All facts below were checked in the repository and the workspace on 2026-10-14.

| Area | Fact | Source |
|---|---|---|
| Harness | Composition, the execution loop and all Harness controls exist; the engine is pluggable through Core `ExecutionEngine` | `agent_harness/composition.py`, `execution.py` |
| Engine contract | `ExecutionEngine.run/resume`, `GraphSpec`, `RunState`, `StepResult`, `InterruptRequest`, `ResumeInput`, `CheckpointPayloadStore`; engine kit with **16 checks** (`ALL_CHECKS`) | `runtime-core/.../framework/engine.py`, `testing/engine_kit.py:565` |
| LangGraph | P4-D1 (separate `packages/langgraph-adapter`) and P4-D9 (LangGraph is only an in-call graph executor; no LangGraph checkpointer, `interrupt()`, serializer, cache or remote graph) are approved. **P4-D2 (pins `langgraph==1.2.14`, `langgraph-checkpoint==4.2.0`) is conditional pending MPL-2.0 legal review**, because `certifi` (MPL-2.0) and `orjson` (part MPL-2.0) come in transitively | `DECISIONS_AND_CONFLICTS.md` P4-D1..D10; `P0_PHASE4_PLAN.md:48-66`; `P0_PHASE4_0_EVIDENCE.md` |
| Local providers | `panasa-providers-local` composes the real Harness with SQLite providers and the model gateway; CLI only, no HTTP | `packages/providers-local` |
| Existing UI | Separate git repo `E:\Generic Agent Creation\Worspace\Agent  builder factory UI\panasa-agent-builder-ui` (note: **two spaces** in the folder name). HEAD `0f4a3c8`, **6 uncommitted entries** (another author's work in progress). React 18, Vite 5, TanStack Query 5, Zustand 4, axios; `VITE_API_URL` defaults to `http://localhost:8000`, with paths under `/api/v1` | UI `package.json`, `src/api/http.ts` |
| UI ↔ API | Bearer JWT plus `X-Tenant-Id` header; refresh on 401; 10-step wizard; playground calls `POST /agents/{id}/playground[?mock=true]`; HITL via `/hitl/reviews/...`; runs via `/agents/{id}/runs...`; model catalog `GET /platform/models`; health `GET /platform/health` | UI `src/api/*.ts` |
| Legacy Factory API | All routes under `/api/v1`, synchronous JSON (no streaming anywhere). Tenant comes from the authenticated user, not from a header. Roles: admin, developer, analyst, auditor. No validate/publish endpoint: validation runs inside create/update (422 `{"detail":{"errors":[…]}}`); deploy is `POST /agents/{id}/deploy` (Git/IaC pipeline) | `legacy-reference/agent-factory-api/app/api/v1/*` |
| Legacy playground | Calls the model **directly** from the Factory (litellm); tools and RAG are stubs ("belong to the Generated Agent Runtime", F8); `?mock=true` or `MOCK_LLM` gives canned replies | `legacy …/api/v1/playground.py:383-498` |
| Legacy agent runtime | One container per (tenant, agent): `POST /chat {message, session_id, user_id?}` returns `{response, session_id, run_id, hitl_pending, approval_review_id?, approval_status?}` (202 when paused); `POST /approvals/{review_id}/resume`; `GET /health`, `GET /config`; `Authorization: Bearer <agent API key or JWT>` | `legacy …/services/agent-runtime/main.py`, `auth.py` |
| Projection | `project_legacy_configuration(...) -> ProjectionResult` (`AgentDefinition` + report + legacy config hash) converts the legacy `AgentConfiguration` to a Core definition | `runtime-core/.../config/legacy_adapter.py:1011` |
| Run identity | `LoopRequest.run_id` is **caller-supplied** today, and the gateway ledger keys on the raw `run_id`. That does not yet meet review decision 2 (§3, H-5) | `agent_harness/loop.py`, `panasa_model_gateway/ledger.py` |

## 2. Conflicts and decisions needed before implementation

| ID | Conflict / question | Options | Recommendation |
|---|---|---|---|
| **NP-D1** | "Minimal React Agent Builder UI" versus the repository rule *"Do not redesign the existing React frontend; preserve API contracts"*. The existing UI is in a separate repo with another author's uncommitted work | (a) Use the **existing UI unchanged**, pointed at a contract-compatible Factory API subset. (b) Build a new minimal UI in `frontend/`. (c) Import the existing UI into `frontend/` | **(a).** No UI code changes and no edits to the UI repo. Pages that need endpoints outside the milestone subset show the existing "API unreachable / error" states (§5.4 lists them). (b) would contradict the frontend rule. (c) needs the UI owner, because their uncommitted work would be split |
| **NP-D2** | P4-D2 legal (MPL-2.0 via `certifi`/`orjson`) blocks LangGraph code | Wait, or run the other workstreams first on the local test engine | Start W0, W2, W3, W4 and W5 on `LocalTestEngineFactory`. W1 (LangGraph) starts only after the P4-D2 sign-off. The engine is pluggable, so no rework |
| **NP-D3** | `CLAUDE_COMMON.md` says to use LangGraph checkpointing, interrupt and resume primitives; the later, more specific P4-D9 forbids them | Keep P4-D9 | Record P4-D9 as authoritative and correct the `CLAUDE_COMMON.md` wording in a documentation change after approval |
| **NP-D4** | The legacy playground runs the model inside the Factory (control plane), which conflicts with F8 and the Harness owning execution | Keep that legacy behaviour, or proxy to the runtime | **Proxy.** Keep the `POST /agents/{id}/playground` contract, but the Factory forwards to the local Runtime HTTP API `POST /chat`, so every Harness control applies. Record as an intentional internal change (public contract kept; `metrics` may contain fewer fields) |
| **NP-D5** | Local "deploy" has no Git/IaC pipeline | Stub the legacy pipeline, or add a local publish path | A **local deployer** behind the existing `POST /agents/{id}/deploy`: project to a definition artifact, write the pin, (re)start the agent's runtime process. It reports a `DeploymentRecord` with local stages. No Git, IaC or AWS. Refused unless `PANASA_DEPLOYMENT_TARGET=local` |
| **NP-D6** | Runtime topology locally | (a) One runtime process per active agent (legacy topology, environment-only configuration, I-9). (b) One multi-agent runtime host | **(a)**: a supervisor in the local deployer spawns `panasa-runtime` processes on loopback ports. It keeps one pinned definition per runtime instance and needs no Harness change |
| **NP-D7** | Who decides HITL reviews | The Factory writes into runtime stores, or the runtime exposes a reviewer API | The runtime exposes an **operator** reviewer API (OPERATOR principal, scope checked); the Factory `/hitl/reviews/{id}/approve` calls it, then calls the runtime `POST /approvals/{id}/resume` (legacy approve-then-resume order). The Factory never opens runtime stores |
| **NP-D8** | New third-party dependencies | — | Approve the list in §7. Legal review applies to anything that pulls in `certifi` (e.g. `httpx`, `requests`); the plan avoids those in product code |
| **NP-D9** | Streaming | — | Out of scope: legacy has none, and the UI does not use it |
| **NP-D10** | UI end-to-end automation | Playwright (Node, new tooling), or API-level end-to-end plus a manual UI checklist | API-level automated end-to-end with exactly the UI's request shapes, plus a recorded manual UI walkthrough. Playwright needs a separate approval |

## 3. Review decisions applied (MG-B1..B4 review, 2026-10-14)

1. **Billing-uncertain errors** (`InternalServerException`, `ModelErrorException`, timeouts) are a **conservative local policy, not a statement about AWS billing**. No automatic retry; the budget hold is kept. Unchanged.
2. **`run_id` identity — new change H-5 (Harness).** This step is required before the runtime HTTP API ships.
   - Run ids for new runs are **generated by the Harness** (`uuid4`-based). The runtime API never accepts a client-chosen run id; `LoopRequest.run_id` is removed from the external surface.
   - The value sent to the gateway is `run_ref = sha256("panasa-run-ref:v1" ‖ tenant_id ‖ agent_id ‖ run_id)`. It is bound to tenant, agent and run, and is **never forwarded to Bedrock**. Adapters receive only inference parameters; this is already tested.
   - The gateway ledger keys on `run_ref`. Resume keeps the original run id from the checkpoint, so the reference stays stable.
   - Tests: the run id cannot be chosen by the client; the same `run_id` text under another tenant or agent gives a different `run_ref`; `run_ref` never appears in any adapter request (Stubber assertion).
3. **Production refusal** stays in the execution loop. The startup checks are kept: `load_deployment_config` refuses local/mock in production, and `compose_harness` builds the loop **during start-up**, so a non-production-grade engine or a local gateway fails start-up, not the first request. W2 adds a runtime-API start-up test.
4. **Moto workaround** is accepted for emulation only. Real DynamoDB concurrency verification stays open (DT-50).

## 4. Target structure (repository)

| Location | New / existing | Contents |
|---|---|---|
| `packages/langgraph-adapter` | new (W1, blocked by P4-D2) | `panasa-langgraph-adapter`: `LangGraphEngine` implementing Core `ExecutionEngine`; `LangGraphEngineFactory(production_grade=True)` |
| `runtime/` (existing workspace) → package `panasa-runtime-api` | new package in the existing workspace (W2) | FastAPI app: `/chat`, `/approvals/{id}/resume`, `/health`, `/ready`, `/config`; operator reviewer and run-summary API; start-up composition (`compose_harness`); auth chain |
| `control-plane/` (existing placeholder) → package `panasa-factory-api` | new (W3) | FastAPI Factory API subset with legacy paths and shapes; local SQLite registry; legacy→Core projection; local deployer/supervisor |
| Existing UI repo (outside) | **unchanged** (W4) | Pointed at `VITE_API_URL=http://localhost:8000` |
| `packages/providers-local` | extended | Runtime API key authenticator, operator reviewer authorisation, run-summary reader |

**Runtime Core needs one small contract addition (NP-D11).** `OperatorScope` currently has only `quota:reconcile` and `subject_key:revoke` (`contracts/security.py:56`). The operator reviewer and run-summary API (NP-D7) needs two new scopes, `hitl:decide` and `run:read`, so the existing `require_operator_scope` check can be used. This would be a draft.11 additive change, Core `0.4.9`. No other Core change is expected.

## 5. Workstreams

Order: superseded by the revised milestones in §10.7 (orchestrator scope). Originally: **W0 → (W2 ∥ W3) → W4 → W5**; **W1** joins when P4-D2 is approved; **W6** after MG-B5/MG-B6 approval. Every step is gated (ruff, mypy strict, pytest for every package), committed separately from documentation, and reviewed.

### W0 — Harness H-5 run identity (small)

The decision 2 change in §3. Harness `0.8.0` (minor: the external `LoopRequest` changes) and gateway `0.2.0` (ledger keyed on `run_ref`). Exit: the tests listed in §3, plus every existing suite.

### W1 — LangGraph adapter (after P4-D2)

**Design (P4-D9):**
- The Harness `GraphSpec` is compiled to a LangGraph `StateGraph` whose nodes call the **Harness-provided `ExecutionStep` callables unchanged**.
- `compile(checkpointer=None, cache=None, store=None)`.
- A pause persists `pending` through the Panasa save path, then routes to `END`.
- `START` has a conditional edge on `current_step`, so a resume never replays earlier steps.
- The Panasa iteration counter is authoritative; `recursion_limit = max_iterations + 2` is only a backstop.
- Execution runs under `tracing_context(enabled=False)`; production construction refuses any tracing environment variable.
- LangGraph exceptions map to safe codes.
- Durability goes **only** through `StateProvider` compare-and-set and `CheckpointPayloadStore`, implemented with the same save/claim semantics as the reference engine. Shared save/claim helpers are extracted only if Core approves; otherwise the adapter reimplements them and is held to the kit.

**Why LangGraph cannot bypass Harness controls.** Each guarantee has a test:

| Control | Mechanism | Test |
|---|---|---|
| Authorization, guardrails, quota, tool policy, argument validation, HITL, audit | They live **inside** the Harness steps (`guard_step`-wrapped). The adapter only invokes the step callables in the order the step results choose; it has no reference to providers, model gateway, tools or `SecurityContext` beyond the immutable `StepContext` it passes through | Run the **entire Harness security suite parametrised over both engine factories** (reference and LangGraph): MG-B1 tests, draft.9/10, RV-1, HITL, quota, guardrail, audit |
| Transitions | Every `StepResult.next` is checked against `GraphSpec.allowed_targets` before routing | Engine kit `rejects_undeclared_transition` |
| Checkpointing and resume | Panasa compare-and-set only; single-use claim before any step | Kit: `concurrent_resumes_single_winner`, `duplicate_and_wrong_resume_refused`, `checkpoint_metadata_hash_bound`, `resume_identity_bound` |
| Identity | No identity or secret in checkpoints; subject binding per run | Kit: `checkpoint_has_no_identity_or_secrets`, `subject_binding_is_per_run`, `subject_key_rotation` |
| Hidden side channels | No LangGraph persistence, cache, store, remote graph, tracing or pickle | AST import-boundary test (forbidden: `langgraph_sdk`, `langgraph.pregel.remote`, savers/serializers, `langsmith` clients, `pickle`); runtime socket guard (DT-29); `tracing_context` test |
| Framework leakage | No LangGraph type in any public signature or contract | Signature introspection test; the Harness and Core import-boundary tests stay green |
| Production use | `production_grade = True` only once the 16 kit checks, the Harness parametrised suite, DT-29 and legal sign-off all pass | Composition test |

Exit: all 16 kit checks pass, the Harness suite passes on both engines, DT-29 is closed, and the lock is pinned (P4-D10: Core tests pass on the adapter's resolved pydantic).

### W2 — Runtime HTTP API (`panasa-runtime-api`)

**Start-up.** Environment only (I-9). Calls `compose_harness(env, LocalProviderFactory | future AWS factory, model=gateway, engine_factory=…)`. Start-up refusal is inherited from the Harness; `/ready` reports definition, capabilities and configuration status.

**Endpoints** (wire parity with the legacy agent runtime, DT-13):
- `POST /chat {message, session_id, user_id?}` → `{response, session_id, run_id, hitl_pending, approval_review_id?, approval_status?}`, with 202 when paused for review.
- `POST /approvals/{review_id}/resume` → same shape; the run id is taken from the review, never from the body.
- `GET /health`, `GET /ready`, `GET /config` (non-sensitive fields only).
- Errors use fixed bodies only: 401, 403, 429, 500, as in the legacy runtime.

**Authentication** (the only place a `SecurityContext` is issued, DT-17):
- Agent API key (`Bearer`), compared in constant time. Key material lives in the local data directory (prototype-mode equivalent) and is never logged.
- JWT later.
- A subject is `DELEGATED` from `user_id` only if the definition allows delegation; otherwise anonymous (legacy parity).

**Operator API** (OPERATOR principal; local Factory credential only):
- `GET /operator/reviews`, `POST /operator/reviews/{id}/decision` (NP-D7);
- `GET /operator/runs`, `GET /operator/runs/{id}` (summaries from audit events: ids, status, timestamps, tokens and cost only, no content).

**Tests:**
- wire-shape parity with the legacy `ChatRequest`/`ChatResponse`;
- authentication failures and the fixed error bodies;
- the run id cannot be client-chosen (H-5);
- start-up refusal in production with a local engine or gateway;
- no content in operator responses;
- in-process `httpx`-free test client (see §7).

### W3 — Factory API skeleton (`panasa-factory-api`)

A **subset** of the legacy `/api/v1` contract. Paths, methods, status codes and the request and response models are copied from `legacy-reference` and contract-tested against them.

| Group | Endpoints | Local behaviour |
|---|---|---|
| Auth | `POST /auth/login`, `POST /auth/refresh`, `GET /auth/me` | Local user store (SQLite, password hash); HS256 JWT with legacy claims (`sub`, `tenant_id`, `role`, `type`) and lifetimes; signing secret in the local data directory. Tenant comes from the user record, never from `X-Tenant-Id` (accepted but ignored, as in legacy) |
| Agents | `POST/GET /agents`, `GET/PUT/DELETE /agents/{id}`, versions list/get/diff | Local registry (SQLite): every update is a new version; the legacy `AgentConfigValidator` rules are reimplemented (422 shape kept); `project_legacy_configuration` is run on save and projection errors are returned as 422 errors |
| Deploy (local) | `POST /agents/{id}/deploy`, `GET /agents/{id}/deployments`, `GET /deployments/{id}` | Local deployer (NP-D5/D6): artifact, pin and runtime process restart; stages `VALIDATING → PROJECTING → PUBLISHING → STARTING → HEALTH_CHECK → ACTIVE` |
| Playground | `POST /agents/{id}/playground[?mock=true]` | Proxy to the agent's runtime `/chat` (NP-D4). `?mock=true` requires that runtime to be LOCAL_MOCK and is refused otherwise (no silent mock). Response mapped to `PlaygroundResponse` |
| HITL | `GET /hitl/reviews`, `GET /hitl/reviews/{id}`, `POST …/approve`, `POST …/reject` | Through the runtime operator API, then resume (NP-D7). `request-info` returns 501 in the milestone |
| Runs | `GET /agents/{id}/runs`, `GET /agents/{id}/runs/{run_id}` | Through the runtime operator API (summaries only). `logs`, `summary` and `seed-demo` return 501 in the milestone |
| Platform | `GET /platform/health`, `GET /platform/models` | Health of the Factory and its runtimes; models from the **gateway catalog** (backend authoritative, R37) |

Roles follow legacy: read = developer, analyst, auditor; write = developer; admin passes everything.

The Factory never imports Harness execution, model gateway or provider code; a test enforces this. It reaches runtimes only over loopback HTTP using the standard library (`urllib`), so no `certifi` dependency.

**Tests:** legacy contract-shape tests per endpoint; tenant isolation; role checks; projection round trip; deploy refused outside local; the playground goes through the runtime (a spy runtime proves the Factory makes no model call).

### W4 — Existing UI against the skeleton (no UI code change)

**Compatibility matrix** (to be confirmed by running the UI):

- **Works in the milestone:** login, the agents list, the wizard create/edit flow for standard agents (model, prompt, tools, HITL, limits), agent detail with versions, the playground, deploy status, HITL reviews (approve/reject), and runs list/detail.
- **Shows its existing error or empty states:** projects, connectors, knowledge bases, guardrail-policy library, skills, blueprints, prompts, cost dashboard, observability, audit log, deployment settings, the task planner, and the uncommitted `harness`/`test-results` pages.

Deliverable: a matrix document with screenshots. No change to the UI repo; its uncommitted work is untouched.

### W5 — End-to-end LOCAL_MOCK through the UI

**Automated (API level, exact UI payloads):**

1. login;
2. create the agent with the wizard payload;
3. deploy (local) until ACTIVE;
4. playground answer;
5. low-risk tool;
6. high-risk tool → review pending → approve in the HITL page payload → resumed;
7. injection blocked;
8. invalid arguments denied;
9. runs list;
10. second-tenant user cannot see or act on anything;
11. no AWS environment, AWS SDK import blocked, no network beyond loopback.

**Manual:** the same scenario in the browser, recorded (screenshots plus a transcript) as evidence.

### W6 — LOCAL_BEDROCK on the same workflow (after MG-B5, and MG-B6 authorisation)

Same steps as W5, with `PANASA_MODEL_MODE=bedrock` and a Bedrock catalog; **no code differences between the two modes** (test: the same scenario script parametrised by mode). It runs only with explicit authorisation for paid inference, within the $20 allocation and $0.50 per run, using synthetic prompts.

## 6. What does not change

- All Harness controls stay authoritative; the Factory and the UI only call APIs.
- No AWS infrastructure in local modes; no Git or IaC pipeline locally.
- The old project, the legacy snapshot and the UI repo are not modified.
- Customer-hosted production remains the target. The local deployer, local users and local keys are **development only** and refuse production.

## 7. Dependencies to approve (NP-D8)

| Package | For | Notes |
|---|---|---|
| `fastapi`, `starlette`, `pydantic` (already used) | Runtime API, Factory API | Licence check (MIT/BSD expected); exact pins in each package's lock |
| `uvicorn` (`h11`, `click`) | serving | Not `uvicorn[standard]` (avoids extra native deps) |
| `PyJWT` | Factory JWT; already a legacy dependency | — |
| Password hash: `argon2-cffi` or `bcrypt` | Factory local users | Pick one; legacy uses bcrypt |
| `langgraph==1.2.14`, `langgraph-checkpoint==4.2.0` (+ transitive `certifi`, `orjson`) | W1 | **Blocked by P4-D2 legal review** |

Test-only: FastAPI's `TestClient` needs `httpx`, which pulls in `certifi` (MPL-2.0). It is avoided in favour of in-process ASGI calls with the standard library, unless legal clears `certifi`.

## 8. Risks

1. P4-D2 may not clear. The product path works on the local test engine meanwhile, but production-grade execution waits.
2. UI drift: the UI repo has uncommitted changes and may call endpoints outside the subset. The compatibility matrix tracks this.
3. Legacy contract fidelity: the Feature Preservation Matrix rows for the API (§5 line 845), UI (§39, §48, §49) and runs (§40) are marked "NOT REVIEWED". The subset is contract-tested only against `legacy-reference` code.
4. Runtime process supervision on Windows (port allocation, restarts) adds operational complexity locally.
5. The playground `metrics` block will hold fewer fields than legacy (no per-layer latency yet); recorded as an intentional difference.

## 9. Decisions requested

NP-D1 to NP-D10 (§2), NP-D11 (Core operator scopes `hitl:decide` and `run:read`, §4), H-5 (§3.2), and the dependency list (§7). Implementation starts only after this plan is reviewed.

## 10. Orchestrator agents — mandatory MVP scope (scope correction 2026-10-15)

**Both `SINGLE_AGENT` (Core role `standard`) and `ORCHESTRATOR_AGENT` (Core role `orchestrator`) are in the first end-to-end MVP.** This section supersedes any earlier deferral of orchestrators (compatibility G17/CA-D7). Orchestrators are never silently downgraded to single agents, anywhere.

### 10.1 Verified current state

| Area | Fact | Source |
|---|---|---|
| Core definition | `OrchestrationSettings{sub_agents (1..64, unique), routing_strategy (llm, rules, round_robin, broadcast, pipeline), fallback_agent_id, max_delegation_depth 1..5, execution_mode (free text ≤32)}`. `SubAgentRef{agent_id, agent_name, capability_description, allowed_actions[str]}`. **No version or hash pin, no rule syntax, no pipeline steps, no aggregation, concurrency, step, token or timeout limits**. The role and orchestration consistency rule exists (`role_orchestration_mismatch`) | `runtime-core/.../config/agent_definition.py:541-571`; decision D2 |
| Core contracts | No delegation contract; `ReviewKind` = `tool_approval`, `conversation_review` only; no parent/child run fields; run state data capped at 256 KiB; at most one pending interrupt per run (P4-D5) | `contracts/hitl.py:33`; `framework/engine.py:66` |
| Harness | **No orchestration code. The Harness does not check the role, so an `orchestrator` definition currently starts and runs as a single agent** (its sub-agents ignored). That is a silent downgrade in the runtime today (blocker OB-1). **Confirmed by probe 2026-10-15** (Harness 0.8.0, production test configuration): an orchestrator definition with one sub-agent started, ran and returned `completed` from a single model call, with no delegation and no refusal | `agent_harness/*` |
| Legacy runtime | Never executed orchestrators. `services/agent-runtime/orchestrator.py` is single-agent; no `ManagerOrchestrator`/`SubAgentClient`/routing/synthesis/depth enforcement exists. Implemented: the data model, the cycle check (`CircularDependencyValidator`, on save and deploy) and the Task Planner wiring `SubAgentRef`s. The playground's routing decision is a keyword mock | `legacy …/services/agent-runtime/orchestrator.py:45`; `app/modules/registry/dependency_validator.py:18-56`; `api/v1/playground.py:315-349` |
| Legacy spec | Routing → `asyncio.gather` sub-agent invokes → LLM synthesis; `OrchestrationExecutionRecord`; depth default 2, max 5. **Undefined: HITL inside a sub-agent, budget across delegation, inter-agent credentials** | legacy spec §18, §26, A2–A5 |
| Legacy Factory API | Orchestration is settable only via the whole `configuration` on `POST/PUT /agents` (the contract **accepts** `configuration.orchestration`). None of the spec'd orchestration endpoints exist | `legacy …/api/v1/agents.py:161,236,352-1667` |
| Existing UI | "Orchestrator Setup" mode; Step 3 sub-agent chips (`draft.sub_agent_ids`, any status, the agent itself not excluded); Step 6 "Parent orchestrator" and "Execution mode: Sequential/Parallel". **None of it is sent** on create or update; edit does not read it back (LF-2, re-verified). No routing, rules, pipeline, aggregation, depth, fallback, capability description or version fields; no orchestration endpoints, graph view or multi-agent trace; playground shows only `metrics.routing_decision` | `AgentWizard.tsx:141-184,326-350,43`; `Step3Resources.tsx:187-221`; `Step6Orchestration.tsx:28-59`; `types/agent.ts:74-87,232-259` |

### 10.2 Architecture

```
caller ─► Orchestrator Runtime API ─► Orchestrator Harness (its own boundary: auth, guardrails, quota, audit)
              graph panasa.harness.orchestrator.v1:  prepare → route → delegate ⇄ aggregate → respond
                                                    │ DelegationProvider (Core protocol), only from `delegate`
                                                    ▼  per child, bounded parallel, idempotent by delegation key
          Specialist Runtime API  POST /delegations   (service-authenticated, delegation context)
              ─► Specialist Harness: activation, authorization ∩ delegation ceiling, guardrails,
                 quota, tool policy, argument validation, HITL, checkpoint, audit   ◄── EVERY child call
```

1. **Every specialist execution runs in the specialist's own Runtime and Harness** (requirement 4). There is no in-process child execution, so a child never shares the parent's definition, providers or capabilities. Locally, the supervisor (NP-D6) runs one runtime per (agent, pinned version).
2. **The orchestration graph is Harness-owned** (`panasa.harness.orchestrator.v1`) and runs on the pluggable `ExecutionEngine`: the local test engine now, LangGraph later compiling the same `GraphSpec` (requirements 12 and 13; P4-D9). LangGraph never calls specialists, checkpoints or interrupts; it only invokes Harness steps.
3. **Delegation context** (new Core contract). The parent Harness builds it for each child call; the child Harness verifies it before any work. Fields:
   - `tenant_id`;
   - `root_run_ref`, `parent_agent_id`, `parent_run_id`, `correlation_id` (= root run id);
   - `depth` and the `ancestry` chain of pinned agent ids;
   - the **pinned target** (`agent_id`, `version`, `definition_hash`);
   - the **authority ceiling** (allowed child operations, maximum risk, `may_pause_for_review`);
   - the **budget envelope** (remaining tokens, USD, steps, absolute deadline);
   - the subject (delegated, asserted by the parent's service principal);
   - an `idempotency_key` (deterministic: parent run id, step sequence, child index).
4. **Routing and composition** (requirement 3):

   | Strategy | Behaviour |
   |---|---|
   | `llm` | The orchestrator model chooses through Harness-validated delegation operations (each child exposed as a model-visible `delegate__<agent>` operation with an input schema). The model cannot name an agent outside the pinned set |
   | `rules` (conditional routing) | A small deterministic rule DSL: `contains`, `equals`, `matches` on declared input fields, first match wins, fallback agent. No model or code execution |
   | `pipeline` (sequential delegation) | Ordered steps; input from the original input or the previous output; per-step condition (rule DSL); `on_failure` = stop, skip or fallback |
   | `broadcast` (bounded parallel) | All, or a selected subset, in parallel under `max_parallel`; partial-failure policy |
   | `round_robin` | Deterministic per run |

   **Aggregation** is either `concatenate` (deterministic, each output labelled) or `synthesize` (one model step over child outputs). Child outputs are **untrusted** content (new trust class `UNTRUSTED_AGENT`) and pass the context guardrail before entering the parent's model context.
5. **Controls at every delegation boundary** (requirements 5, 7 and 8):
   - **Tenant isolation:** the child refuses a cross-tenant context.
   - **Identity:** the subject passes only as `DELEGATED` and only if the child definition allows delegation from its approved orchestrators; otherwise the child refuses (fail closed). It never silently runs anonymous.
   - **Permissions:** child effective operations = child definition ∩ delegation ceiling. A child can never gain an operation, risk level or HITL bypass beyond both. The parent's ceiling derives from `SubAgentRef` (structured `allowed_operations`, `max_risk`) and from the parent run's own authority.
   - **Guardrails, HITL, tool policy and argument validation** apply in the child unchanged.
   - **Audit:** both sides record `agent.delegation.requested`, `completed`, `denied` and `pending` with parent and child run ids, depth and correlation id; ids and codes only.
   - **Budget:** each child reserves against its own agent quota (authoritative for that agent). The parent tracks child usage against the **run-tree envelope** (tokens, steps, USD, deadline) and refuses further delegation when exhausted. The gateway ledger caps the whole tree using `root_run_ref`, an H-5 extension. Nothing is charged twice: money goes to each agent's own quota once, and the envelope is a limit, not a charge.
   - **Limits:** `max_delegation_depth` (≤5), `max_total_steps` (tree), `max_parallel`, tree token budget, tree timeout (deadline propagated), plus deployment-level absolute caps.
   - **Cycles:** refused at save (DFS over the pinned graph, in the Factory), at activation, and at runtime (target already in `ancestry`).
6. **Specialist HITL and checkpoint/resume** (requirement 9):
   1. A child that pauses returns `PENDING_REVIEW(child_run_id, child_review_id)`.
   2. The parent records the delegation state in its checkpoint and pauses with one interrupt of a new kind `delegation_pending`. That parent-side review aggregates every pending child and satisfies P4-D5.
   3. The human decides the **child's** review in the child's HITL; the Factory then resumes the child.
   4. When every pending child has a terminal result, the parent's `delegation_pending` review resolves and the parent resumes.
   5. On resume the parent re-issues the delegation with the same idempotency key, so the child runtime returns the stored outcome and never re-executes.
   6. Rejection or timeout of a child review is a child result, not a parent failure; the aggregation policy decides.
   7. Child outputs are bounded in size, so parent state stays under the 256 KiB cap; larger outputs are truncated with a marker.
7. **Traceability** (requirement 6): `correlation_id` (root run id) on every event; RunRecords with `parent_run_id`, `root_run_id` and children; the Runs UI shows child runs as `sub-agent` steps (the existing `component` field); an `OrchestrationExecutionRecord` (legacy A2) is produced from audit events, codes only.

### 10.3 Version pinning (requirement 2)

- An orchestrator definition pins each specialist as `(agent_id, version, definition_hash)`, resolved by the Factory at save.
- A specialist pin is accepted only if that version is **approved and activatable** in the same tenant: legacy "sub-agent must be ACTIVE", made exact.
- The child runtime for a pin must run exactly that version and hash, and refuses otherwise.
- **Consequence:** activating a new specialist version does not change any orchestrator. Pinned older versions keep their own runtimes (one runtime instance = one pinned definition, I-9) until no active orchestrator pins them.
- The Factory shows "pinned by" (legacy `parent-orchestrators`) and offers re-pinning, which creates a new orchestrator version (R23).

### 10.4 Required contract and component changes

| ID | Package | Change |
|---|---|---|
| **H-6 (fail closed, first)** | Harness | Refuse to start or run any `orchestrator` definition until the orchestration path is enabled, to remove today's silent downgrade (OB-1). Small; separate commit |
| C-O1 | Core draft.11 | `SubAgentRef` gains `version` and `definition_hash` (required for activation), structured `allowed_operations` and `max_risk`. `OrchestrationSettings` gains `rules`, `pipeline`, `aggregation`, `max_parallel`, `max_total_steps`, `tree_token_budget`, `tree_timeout_seconds`, `delegation_policy`. Normalise `execution_mode` |
| C-O2 | Core draft.11 | `DelegationContext`, `DelegationRequest`, `DelegationResult` (`COMPLETED`, `PENDING_REVIEW`, `DENIED`, `FAILED`, `LIMIT_EXCEEDED`); `DelegationProvider` capability protocol and kit (idempotency, tenant refusal, ceiling intersection, cycle and depth refusal, no content in errors) |
| C-O3 | Core draft.11 | `ReviewKind.DELEGATION_PENDING`; `ContentTrust.UNTRUSTED_AGENT`; audit event types `agent.delegation.*`; identity setting "delegation from approved orchestrators" |
| C-O4 | Core draft.11 | Operator scopes `hitl:decide`, `run:read` (already approved) |
| H-7 | Harness | Orchestrator graph and steps (route, delegate, aggregate); envelope accounting; delegation-pending interrupt and resume; child-side verification of the delegation context (ceiling intersection, depth, ancestry, deadline, pin) |
| G-O1 | Gateway | Tree cap by `root_run_ref` (H-5 extension); per-run cap unchanged |
| R-O1 | Runtime API | `POST /delegations` (service principal, idempotent by key, returns `DelegationResult`); `GET /delegations/{key}`; parent→child credential per (parent pin, child pin), provisioned by the deployer |
| F-O1 | Factory API | Accept `configuration.orchestration` on create/update (legacy contract) and convert it to pinned refs. Validate at save: self-reference, cycles, depth, tenant, pin approved, ceiling ⊆ child definition. Refuse an orchestrator **without sub-agents** with 422 (never downgrade). Plus the legacy-spec helper endpoints `GET /agents/{id}/orchestration/graph`, `POST …/orchestration/validate`, `GET /agents/orchestrators`, `GET /agents/{id}/parent-orchestrators` |
| P-O1 | providers-local | Local delegation provider (loopback HTTP to the child runtime), dedupe store, supervisor runtimes per pinned version |

### 10.5 Existing UI limitations for orchestrators (requirement 11)

| UI capability needed | Present? | Consequence without a UI change |
|---|---|---|
| Send sub-agents on create/update | **No** (collected in Step 3, never sent — LF-2) | A wizard-built orchestrator arrives with no `orchestration` and is **refused with 422** ("orchestrator requires sub-agents; the wizard did not send them"), never saved as a single agent |
| Routing strategy, rules, pipeline steps, aggregation, depth, parallelism, fallback | No | Only expressible through the API (F-O1) or a UI change |
| Per-sub-agent capability description, allowed operations, version pin | No | The Factory could default the capability description to the specialist's business purpose and pin the current active version at save. **That is a defaulting decision (OD-3), not a silent downgrade** |
| Step 6 "Execution mode: Sequential/Parallel" | Collected, not sent | Would map to `pipeline` / `broadcast` if sent |
| Orchestration graph, multi-agent trace, per-child playground view | No | Child runs appear as `sub-agent` steps in the existing Runs view; the playground shows the final answer plus `metrics.routing_decision` |

**Conclusion (blocker OB-2):** with the existing UI unchanged, an orchestrator **cannot be created or edited through the UI**. Only through the Factory API. The legacy contract supports it; the UI never sends it.

### 10.6 Blockers and decisions requested before the orchestrator execution path is implemented

| ID | Blocker / decision | Recommendation |
|---|---|---|
| **OB-1** | The Harness currently runs `orchestrator` definitions as single agents (silent downgrade) | Approve **H-6** now: fail closed until H-7 lands |
| **OB-2** | The existing UI cannot send orchestrator configuration (LF-2), so requirement 10 ("through the existing UI contracts") cannot be met for orchestrators without a UI change | **Minimal, additive UI change** in the UI repo, on a separate branch coordinated with its owner. It must not touch the 6 uncommitted entries (`App.tsx`, `Sidebar.tsx`, `harness.ts`, `TestResults.tsx`, `types/harness.ts`, `.claude/`): send `configuration.orchestration` from `sub_agent_ids` + execution mode, and read it back on edit. Routing, rules, pipeline and aggregation stay API-only for the MVP unless a UI form is approved. Alternatively: orchestrators API-only for the MVP (explicitly *not* through the UI) |
| **OB-3** | Core lacks every delegation contract (C-O1..C-O3) | Approve a Core draft.11 contract review before H-7 |
| **OB-4** | Inter-runtime trust: how the child authenticates the parent and verifies its delegation context | Per (parent pin, child pin) service credential provisioned by the deployer (customer secret store in production); the child also checks the parent pin is an active orchestrator that pins it (deployer-supplied allow-list). A signed delegation context is a later hardening option |
| **OB-5** | Specialist HITL inside a delegation | The `delegation_pending` parent interrupt aggregating child reviews (§10.2.6) |
| **OB-6** | Delegated identity default | Children refuse a subject-bearing delegation unless their definition enables delegation from approved orchestrators; the Factory sets this explicitly when a specialist is pinned by an orchestrator (an audited configuration change, visible in the version diff) |
| **OB-7** | Pinned older specialist versions need their own runtimes | One runtime per (agent, pinned version) under the supervisor; reclaimed when no active orchestrator pins it |
| **OD-1** | Rule DSL scope | Declarative conditions only (`contains`, `equals`, `matches` with bounded regex, `and`/`or`), first match wins; no expressions or code |
| **OD-2** | Aggregation default | `synthesize` for `llm` and `broadcast`; `concatenate` for `pipeline` (last output) |
| **OD-3** | Defaults for UI-created orchestrators (if OB-2 option 1) | capability description = specialist business purpose; allowed operations = the child's full exposed set (still ∩ child definition); pin = the child's ACTIVE version at save |

### 10.7 Revised milestones

```
H-5 (done 9501669)
 → H-6 fail-closed orchestrator refusal                         [small; on approval]
 → Core draft.11: operator scopes + delegation contracts (C-O1..C-O4)   [contract review]
 → W2 Runtime API (incl. POST /delegations, service auth)       ∥ W3 Factory API (both roles, F-O1)
 → H-7 orchestrator graph + child verification + P-O1 local delegation + G-O1 tree cap
 → W4 UI: single agents unchanged UI; orchestrators via the approved OB-2 option
 → W5 end to end LOCAL_MOCK: single agent AND orchestrator
       (sequential, conditional, bounded parallel + aggregation, specialist HITL pause/resume,
        restart mid-orchestration, limit exhaustion, cross-tenant/permission-widening refusals)
 → W1 LangGraph adapter (after the dependency review): the same suites on both engines
 → W6 LOCAL_BEDROCK (after MG-B5/B6 authorisation)
```

**Orchestrator verification** (added to W5; every case also runs with the engine parametrised):
- a child cannot use an operation outside (child definition ∩ ceiling);
- a cross-tenant delegation is refused;
- depth > max, cycle, total steps, parallelism, token envelope and deadline are each refused with an audit code;
- a duplicate delegation (same key) never re-executes;
- specialist HITL pauses the orchestrator; approve → child resumes → orchestrator completes; a restart of either runtime in between loses nothing;
- the parent/child run links and correlation id appear in audit and Runs;
- a pinned specialist version is served exactly while a newer version is active;
- an orchestrator without sub-agents is refused (422), never downgraded.

## 11. Phase 1 acceptance criteria — both agent types (2026-10-15)

Phase 1 is accepted only when **every** row passes in LOCAL_MOCK, with:
- no AWS credentials, SDK or network;
- the evidence recorded (automated test plus a recorded walkthrough where the UI is involved);
- the engine parametrised (local test engine now; LangGraph re-runs the same suites once its dependency review clears).

### 11.1 Common (both agent types)

| # | Criterion |
|---|---|
| C1 | Create, validate, save, version and locally activate through the Factory API with legacy-compatible request and response shapes. Validation errors render in the existing UI (CA-D4) |
| C2 | Runs go only through Runtime API → Harness. The Factory never calls a model; the playground proxies (NP-D4) |
| C3 | Roles (admin, developer, analyst, auditor) and tenant isolation on every Factory endpoint; per-agent runtime credentials; the operator scopes `hitl:decide` and `run:read` checked per tenant, agent and resource |
| C4 | Unauthorized tools denied and audited; arguments validated before HITL; HITL pause, approve or reject, and resume work across restarts of the Factory and the runtime |
| C5 | Runs persisted and listed (RunRecord shape, codes only); audit and spend shown (Harness quota = local ledger, no double charge); restart loses nothing |
| C6 | Production configuration refuses local engines, local gateways, local providers and pin-only activation |

### 11.2 SINGLE_AGENT

| # | Criterion |
|---|---|
| S1 | Created through the **existing UI unchanged**; tools only through approved registry operations (CA-D1); HITL from HIGH/DESTRUCTIVE operation risk |
| S2 | Plain answer, low-risk tool, high-risk tool with HITL, injection blocked, invalid arguments denied, budget and rate limits enforced |

### 11.3 ORCHESTRATOR_AGENT

| # | Criterion |
|---|---|
| O1 | Created and edited through the existing UI **after the approved minimal UI change (OB-2)**: selected specialists saved in explicit order, sequential or parallel mode saved, settings loaded and displayed. Until then, creation through the Factory API only. **Never** saved or run as a single agent; an orchestrator without specialists is refused (422) |
| O2 | Specialists are version-pinned (version and definition hash) to approved, activatable versions of the same tenant. Self-reference, cycles and depth over 5 are refused at save, activation and run time |
| O3 | Each specialist executes in its **own runtime and Harness** through `POST /delegations` with an authenticated parent service credential; no in-process specialist execution |
| O4 | Sequential delegation (explicit order, `previous`/`original` input, step conditions, `on_failure` stop or skip, explicit fallback only); conditional routing (declarative rules, no match = `no_route`, no implicit fallback); bounded parallel (`max_parallel`); aggregation by concatenation (default) and optional summarization |
| O5 | Every delegation boundary enforces tenant isolation, delegated identity (`accept_delegation_from`, never anonymous fallback), child permissions = child definition ∩ ceiling (monotonic across depth), guardrails including the context guardrail on specialist output (UNTRUSTED_AGENT), HITL, audit, and per-agent quota plus run-tree envelope |
| O6 | Limits enforced and audited: depth, total steps, parallelism, tree tokens, tree cost, tree deadline |
| O7 | Parent and child links: `root_run_id`, `parent_run_id`, `correlation_id` and depth in audit, RunRecords and Runs (child runs as `sub-agent` steps) |
| O8 | Specialist HITL: child pauses → orchestrator waits (`DELEGATION_PENDING`) → human decides the child review → child resumes → orchestrator resumes and completes; restart of either runtime in between loses nothing; duplicate resumes and delegations never re-execute |
| O9 | Pinned specialist versions keep serving while any active workflow (active orchestrator or non-terminal run tree) depends on them, even after a newer specialist version is activated |
| O10 | Negative suite: cross-tenant delegation, unlisted parent, ceiling widening, replay with a different digest, expired delegation, pin mismatch — each refused with its code and audited |

## 12. Unresolved implementation blockers (2026-10-15)

| ID | Status | What is needed |
|---|---|---|
| OB-1 | **Resolved** by H-6 (`02b76fa`): orchestrators are refused at start and resume, never run as single agents | — |
| OB-2 | **Approved in principle**; blocked on the UI owner | The UI owner authorises a separate branch and a method that preserves the 6 uncommitted entries. Until then, O1 can only be met through the Factory API |
| OB-3 | Final contract v2 ready (`P0_CORE_DRAFT11_DELEGATION_PROPOSAL.md`), incorporating D11-1..D11-8 | Contract review approval (6 review questions in §18 of the contract) |
| OB-4 | **Decided** (D11-3, D11-4): signed, short-lived, scoped delegation assertions in Phase 1 (contract X11-6) | Review Q3 (lifetime) and Q5 (key granularity) |
| OB-5 | **Decided** (D11-1): runtime-owned `SpecialistWait`, never a review (contract X11-10) | — |
| OB-6 | **Decided** (D11-2, D11-5): `DelegationAcceptance` per orchestrator plus `InitiatorAuthority` (contract X11-5) | Review Q1 (DESTRUCTIVE) and Q2 (initiator authority source) |
| OB-7 | Design in plan §10.3 | Supervisor support for one runtime per (agent, pinned version), with reclamation only when no active workflow depends on it |
| CA-D1 | **Decided** (D11-7): admin-managed local connector registry (contract X11-14) | Implementation in sequence step 4 |
| P4-D2 | Open | Dependency licence and security review before any LangGraph import |
| DEP | Open | Vulnerability audit (network) of FastAPI, uvicorn, PyJWT and bcrypt before they enter any lock |
