# Phase 6 — Local product path (LangGraph, Runtime API, Factory API, UI): implementation plan

Status: **PLAN ONLY — for architecture review.** Nothing in this document is implemented.

Requested 2026-10-14 (MG-B1..B4 review). The goal is one repository-based workflow:

```
existing React Agent Builder UI → Factory API (control plane) → local deploy (definition artifact + pin)
   → Runtime HTTP API → Agent Harness → execution engine (LangGraph adapter) → model gateway
   → MockAdapter (LOCAL_MOCK) | Bedrock (LOCAL_BEDROCK)
```

It has to run end to end in LOCAL_MOCK first, then in LOCAL_BEDROCK with no code change, only configuration.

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

Order: **W0 → (W2 ∥ W3) → W4 → W5**; **W1** joins when P4-D2 is approved; **W6** after MG-B5/MG-B6 approval. Every step is gated (ruff, mypy strict, pytest for every package), committed separately from documentation, and reviewed.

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
