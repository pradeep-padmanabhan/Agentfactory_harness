# P0 Runtime Core — Legacy Analysis, Mapping and Implementation Plan

> Status: **REVIEWED 2026-10-08.** Outcomes are recorded in `DECISIONS_AND_CONFLICTS.md` (approved: D1, D5, D6, D10; pending: D2, D3, D4; legacy defects LD-1..LD-3; legacy finding LF-1). D4 evidence: `D4_CONFIG_FIELD_MAPPING.md`. Phase 1 plan: `P0_PHASE1_PLAN.md`. This document is kept as the original analysis; where it differs, the decisions file wins. Note: §7's L1–L3 are now LD-1–LD-3, and §3/§6's "subject from SecurityContext" is refined to AUTHENTICATED/DELEGATED in `00_AGENT_RUNTIME_CORE.md` §12.
> Date: 2026-10-08
> Legacy baseline: `legacy-reference/agent-factory-api/` (snapshot of `main@dc1c9b4` + uncommitted working tree; see `legacy-reference/README.md`)
> Inputs: `CLAUDE.md`, `START_HERE.md`, `CLAUDE_COMMON.md`, `00_AGENT_RUNTIME_CORE.md`, `01_AGENT_HARNESS.md`, `DECISIONS_AND_CONFLICTS.md`, `FEATURE_PRESERVATION_MATRIX.md`, legacy spec, legacy code.

---

## 1. Summary

1. **The legacy "Harness" is a test/evaluation harness, not an execution engine.** `harness/`, `app/modules/harness/`, `app/api/v1/harness.py` drive the control-plane Playground over HTTP and score replies (relevance, refusal, recall). It maps to **Evaluation + control plane**, not to `packages/agent-harness`. Nothing from it belongs in Runtime Core.
2. **The real legacy execution engine is `services/agent-runtime/`** (~2.6k lines, hand-written async orchestration, LiteLLM, Bedrock guardrails/KB, Lambda tools, DynamoDB memory/HITL/audit, Redis quotas). This is what the Core + Harness + capability modules replace. **No LangGraph is used anywhere in the legacy code.**
3. **There are two execution paths today** that share no code: the control-plane Playground (partial: no history, no tools, stub RAG, BERT+Bedrock guardrails, mock mode) and `services/agent-runtime` (`/chat`). Out of P0 scope, but the end state should be one Harness path for both — flagged as decision D9.
4. **Runtime Core is additive in P0.** It is a new package that nothing in the legacy control plane or React UI imports. P0 has **zero impact** on existing FastAPI routes or the frontend. Compatibility risk only starts at the walking skeleton (`runtime/`), which must reproduce the legacy runtime's HTTP contract.
5. **The spec's provider Protocols (00 §6) are not sufficient to express existing behaviour.** Gaps: HITL resume/claim, tool definitions, guardrail *sanitise* (vs block), quota, audit, authentication. These must be resolved in the Phase 1 contracts or legacy behaviour is lost (§6).
6. **Several legacy behaviours are defects that the new contracts should not reproduce** (§7). Fixing them changes behaviour, so each needs an explicit decision entry rather than a silent fix.
7. **Decisions needed before/while coding** are in §9. Phases 1–2 are blocked only by D1, D2 and D5. Phase 3 (config loading) is blocked by the already-open "runtime/registry coupling" conflict.

---

## 2. Legacy inventory (runtime-relevant)

### 2.1 `services/agent-runtime/` — Generic Agent Runtime (real execution)

| File | Responsibility | Notes |
|---|---|---|
| `main.py` | FastAPI app, auth/tenant/quota middleware, `/chat`, `/approvals/{id}/resume`, `/health`, `/config` | All state built at import time (no lifespan) |
| `orchestrator.py` | Hand-written execution flow; god object constructing all components | Single tool round, no loop, no max iterations |
| `config_loader.py`, `config_hash.py` | Loads agent + version from DynamoDB; `configuration` is a **JSON string**; R68 SHA-256 integrity check | Fails hard at startup |
| `auth.py` | `AuthContext`, `ApiKeyAuthProvider` (dual-key rotation, revocation), `JwtAuthProvider` (RS256/JWKS), `AuthChain` | Fails closed; scopes never enforced |
| `llm_client.py` | LiteLLM `acompletion`, provider prefixes, explicit fallback, cost | No streaming, no structured output |
| `prompt_builder.py` | R65 trust boundary (system prompt only from config) | Source-based, no keyword filtering |
| `guardrail.py` | Bedrock ApplyGuardrail, block **or sanitise**, fail closed | Bedrock half only; BERT lives in control plane |
| `memory.py` | session (in-process dict) / persistent (`panasa-memory`) | Not tenant-scoped; trusts caller `user_id` |
| `rag_client.py` | Bedrock KB `retrieve`, joined text | No rerank/filter/citations |
| `tool_policy.py`, `tool_executor.py`, `tool_approval.py` | R64 default-deny, risk levels, human approval, Lambda-only tools (R44), atomic resume claim | Sequential execution; batch re-run on resume |
| `hitl.py` | Conversation-level HITL pause (substring trigger) | No resume path |
| `quota.py` | Redis rpm/rpd (fail open), DynamoDB monthly spend (soft) | Sync boto3 on event loop |
| `audit.py` | `panasa-audit-log` writer, 15 event types | Best-effort, sync |

### 2.2 Earlier "Harness" attempt (uncommitted)

| Path | What it actually is |
|---|---|
| `harness/` | Standalone CLI test suites (evals TC-01..06, system prompt, context window, memory, session report). Black-box HTTP client of `/agents/{id}/playground`. |
| `app/modules/harness/` | Pydantic result models + `panasa-harness-results` store (latest report per tenant only). |
| `app/api/v1/harness.py` | `POST/GET /api/v1/harness/results`, `GET /harness/results/evals`, `POST /harness/run` (spawns subprocess). |
| `tests/test_harness_api.py` | 6 API tests (404, round-trip, tenant isolation, run spawn). |

Note: context-window and memory recall suites cannot pass against today's Playground because it never sends history to the LLM.

### 2.3 Other uncommitted changes (control plane)

Mock flags (`MOCK_LLM`, `MOCK_BEDROCK_GUARDRAILS`, `MOCK_BEDROCK_KB`, `MOCK_GIT_PROVIDER`), schema-shaped mock responses in Playground/Task Planner/prompt generation, structured 502 LLM errors, CORS. All control-plane; no Core impact.

---

## 3. Responsibility mapping

| Legacy behaviour | Target owner | Action |
|---|---|---|
| Request/response models (`ChatRequest`, `ChatResponse`, orchestrator result dict) | **Runtime Core** contracts (`AgentRequest`/`AgentResponse`) | Define; wire-compatible adapter in `runtime/` |
| `AuthContext` (tenant, agent, principal, scopes, auth_method) | **Runtime Core** `SecurityContext` model | Define model only |
| API-key / JWT validation, dual-key rotation, revocation | **Generic Runtime integration** (`runtime/`) behind an `Authenticator` Protocol in Core | Preserve; P1+ |
| R67 tenant check, R39 fail-closed | **Generic Runtime integration** + Harness precondition | Preserve |
| Config load, JSON-string `configuration`, R68 hash check | **Runtime Core** `config/` (loader Protocol + hash verification); AWS store adapter outside Core | Phase 3, blocked on conflict (D3) |
| `AgentConfiguration` (flat, ~45 fields) | **Control Plane** (unchanged, remains API contract) → projected into Core `AgentDefinition` | Pure adapter `from_legacy_configuration(dict)` |
| Error classes, HTTP status mapping, fixed response strings | **Runtime Core** error taxonomy; HTTP mapping in `runtime/` | Define codes + mapping table |
| LiteLLM call, prefixes, fallback, cost | **Runtime Core** `model/litellm_adapter.py` | Phase 5 |
| Orchestration flow (guard → memory → RAG → prompt → LLM → tools → guard → save) | **Agent Harness** on LangGraph | P1 |
| PromptBuilder trust boundary (R65) | **Context Engine** (`ContextProvider`); Core defines `ModelContext` with trusted/untrusted segments | Contract in Phase 1 |
| Guardrail (Bedrock) + BERT (control plane) | **Guardrail Engine** | Contract only in P0 |
| Memory session/persistent | **Memory Engine** | Contract only |
| RAG Bedrock KB | **RAG Engine** | Contract only |
| Tool policy, executor, approval, Lambda naming | **Tool Runtime** (+ HITL for approval storage) | Contract only |
| Conversation HITL, tool approval reviews, resume claim | **HITL** + **State** (checkpoint) | Contract only |
| `resume_context` hand-rolled checkpoint | **State Engine** via LangGraph checkpointer/interrupt | Contract only |
| Quota rpm/rpd/budget, cost recording | **Generic Runtime integration** (middleware) behind `QuotaProvider` | Contract proposed (D6) |
| Audit writer + event taxonomy | **Observability**; Core defines `AuditSink` Protocol + `AuditEvent` model | Contract in Phase 1 |
| structlog logging | **Runtime Core** telemetry conventions (Phase 6) | Correlation ids added |
| `/health`, `/config` | **Generic Runtime integration**; Core provides health/readiness models | Preserve; add `/ready` |
| Legacy test harness, harness API/store | **Evaluation** (future) + **Control Plane** | **No change** |
| Playground execution path | **Control Plane** (no change in P0) | D9 |
| Registry, IaC, deployment, Git, auth (console users), connectors, OAuth, KB provisioning, Task Planner, prompt generation | **Control Plane** | **No change** |

---

## 4. Reusable concepts (to re-implement, not copy)

- **Constructor-injected clients + fakes** (`tests/fakes.py`): a good pattern; Core formalises it via Protocols so fakes become contract-tested providers.
- **AuthChain** of providers returning `AuthContext | None`: maps cleanly to an `Authenticator` Protocol.
- **Source-based trust boundary** (R65): becomes typed `ModelContext` segments (`trusted_system`, `untrusted_*`) so untrusted content cannot be placed in system position by construction.
- **Atomic resume claim** (`try_claim_resume`): idempotency requirement for `HITLProvider`/`StateProvider` contracts.
- **Explicit-only fallback** (R38) and `cost: float | None` (cost failure never fails the call).
- **Config hash canonicalisation** `sha256(json.dumps(cfg, sort_keys=True, default=str))` — must stay byte-identical for deployed agents' `AGENT_CONFIG_HASH`.
- **Fixed, content-free error bodies** (`"Agent execution failed"`), audit `extra` carrying category tags, never content.

---

## 5. Conflicts: legacy vs approved architecture

| # | Conflict | Legacy | New spec | Proposed resolution |
|---|---|---|---|---|
| C1 | Execution framework | Hand-written procedural flow, no LangGraph | LangGraph behind adapter | New Harness on LangGraph; legacy flow is behaviour reference only |
| C2 | Agent types | `Literal["standard","orchestrator"]` (Section 39.1 retired the other three) | `01_AGENT_HARNESS.md` §8: "all five agent types" | **D2** — recommend `standard \| orchestrator` and amend 01 text; behaviour like RAG/tools is capability selection |
| C3 | Config source | Runtime reads `panasa-agents`/`panasa-agent-versions` directly | F8: runtime must not access registry; DECISIONS: "resolve before coding" | **D3** — Core defines `AgentDefinitionSource` Protocol; concrete store chosen later |
| C4 | Config shape | Flat `AgentConfiguration` with overlapping fields (`memory`/`memory_config`, `output_format`/`output_schema`, `human_review`/`hitl`, `kb_id`/`knowledge_base`, `skills`/`skill_ids`, params vs `model_advanced`) | Capability-sectioned `AgentDefinition` | Control plane keeps `AgentConfiguration`; Core adds one-way adapter with documented precedence rules (**D4**) |
| C5 | Contracts location | — | `CLAUDE_COMMON` §2: separate `panasa-agent-contracts`; `00` §5 + workspace: contracts inside runtime-core | Contracts live in `panasa_runtime_core.contracts`; extract later only if needed |
| C6 | Python version | 3.12 (`.python-version`, `requires-python>=3.12`) | `>=3.11` | **D1** — recommend `>=3.12` to match the runtime image |
| C7 | Error taxonomy | HTTP 401 auth fail, 402 budget, 403 tool denied/tenant mismatch, 429 rate limit | List lacks AUTHENTICATION and BUDGET codes | Add `AUTHENTICATION_ERROR`, `BUDGET_EXCEEDED` (**D5**) |
| C8 | Readiness | `/health` only | `/health` + `/ready` | Additive; keep `/health` response shape |
| C9 | Image reference | `:latest` | Digest-pinned | Out of P0 (control plane / IaC) |
| C10 | Telemetry | structlog only, no OTel, `request_id` always empty | OTel conventions + correlation ids | Additive in Phase 6 |

---

## 6. Gaps

### 6.1 In legacy, missing from the new specs (contract gaps)

| Legacy behaviour | Missing in 00 §6 | Proposed contract addition |
|---|---|---|
| Tool definitions advertised to the LLM | `ToolProvider` has only `execute` | `ToolProvider.list_tools(security_context) -> list[ToolDefinition]` |
| Tool policy decision / approval-required | Not expressible | `ToolResult.status` ∈ `ok \| error \| denied \| approval_required` (+ reason) |
| Guardrail *sanitise* vs *block* | `GuardrailDecision` unspecified | `GuardrailDecision{action: allow\|sanitise\|block, sanitised_text?, reason_code}` |
| HITL decision read, timeout, atomic resume claim | `HITLProvider` has only `request_review` | `get_decision(review_id)`, `claim_resume(review_id) -> bool`; closed `ReviewStatus` enum |
| Rate limit / budget / cost recording | No contract | `QuotaProvider` (`check`, `record_cost`) — fail-open only for rate limits (R29/R39) |
| Audit events (15 types) | No contract | `AuditSink.write(AuditEvent)` + `AuditEventType` enum |
| Authentication (API key, JWT) | No contract | `Authenticator.authenticate(credentials, agent) -> SecurityContext \| None` |
| Config integrity (R68) | Not mentioned | `config/integrity.py` in Core |
| `/config` public projection | Not mentioned | `AgentDefinition.public_view()` (no system prompt) |
| Explicit fallback model, cost=None | Mentioned generally | Fields on `ModelSettings` / `ModelResult` |
| Output schema (json/markdown/structured), A2A/orchestration, triggers | Not in Core contracts | `AgentDefinition` sections reserved now; implementation later |

### 6.2 In the new specs, absent from legacy

LangGraph execution; multi-iteration loop with limits/cancellation; Capability Registry + compatibility checks; NoOp providers; `/ready`; OTel correlation (`trace_id`, `run_id`, …); common error taxonomy; Planning, Recovery, State checkpoints, Evaluation providers; streaming and structured output in model adapter; context budgeting; contract-test suite; legacy parity tests; cloud-neutral adapters.

---

## 7. Legacy defects — do not reproduce (each needs a decision entry)

| # | Defect | Evidence | Contract-level prevention |
|---|---|---|---|
| L1 | Tool results sent as one `{"role":"tool","content":str(list)}` with no `tool_call_id`; assistant `tool_calls` in internal flat shape | `orchestrator.py:217-225` | `ToolCall.call_id` required; `ToolResult` keyed by `call_id`; JSON content |
| L2 | Any approval status other than rejected/timeout executes the tool | `orchestrator.py:344-379` | Closed `ReviewStatus` enum; only `approved` executes |
| L3 | Persistent memory keyed `{agent_id}#{user_id}`, `user_id` from unauthenticated request body; no tenant | `memory.py:8`, `main.py:176` | `MemoryQuery` takes `SecurityContext`; subject derived from authenticated principal; tenant in key |
| L4 | Single tool round; second LLM call gets no tools | `orchestrator.py` | Loop + `max_iterations` in `ExecutionSettings` |
| L5 | Conversation HITL pause has no resume; review id discarded; returns 200 | `orchestrator.py:163-182` | `AgentResponse.status = pending` + `PendingRun{review_id}` |
| L6 | Guardrail/RAG resolution marked done before lookup → permanent block until restart | `guardrail.py:68`, `rag_client.py:54` | Implementation concern (module teams); contract test for retry |
| L7 | Blocking boto3 calls on the event loop | `config_loader`, `auth`, `audit`, `quota` | Async-only Protocols |
| L8 | `ToolDeniedError` on resume → 500 after claim taken (unretryable) | `main.py:255-295` | Error taxonomy + recovery |
| L9 | Full prompt/RAG/history stored plaintext in `resume_context` | `orchestrator.py:268-279` | State checkpoint contract with encryption/redaction requirement |

Fixing L1–L9 changes observable behaviour. Parity tests will pin the **intended** behaviour, and each fix gets a row in `DECISIONS_AND_CONFLICTS.md`.

---

## 8. Compatibility risks

| Area | P0 impact | Risk later (walking skeleton / cut-over) |
|---|---|---|
| React frontend | None — it calls the control plane only | None expected |
| Control-plane FastAPI routes | None — Core is not imported by `control-plane/` | Playground unification (D9) |
| Deployed-agent HTTP contract (`/chat`, `/approvals/{id}/resume`, `/health`, `/config`, port 8080) | None | Must preserve field names, 200/202/401/402/403/429/500 mapping and fixed strings; covered by legacy-parity tests in `runtime/` |
| IaC env contract (`AGENT_ID`, `TENANT_ID`, `AGENT_CONFIG_HASH`, table env vars) | None | Must remain readable by new runtime |
| DynamoDB wire formats (JSON-string `configuration`, review items read/written by control plane, spend fields, audit items) | None | Shared with control plane — changing them breaks the Factory UI/API |
| `AGENT_CONFIG_HASH` canonicalisation | Defined in Phase 3 | Any change makes every deployed agent refuse to start |
| Dependency weight | Core pulling LangGraph + LiteLLM would force them on every capability package | Mitigation: optional extras `[langgraph]`, `[litellm]` |
| Cross-repo legacy tests | n/a | `test_config_hash.py`, `test_tool_executor.py` import control-plane code via relative paths |

---

## 9. Decisions requested

| ID | Decision | Recommendation | Blocks |
|---|---|---|---|
| D1 | Python version | `>=3.12` (matches legacy runtime + image) | Phase 1 |
| D2 | Agent types | `standard \| orchestrator`; amend `01_AGENT_HARNESS.md` §8 wording | Phase 1 (`AgentDefinition`) |
| D3 | Runtime config source (existing open conflict) | Core defines `AgentDefinitionSource` Protocol only; choose store separately | Phase 3 loader |
| D4 | `AgentConfiguration` → `AgentDefinition` precedence for overlapping fields | Newer field wins (`model_advanced` > flat params, `memory_config` > `memory`, `output_schema` > `output_format`, `hitl` > `human_review`, `kb_id` > `knowledge_base.kb_id`), documented + tested | Phase 3 |
| D5 | Error codes | 00 §17 list + `AUTHENTICATION_ERROR`, `BUDGET_EXCEEDED`; HTTP mapping preserves legacy codes | Phase 1 |
| D6 | Quota/Audit/Auth contracts in Core | Yes, as Protocols (§6.1) | Phase 1 |
| D7 | Fix legacy defects L1–L9 in the new path | Yes, with decision rows | P1 Harness |
| D8 | Contracts in runtime-core vs separate package | Inside runtime-core for now (C5) | Phase 1 |
| D9 | Playground long-term path | Eventually call the same Harness; no change in P0 | Post-skeleton |
| D10 | Workspace version control | `git init` + initial commit before any code | Phase 1 |

---

## 10. P0 implementation plan

All work inside `packages/runtime-core/` unless noted. No changes to `legacy-reference/`, `control-plane/`, `frontend/`.

### Phase 1 — Contracts + models
- `pyproject.toml`: build backend, `requires-python` (D1), deps `pydantic>=2`; dev extras `pytest`, `pytest-asyncio`; optional extras `[langgraph]`, `[litellm]` declared but unused.
- `CONTRACT_VERSION = "1.0.0-draft"`.
- Models: `AgentRequest`, `AgentResponse` (status `completed | pending | blocked | failed`), `PendingRun`, `SecurityContext`, `ExecutionState`, `ExecutionSettings`, `ModelContext` (trusted/untrusted segments), `ToolCall`/`ToolResult`/`ToolDefinition`, `GuardrailRequest`/`GuardrailDecision`, `MemoryQuery`/`MemoryWrite`/`MemoryResult`, `RAGQuery`/`RetrievalResult`, `HITLRequest`/`PendingReview`/`ReviewStatus`, `Checkpoint`, `FailureContext`/`RecoveryDecision`, `PlanningRequest`/`ExecutionPlan`, `EvaluationRequest`/`EvaluationResult`, `AuditEvent`/`AuditEventType`, `QuotaDecision`.
- Error model: `ErrorCode` enum, `PanasaRuntimeError` hierarchy, safe-message rule (no content in errors), HTTP mapping table.
- Protocols for every capability (§6.1 extended set).
- Tests: unit (validation, immutability, no secret fields), contract-suite base classes, legacy-parity tests pinning `ChatRequest`/`ChatResponse` wire shape and error status mapping.
- **Not included:** Harness, LangGraph, LiteLLM, any concrete capability.

### Phase 2 — Capability Registry
`registry/capability_registry.py`, `registry/compatibility.py`: register providers by capability + contract version, resolve, fail explicitly when required capability missing, NoOp/development providers (00 §18) marked non-production.

### Phase 3 — Configuration + Agent Definition validation
`config/agent_definition.py`, `config/runtime_config.py`, `config/validation.py`, `config/integrity.py` (byte-identical R68 hash), `config/legacy_adapter.py` (`from_legacy_configuration(dict)` incl. JSON-string handling, D4). Loader Protocol only until D3 resolved.

### Phase 4 — LangGraph adapter
`framework/langgraph_adapter.py`: graph build/execute/interrupt/resume behind Panasa types; no LangGraph types exported.

### Phase 5 — LiteLLM adapter
`model/litellm_adapter.py`: provider prefixes (parity), explicit fallback, retries, timeout, token/cost (`None` tolerated), streaming, structured output, telemetry disabled (R28). Tests with mocked `acompletion`.

### Phase 6 — Telemetry + health/readiness
`telemetry/` correlation fields + span names (00 §16), redaction rules; `health/` liveness/readiness models and checks (agent definition valid, required capabilities resolved, compatibility).

→ **Core v1 ready** → Harness (P1) → Context → walking skeleton in `runtime/` with legacy HTTP parity tests.

---

## 11. Files to be created/modified (new workspace only)

### Phase 1 (proposed for approval now)

```
packages/runtime-core/
├── pyproject.toml                      (modify)
├── CHANGELOG.md                        (new)
├── src/panasa_runtime_core/
│   ├── __init__.py                     (modify: __version__, CONTRACT_VERSION)
│   ├── contracts/
│   │   ├── __init__.py                 (modify: public exports)
│   │   ├── common.py                   (ids, enums, base model config)
│   │   ├── security.py                 (SecurityContext)
│   │   ├── requests.py                 (AgentRequest)
│   │   ├── responses.py                (AgentResponse, PendingRun)
│   │   ├── execution.py                (ExecutionState, ExecutionSettings)
│   │   ├── context.py                  (ContextRequest, ModelContext, ContextProvider)
│   │   ├── memory.py  planning.py  tools.py  rag.py  guardrails.py
│   │   ├── recovery.py  state.py  hitl.py  evaluation.py
│   │   ├── telemetry.py                (TelemetryProvider)
│   │   ├── audit.py                    (AuditEvent, AuditEventType, AuditSink)
│   │   ├── quota.py                    (QuotaDecision, QuotaProvider)
│   │   └── auth.py                     (Authenticator)
│   └── errors/
│       ├── __init__.py                 (modify)
│       ├── codes.py                    (ErrorCode)
│       ├── exceptions.py               (PanasaRuntimeError hierarchy)
│       └── http_mapping.py             (ErrorCode -> status, legacy-compatible)
└── tests/
    ├── conftest.py
    ├── unit/test_contracts_*.py, test_errors.py
    ├── contract/provider_contract_base.py
    └── legacy_parity/test_runtime_wire_shapes.py
```

### Phases 2–6 (indicative)
`registry/{capability_registry,compatibility,noop_providers}.py`; `config/{agent_definition,runtime_config,validation,integrity,legacy_adapter}.py`; `framework/langgraph_adapter.py`; `model/litellm_adapter.py`; `telemetry/{conventions,redaction}.py`; `health/{models,readiness}.py`; matching tests. Documentation updates: `DECISIONS_AND_CONFLICTS.md` (D1–D10 outcomes), `FEATURE_PRESERVATION_MATRIX.md` (owner for runtime-relevant rows).

---

## 12. Missing information

- Original legacy spec sections 33–38 (known missing; guardrail policy spec is likely there).
- Outcome of the open "runtime/registry coupling" decision (D3).
- Whether streaming is required for `/chat` in v1 (legacy has none; 00 §10 lists it).
- Target cloud for the first non-AWS adapter (affects nothing in P0).
- The React frontend is not yet in `frontend/` (no impact on P0).
