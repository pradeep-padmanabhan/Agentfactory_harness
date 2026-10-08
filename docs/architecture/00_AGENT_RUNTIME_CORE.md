# 00 --- Agent Runtime Core

> **Project:** Panasa Agent Factory\
> **Priority:** P0 --- Develop first\
> **Runtime:** Python 3.12 (D1, approved 2026-10-08)\
> **Framework:** LangGraph (selected)\
> **Model abstraction:** LiteLLM\
> **Architecture:** Modular runtime with pluggable capability packages\
> **Revision 2026-10-08:** §6, §8, §12, §17 and new §28 updated from the
> approved P0 review. See `DECISIONS_AND_CONFLICTS.md` (D1–D10, LD-1–LD-3)
> and `P0_RUNTIME_CORE_ANALYSIS.md`.\
> **Revision 2026-10-09:** §9 adapter-placement note, §10 provider list
> corrected to the three supported providers, new §29 (Ver3 alignment).

## 1. Purpose

The Agent Runtime Core is the foundation of every deployed Panasa agent.
It provides the stable contracts, Agent Definition, capability registry,
error model, LangGraph boundary, LiteLLM boundary, telemetry conventions
and module integration rules.

The Core is developed first. It does **not** replace or redesign the
existing Agent Factory. It modularizes the generated Agent Runtime while
preserving existing functionality.

## 2. Core architecture

``` text
Runtime API
    |
    v
+--------------------------------------+
|          AGENT RUNTIME CORE          |
|                                      |
| Contracts / Agent Definition         |
| Capability Registry / Error Model    |
| Runtime Config / Telemetry Contract  |
| LangGraph Adapter / LiteLLM Adapter  |
|                                      |
|        +--------------------+        |
|        |   Agent Harness    |        |
|        |   Central Engine   |        |
|        +---------+----------+        |
+------------------|-------------------+
                   |
          Panasa Capability Contracts
                   |
   +---------------+-------------------+
   |       |       |       |           |
 Context Memory Planning Tools        RAG
   |       |       |       |           |
 Guardrail Recovery State  HITL  Evaluation
                   |
              Observability
```

The **Agent Harness is the central execution engine**. Capability
modules are independently developed/versioned Python packages but are
composed into the approved Generic Agent Runtime image and called
in-process by default.

Separate repositories do **not** mean one microservice/container per
module.

## 3. Development priority

``` text
P0 Agent Runtime Core
   ├─ Shared contracts
   ├─ Agent Definition
   ├─ Capability Registry
   ├─ Common error model
   ├─ LangGraph adapter
   ├─ LiteLLM adapter
   └─ Basic telemetry conventions
        |
        v
P1 Agent Harness + simple end-to-end agent
        |
        v
P2+ Capability modules plugged into the Core
```

Before broad parallel development, prove:

``` text
POST /chat
 -> Runtime API
 -> Harness
 -> ContextProvider
 -> LangGraph
 -> LiteLLM
 -> Configured Model
 -> Structured Response
```

Unfinished capabilities use explicit NoOp/development providers rather
than temporary business logic inside the Harness.

## 4. Core responsibilities

The Core owns:

-   Shared Pydantic request/response models.
-   Python Protocol/interface definitions for capabilities.
-   Agent Definition schema and validation.
-   Runtime configuration loading.
-   Capability discovery/registration and version compatibility.
-   Common runtime error taxonomy.
-   LangGraph integration boundary.
-   LiteLLM model-routing boundary.
-   Common security/execution context models.
-   Correlation identifiers and base OpenTelemetry conventions.
-   Runtime health/readiness contracts.
-   Common contract-test requirements.

The Core does **not** own concrete Memory, RAG, Tool, Planning,
Guardrail, Recovery, State, HITL, Evaluation or Observability
implementations. It also does not own React UI, Factory FastAPI
CRUD/deployment management, or cloud IaC generation.

## 5. Proposed repository

``` text
panasa-agent-runtime-core/
├── pyproject.toml
├── README.md
├── CHANGELOG.md
├── src/panasa_runtime_core/
│   ├── contracts/
│   │   ├── requests.py
│   │   ├── responses.py
│   │   ├── context.py
│   │   ├── memory.py
│   │   ├── planning.py
│   │   ├── tools.py
│   │   ├── rag.py
│   │   ├── guardrails.py
│   │   ├── recovery.py
│   │   ├── state.py
│   │   ├── hitl.py
│   │   ├── evaluation.py
│   │   ├── telemetry.py
│   │   ├── security.py
│   │   └── errors.py
│   ├── config/
│   │   ├── agent_definition.py
│   │   ├── runtime_config.py
│   │   └── validation.py
│   ├── registry/
│   │   ├── capability_registry.py
│   │   └── compatibility.py
│   ├── framework/                    # LangGraph adapter location PENDING P4-D1 (see §9)
│   ├── model/litellm_adapter.py
│   ├── telemetry/
│   ├── health/
│   └── errors/
└── tests/
    ├── unit/
    ├── contract/
    ├── integration/
    ├── security/
    ├── performance/
    └── legacy_parity/
```

**Pending P4-D1 (2026-10-09).** The location of the LangGraph adapter
is not final. Until P4-D1 is approved, runtime-core's `framework/`
holds framework-neutral contracts only, and the adapter's package
layout is not fixed (proposal: `P0_PHASE4_PLAN.md` §2.1).

## 6. Capability contracts

The Core defines interfaces; capability packages implement them.

``` python
class ContextProvider(Protocol):
    async def build_context(self, request: ContextRequest) -> ModelContext: ...

class MemoryProvider(Protocol):
    async def search(self, query: MemoryQuery) -> MemoryResult: ...
    async def save(self, item: MemoryWrite) -> None: ...

class PlanningProvider(Protocol):
    async def plan(self, request: PlanningRequest) -> ExecutionPlan: ...

class ToolProvider(Protocol):
    async def execute(self, call: ToolCall,
                      security_context: SecurityContext) -> ToolResult: ...

class RAGProvider(Protocol):
    async def retrieve(self, query: RAGQuery,
                       security_context: SecurityContext) -> RetrievalResult: ...

class GuardrailProvider(Protocol):
    async def check_input(self, request: GuardrailRequest) -> GuardrailDecision: ...
    async def check_output(self, response: GuardrailResponse) -> GuardrailDecision: ...

class RecoveryProvider(Protocol):
    async def handle(self, failure: FailureContext,
                     state: ExecutionState) -> RecoveryDecision: ...

class StateProvider(Protocol):
    async def save(self, checkpoint: Checkpoint) -> None: ...
    async def load(self, run_id: str) -> Checkpoint: ...

class HITLProvider(Protocol):
    async def request_review(self, request: HITLRequest) -> PendingReview: ...

class EvaluationProvider(Protocol):
    async def evaluate(self, request: EvaluationRequest) -> EvaluationResult: ...

class TelemetryProvider(Protocol):
    def start_span(self, name: str, attributes: dict): ...
    def record_metric(self, name: str, value: float, attributes: dict): ...
```

Shared contracts remain Panasa-owned. Do not expose LangGraph-specific
objects between capability modules.

### 6.1 Required contract extensions (approved 2026-10-08, D6)

The Protocols above are the minimum shape. The legacy Generic Agent
Runtime (`services/agent-runtime/`) has behaviour they cannot express,
so Core v1 contracts MUST also include:

``` python
class ToolProvider(Protocol):
    async def list_tools(self, security_context: SecurityContext) -> list[ToolDefinition]: ...
    async def execute(self, call: ToolCall,
                      security_context: SecurityContext) -> ToolResult: ...
    # ToolCall.call_id is required. ToolResult carries the same call_id and a
    # structured outcome: SUCCESS | ERROR | DENIED | APPROVAL_REQUIRED
    # (+ reason code, approval reference). Policy denial and approval-required
    # are outcomes, not ad-hoc exceptions.

class GuardrailProvider(Protocol):
    async def check_input(self, request: GuardrailRequest) -> GuardrailDecision: ...
    async def check_output(self, response: GuardrailResponse) -> GuardrailDecision: ...
    # GuardrailDecision.action: ALLOW | BLOCK | TRANSFORM
    # (TRANSFORM carries the replacement text, e.g. PII-masked). Fail closed.

class HITLProvider(Protocol):
    async def request_review(self, request: HITLRequest) -> PendingReview: ...
    async def get_decision(self, review_id: str,
                           security_context: SecurityContext) -> ReviewDecision: ...
    async def claim_resume(self, review_id: str,
                           security_context: SecurityContext) -> bool: ...
    # ReviewStatus is a CLOSED enum: PENDING | APPROVED | REJECTED | TIMED_OUT.
    # Only APPROVED permits execution. claim_resume is atomic and idempotent:
    # exactly one caller may resume a given review.

class Authenticator(Protocol):
    async def authenticate(self, credentials: Credentials,
                           agent: AgentIdentity) -> SecurityContext | None: ...
    # Returns None on ANY failure (fail closed). SecurityContext is only ever
    # produced by an Authenticator, never from request-body fields.

class QuotaProvider(Protocol):
    async def check(self, security_context: SecurityContext,
                    limits: QuotaLimits) -> QuotaDecision: ...
    async def record_cost(self, security_context: SecurityContext,
                          cost_usd: float | None) -> None: ...
    # Rate-limit (rpm/rpd) checks may fail OPEN (R29/R39); budget and all
    # other security checks fail CLOSED.

class AuditSink(Protocol):
    async def write(self, event: AuditEvent) -> None: ...
    # AuditEventType is an enum covering every legacy runtime event type.
    # Events carry ids and category codes only; never prompts, responses,
    # tool payloads or secret values.
```

Exact field-level definitions are in `P0_PHASE1_PLAN.md`.

## 7. Capability Registry

The Harness does not instantiate concrete modules directly.

``` text
Agent Definition
      |
      v
Capability Registry
      |
      +-- context    -> ContextProvider
      +-- memory     -> MemoryProvider
      +-- planning   -> PlanningProvider
      +-- tools      -> ToolProvider
      +-- rag        -> RAGProvider
      +-- guardrail  -> GuardrailProvider
      +-- recovery   -> RecoveryProvider
      +-- state      -> StateProvider
      +-- hitl       -> HITLProvider
      +-- evaluation -> EvaluationProvider
```

Required capabilities missing at startup/readiness must fail explicitly.

## 8. Agent Definition

The Agent Definition is immutable/versioned configuration, not
executable code.

``` yaml
agent:
  id: kyc-agent
  version: 1.3.0

runtime:
  runtime_version: 2.1.0

model:
  provider: bedrock
  model: claude-sonnet

capabilities:
  context:
    enabled: true
  memory:
    enabled: true
    strategy: summary
  planning:
    enabled: true
    strategy: plan_execute
  tools:
    enabled: true
  rag:
    enabled: true
  guardrails:
    enabled: true
    policy: pii-policy
  recovery:
    enabled: true
  state:
    enabled: true
  hitl:
    enabled: true

settings:
  max_iterations: 10
  timeout_seconds: 30
  streaming: true
```

Secret values are never stored in Agent Definition.

**Agent role (D2, conditional).** The initial supported values are
`standard` and `orchestrator`, matching legacy Section 39.1 and the
existing control-plane model. RAG, tool use and other behaviour come
from the capabilities selected, not from a type label. Whether the
original five types (`conversational`, `task`, `rag`, `multi-step`,
`orchestrator`, F10 phase 2) are still contractual is **pending
confirmation**; the contract must stay extensible, and no requirement is
considered removed until that is approved.

**Definition source (proposed, pending approval).** The deployed runtime
loads an immutable, versioned Agent Definition produced at deployment/
activation time and stored in customer-controlled infrastructure. It has
no required runtime connection to the Factory registry. Mutable
operational state (credential references, key revocation, spend
counters) is a separate, narrow, agent-scoped concern. See
`DECISIONS_AND_CONFLICTS.md` → "Runtime definition source".

**Legacy configuration mapping (D4, pending review).** The control-plane
`AgentConfiguration` remains the Factory API contract. A one-way mapping
to Agent Definition will be documented and reviewed before
implementation; ambiguous overlapping fields are not resolved silently.

## 9. LangGraph boundary

LangGraph is the selected runtime framework.

Use it for graph execution, conditional routing, execution-loop
transitions, checkpoint integration and interrupt/resume where
appropriate.

``` text
Panasa Harness
     |
Panasa Contracts
     |
LangGraph Adapter
     |
LangGraph
```

Do not let LangGraph-specific types become shared contracts between
Panasa modules.

**Adapter placement (open, 2026-10-09).** An earlier revision of §5
placed `framework/langgraph_adapter.py` inside runtime-core. §5 now marks
that location as pending, because the approved Phase 1–3 import boundary
keeps LangGraph out of runtime-core's dependencies
(`tests/security/test_import_boundary.py`). Where the
adapter lives is decision P4-D1 in `P0_PHASE4_PLAN.md`. Until it is
approved, runtime-core holds only framework-neutral contracts.

## 10. LiteLLM boundary

``` text
Harness / LangGraph
        |
   LiteLLM Adapter            (the single model-routing boundary)
        |
        +-- bedrock        (Claude and other Bedrock models)
        +-- azure_openai   (Azure OpenAI)
        +-- self_hosted    (customer OpenAI-compatible endpoint)
```

Support provider/model selection, timeout, retry, token/cost metadata,
streaming, structured output and explicitly configured fallback.
Credentials remain customer-controlled.

**Supported providers (corrected 2026-10-09).** Exactly the three
providers of the legacy runtime (`services/agent-runtime/llm_client.py`
`PROVIDER_PREFIX`: `bedrock/`, `azure/`, `openai/` for `self_hosted`)
and of the Phase 3 `ModelProvider` enum. An earlier revision of this
diagram also listed OpenAI and Gemini; those are **candidates only**
(legacy §54 mentions them as UI options, but no legacy code supports
them) and require an approved decision plus tests before they are
added. "Model Gateway / Router" in architecture diagrams refers to this
LiteLLM boundary, not to a second router. Fallback is used only when
the approved definition names it (`ModelSettings.fallback_model`, R38).

## 11. Context efficiency

Large tool results, full documents and unbounded history must not be
dumped into the LLM context.

``` text
Large Tool/RAG Result
       |
       +--> external/customer-controlled storage or processing
       |
       +--> bounded relevant content + reference
                         |
                    Context Manager
                         |
              token/relevance budget
                         |
                       Model
```

This applies to tools, memory, RAG and conversation history.

## 12. Security boundary

LLMs and prompts are not authoritative security controls.

Deterministically enforce:

-   Tenant/bank/customer access.
-   User/resource authorization.
-   Per-agent tool permissions.
-   Transaction/business authorization.
-   Secret access.
-   Network egress policy.

A shared `SecurityContext` carries validated identity and scope. Secret
values must never enter model context, logs, traces, evaluation datasets
or Git.

`SecurityContext` is trusted only when produced by an `Authenticator`.
Tenant, agent and principal used for authorization or data scoping
(memory, transcripts, approvals) MUST come from it, never from
caller-supplied request fields (see LD-3).

The end-user **subject** is resolved by the runtime API into
`SecurityContext`, with an explicit source:

-   `AUTHENTICATED` — taken from the credential itself (e.g. JWT `sub`).
    A request-body user id that differs is rejected.
-   `DELEGATED` — asserted in the request by a service principal (e.g. a
    customer backend using the agent API key on behalf of its users).
    Allowed only when the agent's configuration permits delegation for
    that principal type; recorded with the asserting principal in audit.

All subject-scoped data is keyed by tenant + agent + subject, so a
subject from one tenant/agent can never reach another's data.

## 13. Tool abstraction

Tools integrate through `ToolProvider`, not directly through LangGraph.

Supported implementations may include:

-   MCP.
-   HTTP/OpenAPI.
-   Customer Lambda/Functions.
-   Internal services.
-   Approved built-in skills.

MCP is an integration protocol, not the core architecture.

## 14. RAG contract baseline

The RAG interface should preserve existing KB/RAG functionality while
allowing:

-   Vector retrieval.
-   Metadata and permission filters.
-   Optional lexical/BM25 or hybrid retrieval.
-   Optional reranking.
-   Bounded evidence returned to Context.

Graph RAG is optional only where relationship-heavy data justifies it.

## 15. State and long-running execution

Long-running or paused runs must use durable state.

``` text
Harness / LangGraph
      |
   Checkpoint
      |
Customer Durable Store
      |
Queue / Workflow Wait
      |
Resume Event
      |
Validate version + identity
      |
Harness resumes
```

Lambda is suitable only where execution characteristics fit its limits.
Long-running/HITL workflows must resume from durable state rather than
keeping a function alive.

**Architecture rule — identity is re-established, never restored (F-5,
Phase 1.1).** A `SecurityContext` and anything derived from it
(`MemoryScope`, `MemoryQuery`, `MemoryWrite`) is never deserialized,
checkpointed or pickled. Checkpoints store ids and payload references only.
On resume the caller is authenticated again, a new `SecurityContext` is
issued, and memory scopes are rebuilt from it; the checkpoint's
tenant/agent must match the new context. The contracts enforce this:
deserialization, copy-with-update, `model_construct` and pickling of these
types are rejected. `SecurityContext.issue` is the single construction path
and may be called only by the runtime API's authentication step; that rule
is enforced across packages by architecture tests (DT-17).

**Approved tool calls (F-6).** A tool approval binds the exact call
(call id, tool name, arguments) through `tool_call_digest`. Contracts are
deeply immutable, and an executor may run an approved call only if
`approved_call_matches(decision, call)` is true (DT-04).

## 16. Telemetry from day one

Full Observability remains a module, but P0 defines
OpenTelemetry-compatible conventions.

Recommended correlation fields:

``` text
trace_id
run_id
agent_id
agent_version
tenant_id
session_id
runtime_version
```

Expected spans include `agent.run`, `context.build`, `memory.search`,
`planning.plan`, `rag.retrieve`, `model.call`, `tool.execute`,
`guardrail.check`, `recovery.handle`, `state.checkpoint`, `hitl.wait`
and `evaluation.run`.

Telemetry is sanitized and routed to customer-controlled backends.

## 17. Common error model

Use one error taxonomy, for example:

``` text
VALIDATION_ERROR
CONFIGURATION_ERROR
AUTHENTICATION_ERROR      # added D5: credential missing/invalid/revoked (legacy HTTP 401)
AUTHORIZATION_ERROR
POLICY_BLOCKED
BUDGET_EXCEEDED           # added D5: monthly cost budget exhausted (legacy HTTP 402)
MODEL_ERROR
TOOL_ERROR
RAG_ERROR
MEMORY_ERROR
PLANNING_ERROR
CHECKPOINT_ERROR
HITL_PENDING
TIMEOUT
RATE_LIMIT
DEPENDENCY_UNAVAILABLE
INTERNAL_ERROR
```

Recovery and Harness behavior operate on this common model.

The runtime API maps these codes to HTTP status codes that preserve the
legacy deployed-agent contract (401 authentication, 402 budget, 403
authorization/tool denied, 429 rate limit, 500 internal), with fixed,
content-free error bodies.

## 18. NoOp/development providers

P0 can include:

``` text
NoOpMemoryProvider
NoOpPlanningProvider
NoOpRAGProvider
NoOpToolProvider
NoOpHITLProvider
NoOpEvaluationProvider
BasicGuardrailProvider
InMemoryStateProvider     # development/test only
BasicTelemetryProvider
```

A required-but-missing production capability must fail
validation/readiness; it must not silently succeed.

## 19. Health and readiness

`GET /health` checks process liveness.

`GET /ready` verifies that the selected agent can safely receive
traffic, including Agent Definition validity, required capabilities,
compatibility and required configuration/dependencies.

## 20. Runtime image model

``` text
Core + Harness + approved capability packages
                 |
                 v
       Generic Runtime Image
                 |
        + Agent Definition
        + customer configuration
        + provisioned cloud resources
                 |
                 v
          Deployed Agent
```

Normal agent creation/configuration does **not** rebuild the runtime
image. A new image is required when runtime code or dependencies change.

## 21. Cloud neutrality

General Core contracts must not hard-code AWS/Azure/GCP SDKs.

``` text
Panasa Contract
    |
    +-- AWS adapter
    +-- Azure adapter
    +-- GCP adapter
    +-- On-prem adapter
```

Cloud target selection and IaC generation remain
deployment/control-plane responsibilities.

## 22. Testing baseline

Before capability-team integration, Core requires:

-   Unit tests for Agent Definition, registry, errors and compatibility.
-   Shared contract-test suite for providers.
-   End-to-end Harness → Context → LangGraph → LiteLLM test path.
-   Security negative tests.
-   Secret/log/context leakage tests.
-   Performance measurement of Core/Harness overhead.
-   Legacy parity tests for affected existing Agent Factory behavior.
-   Fault-injection and dependency-failure tests.

## 23. First milestone --- walking skeleton

Core v1 must support:

``` text
1. POST /chat
2. Validate AgentRequest
3. Load immutable Agent Definition
4. Resolve required capabilities
5. Build basic Context
6. Execute LangGraph
7. Invoke model through LiteLLM
8. Capture basic telemetry
9. Return structured AgentResponse
```

Long-term Memory, RAG, MCP tools, advanced Planning/Recovery, HITL,
RAGAS and multi-agent orchestration need contracts in P0 but can be
implemented subsequently.

## 24. Definition of Done --- Core v1

Core v1 is ready when:

1.  Common contracts are reviewed and versioned.
2.  Agent Definition v1 is stable.
3.  Capability Registry works.
4.  Harness resolves modules only through contracts.
5.  LangGraph adapter executes a simple agent.
6.  LiteLLM adapter invokes an approved model/test provider.
7.  Common error model works.
8.  OpenTelemetry correlation is present.
9.  Development/NoOp providers exist.
10. Health/readiness endpoints work.
11. Unit, contract, integration and security tests pass.
12. Simple end-to-end agent works.
13. Affected legacy behavior has parity tests.
14. Runtime image can be built, scanned, SBOM-generated and signed.
15. Capability teams can develop against the contracts without modifying
    Core.

## 25. Module-team contract governance

After Core v1 contracts are frozen:

``` text
Core Team publishes versioned contracts
             |
   +---------+---------+---------+
   |         |         |         |
 Context    State   Guardrail   Tools
   |         |         |         |
   +---------+---------+---------+
             |
        Integration
             |
       Generic Runtime
```

A module team must not change Core contracts unilaterally. Contract
changes require compatibility analysis, version impact, contract tests,
Core-team review and runtime integration testing.

## 26. Compatibility principle

Modularization must not remove existing Agent Factory functionality
merely to simplify module boundaries.

``` text
Inventory legacy behavior
        |
Map to new contract/module
        |
Create parity tests
        |
Extract/refactor
        |
Run legacy + new tests
        |
Remove old implementation only after parity
```

The existing master specification and feature-preservation matrix remain
mandatory references during implementation.

## 27. Production activation

Infrastructure changes follow the customer-owned six-stage deployment
pipeline:

1.  Security scanning.
2.  Terraform/IaC checks.
3.  Customer security and compliance policy.
4.  Applicable RAGAS/AI evaluation.
5.  Mandatory customer human approval.
6.  Apply, verify and activate.

Configuration-only changes do not require unnecessary Terraform or image
rebuilds, but still require versioning, applicable evaluation and
mandatory customer human approval before production activation.

## 28. Legacy reference and intentional changes (2026-10-08)

-   The primary behavioural reference for the new execution
    architecture is the legacy Generic Agent Runtime
    (`legacy-reference/agent-factory-api/services/agent-runtime/`).
-   The legacy `harness/` package and `/api/v1/harness/*` endpoints are
    an Evaluation/Playground **test harness**, not an execution engine.
    They are NOT migrated into the Agent Harness; they remain control
    plane / future Evaluation scope.
-   Three confirmed legacy defects are intentionally NOT carried
    forward (LD-1 tool-result message format, LD-2 approval status fail-
    open, LD-3 memory scoped by caller-supplied user id). Each requires
    regression tests; see `DECISIONS_AND_CONFLICTS.md`.

## 29. Control-plane / runtime boundary — Ver3 alignment (2026-10-09)

Documentation alignment; not implementation evidence. See
`CLAUDE_COMMON.md` §13.

-   Core keeps its existing contract, registry, telemetry and
    pinned-definition semantics (Phases 1–3). Runtime Core and Agent
    Harness stay separate packages.
-   **Factory lifecycle** (create, configure, version, evaluate,
    approve, deploy, monitor, roll back, retire) is a control-plane
    responsibility. **Execution lifecycle** (load pinned definition,
    run, pause/resume, recover, emit telemetry) is a Harness
    responsibility.
-   The runtime stays independent of Factory registry tables (D3). It
    receives its definition through `RuntimeConfig` +
    `load_pinned_definition`. The Harness entry point must accept only a
    definition that went through pin verification, never the raw output
    of `AgentDefinitionSource.load()` (Phase 3 review P3-F4; DT-22).
-   One model-routing boundary: the LiteLLM adapter (§10). No second
    router. A configuration change cannot silently change the model or
    provider, tool permissions or the runtime security posture; each is
    a new definition version that needs approval.
-   The wizard tool-policy gap (Phase 3 review §3) is an open design
    decision (V3-D1), not a resolved one. Until it is resolved, tools
    without a policy stay denied.
-   Configuration-only activation requires validation, applicable
    evaluation and **mandatory customer human approval** (§27). There is
    no automatic production activation.

------------------------------------------------------------------------

## Summary

**Develop the Agent Runtime Core first.** Establish stable Panasa
contracts, Capability Registry, Agent Definition, common errors,
LangGraph/LiteLLM boundaries and basic telemetry. Prove one simple
end-to-end agent. Freeze Core v1 contracts. Then develop Context, State,
Guardrails, Tools, Memory, RAG, Planning, Recovery, HITL, Evaluation and
Observability as independently owned packages that plug into the same
approved runtime without unnecessarily changing existing Agent Factory
functionality.
