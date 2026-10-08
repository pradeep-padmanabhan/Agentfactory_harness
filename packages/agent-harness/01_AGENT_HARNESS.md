# Agent Harness Module

> **Repository:** `panasa-agent-harness`\
> **Status:** Modular extraction from the existing Panasa Agent Factory.
> Existing functionality remains mandatory unless `CLAUDE_COMMON.md`
> explicitly records an approved override.

## 1. Purpose

Central execution engine: validates requests, loads immutable agent
config, coordinates all capability contracts, controls the LangGraph
loop, recovery/end-turn and final response.

**Legacy reference (2026-10-08).** The behavioural reference for this
module is the legacy Generic Agent Runtime
(`legacy-reference/agent-factory-api/services/agent-runtime/`, chiefly
`orchestrator.py`). The legacy `harness/` package and
`/api/v1/harness/*` endpoints share the name but are an
Evaluation/Playground test harness; they are **not** migrated into this
module.

## 2. Runtime position

``` text
Runtime API -> Agent Harness (central engine) -> Agent Harness Module through Panasa contract
                                      |
                                      +-> other capability contracts
                                      |
                                      +-> LangGraph adapter / LiteLLM / customer services as applicable
```

The default target is a **modular monolith runtime**: independently
owned/versioned Python packages composed in-process into the approved
generic runtime image. A capability is not a separate network
microservice unless measured scaling, isolation or lifecycle
requirements justify extraction.

## 3. Responsibilities

-   Request/execution lifecycle
-   Capability orchestration through Panasa contracts
-   LangGraph adapter boundary
-   Loop limits, cancellation and budgets
-   Coordination of
    Context/Memory/Planning/Tools/RAG/Guardrails/State/Recovery/HITL
-   Telemetry/evaluation hook propagation

## 4. Non-responsibilities

-   Concrete stores
-   Tool business logic/credentials
-   RAG algorithms
-   Cloud IaC
-   Factory UI/API CRUD

## 5. Primary contract

`Harness.execute(AgentRequest, AgentRuntimeConfig) -> AgentResponse | PendingRun`

Cross-module models come from `panasa-agent-contracts` using Pydantic v2
/ Python Protocols. Do not import another capability's concrete
internals. Do not leak LangGraph-specific objects into shared contracts.

## 6. High-level flow

``` text
API -> Harness -> security/guard -> Context -> optional Planning -> LangGraph loop -> selected capabilities -> output guard -> State/Evaluation/Observability -> response/pause
```

## 7. Repository structure

``` text
panasa-agent-harness/
├── pyproject.toml
├── src/agent_harness/
│   ├── interfaces.py
│   ├── models.py
│   ├── service.py
│   ├── adapters/
│   ├── policies/
│   ├── errors.py
│   └── telemetry.py
├── tests/
│   ├── unit/
│   ├── contract/
│   ├── integration/
│   ├── security/
│   └── performance/
├── docs/
├── CHANGELOG.md
└── README.md
```

## 8. Legacy functionality that must be preserved

Preserve /chat, /approvals/{review_id}/resume, /health, /config; agent
roles (see note); A2A/nested orchestration and routing; output schema;
triggers; capability contract; health-before-cutover; tool-approval
pause/resume; guardrail block/transform; quota and budget enforcement;
audit events.

**Agent roles (D2, approved 2026-10-08, commit `79713b2`).** Roles
are `standard | orchestrator` (`AgentDefinition.role`), as in the legacy
code and legacy §39.1. What earlier sections (F10 phase 2, §31) called
agent types (RAG, tool use, multi-step) is expressed through
capabilities: knowledge base, tools, planning, orchestration. Stored
legacy values are normalised at read time exactly as the legacy control
plane does (`normalise_agent_type`):

-   `conversational`, `task`, `rag`, `tool_executor` → `standard`;
-   `multi-step` → `orchestrator`;
-   any other value is rejected.

Role `orchestrator` requires orchestration configuration with at least
one sub-agent. A legacy agent without it is reported at migration
(`role_orchestration_mismatch`; LF-2, P3-F9) and never silently
changed. Full decision: `DECISIONS_AND_CONFLICTS.md` → "Resolutions for
D2, D3, D4".

The team MUST inspect `LEGACY_CLAUDE_FULL_UNMODIFIED.md` and
`FEATURE_PRESERVATION_MATRIX.md` for nested requirements. Moving code is
not permission to remove endpoints, schemas, UI flows, security rules,
audit events or deployment behavior.

## 9. Security/data rules

-   Enterprise data and execution stay in customer-controlled
    infrastructure.
-   Never put secret values in Agent Definition, prompts, model context,
    logs or traces.
-   Tenant/agent/resource authorization is deterministic; an LLM is not
    an authorization engine.
-   Use customer-controlled storage, secret, identity, network and
    telemetry adapters.
-   Default-deny external egress unless customer policy allows it.
-   Emit sanitized operational telemetry and immutable audit events as
    applicable.

## 10. Performance/reliability

-   Explicit timeouts, bounded retries and idempotency where applicable.
-   Measure p50/p95 and dependency breakdown.
-   Avoid unnecessary network hops between capability packages.
-   Large payloads are externally stored/processed and represented to
    the model by bounded relevant content.
-   The 2--3 second target is measured for suitable common flows, not
    promised for long tools/RAG/HITL/multi-agent runs.

## 11. Required tests

Conversational, RAG, tool, multi-step, orchestrator/A2A, loop limits,
checkpoint/resume, HITL, guardrail block, recovery, schema validation.
Also require contract compatibility, fault injection, security negative
tests, telemetry redaction, legacy parity and integrated runtime-image
tests.

**Mandatory regression tests for intentional legacy changes
(`DECISIONS_AND_CONFLICTS.md` LD-1..LD-3):**

-   LD-1: every tool result sent back to the model is a separate
    provider-valid tool message with the matching `tool_call_id`, JSON
    content, and the assistant turn carries provider-shaped tool calls;
    multi-call batches keep the call/result pairing.
-   LD-2: only `APPROVED` executes a paused tool; `REJECTED`,
    `TIMED_OUT`, `PENDING` and any unknown/malformed status never execute
    it; a second resume of the same review never re-executes it.
-   LD-3: memory reads/writes are keyed by tenant + agent + subject from
    `SecurityContext`. A JWT caller supplying a different user id in the
    request body is rejected; a delegated (service-principal) subject is
    accepted only where the agent permits delegation; data written under
    one tenant/agent is never readable from another.

## 12. Definition of done

1.  Related legacy behavior inventoried and mapped.
2.  Stable Panasa contract approved/versioned.
3.  Compatibility adapter preserves behavior during extraction.
4.  Unit/contract/integration/security/performance tests pass.
5.  Signed/versioned package published to approved private package
    registry.
6.  `panasa-agent-runtime` pins the approved version and passes
    integration tests.
7.  Generic runtime image passes scan/SBOM/signing/release.
8.  No unrelated Agent Factory behavior is redesigned or removed.

## 13. Agent creation rule

Normal agent creation/configuration does **not** rebuild this module.
The Factory versions an Agent Definition selecting/configuring
capabilities already in the approved runtime. Infrastructure changes
follow the six-stage customer pipeline; production config-only
activation uses validation/evaluation plus mandatory customer human
approval without unnecessary Terraform.

## 14. Harness scope — Ver3 alignment (2026-10-09)

Documentation alignment; not implementation evidence. See
`CLAUDE_COMMON.md` §13 and `00_AGENT_RUNTIME_CORE.md` §29.

The Harness manages **execution**, not agent authoring or deployment
governance. It:

-   accepts only a pin-verified Agent Definition, never the raw output
    of a definition source (P3-F4, DT-22);
-   enforces time and iteration budgets (`ExecutionSettings`);
-   routes model calls through the single LiteLLM boundary (`00` §10);
    it never selects a provider or fallback the definition does not
    name;
-   authorizes every tool call at execution time, including after retry
    or resume; it never trusts UI selection or Factory-side validation
    (DT-03, DT-04, DT-10);
-   manages durable HITL pause/resume and recovery; identity is
    re-established on resume, never restored (F-5, DT-18);
-   emits customer-local telemetry only.

Control-plane approval (activation) and runtime HITL (per action) are
separate checks; neither replaces the other. The Harness does not
provision infrastructure, approve definitions or decide packaging.

**Failure handling (from Ver3 `AGENT_HARNESS_RUNTIME_ARCHITECTURE.md`,
folded in here rather than imported as a separate document):**

| Condition | Required behaviour |
|---|---|
| Unapproved, unpinned or hash-mismatched definition | Refuse to start or execute; no fallback to another version |
| Missing KB, connector, executor or guardrail reference | Explicit error at projection/validation, never a silent skip |
| HITL or State missing for a high-risk tool | Capability resolution fails in production; execution is refused |
| Model unavailable | Use the fallback only if the definition names one; otherwise fail safely |
| Tool timeout | Bounded retry only for safe or idempotent operations; audit preserved |
| HITL pending | Durable state; expiry → `TIMED_OUT`, which never executes (LD-2) |
| Production evaluation failure | Alert and escalate; rollback is a governed control-plane action, not a Harness decision |
