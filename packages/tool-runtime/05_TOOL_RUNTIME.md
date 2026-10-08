# Tool Runtime

> **Repository:** `panasa-tool-runtime`\
> **Status:** Modular extraction from the existing Panasa Agent Factory.
> Existing functionality remains mandatory unless `CLAUDE_COMMON.md`
> explicitly records an approved override.

## 1. Purpose

Securely discovers, authorizes and executes tools through a
framework-neutral contract.

## 2. Runtime position

``` text
Runtime API -> Agent Harness (central engine) -> Tool Runtime through Panasa contract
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

-   Tool descriptors
-   Per-agent allowlists/action checks
-   MCP SSE/HTTP/stdio
-   HTTP/OpenAPI/function/internal adapters
-   Secret resolution at execution
-   Timeout/retry/idempotency/circuit breaker
-   Bounded sanitized results

## 4. Non-responsibilities

-   Credentials in prompts
-   LLM authorization
-   Composio enterprise runtime
-   Factory OAuth UI ownership

## 5. Primary contract

`ToolProvider.list_tools/execute -> ToolResult`

Cross-module models come from `panasa-agent-contracts` using Pydantic v2
/ Python Protocols. Do not import another capability's concrete
internals. Do not leak LangGraph-specific objects into shared contracts.

## 6. High-level flow

``` text
Harness -> deterministic auth -> Tool Runtime -> SecretProvider + adapter -> customer/external system -> bounded result -> Context
```

## 7. Repository structure

``` text
panasa-tool-runtime/
├── pyproject.toml
├── src/tool_runtime/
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

Preserve MCP, OAuth connections, built-in skills, Lambda/HTTP tools,
default-deny egress, no-Composio, tool tests and conditional IaC.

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

Allow/deny, MCP transports, OAuth secret ref, retry, idempotency, large
result, injection in tool output, egress, redaction. Also require
contract compatibility, fault injection, security negative tests,
telemetry redaction, legacy parity and integrated runtime-image tests.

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


## 14. Explicit tool-policy enforcement — Ver3 alignment (2026-10-09)

Documentation alignment; not implementation evidence.

Execution fails closed when the policy is absent or invalid. Before
every invocation, resolve:

-   the authenticated actor (`SecurityContext`) and agent identity and
    version;
-   tool and operation;
-   resource/data scope;
-   risk level and approval status;
-   applicable customer policy.

HIGH and DESTRUCTIVE actions require HITL and State; neither
`auto_approve` nor `requires_human_approval: false` bypasses this. An
approved call runs only if `approved_call_matches(decision, call)` holds
(F-6). MCP, API, Lambda and database adapters share this one
enforcement boundary. Log the decision and correlation id, never
secrets or payloads.

**Current contract (Phase 3, `config/agent_definition.py`):**
`ToolPolicy(tool_name, allowed=True, risk=LOW, requires_human_approval,
scope)`. A bound tool without a policy is denied. A policy entry that
names only the tool currently means "allowed, LOW risk", and there is no
operation, data scope or review record. The proposed extension (contract
draft.4) is in `docs/architecture/proposals/PHASE3_1_AND_POLICY_DECISIONS.md`
§3. This hardening is **mandatory before any Harness tool execution** (it does not block the Phase 4 LangGraph adapter). The Factory or wizard may generate **proposed** policies for review;
tool selection alone grants no permission (V3-D1, DT-23).
