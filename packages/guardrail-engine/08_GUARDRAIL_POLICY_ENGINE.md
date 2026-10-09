# Guardrail / Policy Engine

> **Repository:** `panasa-guardrail-engine`\
> **Status:** Modular extraction from the existing Panasa Agent Factory.
> Existing functionality remains mandatory unless `CLAUDE_COMMON.md`
> explicitly records an approved override.

## 1. Purpose

Enforces runtime safety/content policies and deterministic preconditions
around model/tool execution.

## 2. Runtime position

``` text
Runtime API -> Agent Harness (central engine) -> Guardrail / Policy Engine through Panasa contract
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

-   Input/output safety
-   Prompt-injection hooks
-   PII masking policy
-   Topic/content packs
-   Pre-tool policy checks
-   Cloud guardrail adapters

## 4. Non-responsibilities

-   Prompt as security boundary
-   LLM-only authorization
-   Secret storage
-   CI/CD customer policy gate

## 5. Primary contract

`GuardrailProvider.check_input/check_tool/check_output -> GuardrailDecision`

Cross-module models come from `panasa-agent-contracts` using Pydantic v2
/ Python Protocols. Do not import another capability's concrete
internals. Do not leak LangGraph-specific objects into shared contracts.

## 6. High-level flow

``` text
Request -> deterministic scope -> input guard -> model/plan -> pre-tool guard -> output guard -> audit
```

## 7. Repository structure

``` text
panasa-guardrail-engine/
├── pyproject.toml
├── src/guardrail_engine/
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

Preserve guardrail packs, topic filters, runtime HITL triggers,
configured BERT/Bedrock/LLM chain, default-deny egress and KB ingestion
protections.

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

PII, injection, blocked topic, deterministic denial, tool denial, output
violation, fail-closed, audit. Also require contract compatibility,
fault injection, security negative tests, telemetry redaction, legacy
parity and integrated runtime-image tests.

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


## 14. Guardrails vs tool authorization — Ver3 alignment (2026-10-09)

Documentation alignment; not implementation evidence.

Content safety, prompt-injection checks and PII handling are separate
from deterministic tool authorization. A model or guardrail approval is
not permission to call a tool. The Tool Runtime enforces tool policy
again before execution, including after retry or resume
(`05_TOOL_RUNTIME.md` §14). A missing policy, invalid scope, or missing
mandatory HITL/State fails closed.


## 15. Runtime hallucination check vs offline groundedness (approved 2026-10-09)

Specification only; nothing is implemented.

**Two separate controls:**
- **Runtime check (this module):** the legacy `hallucination_check` output-guardrail flag. It runs synchronously and cheaply, and its outcome is ALLOW/BLOCK/TRANSFORM. It uses only checks that fit the latency budget, such as claim-to-retrieved-context overlap for RAG answers, schema checks or a lightweight classifier. It is not a full LLM judge by default.
- **Offline evaluation (`11_EVALUATION_ENGINE.md` §15):** groundedness and hallucination metrics (RAGAS faithfulness and groundedness; judge-based claim verification for non-RAG agents), computed on golden datasets or production samples.

**Rules:**
- Runtime guardrail scores are **uncalibrated signals** unless an approved calibration map exists (`11` §15.5). They may trigger review (`10_HITL.md` §14) but are never treated as a trusted probability.
- If the runtime check can't run (classifier unavailable, no retrieved context to compare), the outcome follows the guardrail's configured fail-closed or review behaviour. It is never a silent pass for a policy that requires the check.
- A content guardrail never grants tool permission (§14).
