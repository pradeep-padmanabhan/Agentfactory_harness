# Evaluation Engine

> **Repository:** `panasa-evaluation-engine`\
> **Status:** Modular extraction from the existing Panasa Agent Factory.
> Existing functionality remains mandatory unless `CLAUDE_COMMON.md`
> explicitly records an approved override.

## 1. Purpose

Measures quality, grounding, tool behavior, safety, regression, latency
and cost for release gates and optional sampled runtime evaluation.

## 2. Runtime position

``` text
Runtime API -> Agent Harness (central engine) -> Evaluation Engine through Panasa contract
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

-   Golden datasets
-   RAGAS for RAG
-   Task success for non-RAG
-   Tool selection/argument accuracy
-   Safety/injection evaluation
-   Regression comparison
-   Latency/token/cost thresholds

## 4. Non-responsibilities

-   Production authorization
-   Always-on LLM judging
-   Universal hardcoded thresholds

## 5. Primary contract

`EvaluationProvider.evaluate(EvaluationSuite, AgentVersion) -> EvaluationReport`

Cross-module models come from `panasa-agent-contracts` using Pydantic v2
/ Python Protocols. Do not import another capability's concrete
internals. Do not leak LangGraph-specific objects into shared contracts.

## 6. High-level flow

``` text
Agent version/config -> applicable suite -> metrics -> threshold/tolerance -> evidence -> approval gate
```

## 7. Repository structure

``` text
panasa-evaluation-engine/
├── pyproject.toml
├── src/evaluation_engine/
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

Preserve RAGAS datasets/metrics/thresholds/history, targeted tests and
reports. Non-RAG agents use appropriate task/tool/safety checks.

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

RAGAS/non-RAG, golden set, thresholds, tolerance, regression, tool
accuracy, safety blocker, latency/cost. Also require contract
compatibility, fault injection, security negative tests, telemetry
redaction, legacy parity and integrated runtime-image tests.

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


## 14. Pre-deployment and production evaluation — Ver3 alignment (2026-10-09)

Documentation alignment; not implementation evidence.

Pre-deployment evaluation (regression, safety, RAG, task success)
remains an activation gate, followed by mandatory customer human
approval. After activation, support customer-controlled asynchronous or
sampled evaluation of:

-   quality and grounding;
-   drift;
-   tool behaviour;
-   policy violations.

By default, production evaluation must not add synchronous LLM calls to
latency-sensitive execution. Evaluation datasets, results and audit
records stay customer-local unless the customer explicitly approves
otherwise.

**Contract gap (V3-D4).** `contracts/evaluation.py` defines only a
per-run `EvaluationRequest`/`EvaluationResult`. Sampled production
evaluation still needs these contracts, to be proposed when this
module is planned:

-   sampling policy;
-   dataset provenance and PII redaction;
-   asynchronous job;
-   thresholds and rollback-trigger signal;
-   evaluation audit events.

It is not a Phase 4 prerequisite.
