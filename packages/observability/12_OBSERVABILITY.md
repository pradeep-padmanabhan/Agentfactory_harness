# Observability & Audit

> **Repository:** `panasa-observability`\
> **Status:** Modular extraction from the existing Panasa Agent Factory.
> Existing functionality remains mandatory unless `CLAUDE_COMMON.md`
> explicitly records an approved override.

## 1. Purpose

Provides framework-neutral traces, metrics, logs and immutable audit
hooks while enforcing data residency and sanitization.

## 2. Runtime position

``` text
Runtime API -> Agent Harness (central engine) -> Observability & Audit through Panasa contract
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

-   OpenTelemetry conventions
-   Loop/model/tool/RAG/HITL/retry telemetry
-   Latency/tokens/cost/result size
-   Redaction
-   Customer exporter adapters
-   WORM audit contract

## 4. Non-responsibilities

-   Panasa telemetry by default
-   Mixing Factory and Agent observability
-   Raw sensitive content in operational telemetry

## 5. Primary contract

`TelemetryProvider.span/event/metric; AuditProvider.write`

Cross-module models come from `panasa-agent-contracts` using Pydantic v2
/ Python Protocols. Do not import another capability's concrete
internals. Do not leak LangGraph-specific objects into shared contracts.

## 6. High-level flow

``` text
Runtime modules -> sanitized OTel/audit -> customer collector/log/trace/WORM; optional customer-hosted integrations
```

## 7. Repository structure

``` text
panasa-observability/
├── pyproject.toml
├── src/observability/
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

Preserve Trace Viewer, AWS defaults where used, optional customer
Langfuse/OTel, transcript/report/log separation, telemetry allow/block
fields and full audit.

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

Span hierarchy, attributes, redaction, disabled exporter, customer
endpoint, trace correlation, WORM audit, load. Also require contract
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


## 14. Production telemetry and evaluation handoff — Ver3 alignment (2026-10-09)

Documentation alignment; not implementation evidence.

Observability records operational facts:

-   latency and errors;
-   token and cost budgets;
-   policy decisions and tool use;
-   HITL and rollback signals.

Evaluation judges response and task quality. Support sanitized,
customer-local sampling correlated to evaluation jobs by id, with
access controls and a retention policy. Follow R30/R45/R46: the
allowlist redaction in `telemetry/redaction.py` applies, and there is
no automatic Panasa telemetry export. Alert on security failures and
production regressions.


## 15. Evaluation export and Langfuse (approved 2026-10-09)

Specification only; nothing is implemented. See `11_EVALUATION_ENGINE.md` §15.

**Evaluation result export.**
- Evaluation results leave the Evaluation module only through an `EvaluationResultSink` Protocol (future contract, `11` §15.10).
- The default sink is customer storage.
- Exports carry scores, metric/rubric versions, dataset versions, run/trace ids and pass/fail. They never carry raw prompts or responses unless the customer explicitly enables content export to a customer-hosted backend.

**Langfuse (optional adapter):**
- **Default off.** Enabled only when **both** the customer platform setting and the agent's setting allow it (EV-C1, resolved 2026-10-09). The legacy per-agent `langfuse_enabled: True` default never enables Langfuse alone.
- **Customer-hosted only.** A Langfuse endpoint outside the customer's approved infrastructure (e.g. Langfuse Cloud) is refused unless the customer explicitly approves that egress.
- **Credentials:** come from the customer secret store, never from the definition or logs.
- **Content:** traces exported through the adapter follow the same redaction rules as OpenTelemetry spans (R30). Evaluation scores may be attached to traces by trace id.
- **No dependency:** Langfuse is not a runtime-image or runtime-core dependency; the adapter is packaged separately.
- **Failure:** a Langfuse outage never affects request handling or evaluation results. Exports are dropped or queued with bounded memory, and an operational metric records the loss.

**Trace data for workflow evaluation.**
- Trajectory metrics (`11` §15.2) are computed from sanitized spans: step names, tool names, operation, outcome, approval status, latency, tokens and cost.
- Content needed for groundedness or judge evaluation comes from the customer-local sampling store, not from operational telemetry.

**Correlation.** Every evaluation record references `run_id`, `trace_id`, agent version and definition hash, so production quality can be traced to the exact approved configuration.
