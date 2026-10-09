# Human-in-the-Loop (Runtime)

> **Repository:** `panasa-hitl`\
> **Status:** Modular extraction from the existing Panasa Agent Factory.
> Existing functionality remains mandatory unless `CLAUDE_COMMON.md`
> explicitly records an approved override.

## 1. Purpose

Pauses a running agent for a human decision and safely resumes from
durable state.

## 2. Runtime position

``` text
Runtime API -> Agent Harness (central engine) -> Human-in-the-Loop (Runtime) through Panasa contract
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

-   Review request schema
-   Reviewer notification
-   Approve/reject decision
-   Timeout/escalation
-   Resume event bound to run/checkpoint

## 4. Non-responsibilities

-   CI/CD Stage-5 approval
-   Factory release approval
-   Authorization replacement

## 5. Primary contract

`HITLProvider.request_review/resolve`

Cross-module models come from `panasa-agent-contracts` using Pydantic v2
/ Python Protocols. Do not import another capability's concrete
internals. Do not leak LangGraph-specific objects into shared contracts.

## 6. High-level flow

``` text
Harness/Guardrail/Recovery -> checkpoint -> reviewer -> scoped decision -> resume -> State -> Harness
```

## 7. Repository structure

``` text
panasa-hitl/
├── pyproject.toml
├── src/hitl/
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

Preserve runtime human-loop and Step Functions/SNS-style paths. Runtime
HITL is separate from mandatory customer deployment/config approval.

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

Approve, reject, timeout, unauthorized reviewer, duplicate/stale
decision, notification failure, long-wait resume, audit. Also require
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


## 14. Deterministic risk-based HITL policy (approved 2026-10-09)

Specification only; nothing is implemented. See `11_EVALUATION_ENGINE.md` §15.5 and §15.8.

**Mandatory approvals (cannot be bypassed).** These always require human approval, whatever any confidence or evaluation score says:
- HIGH/DESTRUCTIVE tool operations (by effective risk);
- operations under a migration exception;
- `requires_human_approval: true`;
- security controls.

No score can lower, skip or auto-approve them. Approval stays bound to the exact call (`approved_call_matches`).

**Additional, risk-based triggers.** `HITLSettings.trigger_conditions` and `threshold` (existing Agent Definition fields) are evaluated by a **deterministic policy**: fixed conditions and thresholds from the approved definition. Inputs are:
- calibrated confidence (`11` §15.5);
- guardrail outcomes and scores;
- tool effective risk;
- configured business conditions (e.g. a decision outcome field in structured output).

An LLM never decides whether review is required.

**Direction of effect.** Signals can only **add** review, never remove a mandatory one.
- Low or **missing** confidence, an uncalibrated signal, or missing evidence is treated as "review required" where the agent's policy uses confidence. It never means "safe to proceed".
- High confidence never skips a mandatory approval.

**Audit.** Every trigger decision records the policy id/version, the inputs by reference (signal source, calibration-map version, values rounded) and the outcome. Content is excluded.

**Tests:**
- mandatory approvals still required at confidence 1.0;
- missing or uncalibrated confidence triggers review where configured;
- deterministic decisions for identical inputs;
- audit record contents.
