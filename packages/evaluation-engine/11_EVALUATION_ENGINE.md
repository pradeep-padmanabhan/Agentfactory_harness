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


## 15. Evaluation framework specification (approved 2026-10-09)

Specification only; nothing here is implemented. It does not change Core contracts (§15.10 lists future contracts) and is separate from draft.4 and Phase 4. Open decisions EV-D1..EV-D4 and conflicts EV-C1..EV-C3 are in `DECISIONS_AND_CONFLICTS.md`.

### 15.1 Principles

1. **Framework-independent.** RAGAS, LLM-judge libraries and Langfuse are **optional adapters** behind Panasa contracts. None is a runtime-image or runtime-core dependency. A customer deployment works with all of them disabled.
2. **Off the request path.** Detailed evaluation runs in pre-deployment jobs or asynchronous production jobs. The request path only emits signals it already produces (structured-output fields, guardrail scores, trace metadata).
3. **Customer infrastructure only.** Datasets, samples, judge calls, results, feedback and calibration data stay in customer-controlled compute and storage (§15.9).
4. **Deterministic gates.** Thresholds are configuration, results are evidence, and decisions are deterministic. An LLM never authorizes a deployment or a tool call.
5. **Fail safe without evidence.** A missing metric, signal or job result never counts as a pass (§15.8).

### 15.2 Capabilities and ownership

| Capability | Phase | Owner | Integration |
|---|---|---|---|
| RAGAS for RAG quality | Pre-deployment gate; sampled production | Evaluation | Optional adapter (§15.3) |
| LLM-as-a-Judge (answer quality, correctness, rubric scores) | Offline / sampled only | Evaluation | Optional adapter (§15.4) |
| Confidence probing and calibration | Offline calibration; runtime consumes calibrated signals | Evaluation (calibration); HITL and Guardrails consume | §15.5 |
| Golden datasets and regression testing | Pre-deployment gate | Evaluation | Built-in (§15.6) |
| Tool-call and workflow (trajectory) accuracy | Pre-deployment; sampled production | Evaluation, using Observability traces | Built-in metrics |
| Groundedness / hallucination (RAG and non-RAG) | Offline / sampled | Evaluation. The synchronous runtime check is Guardrails (`08` §15) | Built-in + optional adapter |
| Human feedback | Production (asynchronous) | Evaluation; runtime API endpoint subject to EV-D2 | §15.7 |
| Pre-deployment gate + post-deployment monitoring | Both | Evaluation; Observability supplies production data | §14 |

**Workflow accuracy metrics:**
- tool selection;
- argument validity against the input schema;
- step order against an expected trajectory;
- orchestrator routing correctness;
- delegation depth within limits;
- HITL compliance (approval obtained whenever policy required it);
- recovery behaviour after tool errors.

All are computed from sanitized traces and golden expectations, not by re-running the agent where avoidable.

### 15.3 RAGAS (legacy F4 preserved exactly)

Metric set, thresholds and gate behaviour are identical to legacy F4 (`LEGACY_CLAUDE_FULL_UNMODIFIED.md` F4, supersedes §28/A6) and the legacy code (`app/modules/evaluation/models.py:25-36`, `gate.py`).

| Metric | Threshold | Blocks deployment |
|---|---|---|
| `faithfulness` | 0.70 | yes |
| `answer_relevancy` | 0.75 | yes |
| `context_precision` | 0.60 | yes |
| `context_recall` | 0.65 | yes |
| `noise_sensitivity` | 0.65 | yes (**legacy defect EV-C2**) |
| `groundedness` | 0.75 | no (advisory) |
| `citation_accuracy` | 0.70 | no (advisory) |

**Gate rules:**
- RAGAS runs only when the knowledge base is enabled **and** a test dataset exists; otherwise the evaluation stage is **SKIPPED**, not FAILED.
- A blocking metric below its threshold → deployment `BLOCKED`, reason `ragas_threshold_failed`, with the failing metrics listed.
- Advisory metrics are recorded and reported; they become blocking only when configuration explicitly enables it.
- Tenant administrators may customise per-metric thresholds (legacy §28 UI).
- `answer_correctness` (legacy §28, 0.70, needs ground truth) is not in the F4 normalized set. It may be tracked as an advisory metric only.
- **EV-C2 (recorded as a defect, 2026-10-09):** the legacy gate blocks `noise_sensitivity` below 0.65, while RAGAS documents that lower is better for this metric. Before RAGAS adoption:
  - confirm the metric's direction for the pinned RAGAS version;
  - prepare corrected regression tests (each `MetricSpec` carries an explicit direction);
  - do **not** silently migrate existing customer thresholds; any correction is a reviewed, customer-visible change.

**Integration rules:**
- RAGAS runs inside the customer evaluation job, configured to use the customer's models through the approved model boundary.
- **Telemetry:** verified 2026-10-09 in the RAGAS source (`src/ragas/_analytics.py`, main branch). RAGAS sends usage events **by default** to `https://t.explodinggradients.com`. Events carry event type, a generated user id, RAGAS version, metric names, row counts, and LLM/embedding provider and model names. Tracking is disabled only when `RAGAS_DO_NOT_TRACK=true`.
- Before any production integration:
  - the adapter sets and asserts `RAGAS_DO_NOT_TRACK=true`;
  - evaluation jobs run under default-deny egress;
  - a test proves no outbound connection is made;
  - the setting is re-verified for the exact pinned RAGAS version.

### 15.4 LLM-as-a-Judge

**Rubric:**
- versioned rubrics, each with a stable id, criteria, scale and scoring instructions;
- the rubric version is stored with every score.

**Judge model:**
- reached through the LiteLLM boundary using the customer's approved providers (currently `bedrock`, `azure_openai`, `self_hosted`);
- the judge model is a customer-approved, pinned choice, configurable per evaluation suite (EV-D1, approved);
- an external provider needs explicit customer approval and must satisfy data residency.

**Reliability:**
- judges are calibrated against human-labelled samples before their scores gate anything;
- agreement (e.g. Cohen's kappa or rank correlation) is reported;
- a judge below the agreement threshold is advisory only.

**Defences:**
- the agent output being judged is untrusted content, placed in an untrusted position with instructions not to follow it;
- position and verbosity bias are reduced by randomised order in pairwise comparisons and length-normalised rubrics.

**Never in the synchronous request path by default.**

### 15.5 Confidence probing and calibration

**Signal sources:**

| Source | Kind | Trust before calibration |
|---|---|---|
| Model-reported confidence (structured-output field, e.g. legacy `confidence`) | Self-report | **Never a trusted probability** |
| Token log-probabilities, where the provider exposes them | Model internal | Uncalibrated |
| Self-consistency (agreement across N samples) | Probe | Uncalibrated; **offline/sampled only** (costly) |
| Retrieval evidence (scores, coverage of claims by retrieved context) | Evidence | Uncalibrated |
| Guardrail classifier scores | Classifier | Uncalibrated |
| Judge scores | Evaluation | Calibrated only per §15.4 |

**Calibration (offline):**
- per agent version and signal source, fit a calibration map (e.g. isotonic or Platt scaling) on labelled golden/human data;
- report reliability curves and Expected Calibration Error;
- store the map as a versioned artifact referenced by the agent definition.

**Runtime use:**
- the runtime turns a raw signal into a probability **only through an approved calibration map** for that agent version and source;
- without one, the signal is "uncalibrated" and can only make the system **more** cautious (§15.8).

Confidence never lowers mandatory controls; see `10_HITL.md` §14.

### 15.6 Golden datasets and regression testing

- **Versioning:** datasets are versioned and immutable per version, each with a content hash, owner, provenance (source and collection method, consent/basis) and a creation record. A suite references `dataset_id@version`.
- **Privacy:** PII is redacted or synthesised before inclusion. Datasets are labelled with a data classification. Access is controlled through customer IAM. Retention follows customer policy, with deletion support.
- **Regression:**
  - each evaluation compares with the previous approved version's report on the same dataset version;
  - per-metric tolerance bands are configuration;
  - a blocking regression fails the gate;
  - targeted suites follow the change-impact rules (e.g. a prompt change → prompt/RAG suites; a tool change → tool and workflow suites).
- **Promoting production samples** into a golden dataset requires human review and redaction (§15.7).

### 15.7 Human feedback

- **Sources:**
  - end-user ratings and corrections (EV-D2: design approved; the runtime API endpoint is not introduced without a separate review);
  - HITL reviewer decisions and comments;
  - expert labelling of sampled runs.
- **Storage:** stored customer-local, linked by run and trace id; free text is redacted before storage.
- **Use:** feedback is a **label source** for calibration, judge agreement and golden-dataset candidates. It is never used automatically to change an agent; any change goes through a new version, evaluation and approval.

### 15.8 Missing signals or evidence (safe behaviour)

| Situation | Behaviour |
|---|---|
| Blocking gate metric missing or not computed | Gate **fails** (EV-C3, approved intentional change; the legacy gate passed a missing metric) |
| Evaluation job failed, timed out or hit its budget | Gate **incomplete = not passed**; never auto-pass |
| RAG agent without dataset | Stage **SKIPPED** (legacy F4), visible in the report; the customer approval step sees "not evaluated" |
| Confidence signal missing, or no calibration map | Treated as **low confidence**: may trigger review where policy says so; never reduces review |
| Judge unavailable | Judge metrics marked "not evaluated"; they don't count as pass |
| Production evaluation backlog | Sampling rate drops; security alerts and mandatory controls are unaffected |

### 15.9 Data residency, cost and latency

**Residency:**
- all evaluation compute, storage and judge calls are in customer infrastructure or approved providers;
- RAGAS telemetry is off (§15.3);
- Langfuse is customer-hosted only and default off (`12_OBSERVABILITY.md` §15);
- nothing is exported to Panasa;
- evaluation data is separate from operational telemetry, where the R30 allowlist still applies.

**Sampling:**
- a configured base rate;
- over-sampling of low-confidence, HITL, error, guardrail-triggered and high-risk-tool runs;
- deterministic sampling by run-id hash for reproducibility;
- PII redaction before a sample is stored.

**Budgets:**
- per-job token and cost caps, concurrency limits and wall-clock limits;
- reaching a limit stops the job as incomplete;
- monthly evaluation spend is reported.

**Cost reducers:**
- cheapest check first: deterministic and schema checks → small-model metrics → large judge only when needed;
- caching by (input hash, agent version, metric version);
- evaluating from stored traces rather than re-running the agent;
- targeted suites per change.

### 15.10 Future evaluation contracts (not draft.4)

To be proposed as a separate contract draft when this module is planned (EV-D4). Names are indicative.

| Contract | Purpose |
|---|---|
| `EvaluationSuite`, `EvaluationCase` | Suite of cases referencing `dataset_id@version`; no inline data |
| `MetricSpec` | Name, version, provider/adapter, threshold, direction (higher or lower is better), blocking/advisory, tolerance |
| `EvaluationReport` | Per-metric results, evidence references, blocking failures, skipped/not-evaluated items, comparison with the previous version |
| `EvaluationJob`, `SamplingPolicy`, `EvaluationBudget` | Asynchronous jobs, sampling and cost limits |
| `ConfidenceSignal`, `CalibrationMap` | Raw signal with source and calibration state; versioned calibration artifact |
| `HumanFeedback` | Rating/correction/label with run and trace linkage and a redaction state |
| `EvaluationResultSink` Protocol | Export of results (customer stores; optional Langfuse adapter) |
| Audit events | `evaluation.completed`, `evaluation.threshold_failed`, `feedback.recorded` |
| Agent Definition `evaluation` section | Suite references, threshold overrides, sampling, calibration-map references |

Note: the existing Core `EvaluationRequest`/`EvaluationResult` (per run) and §5's `evaluate(EvaluationSuite, AgentVersion) -> EvaluationReport` disagree. The future contract replaces both, and §5 is to be read as target intent.

### 15.11 Additional required tests

- F4 metric and threshold parity with legacy, including SKIPPED and advisory behaviour;
- RAGAS adapter: no outbound call and `RAGAS_DO_NOT_TRACK` asserted;
- judge rubric versioning and calibration agreement;
- calibration maps (reliability, ECE) and refusal to use uncalibrated signals as probabilities;
- missing-evidence rules (§15.8);
- dataset versioning, hashing and redaction;
- sampling determinism;
- budget stops;
- feedback redaction;
- workflow-accuracy metrics on golden trajectories.
