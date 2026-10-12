# PANASA AGENT FACTORY --- COMMON MODULAR ARCHITECTURE (CLAUDE.md)

> **Purpose:** Cross-repository implementation contract for modularizing
> the EXISTING Agent Factory without deleting any original capability.
> Read this file, the assigned module guide and
> `LEGACY_CLAUDE_FULL_UNMODIFIED.md` before implementation. Original
> source is preserved byte-for-byte as supplied (text). This document
> describes the requested target architecture; it does not claim that
> the legacy implementation already meets it.

## 1. Architecture boundary and operating modes

**Product:** Panasa engineers develop React UI, Python FastAPI control
plane, central Python Harness and independent capability packages.
Panasa CI builds/tests/scans/signs a generic runtime image and approved
UI/API artifacts. Product release is delivered to the customer's
environment; UI, API, registries, capability packages, customer model
accounts, secrets, knowledge bases, logs, data and agent deployments run
inside customer-controlled infrastructure. Optional prototype mode
deploys the SAME product to Panasa-owned AWS for development only; it
must not silently enable Panasa access to enterprise workloads. No
enterprise customer payload, secret, transcript or telemetry goes to
Panasa by default.

**Three distinct deployables:** (1) React UI; (2) FastAPI factory
control plane; (3) generic modular Python agent-runtime image, reused by
independently deployed agents. The pre-integrated capability packages
are installed in the approved runtime image and available when the
customer installs the Factory; they are not deployed as separate network
services by default. `AGENT_ID` + `TENANT_ID` + immutable config/runtime
references determine each deployed agent. Each agent is created later,
not by rebuilding all modules. No new image is needed for config-only
agent creation. Agent-specific infrastructure is generated on demand via
cloud adapters and customer-owned IaC.

**Core execution hierarchy:** Request/API -\> Agent Harness (central
engine) -\> typed capability contracts -\> independently owned Context,
Memory, Planning, Tool Runtime, RAG, Recovery, Guardrails, State, HITL,
Evaluation and Observability packages. Evaluation and Observability are
supporting/cross-cutting, not unconditional LLM steps. LangGraph is the
SELECTED runtime framework; no selection exercise is required. Implement
one LangGraph adapter behind stable Panasa contracts; do not expose
framework-specific APIs in cross-module contracts. LiteLLM model router
and customer-approved provider credentials live inside customer
environment.

**Modular monolith vs microservices:** Module independence means source
ownership, versioning, package boundaries, contract tests and CI release
independence. Default integration is IN-PROCESS within the generic
runtime image, avoiding per-capability network hops. Optionally extract
a module to a service ONLY after measured independent scaling, isolation
or lifecycle needs, using the same contracts with transport adapters.
Per-agent runtime deployment is distinct from per-module deployment.

## 2. Development repositories and approved artifact flow

-   `panasa-agent-builder-ui`: React UI; preserve existing wizard,
    settings, agent edit/clone, runs, reports, prompt and tool/KB
    workflows.
-   `panasa-agent-builder-runtime`: FastAPI factory control plane;
    preserve existing API routes, registry, import, Git integration,
    change-impact engine, schedules, connectors, OAuth, deployment
    orchestration, telemetry and audit.
-   `panasa-agent-harness` and each `panasa-<capability>`: independent
    Python package repository with `pyproject.toml`, `src/`,
    `tests/unit`, `tests/contract`, `tests/integration`, `docs/`,
    changelog and semantic version. A monorepo is an acceptable later
    governance choice only if independently testable packages and owners
    remain intact.
-   `panasa-agent-runtime`: integration/build repo with LOCKED approved
    module versions, runtime FastAPI entrypoint, framework adapter,
    LiteLLM and packaging tests. Only this integration produces the
    generic runtime image. No runtime downloads or installs unapproved
    packages.
-   `panasa-agent-contracts`: shared Pydantic/Protocol interfaces and
    schema versioning. Avoid circular dependencies between module
    packages.
-   `panasa-cloud-adapters`: cloud-neutral deployment spec +
    AWS/Azure/GCP/on-prem implementation and IaC generation; customer
    policies and cloud-specific integrations selected at deploy time.

**Private package registry:** Panasa-controlled private Python package
index/artifact repository (e.g. AWS CodeArtifact, private PyPI, or
customer-approved equivalent). Source remains in Git; CI publishes
signed/versioned wheels; runtime integration resolves pinned wheels and
builds one scanned/signed image. Customer receives signed
images/bundles, not mandatory runtime access to Panasa's package
registry.

## 3. Product release and transfer to customer

Panasa product CI: unit + contract + integration tests -\>
SAST/secret/dependency/license scans -\> IaC template scans -\>
container scans -\> generate SBOM -\> sign image/provenance -\> publish
immutable version and release manifest. Transfer options:
customer-initiated pull from Panasa private registry OR signed offline
bundle for air-gapped customers. Customer verifies signature, SBOM,
approved versions and license, mirrors to customer-private registry (AWS
ECR, Azure ACR, GCP Artifact Registry or on-prem). Bootstrap
customer-owned UI, API, generic runtime image and supporting services;
do NOT start a business agent merely because the image is imported.

Image-signature enforcement (2026-10-12; supersedes the legacy F11
statement that "ECR policy enforces signatures before pull", which remains
unedited in `docs/legacy/LEGACY_CLAUDE_FULL_UNMODIFIED.md` by rule): AWS ECR
and ECS do NOT verify image signatures natively. Enforcement is
customer-controlled: the customer pipeline verifies the Panasa signature and
SBOM of the release digest and re-signs it with a customer KMS key; ECS task
definitions reference images by digest only; IAM/SCP restricts
`ecr:PutImage`, `ecs:RegisterTaskDefinition`, `ecs:CreateService` and
`ecs:UpdateService` to the pipeline role; a scheduled detective check verifies
the signatures of running digests. See `P0_PHASE4A4A_RESOLUTIONS.md` §2.

Support: customer-approved time-bound access only when explicitly
enabled; otherwise customer shares sanitized diagnostic bundles. Offline
license validation supported. No Panasa telemetry endpoint enabled by
default.

## 4. Agent Definition and runtime activation

React UI -\> FastAPI validates and versions Agent Definition (prompt
version/variables, selected capabilities, model/provider policy,
tools/MCP/skills, KB, memory, guardrails, output schema, HITL, budgets,
schedules/triggers, A2A references, audit, evaluation). Secret VALUES
are written directly to customer Secrets Manager or Vault through
customer-side APIs; definitions store only references. API performs
deterministic change-impact analysis and chooses a release path:

**A. Config-only change** (prompt, allowed parameter, safe config):
immutable version -\> policy/config validation -\> relevant
golden-set/safety/RAGAS evaluations -\> mandatory customer human
approval -\> atomically activate new config for that agent; no
Terraform, new image or downtime for unrelated agents. If a changed
setting requires infrastructure, use B.

**B. New agent / infrastructure / custom code change:** generate
versioned config + deployment spec + cloud-specific IaC + customer CI
workflow + runtime digest -\> customer Git PR/pipeline -\> all SIX
customer-owned gates below -\> deploy/health/activate. If new custom
code or dependencies, build a new approved runtime/tool artifact with
full applicable security scanning; otherwise reuse the verified generic
image and SBOM.

## 5. Six customer-owned CI/CD gates (infrastructure path)

1.  **Security:** Semgrep/Bandit SAST for new code, TruffleHog secret
    scan, dependency/license checks (Safety/Trivy as appropriate),
    Trivy/Grype container verification, Syft SBOM creation/verification,
    generated config and supply-chain policy. Unchanged signed image:
    verify existing evidence; re-scan as customer policy requires.
2.  **Terraform:** fmt, init, validate, Checkov/tfsec, IAM least
    privilege, encryption, networking and provider-specific equivalents
    for Azure/GCP/on-prem.
3.  **Customer Security & Compliance Policy:** customer-owned
    policy-as-code (tags, approved services, customer-managed keys, data
    residency, network/egress, quotas, regulatory requirements).
    PASS/BLOCK, never called 'Panasa Policy'.
4.  **RAGAS & AI Evaluation:** RAG metrics when RAG enabled; otherwise
    task success/tool accuracy, prompt-injection/guardrail,
    golden-dataset and regression checks. Customer configures
    thresholds, sample sizes, tolerances and mandatory safety blockers.
5.  **Customer Human Approval:** review IaC plan/diff, scan evidence and
    evaluations in customer pipeline; no automatic Terraform apply in
    the customer-approved six-stage flow.
6.  **Apply & Activate:** customer pipeline applies saved approved plan,
    mirrors/imports image if needed, deploys independent agent compute,
    verifies health, secrets access, guardrails and smoke tests, enables
    monitoring and activates only the new agent version. Previous
    version remains serving until success.

**Important legacy conflict:** original source F1/F5 mandates NO manual
approval and auto-apply; latest user-approved architecture explicitly
REQUIRES Stage 5 human approval for infrastructure deployments. This is
a documented architectural change, not a silent reinterpretation.
Existing automated security gates remain. Customer human approval is
REQUIRED for production config-only activation as well as infrastructure
deployment. Config-only changes still skip Terraform. Runtime HITL is
separate.

## 6. Customer-side execution, security and lifecycle

Cloud provider/target selector is ABOVE execution adapters: AWS ECS
Fargate or Lambda; Azure Container Apps/Functions; GCP Cloud Run;
on-prem Kubernetes. Compute choice depends on duration, concurrency and
pause/resume. Lambda is for bounded short-lived invocations;
long-running and HITL work checkpoints state, emits a resume event and
waits outside the Lambda invocation (e.g. Step Functions or queue +
durable state). Cloud-managed guardrails, queues, memory, vector storage
and keys are provisioned within customer-approved accounts. Agent
packages invoke these via adapters; packages themselves are not
individually provisioned cloud services.

Customer-only: PII masking before model calls, prompt-injection defense
including ingestion-time KB checks, per-agent tool allowlists and secret
scope, default-deny egress, private endpoints when available,
tenant/agent isolation, customer-managed keys, tamper-resistant S3
Object Lock/WORM or equivalent audit, trace/log sanitization and
customer-owned model credentials. External model APIs require explicit
customer egress approval; a customer account does not by itself
guarantee zero third-party egress.

Runtime version pinned by image DIGEST per agent; configuration and
deployment spec immutable per version. Compatible upgrades via signed
bundle + validation + canary/blue-green per-agent rollout; rollback to
previous image/config and checkpoint schema where compatible. Do not
restart other agent deployments on a single-agent change. Optional
shared runtime requires demonstrable logical isolation and explicitly
documented blast radius.

## 7. Preserve existing functionality (migration rule)

The full original 8,734-line guide is retained in
`LEGACY_CLAUDE_FULL_UNMODIFIED.md` as the functional baseline, including
its API/schema/code samples, A2A/nested orchestrators,
automation/triggers, MCP, OAuth, prompt generation, memory, output
schema, RAGAS, skills, transcripts, reports, Langfuse/OpenTelemetry,
Task Planner, KB import/ingestion, agent edit/clone, security sprint
requirements, rate limiting, API keys and documented bugs. Do not delete
an existing endpoint, data field, skill, feature, audit event or
security rule during modularization. Implement compatibility wrappers
and contract tests; every move requires a feature-by-feature parity
check in `FEATURE_PRESERVATION_MATRIX.md`.

**Known unresolved source gap:** original Section 33--38 explicitly says
missing; do not invent these requirements. Recover the original source
before claiming full historical coverage.

## 8. Required acceptance gates across every module

-   Each module has Protocol/Pydantic contract and compatible version;
    no direct import of another module's concrete internals.
-   Unit, contract, integration, fault-injection, security and
    performance tests appropriate to its responsibility.
-   Every existing feature mapped to an owner and parity test; no
    functional deletion.
-   Customer-controlled stores/secrets/providers via adapters; no Panasa
    runtime dependency.
-   Structured redacted telemetry, immutable audit hooks, idempotency
    and timeouts where applicable.
-   Runtime image built once from locked module releases; per-agent
    configuration does not mutate the image.
-   Performance budgets measured (p50/p95 and model/network breakdown),
    not guaranteed 2--3 seconds for arbitrarily long tool/RAG/HITL
    flows.

## 9. Implementation order

1.  Freeze contracts, feature matrix and security invariants; build
    integration test harness against original behavior.
2.  Extract Harness orchestration while retaining legacy adapters; then
    Context, Guardrails, State and Observability interfaces.
3.  Extract Memory, Tool Runtime, RAG, Planning, Recovery, HITL and
    Evaluation with parity tests.
4.  Integrate LiteLLM and the selected LangGraph adapter; do not build
    six interchangeable framework plugins.
5.  Cloud-neutral deployment spec, AWS adapter first using existing
    templates; add Azure/GCP/on-prem adapters without dropping AWS
    capabilities.
6.  End-to-end customer import, config-only updates, six-gate infra
    deployments, signed upgrades, rollback and long-running resume
    tests.

## 10. Approved decisions: framework and deployment approval

-   **LangGraph is selected**, not TBD. Harness remains Panasa's central
    execution boundary. Use LangGraph graph execution, checkpointing,
    interrupts and resume where appropriate without unnecessarily
    duplicating them.
-   **LiteLLM** remains the multi-model router, running inside
    customer-controlled infrastructure.
-   **Customer human approval is mandatory** before every production
    infrastructure deployment and every production config-only
    activation. Infrastructure changes pass all six stages; config-only
    changes pass configuration/security validation, applicable AI
    evaluations and human approval, without unnecessary Terraform.
-   **Fail closed:** bind approval to the exact immutable agent/config
    version, runtime digest, evaluation evidence and saved Terraform
    plan (when relevant). Changed artifacts invalidate approval.
    Timeout/rejection blocks release. Only customer CI/CD may apply the
    approved plan.
-   Deployment approval and runtime agent HITL are separate processes.

## 11. Source precedence and decisions

Latest explicitly agreed architecture in this guide takes precedence
ONLY for architecture changes it names; all other legacy
functionality/rules remain in force. For disagreements see
`DECISIONS_AND_CONFLICTS.md`; do not silently overwrite old
requirements. For full legacy details always inspect the original file,
not just this summary. \## 12. Modular runtime engineering standards (v3
clarification)

This section refines implementation boundaries only. It MUST NOT remove
or redesign legacy Agent Factory functionality.

### 12.1 Central Harness rule

The **Agent Harness is the central execution engine**. Context, Memory,
Planning, Tool Runtime, RAG, Recovery, Guardrails, State/Checkpoint,
HITL, Evaluation and Observability are independently developed
capability packages called through stable Panasa contracts. They are not
independent business microservices by default.

The generic runtime image contains the approved, pinned versions of
these packages. At agent creation time the customer does **not** rebuild
the Harness or capability packages for normal configuration. The Agent
Definition selects/configures capabilities already present in the
approved runtime. A new image is required only when runtime
code/dependencies change.

### 12.2 LangGraph boundary

LangGraph is selected as the execution framework. Use it for graph
execution, routing, checkpoint/interrupt/resume primitives where
appropriate, but keep framework-specific types behind the Panasa
Harness/framework adapter. Cross-module contracts remain Panasa-owned
Pydantic/Protocol contracts.

### 12.3 Tool abstraction

Tool integrations MUST go through the Panasa Tool Runtime contract. MCP
is one adapter/protocol, not the architecture itself. Native
HTTP/OpenAPI, customer Lambda/Function, internal service and approved
built-in skill adapters remain supported. Do not couple business tools
directly to LangGraph APIs.

### 12.4 Context efficiency

Do not place large raw tool responses, full documents or unbounded
conversation history into the model context. Context Manager owns token
budgets, relevance selection, compression/summarisation and references
to externally stored payloads. Tool Runtime and RAG return bounded
model-facing representations plus references/metadata where needed.

### 12.5 Security boundary

Prompts and LLM classifiers are not authorization boundaries.
Tenant/bank/resource authorization, tool permissions, secret access,
egress policy and high-risk business rules MUST be deterministic and
enforced outside the model. Secrets are resolved only at tool/provider
execution time and never inserted into model context.

### 12.6 RAG baseline

RAG remains capability-driven. Preserve existing KB and RAGAS
functionality. The RAG contract SHOULD allow vector retrieval,
metadata/permission filtering, lexical/hybrid retrieval and optional
reranking without forcing all agents to use them. Graph RAG is optional
only where relationship-heavy data justifies it.

### 12.7 Observability baseline

OpenTelemetry is the runtime-neutral instrumentation contract. Trace
agent loop steps, model calls, tool calls, RAG retrieval, HITL, retries,
latency, tokens and cost using sanitized metadata. Preserve the strict
separation between Factory/Builder observability and deployed-agent
observability. Customer-controlled backends such as Langfuse remain
optional.

### 12.8 Evaluation baseline

Evaluation is cross-cutting and not an unconditional runtime LLM step.
Preserve RAGAS for RAG agents and add/retain task-success,
tool-selection/argument accuracy, guardrail/prompt-injection,
regression, latency and cost evaluation as applicable. Production
activation remains subject to customer-configured gates and mandatory
customer human approval.

**Evaluation framework (approved 2026-10-09; specification, not
implemented).** Planned capabilities, all modular and optional per
customer deployment:
-   RAGAS, preserving the legacy F4 metrics, thresholds and
    blocking/advisory rules exactly;
-   LLM-as-a-Judge with versioned rubrics, offline or sampled only;
-   confidence probing with offline calibration; raw LLM self-reported
    confidence is never a trusted probability;
-   versioned golden datasets and regression testing;
-   tool-call and workflow (trajectory) accuracy;
-   human feedback as a label source;
-   groundedness evaluation for RAG and non-RAG agents.

RAGAS, judge libraries and Langfuse are optional adapters, never
runtime-image or runtime-core dependencies. Langfuse defaults to off and
is customer-hosted only. HITL decisions are deterministic; confidence
and evaluation signals can only add review and never bypass mandatory
security or tool-risk approvals. Missing evidence never counts as a
pass. Detailed evaluation stays off the synchronous request path, with
sampling, budgets and data kept in customer infrastructure. Details:
`11_EVALUATION_ENGINE.md` §15, `12_OBSERVABILITY.md` §15,
`10_HITL.md` §14, `08_GUARDRAIL_POLICY_ENGINE.md` §15.

### 12.9 Compatibility rule

Every extracted module MUST first inventory the related legacy behavior,
endpoints, schemas, configuration, IaC and tests. Implement a
compatibility adapter where necessary. No endpoint, field, skill, A2A
behavior, trigger, OAuth/MCP flow, output schema, audit event, security
control, telemetry rule or deployment behavior may disappear merely
because code is moved into a module.

## 13. Architecture alignment — Ver3 (2026-10-09)

> Merged from the Ver3 documentation pack as an addendum. Ver3 was
> authored on the pre-review baseline (`0b508d3`), so only its additions
> are merged; every earlier approved decision in this repository
> remains in force. This section describes target responsibilities, not
> implemented functionality. Implementation status is tracked in
> `FEATURE_PRESERVATION_MATRIX.md` ("Ver3 architecture-alignment
> traceability") and `DEFERRED_TEST_REGISTER.md`.

**Control plane vs execution runtime.** The **Agent Factory** (React UI
+ FastAPI control plane) is the customer-hosted control plane for the
agent lifecycle: create, configure, version, evaluate, approve,
package/deploy, monitor, roll back and retire. The **Agent Harness** is
the execution engine inside the deployed runtime: it loads only
approved, pinned Agent Definitions, coordinates capabilities, enforces
policies, executes approved model and tool calls, and emits
customer-local telemetry. **Runtime Core** (`packages/runtime-core`) and
**Agent Harness** (`packages/agent-harness`) remain separate packages;
neither provisions infrastructure or approves its own definition.
Control-plane approval (release/activation) and runtime HITL (per-action
approval during a run) are separate checks and never substitute for
each other.

**Model routing.** "Model Gateway / Router" in diagrams means the
existing **LiteLLM boundary** (`00_AGENT_RUNTIME_CORE.md` §10) and its
provider adapters. There is no second routing service. Supported
providers are exactly the three legacy providers — `bedrock`,
`azure_openai`, `self_hosted` (OpenAI-compatible endpoint) — matching
the legacy `PROVIDER_PREFIX` and the Phase 3 `ModelProvider` enum.
Claude models are reached through Bedrock (or a customer self-hosted
OpenAI-compatible endpoint), not as a separate provider. Any further
provider (for example direct OpenAI or Gemini, both mentioned in legacy
§54) is a candidate requiring an approved decision and tests. Model
fallback happens only when the approved definition names it
(`ModelSettings.fallback_model`, R38) and data-residency policy allows
it; never silently.

**Tool authorization.** Every tool call passes independent runtime
authorization (identity, agent, tool/action, scope, risk, HITL, audit)
before execution, including after retry or resume. Default-deny
remains: a missing or invalid policy denies the call. The wizard may
**propose** policies, but selecting a tool grants nothing. HIGH and
DESTRUCTIVE tools always require HITL and State (Phase 3,
`to_requirements`). Guardrail approval of content is never permission
to call a tool.

**Deployment and activation.** Customer-controlled deployment uses
signed, versioned artifacts and customer-owned CI/CD.
- *Config-only change:* new immutable definition version → validation
  (references, policies) → applicable evaluation → **mandatory customer
  human approval** → activation of the exact pinned version and hash.
  No Terraform and no image rebuild.
- *New agent or infrastructure change:* IaC generation → the six-stage
  customer pipeline (§5), including mandatory human approval → apply →
  activation of the pinned definition.

There is no automatic production apply or activation in either path.
Packaging per execution target (container, Lambda, on-prem) follows the
approved packaging decision (V3-D5 in `DECISIONS_AND_CONFLICTS.md`);
until it is decided, the default remains the single modular runtime
image of §1, and no target is claimed as supported without tests.

**Evaluation.** Evaluation is separate from runtime telemetry.
Pre-deployment evaluation (regression, safety, RAG, task success) gates
activation. After activation, production evaluation is customer-local,
asynchronous or sampled, and never adds a synchronous LLM-judge call to
latency-sensitive requests by default. Evaluation datasets, results and
audit records stay customer-local. No customer payload goes to Panasa
by default.

Proposal documents with PROPOSED status:
`proposals/AGENT_FACTORY_ARCHITECTURE_ALIGNMENT.md`,
`proposals/AGENT_FACTORY_SECURITY_DEPLOYMENT.md`.
