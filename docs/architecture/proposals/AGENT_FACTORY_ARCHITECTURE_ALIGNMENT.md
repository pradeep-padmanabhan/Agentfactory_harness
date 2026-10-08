# Panasa Agent Factory — Architecture Alignment Proposal

**Status:** PROPOSED — not an approved implementation change.
**Imported:** 2026-10-09 from the Ver3 documentation pack, with corrections from the repository review (marked *Corrected*).
**Baseline:** Phase 3 branch `p0/phase3-agent-definition`, commit `8b63efc`; approved documents `79713b2`.
**Precedence:** Approved records in `DECISIONS_AND_CONFLICTS.md`, `CLAUDE_COMMON.md` and `00_AGENT_RUNTIME_CORE.md` take precedence over this proposal.

## 1. Architectural boundaries

| Component | Responsibility | Boundary |
|---|---|---|
| Agent Factory (control plane) | Agent Builder UI, versioned definitions, validation, governance, approvals, release/deployment orchestration, rollback and retirement | Runs in the customer environment in the customer-hosted model; Panasa has no access to customer data |
| Runtime Core + Agent Harness (runtime/data plane) | Load the pinned definition; context, memory, planning, RAG, tool execution, guardrails, HITL, recovery; runtime telemetry | Executes only approved configuration and authorized actions. *Corrected:* two separate packages (`runtime-core`, `agent-harness`), not one "Runtime Core (Agent Harness)" |
| Model Router / Provider Adapters | Select the approved provider/model, apply budget, timeouts, permitted fallback, usage telemetry | *Corrected:* this is the existing LiteLLM boundary (`00` §10) with exactly three providers: `bedrock`, `azure_openai`, `self_hosted`. Others are candidates requiring a decision |
| Tool Policy Enforcement | Deny-by-default tool authorization, data scopes, high-risk approval, audit | Enforced at runtime; control-plane approval alone is insufficient |
| Customer deployment pipeline | Verify signatures, security scans, IaC plan, evaluations, approvals, deploy/activate | Customer-controlled credentials and infrastructure |

## 2. Conceptual flow

Panasa source → CI/tests/scans/SBOM → signed versioned release artifacts → customer-controlled pull or approved offline transfer → signature verification → customer-installed Factory control plane and runtime → approved pinned agent definition → model router and policy-controlled tools → customer data/services.

**Configuration-only update:**
1. Edit a new versioned definition.
2. Validate references and policies.
3. Run the applicable evaluation.
4. **Mandatory customer human approval.**
5. Activate the exact pinned version and hash.

No infrastructure rebuild. This is still a controlled activation and must support rollback.

**New agent or infrastructure change:**
1. Define the agent and target.
2. Generate IaC.
3. Run the customer pipeline's security, IaC and evaluation gates.
4. **Mandatory human approval.**
5. Apply the infrastructure.
6. Activate the pinned definition.
7. Verify and monitor.

## 3. Runtime module terminology

Rename the diagram label **Pre-installed Modules (in Generic Runtime Image)** to **Agent Harness / Runtime Modules**. Existing package names are kept; no code rename.

Runtime modules:
- context/prompt;
- memory;
- planning/task;
- RAG;
- tool runtime;
- guardrails;
- recovery/HITL;
- evaluation/observability adapters.

*Corrected:* deployment/target adapters (Lambda, ECS/EKS, on-prem) belong to the Factory's IaC & Deployment area (`00` §21). The runtime only has capability cloud adapters.

Packaging per target is decision V3-D5. Until it is approved, the single modular runtime image (CLAUDE_COMMON §1) is the default, and unsupported targets are marked planned.

## 4. Agent lifecycle ownership

**Factory owns:** Create → Configure → Test/Evaluate → Approve → Package/Deploy → Monitor → Rollback → Retire.

**Harness owns:**
- pinned configuration loading;
- request execution;
- runtime policy enforcement;
- state transitions;
- HITL suspension and resumption;
- recovery;
- telemetry.

The Harness does not provision infrastructure or approve its own definitions.

## 5. Model gateway/router

Use the existing LiteLLM provider abstraction. Selection inputs:
- approved model;
- capability;
- residency;
- latency and cost limits;
- explicitly allowed fallback (`ModelSettings.fallback_model`, R38).

Credentials come from the customer secret manager. No silent model switching.

*Corrected:* the three providers are confirmed in code (`ModelProvider` in `config/agent_definition.py`; legacy `PROVIDER_PREFIX`). Direct OpenAI and Gemini are candidates only.

## 6. Continuous evaluation

Keep pre-release evaluation gates, production monitoring and controlled asynchronous/sampled production evaluation separate. Define:
- dataset provenance;
- PII redaction;
- evaluation consent and data boundaries;
- thresholds;
- incident escalation;
- rollback triggers;
- cost limits.

Don't add a synchronous LLM-as-judge to latency-sensitive requests by default. The contract gap is V3-D4 (`11_EVALUATION_ENGINE.md` §14).

## 7. Open decisions

Tracked in `DECISIONS_AND_CONFLICTS.md` → "Ver3 architecture alignment":
- tool-policy authoring for wizard-created tools (V3-D1, critical);
- approval-reference verification (P3-F6);
- LD-3 delegation;
- DT-15, DT-19, DT-20, DT-21;
- packaging (V3-D5);
- customer-hosted licence validation model;
- production evaluation retention, sampling and response process (V3-D4).

## 8. Non-negotiable invariants

- Approved, pinned definitions only; hash integrity.
- Default-deny tools; high-risk HITL + State.
- No runtime dependency on Factory registry tables.
- No silent fallback to another definition.
- Legacy hash compatibility.
- Customer-owned secrets, data, infrastructure and logs.
- No unauthorized Panasa production access.

## 9. Required review evidence

For each proposal, identify:
- the existing implementation, file and test;
- the existing approved decision;
- the gap and its severity;
- backward compatibility;
- the change required;
- whether it belongs in a Phase 3 correction or a later phase.

Evidence as of 2026-10-09: `FEATURE_PRESERVATION_MATRIX.md` → "Ver3 architecture-alignment traceability".

## 10. Corrections to the end-to-end architecture diagram (2026-10-09)

| # | Diagram shows | Correction |
|---|---|---|
| D-1 | Model providers: AWS Bedrock, OpenAI, Claude, Gemini, Other LLMs | Show `bedrock` (incl. Claude), `azure_openai`, `self_hosted`; mark others "candidate — decision required" |
| D-2 | Lane 3A (configuration change): update → validate → evaluate → deploy | Insert **customer human approval** before "Deploy new configuration" (approved override) |
| D-3 | "Runtime Core (Agent Harness)" | "Runtime Core + Agent Harness" (separate packages) |
| D-4 | "Cloud Deployment Adapters" inside the Harness box | Move deployment/target adapters to the Factory "IaC & Deployment" box |
| D-5 | Pinecone, Oracle, SQL Server as data sources | Label as examples of customer-provided connectors, not supported integrations |
