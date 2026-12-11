# Decisions and conflicts — review with Mohan

| Topic | Original source | Latest requested design | Required action |
|---|---|---|---|
| Deployment approvals | F1/F5 remove PLAN_REVIEW and require auto-apply | Six-stage customer pipeline has human approval for infrastructure changes | RESOLVED: customer human approval required for production infrastructure and config-only changes; config-only skips Terraform |
| Factory placement | Legacy supports prototype Panasa AWS and enterprise customer AWS | Customer-hosted control plane and all modules preinstalled in customer VPC | Keep prototype mode isolated for internal testing; make enterprise customer-hosted canonical |
| Source code layout | Original two repos; generated agent runtime in builder tree | Separate team-owned Harness/capability repos + runtime integration repo | Extract incrementally with compatibility tests; no functional deletion |
| Framework | Legacy LangGraph-specific code paths | RESOLVED: LangGraph selected; LiteLLM retains multi-model routing | One LangGraph adapter behind Panasa contracts; no framework selection needed. Note (2026-10-08): the legacy code base contains **no** LangGraph code; the legacy runtime orchestration is hand-written |
| Cloud | Legacy AWS-specific Step Functions/DynamoDB/ECS templates | Cloud selector + AWS/Azure/GCP/on-prem execution/IaC adapters | Keep AWS implementation; add portable interfaces and new adapters incrementally |
| Image references | Legacy examples use `:latest` | Signed immutable image digest pinned per agent | Migrate deployment specs and add tested rollback |
| Model location | Some old diagrams imply Panasa model providers | Customer-owned model credentials/router; no business data through Panasa | Place router/provider integrations in customer environment |
| Runtime/registry coupling | Section 51 runtime reads DynamoDB registry; F8 says no registry access | Agent runtime loads its own immutable customer-local config only | RESOLVED: D3 **APPROVED** 2026-10-08 (commit `79713b2`); see "Resolutions for D2, D3, D4" below |
| Human approval and long runs | Older automatic pipeline; runtime HITL already exists | Pipeline human approval PLUS runtime HITL; durable queue/checkpoint resume | Implement distinct approval domains and timeout/recovery tests |
| Repo count | Separate teams requested | Separate repos vs monorepo undecided | Start with clear package boundaries; decide repository hosting after team ownership review |
| Telemetry | Original opt-in telemetry URL exists | Enterprise zero egress by default | Preserve optional feature but never enable Panasa export without explicit customer approval |
| Original missing content | Original explicitly flags sections 33–38 missing | Preserve all available source functionality | Retrieve missing sections separately; do not fabricate |

**No silently resolved conflicts:** Discuss all decisions above with Mohan. Customer policy and six-stage gates in the latest design are a deliberate change from original F1; do not claim both are simultaneously active.

## Approved overrides

LangGraph is fixed. Human approval is mandatory for production infrastructure deployments and config-only activations. Legacy automatic production apply and framework-selection instructions are superseded only on these points; all other original functionality remains required.

---

## P0 Runtime Core review — 2026-10-08

Source: `P0_RUNTIME_CORE_ANALYSIS.md`. Scope of every decision below: **the new workspace only.** The legacy project (`legacy-reference/`, and the original at `Agent builder factory API/`), the existing React frontend, FastAPI routes, Playground and deployed runtime are unchanged.

### Approved

| ID | Decision | Notes |
|---|---|---|
| D1 | Python **3.12** for new packages | Matches legacy runtime/image. Package `pyproject.toml` files still say `>=3.11`; corrected when each package is implemented (runtime-core in Phase 1). |
| D5 | Add `AUTHENTICATION_ERROR` and `BUDGET_EXCEEDED` to the common error model | HTTP mapping preserves legacy 401 / 402. |
| D6 | Core defines authentication, quota/rate-limit/budget and audit contracts | Plus tool discovery + structured tool outcomes, guardrail ALLOW/BLOCK/TRANSFORM, HITL decision + idempotent resume. `00_AGENT_RUNTIME_CORE.md` §6.1. |
| D10 | Git initialized in the new workspace only | Baseline commit `0b508d3`; LF pinned via `.gitattributes` (`0d74345`). |
| — | Legacy `harness/` is an Evaluation/Playground test harness, not an execution engine; **not** migrated into Agent Harness | Primary execution reference: `services/agent-runtime/`. |
| — | Contracts live inside `packages/runtime-core` for now (D8) | Extraction to a separate contracts package only if needed later. |

### Conditional / pending

| ID | Question | Current position | Evidence | Needed to close |
|---|---|---|---|---|
| D2 | Supported agent roles | **APPROVED** 2026-10-08 (commit `79713b2`): `standard` + `orchestrator`; retired types normalised exactly as the legacy control plane does (resolution below) | See below | Closed — approved with the Phase 3 plan |
| D3 | Runtime definition source | **APPROVED** 2026-10-08 (commit `79713b2`): versioned, deployment-time Agent Definition artifact; no runtime dependency on Factory registry tables (resolution below) | See below | Closed — approved with the Phase 3 plan; compatibility items tracked as DT-15, DT-19, DT-20, DT-21 |
| D4 | Canonical mapping of overlapping `AgentConfiguration` fields | **APPROVED** 2026-10-08 (commit `79713b2`): backward-compatible projection per `D4_CONFIG_FIELD_MAPPING.md` rev. 2; conflicting values are rejected, never silently resolved (resolution below) | See below | Closed — approved with the Phase 3 plan, including pair 4 (HITL) and pair 8 (tools) |
| D7 | Fix other legacy runtime defects (L4–L9 in analysis) in the new path | Proposed yes; each to get its own row when its module is implemented. | `P0_RUNTIME_CORE_ANALYSIS.md` §7. | Per-module review. |
| D9 | Playground long-term execution path | No change in P0. | Playground and deployed runtime share no execution code. | Post walking-skeleton decision. |

### Resolutions for D2, D3, D4 (2026-10-08) — APPROVED, commit `79713b2`

Status label updated 2026-10-09. The decision text below is unchanged from the approved version; "Proposal" wording inside it is historical.

Reviewed against the legacy spec, the legacy control plane (`app/modules/registry/`, `app/api/v1/agents.py`, `app/modules/iac_generator/`), the legacy runtime (`services/agent-runtime/`) and the UI wizard (`AgentWizard.tsx`).

#### D2 — Agent roles: `standard` and `orchestrator`

**Proposal.** `AgentDefinition.role` is a closed enum `STANDARD | ORCHESTRATOR`. What used to be an agent "type" (RAG, tool use, multi-step) is expressed through capabilities (knowledge base, tools, planning, orchestration).

**Legacy compatibility.** Retired values are normalised at read time with **exactly** the legacy control plane's table (`app/modules/registry/models.py:39-56`, `normalise_agent_type`). Anything else is rejected.

| Stored legacy value | Role |
|---|---|
| `conversational`, `task`, `rag`, `tool_executor` | `standard` |
| `multi-step` | `orchestrator` |
| `standard`, `orchestrator` | unchanged |
| anything else | rejected |

**Consistency rule.** Role `orchestrator` ⇔ `orchestration.is_manager = true` with at least one sub-agent. A mismatch is rejected (`role_orchestration_mismatch`), never silently corrected.

**Recorded conflict with the original five-type requirement.**

| Source | Says | Status |
|---|---|---|
| Legacy §39.1 (2026-08-19), legacy `AgentType`, wizard | `standard \| orchestrator` only; "RAG and Tool Executor are NOT agent types" | Followed |
| F10 phase 2 (marked FROZEN), §31 phase 2, §4.1 schema, `01_AGENT_HARNESS.md` (pre-2026-10-08 text) | "all 5 agent types incl. orchestrator" | **Conflict.** §39's supersession note names §18/22/23 only, not F10 |

**Risks.**
- A legacy `multi-step` agent normalises to `orchestrator` (legacy behaviour). If it has no orchestration configuration, projection rejects it (`role_orchestration_mismatch`) instead of running it as an orchestrator without sub-agents. These agents surface at migration and are not silently changed.
- If the product owner decides the five types are still contractual, the role enum is extended. Capabilities are unaffected, so this is a minor contract change.

#### D3 — Versioned deployment-time Agent Definition

**Proposal.** The deployed runtime loads an **immutable, versioned Definition Artifact**. The Factory builds it at deployment/activation time and stores it in customer-controlled storage. The runtime has **no dependency on Factory registry tables**.

- **Artifact** (`DefinitionArtifact`) contains:
  - `artifact_schema_version`, `tenant_id`, `agent_id`, `version`;
  - the projected `AgentDefinition`;
  - `definition_hash`, a canonical SHA-256 over the definition;
  - `source_config_hash`, the legacy `AGENT_CONFIG_HASH` over the stored legacy configuration, kept byte-compatible (R-MAP-10);
  - the projection report (warnings and unmapped fields; content-free);
  - `created_at`.
- **All catalog references are resolved when the artifact is built,** not at runtime. Today the runtime looks them up in Factory tables at startup:
  - knowledge base → provider KB reference, replacing `panasa-knowledge-bases`;
  - guardrail policy → provider guardrail id and version, replacing `panasa-guardrail-policies`;
  - tool instances → resolved tool bindings (connector catalog).
- **Integrity.**
  - The deployment pins `(version, definition_hash)`.
  - The runtime refuses to start if the artifact's tenant, agent, version or hash differs.
  - A pin carrying a legacy `source_config_hash` is also checked against the artifact.
- **Loading.**
  - Core defines `AgentDefinitionSource.load(identity, version)`.
  - Core implements a file source (local or mounted JSON, standard library only) and an in-memory source.
  - Object-store sources (S3 etc.) belong to the cloud adapters, outside Core.
- **Config-only activation** (CLAUDE_COMMON §4A) needs no compute redeploy:
  1. the Factory writes a new immutable artifact;
  2. after customer approval, an agent-scoped `ActiveVersionPointer` (version + definition hash) is moved atomically;
  3. the runtime switches on restart or bounded refresh, validating version and hash.
  
  No pointer means the runtime refuses to start, which replaces the legacy `current_version` fallback.
- **Mutable operational state is separate.** It is read through an agent-scoped `OperationalStateSource` Protocol, not the Factory registry:
  - API-key secret reference and rotation window;
  - key revocation flag;
  - JWT trust settings;
  - monthly spend.
  
  These change without a new definition version.

**Evidence for the change.**
- The legacy runtime reads 5 Factory-owned tables: `panasa-agents` (startup, every request, and spend writes), `panasa-agent-versions`, `panasa-knowledge-bases`, `panasa-guardrail-policies` and `panasa-hitl-reviews`.
- `deployment-metadata.json` carries no configuration (`app/api/v1/agents.py:896`).
- `AGENT_CONFIG_HASH` is baked per version into the ECS task definition (`compute.tf.j2:54`), so today every new version means a new task definition.

**Compatibility plan and risks.**
1. **Revocation must stay immediate.** The legacy runtime re-reads the agent record on every request. `OperationalStateSource` must support per-request (or ≤ short TTL) reads; contract tests enforce "revoked ⇒ refused".
2. **Spend write-back.** The legacy runtime writes `current_month_spend_usd` into `panasa-agents`, and the control plane reads it there. Until a shared customer-side quota store exists, the operational-state adapter for legacy deployments must keep writing that attribute. The new Core does not change this.
3. **Existing deployed agents.** These agents carry `AGENT_ID`, `TENANT_ID`, `AGENT_CONFIG_HASH` and table env vars. A **legacy registry adapter** (cloud-adapter scope, not Core) builds the artifact from the existing tables until each agent is redeployed. It verifies `AGENT_CONFIG_HASH` with the legacy canonicalisation.
4. **Shared operational tables are not registry.** `panasa-hitl-reviews` (approval decisions written by the Factory API) and `panasa-audit-log` remain shared customer-side stores behind the HITL and Audit providers. This is acceptable under D3: they are operational data, not definition.
5. **Fixing LF-1 end to end needs the control plane too.** The projection fixes what the runtime receives, but legacy IaC also keys off `knowledge_base`/`tools`. Wizard agents therefore still get no RAG/tool IAM or Lambdas until IaC generation uses the same projection. That is control-plane work, outside this workspace's current scope, and is tracked as DT-19.

#### D4 — Backward-compatible field mapping; conflicts rejected

**Proposal** (full per-pair rules: `D4_CONFIG_FIELD_MAPPING.md` rev. 2).
- Each overlapping pair maps from the field the current Factory UI or Task Planner writes, falling back to the older field.
- **If both are set to different effective values, projection fails** with a named problem (`conflict:<pair>`). Values are never silently picked.
- Fields that nothing consumes are listed in the projection report, never dropped silently.

**HITL (pair 4) proposal.** `human_review` is what the legacy runtime enforces for the runtime pause, and stays the primary source. `hitl` supplies reviewer metadata (reviewer emails, threshold). If both are present with different `enabled` values, or with different set timeouts, projection is rejected.

**Tools (pair 8) proposal.**
- `tool_instances` entries are resolved through a catalog resolver (connector → tool binding: name, description, input schema, executor type, endpoint template), and tool policies come from `tool_policies`.
- The connector catalog carries **no executor reference and no credentials**, so binding needs the tool's executor reference from the deployment, which is the legacy IaC naming convention for per-agent tool Lambdas. Credentials come from `connection_id` or a secret reference.
- An unresolvable connector, or a tool without an executor reference, is a projection error, never a silent drop.

**Risks.**
- Existing agents with conflicting pairs, e.g. `hitl.enabled ≠ human_review.enabled` toggled separately in Agent Detail, will fail projection. This is intended: they surface at migration. A migration report tool lists them before cut-over.
- Default-value differences between pairs (`temperature` 0.3 flat vs 0.7 in `model_advanced`) are handled by comparing **explicitly set** values only. The stored JSON includes defaults, so "explicitly set" is approximated as "present and different from the field's declared default", and documented as such.

### Intentional changes to legacy behaviour (security/correctness)

These three confirmed legacy runtime defects are **not** carried into the new implementation. Each is a deliberate behaviour change and requires the listed regression tests (contract tests in runtime-core where expressible; Harness/runtime tests otherwise).

| ID | Legacy behaviour (defect) | Evidence | New behaviour | Regression tests required |
|---|---|---|---|---|
| LD-1 | After a tool call, the second model request sends assistant `tool_calls` in an internal flat shape and a single `{"role":"tool","content": str(list)}` message with **no `tool_call_id`**, using Python `str()` not JSON. Likely rejected by real providers; never caught because tests use fake LLMs. | `services/agent-runtime/orchestrator.py:216-225` (also resume path ~384-392) | `ToolCall.call_id` mandatory; one tool-result message per call, linked by `call_id`, JSON content; provider-valid assistant tool-call shape produced by the model adapter. | (a) contract: `ToolResult` without `call_id` invalid; (b) adapter: messages for 1 and N tool calls match provider schema with matching ids; (c) batch pairing preserved; (d) live-provider contract test (opt-in) for Bedrock/OpenAI shapes. |
| LD-2 | On approval resume, **any status other than `rejected`/`timeout`** (e.g. a typo, `cancelled`, `escalated`) proceeds to execute the tool — fail-open. | `orchestrator.py:344-379` | `ReviewStatus` is a closed enum `PENDING \| APPROVED \| REJECTED \| TIMED_OUT`; unknown/malformed values fail validation; only `APPROVED` executes; `claim_resume` atomic. | (a) contract: unknown status rejected at parse; (b) each non-APPROVED status → no execution; (c) double resume → executes at most once; (d) audit event emitted for every outcome. |
| LD-3 | Persistent memory keyed `{agent_id}#{user_id}` with **no tenant**, and `user_id` taken from the unauthenticated request body — any authenticated caller can read/write any user's memory for that agent. | `services/agent-runtime/memory.py:8,52-63`, `main.py:176,199` | Memory keyed by tenant + agent + subject from `SecurityContext`. Subject source `AUTHENTICATED` (from credential, body mismatch rejected) or `DELEGATED` (service principal asserts end-user id; allowed only where agent permits delegation; audited). | (a) contract: `MemoryQuery`/`MemoryWrite` require `SecurityContext`, no free-text user id; (b) JWT caller with mismatching body `user_id` rejected; (c) delegated subject accepted only when permitted; (d) cross-tenant/cross-agent read returns nothing. |

**Compatibility note for LD-3.** Legacy `/chat` accepts `user_id` in the body and existing customer backends (API-key auth) rely on it. The `DELEGATED` mode preserves that integration pattern.

#### LD-3 delegated identity — proposal: per-agent opt-in with legacy migration policy (PENDING)

*(Requested in review as "D3"; filed here because it governs LD-3. D3 — runtime definition source — stays open and separate.)*

**Setting.** Each Agent Definition carries `identity.delegated_subjects`:

- `DISABLED` (**default for every new agent**).
- `ENABLED` (explicit opt-in), optionally restricted to principal types (`API_KEY`, `SERVICE`).

**Behaviour.**

| Caller | `delegated_subjects` | Request body `user_id` | Result |
|---|---|---|---|
| JWT (end-user token) | any | absent or equal to token subject | subject = token subject (`AUTHENTICATED`) |
| JWT | any | different from token subject | rejected, `AUTHORIZATION_ERROR` (403), audited |
| API key / service | `DISABLED` | present | rejected, `VALIDATION_ERROR` ("delegated identity not enabled for this agent"), audited — never silently ignored |
| API key / service | `DISABLED` | absent | no subject; subject-scoped capabilities (persistent memory) unavailable |
| API key / service | `ENABLED` | present | subject = asserted id (`DELEGATED`), asserting principal recorded, `subject.delegated` audit event |

Definition validation fails if persistent memory is enabled while no subject source is possible (API-key-only agent with delegation `DISABLED`), so the gap surfaces at configuration time, not at runtime.

**Backward-compatibility migration policy for existing API-key integrations.**

1. **No break at cut-over.** When an agent deployed under the legacy runtime is first projected into an Agent Definition, it receives `delegated_subjects = ENABLED` with `origin = LEGACY_COMPAT`. Existing backends sending `user_id` keep working unchanged.
2. **Visible, audited.** Every delegated request emits `subject.delegated` (asserting principal id + **keyed hash** of the subject id — no raw user ids in audit, R61). The Factory lists all `LEGACY_COMPAT` agents for the customer administrator.
3. **Customer decides, through the normal path.** The administrator either confirms (`origin` → `CUSTOMER_APPROVED`) or disables delegation. Either change is a config-only version, so it gets the normal evaluation and mandatory customer human approval. No automatic expiry or silent disable; a customer may optionally set a sunset date.
4. **New agents and clones** created after cut-over default to `DISABLED`. A clone of a `LEGACY_COMPAT` agent does not inherit `LEGACY_COMPAT`.
5. **Stored memory data.** Legacy persistent-memory items are keyed `{agent_id}#{user_id}` with no tenant. The Memory module must provide a tenant-aware read-through migration (or one-off migration job) so existing users keep their memory. This is owned by the Memory module and is not part of Core Phase 1.

Needed to close: review of default (`DISABLED`), the migration steps above, and the audit hashing approach.

### Legacy product finding (existing system, not changed here)

| ID | Finding | Evidence | Impact | Action |
|---|---|---|---|---|
| LF-1 | The Factory UI wizard and Task Planner write `kb_id` and `tool_instances`; the deployed runtime, IaC generator, config validator and capability contract read `knowledge_base` and `tools`. No code converts between them. | UI `AgentWizard.tsx:170-173`; `task_planner/executor.py:182-184`; runtime `orchestrator.py:59-64`; IaC `conditional.py:37,40`; no `KBConfig(`/`ToolConfig(` construction in control-plane code. | Agents created through the wizard/Task Planner deploy with **no RAG retrieval and no tools**, and no RAG/tools IaC. Change-impact rates edits to `kb_id`/`tool_instances` as LOW. | Preserved as a documented existing-product defect; report to the legacy product owner. No change made to the legacy project. The new mapping (D4) must not reproduce it: mandatory regression scenarios R-MAP-01, R-MAP-02 (and R-MAP-03..05) in `D4_CONFIG_FIELD_MAPPING.md` §3. |
| LF-2 | The wizard collects orchestrator sub-agents (`sub_agent_ids`, Steps 3 and 6) but `toCreateAgentRequest` sends no `orchestration` or `sub_agent_ids`. Only Task Planner writes `OrchestrationConfig(is_manager=True, sub_agents=...)`. | UI `src/pages/AgentWizard.tsx` (no `orchestration`/`sub_agent`/`tool_policies` in the payload); `task_planner/executor.py:244`. | Wizard-created orchestrators are stored as `agent_type: orchestrator` with no orchestration. The legacy runtime ignores orchestration, so they ran as single agents. Under the approved D2 consistency rule the new projection rejects them (`role_orchestration_mismatch`). The wizard also sends no `tool_policies`, so its tools are default-denied. | Preserved as an existing-product defect; no change to the legacy project. Migration handling is decision P3-F9 below. |

---

## Ver3 architecture alignment — 2026-10-09

Source: Ver3 documentation pack (`Agent Factory core/Harness/modules/Ver3`). **Baseline note:** Ver3 was built on Ver2, which is byte-identical to this repository's baseline commit `0b508d3`. Ver3's copies of this file, `00_AGENT_RUNTIME_CORE.md`, `FEATURE_PRESERVATION_MATRIX.md` and `01_AGENT_HARNESS.md` predate the P0 review and **must not replace** the repository versions. Only Ver3's additions were merged (`CLAUDE_COMMON.md` §13, `00` §29, module addenda, the matrix traceability table, `proposals/`). Every decision above remains in force.

### Ver3 decision IDs mapped to existing records

| Ver3 ID | Topic | Existing record | Status |
|---|---|---|---|
| V3-D1 | Wizard tool policies: explicit, reviewed, never auto-granted, default-deny | Phase 3 review §3 (`P0_PHASE3_REVIEW.md`); R64 | OPEN — design recommended in `proposals/PHASE3_1_AND_POLICY_DECISIONS.md` §3 |
| V3-D2 | Model routing reuses LiteLLM and the three existing providers | "Approved overrides" (LiteLLM); P3-Q4 (three providers) | APPROVED (already). `00` §10 provider list corrected 2026-10-09 |
| V3-D3 | Factory = control plane, Harness = execution runtime | D3 (approved with the Phase 3 plan, commit `79713b2`); F8; `00` §29 | APPROVED (already). Verified in code: no Factory table access in `config/` (static test). D2/D3/D4 status labels corrected to APPROVED on 2026-10-09 |
| V3-D4 | Production evaluation: customer-local, asynchronous/sampled, separate from telemetry | CLAUDE_COMMON §12.8, §13 | OPEN implementation gap (Evaluation module; not a Phase 4 prerequisite) |
| V3-D5 | Packaging per execution target | CLAUDE_COMMON §1 (one modular image), §6 (Lambda for bounded runs) | OPEN — recommendation in `proposals/PHASE3_1_AND_POLICY_DECISIONS.md` §5 |
| V3-D6 | Phase 4 gate: review, dependencies, tests, explicit approval | This review; `P0_PHASE4_PLAN.md` | REQUIRED — plan PROPOSED |

### Decisions pending approval (2026-10-09)

Recommendations: `proposals/PHASE3_1_AND_POLICY_DECISIONS.md`. Nothing below is implemented.

| ID | Question | Recommended direction | Blocks |
|---|---|---|---|
| P3-F6 | How is an activation's approval verified? | Signed activation record (customer key) verified by the runtime before loading | **Mandatory before production activation** |
| P3-F7 | Does `requires_human_approval: true` add an approval requirement (new) or stay informational (legacy)? | Keep the stricter behaviour; record as intentional change LD-4 | Legacy cut-over |
| P3-F9 | Wizard orchestrators without sub-agents (LF-2) | BLOCKED in the migration report; optional explicit customer downgrade to `standard` as a new approved version | Legacy cut-over |
| ToolPolicy draft.4 | Extend `ToolPolicy` (operation, data scope, review record; no implicit allow) | Contract draft.4 | **Mandatory before any Harness tool execution** and before the Core v1 freeze. Not a prerequisite for Phase 4 (LangGraph adapter) development |
| Signing | Signed artifacts and approval references | Customer-key signature over definition hash + activation record; image signatures in customer CI/CD | **Mandatory before production activation** (activation record) and production deployment (images) |
| V3-D5 | Packaging per execution target | One code base; default container image; Lambda as container-image variant only after tests; target matrix with status | Production deployment |
| LD-3 | Delegated identity policy | Approve the existing proposal (above) with the listed refinements | Legacy cut-over, persistent memory |
| P4-D1 | Where the LangGraph adapter lives | Separate package `packages/langgraph-adapter`; runtime-core keeps framework-neutral contracts only | Phase 4 development |
| P4-D2 | LangGraph dependency | Exact version pin, licence and transitive-dependency review; installed only in the adapter package | Phase 4 development |
| P4-D3 | Checkpoint serialization | JSON only; no pickle fallback | Phase 4 development |
| P4-D4 | Contract version for the engine contracts | Contract `1.0.0-draft.4` (bundled with other approved draft.4 types, otherwise alone) | Phase 4 development |
| P4-D5 | Interrupt semantics | At most one pending interrupt per run | Phase 4 development |
| P4-D6 | Iteration-limit error code | New `EXECUTION_LIMIT_EXCEEDED` (non-retryable, HTTP 500) in draft.4 | Phase 4 development |

### Approvals recorded 2026-10-09

| ID | Status | Conditions / what remains |
|---|---|---|
| Phase 3.1 scope | **APPROVED (scope)** | Package `0.3.1` = P3-F1, P3-F2, P3-F8, P3-F12. Contract version stays `1.0.0-draft.3`. Implementation needs separate approval of the Phase 3.1 implementation plan |
| P4-D1 | **APPROVED IN PRINCIPLE** | Separate `packages/langgraph-adapter`; runtime-core stays framework-independent. Final package layout is fixed with the approved Phase 4 plan |
| P4-D3 | **APPROVED IN PRINCIPLE** | JSON-only checkpoints; no pickle fallback |
| P4-D5 | **APPROVED IN PRINCIPLE** | At most one pending pause (interrupt) per run |
| P4-D6 | **APPROVED IN PRINCIPLE** | New error code `EXECUTION_LIMIT_EXCEEDED`, added with draft.4 |
| P4-D2 | **PENDING** | Final approval needs the exact LangGraph version plus licence and transitive-dependency review |
| P4-D4 | **PENDING** | Final approval needs the proposed engine interface definitions (to be submitted for review as `proposals/CONTRACT_DRAFT4_PROPOSAL.md`) |
| draft.4 | **PENDING** | Schema and compatibility impact to be reviewed before implementation |

"Approved in principle" means the direction is fixed. Nothing is implemented, and `P0_PHASE4_PLAN.md` stays PROPOSED until P4-D2 and P4-D4 are resolved and the plan itself is approved.

**Tracked gates that stay open:**
- customer-signed activation verification (P3-F6, DT-24);
- image signature verification;
- target-specific packaging (V3-D5);
- delegated identity (LD-3, DT-06..09);
- legacy migration (DT-15, DT-20, P3-F7, P3-F9);
- production evaluation (V3-D4).

These may be closed only with evidence recorded here and in `DEFERRED_TEST_REGISTER.md`. None may be silently marked complete or removed.

---

## draft.4 decisions and Phase 3.1 — 2026-10-09

| ID | Status | Decision |
|---|---|---|
| Phase 3.1 | **APPROVED** | Package 0.3.1 (P3-F1, P3-F2, P3-F8, P3-F12), contract draft.3, 956 tests passing (`070ac11`) |
| D4-Q1a | **APPROVED** | Option B: tool-registry entries per operation, linked to their connector by `connector_id`; permissions and risk per operation |
| D4-Q1b | **APPROVED** | Unregistered legacy tool operations blocked by default; migration exceptions need explicit customer approval, limited scope, an expiry and audit |
| D4-Q2 | **APPROVED** | Checkpoint `sequence` and compare-and-set `StateProvider.save` for safe resume |
| D4-Q3 | **APPROVED** | `subject_binding` to prevent another user from resuming a paused run |
| Risk calculation | **APPROVED** | `effective_risk = max(declared risk, registry risk)` per operation; all controls use it |
| Activation signing | **APPROVED** | Customer-controlled activation signature verification; production start-up fails closed |
| P4-D2 | **CONDITIONAL** (unchanged) | LangGraph approval depends on dependency, licence, vulnerability and network-security checks |
| draft.4 contract | **APPROVED with conditions** | `proposals/CONTRACT_DRAFT4_PROPOSAL.md` rev. 3 and `P0_DRAFT4_PLAN.md`: default-deny for unlisted operations; strict activation verification; legacy hashes preserved; reference providers and contract tests updated together |
| D4-Q5 | **APPROVED** | Validate provider-specific tool-name limits, permitted characters and uniqueness; reject invalid or colliding mappings; never silently truncate |
| D4-Q6 | **APPROVED** | Migration exceptions of at most 90 days; customer approval, limited scope, audit on every use, HIGH minimum risk, mandatory HITL; expired exceptions never authorize execution |

### Phase 4 review approvals — 2026-10-09

Review documents approved: `P0_DRAFT4_REVIEW.md`, `P0_PHASE4_PLAN.md` rev. 2, `DEFERRED_TEST_REGISTER.md` (DT-25..DT-29, ownership matrix).

| ID | Status | Decision |
|---|---|---|
| P4-D2 | **CONDITIONALLY APPROVED (evaluation only)** | `langgraph==1.2.14`, `langgraph-checkpoint==4.2.0`. Final approval requires legal review, a vulnerability scan of the built environment, disabled external tracing and passing no-unauthorized-outbound-network tests. No adapter code before final approval |
| P4-D7 | **APPROVED** | Engine contract kit exposed through `panasa_runtime_core.testing`, without weakening Runtime Core's dependency boundaries |
| P4-D8 | **APPROVED (differs from the review recommendation)** | No automatic expiry of paused runs on version activation. A paused run stays bound to its original definition and execution settings until its approved expiry. Resume fails safely if required approved resources are unavailable (DT-28) |
| P4-D9 | **APPROVED** | LangGraph only as an in-call graph executor; checkpoints persisted exclusively through Panasa's JSON-only checkpoint contracts |
| P4-D10 | **APPROVED** | The adapter environment's resolved Pydantic version is used; all Runtime Core tests run against it |
| R4-1 | **IMPLEMENTED in 0.4.1** (conditionally accepted 2026-10-10; hardened by 0.4.2 G1–G3) | Pin the exact approved tool operations and permissions; new registry entries never expand existing agent permissions automatically |
| R4-2 | **IMPLEMENTED in 0.4.1** (conditionally accepted 2026-10-10; hardened by 0.4.2 G1–G3) | No ordinary importable path can forge `VerifiedDefinition` |
| R4-3 | **IMPLEMENTED in 0.4.1** (conditionally accepted 2026-10-10; hardened by 0.4.2 G1–G3) | Trusted signed activation enforced at the production runtime start-up boundary |
| R4-4 | **IMPLEMENTED in 0.4.1** (conditionally accepted 2026-10-10; hardened by 0.4.2 G1–G3) | Registry checks apply to Factory-created agents as well as migrated agents |
| R4-5 | **IMPLEMENTED in 0.4.1** (conditionally accepted 2026-10-10; hardened by 0.4.2 G1–G3) | No cross-user run correlation or disclosure |

### Runtime Core 0.4.2 approvals — 2026-10-10

Source: 0.4.1 verification report; specification and requirements in `P0_CORE_042_HARDENING.md`.

| ID | Status | Decision |
|---|---|---|
| G1 | **APPROVED → implemented in 0.4.2** | Unsigned or pin-only definitions never reach a PRODUCTION engine, even when the start-up loader is bypassed; enforced at the trusted execution boundary (`StepContext`) without relying only on caller-supplied environment values |
| G2 | **APPROVED → implemented in 0.4.2** | `HmacSubjectBinder` and production key rings refuse pickling, copying and deep-copying |
| G3 | **APPROVED → implemented in 0.4.2** | `ExecutionState.definition_hash`; resume verifies version and hash before any step |
| G4 | **APPROVED → implemented in 0.4.2** | Key retention ≥ longest permitted approval lifetime + resume window (or checkpoint lifetime, if longer) + safety margin (≥ 24 h, default 7 days); rotation never invalidates legitimate paused runs; explicit customer revocation may, and is always audited (`subject_key.revoked`); expired/revoked keys fail closed |
| I-1..I-10 | **CONFIRMED** | Production integration requirements (`P0_CORE_042_HARDENING.md` §3); tracked as DT-05, DT-12, DT-24, DT-26, DT-27, DT-30..DT-32 |
| Versioning | **APPROVED** | Package `0.4.2`, contract `1.0.0-draft.6` |

### Runtime Core 0.4.2 acceptance and Phase 4A approval — 2026-10-10

Runtime Core `0.4.2` (contract `1.0.0-draft.6`) **ACCEPTED**. Phase 4A (Agent Harness foundation and security integration only) **APPROVED**. This is not a production deployment approval.

| ID | Status | Decision |
|---|---|---|
| A42-1 | **APPROVED** | New audit event type `subject_key.revoked` |
| A42-2 | **APPROVED** | Explicit customer revocation is distinct from normal rotation and expiry: only revocation emits `subject_key.revoked`; rotation and expiry emit no revocation event. The Harness key ring reports the state of each version (`current`, `retained`, `expired`, `revoked`, `unknown`) |
| A42-3 | **APPROVED** | A revocation stays effective if audit delivery fails: the revocation is recorded durably in the customer secret store first; a failed audit write goes to a durable retry outbox with an operational alert; if the outbox also fails, an operational alert is raised and the error is reported |
| A42-4 | **APPROVED** | DT-24 moves from BLOCKED to OPEN: customer signature verification is approved architecturally but not yet implemented end to end |
| P4-D2 | **UNCHANGED — CONDITIONAL** | Remains conditional until the MPL-2.0 legal review is complete. No LangGraph dependency in Runtime Core or the Harness foundation |
| P4A-D1 | **APPROVED** | PyCA `cryptography==50.0.0` as a runtime dependency of the Agent Harness only (never Runtime Core), for customer-anchored Ed25519 / ECDSA P-256 verification. Licence Apache-2.0 OR BSD-3-Clause; transitive `cffi` (MIT-0), `pycparser` (BSD-3-Clause). Evidence: `evidence/phase4a/` |

### Phase 4A acceptance and Phase 4A.1 approval — 2026-10-10

Phase 4A **ACCEPTED**. Phase 4A.1 (framework-neutral execution preparation) **APPROVED**; no complete execution loop, no Runtime Core public contract change without separate approval.

| ID | Status | Decision |
|---|---|---|
| C4A-1 | **APPROVED (keep synchronous key ring)** | Cross-replica revocation risk documented; Phase 4A.1 adds a fresh key-ring read on every resume (RP-1, `P0_PHASE4A1_EXECUTION_PREP.md` §4) |
| C4A-2 | **APPROVED subject to separate review** | `Checkpoint.definition_hash` — proposed in `proposals/CORE_DRAFT7_PROPOSAL.md` (not applied) |
| C4A-3 | **APPROVED** | `run.resume_refused` as a safe audit event (reason codes and correlation; no subject binding or sensitive identity). Harness preparation done; Core event type in draft.7 proposal |
| C4A-4 | **APPROVED** | ECDSA P-256 signatures are DER-encoded; compatibility tests added; contract wording in draft.7 proposal |
| C4A-5 | **DEFERRED** | Injectable clock support |

### Phase 4A.1 acceptance and Phase 4A.2 approval — 2026-10-11

Phase 4A.1 **ACCEPTED**. Runtime Core draft.7 and the framework-neutral execution loop **APPROVED**. Details and evidence: `P0_PHASE4A2_EXECUTION_LOOP.md`.

| ID | Status | Decision |
|---|---|---|
| D7-Q1..Q3 | **APPROVED → applied** | draft.7 change set; `Checkpoint.definition_hash` mandatory; package `0.4.3`, contract `1.0.0-draft.7` |
| RP-5 | **APPROVED → implemented** | Provider-neutral cache invalidation; no key material in messages; fresh check on every resume |
| P4A2-D1 | **APPROVED** 2026-10-12 | Every NEW run reads the secret store's `generation` (no key material) before binding, so missed invalidation messages can never leave a stale or revoked key selected. Cost: one metadata read per new run |
| P4A2-D2 | **APPROVED** 2026-10-12 | `ExecutionLoop.resume(run_id, review_id, security_context)`: the decision is read from the HITL provider, never accepted from the caller (replaces the 4A.1 interface draft that took a `ResumeInput`) |
| P4A2-D3 | **APPROVED** 2026-10-12 | Resume checks review id and subject binding BEFORE the single-use HITL claim, so a refused caller cannot consume a legitimate user's resume |
| P4A2-D4 | **APPROVED** 2026-10-12 | A runtime-object leak attempt in a tool result fails the run (never downgraded to a tool error) |
| P4A2-D5 | **APPROVED** 2026-10-12 | Engine contract kit extended to 16 checks (`check_engine_checkpoint_metadata_hash_bound`); the LangGraph adapter must pass all 16 |

### Phase 4A.2 acceptance and Phase 4A.3 planning — 2026-10-12

Phase 4A.2 **ACCEPTED**; P4A2-D1..D5 **APPROVED**. The Harness-side tool authorisation stays, using Runtime Core's approved policy contracts; regression tests for missing, expired, mismatched and revoked tool permissions and approvals added (commit `e1c8c89`, which also fixed three defects they exposed). Phase 4A.3 capability integration **PLANNED, not implemented**: `P0_PHASE4A3_INTEGRATION_PLAN.md`; open decisions D43-1..D43-9 and proposed Core draft.8 changes C8-1..C8-6 await approval.

### Phase 4A.3 approval and implementation — 2026-10-12

Phase 4A.3 plan and D43-1..D43-9 **APPROVED** with conditions; Runtime Core draft.8 (C8-1..C8-6, plus C8-7 for legacy guardrail exceptions required by the approval's security requirements) **APPLIED** (`0.4.4` / `1.0.0-draft.8`); capability integration **IMPLEMENTED** (Agent Harness `0.4.0`). Evidence and new open decisions A43-1..A43-7: `P0_PHASE4A3_CAPABILITIES.md`.

---

## Evaluation framework — 2026-10-09

The specification improvements were approved 2026-10-09 (documentation only): `11_EVALUATION_ENGINE.md` §15, `12_OBSERVABILITY.md` §15, `10_HITL.md` §14, `08_GUARDRAIL_POLICY_ENGINE.md` §15, `CLAUDE_COMMON.md` §12.8. They are separate from draft.4 and Phase 4. Nothing is implemented, and no Core contract changes.

### Phase 4A.3 architecture decisions — 2026-10-12

| ID | Status | Decision |
|---|---|---|
| A43-1 | **APPROVED → implemented** | Authoritative activation status verified on every new run and resume (and before approval-gated tool actions); unknown or revoked status fails closed |
| A43-2 | **APPROVED → implemented** | Memory scope = tenant + agent + authenticated user + session; delegated identity only under the definition's delegation rule; caller-supplied identity never trusted |
| A43-3 | **CONDITIONALLY APPROVED → implemented** | The $0.10 per-call reservation default is development-only and not a maximum call cost; production requires an explicit reservation; model calls carry the token bound |
| A43-4 | **APPROVED → implemented** | Reconciliation failure keeps the hold; durable idempotent retry; operational recovery and alerting |
| A43-5 | **APPROVED → implemented** | Safe telemetry for dropped and blocked context; mandatory policy and security context never discarded |
| A43-6 | **APPROVED → draft.9 IMPLEMENTED** | Plan trust classification and bounded Memory/RAG/tool-history context inputs; Core `0.4.5` / `1.0.0-draft.9` |
| A43-7 | **APPROVED → implemented** | Every guardrail-exception use audited with allow-listed fields only |

Status and evidence: `P0_PHASE4A3_DECISIONS.md`.

### Phase 4A.3 review and draft.9 approval — 2026-10-12

A43-1..A43-5 and A43-7 **ACCEPTED** subject to integration verification. D9-1..D9-7 **APPROVED** with a total model-context limit (safe failure; no compaction approved) and legacy compatibility; implemented as Runtime Core `0.4.5` / `1.0.0-draft.9` and Agent Harness `0.5.0`. Restrictions: no LangGraph adapter until P4-D2 legal approval; no cloud adapters without separate review. Evidence, compatibility issues C9-1..C9-9 and open decision C9-4 (CONTEXT capability): `P0_CORE_DRAFT9_INTEGRATION.md`; provider plans: `P0_PRODUCTION_PROVIDER_PLANS.md`.

### Draft.9 acceptance and Phase 4A.4 planning — 2026-10-12

Runtime Core `0.4.5` / `1.0.0-draft.9` and Agent Harness `0.5.0` **ACCEPTED**. **C9-4 APPROVED:** Runtime Core owns trusted context assembly; the Context capability may prepare, rank and compact untrusted context items but cannot replace the system prompt or construct trusted model messages (contract change X10-1 proposed). Additional requirements: production quota providers return explicit reconciliation outcomes; legacy boolean reconciliation is not silently accepted in production; a typed UNKNOWN activation status is documented (X10-2). Plan: `P0_PHASE4A4_PROVIDER_PLAN.md`; Core proposal: `proposals/CORE_DRAFT10_PROPOSAL.md`; conflicts PC-1 (image-signature enforcement wording in F11) and PC-2 (rate-limit/budget split) recorded there.

### Phase 4A.4-a — Core draft.10 — 2026-10-12

X10-1..X10-5 **APPROVED and IMPLEMENTED** (Runtime Core `0.4.6` / `1.0.0-draft.10`, Agent Harness `0.5.1`). PC-1 **RESOLVED** (ECR/ECS do not enforce signatures; enforcement by pipeline verification, digest-pinned task definitions, IAM restriction and a scheduled detective verifier; CLAUDE.md F11 kept as intent). PC-2 **RESOLVED** (Redis for rate limits, fail open; DynamoDB authoritative for monetary budgets, fail closed). Approval expiry/clock skew, activation revocation race boundaries, orphaned checkpoint clean-up and key rotation/retention specified. Open: RV-1, CS-1, OR-1, KR-1. Evidence: `P0_PHASE4A4A_RESOLUTIONS.md`.

### Phase 4A.4-a acceptance and Phase 4A.4-b — 2026-10-12

Runtime Core `0.4.6` / draft.10 and Agent Harness `0.5.1` **ACCEPTED**. **RV-1 APPROVED** (activation status before every tool call; fail closed). **CS-1 APPROVED** (5 s early expiry, 1 s drift alarm, expiry never reverts). **OR-1 CONDITIONALLY APPROVED** (1 h minimum age, daily sweep, no live or recoverable reference, no decryption). **KR-1 APPROVED** (≤ 90-day rotation, computed retention, revoked versions permanently unusable). Phase 4A.4-b implemented (Core `0.4.7`, Harness `0.6.0`, `panasa-providers-aws` `0.1.0` skeleton; `boto3` confined to that package). PC-1 wording corrected in the workspace `CLAUDE.md` F11; the legacy specification snapshot is unchanged by rule. Intentional behaviour changes CB-1/CB-2 recorded. Evidence: `P0_PHASE4A4B_SKELETON.md`.

### Phase 4A.4-b acceptance and Phase 4A.5-1 — 2026-10-12

Runtime Core `0.4.7`, Agent Harness `0.6.0`, `panasa-providers-aws` `0.1.0` **ACCEPTED**. **P4A4-D3 APPROVED** (local verification with customer-approved ECDSA P-256 keys; private keys stay in customer KMS). **P4A4-D4 APPROVED** (unsigned status records initially, under strict IAM, audit, strongly consistent reads, fail closed). Activation table key `PK=TENANT#<tenant>#AGENT#<agent>`, `SK=ACTIVATION#<activation_id>`; immutable activation ids bound to exact activation and definition hashes (implemented as content-addressed ids — design note in `P0_PHASE4A5_1_ACTIVATION.md` §1); read-only trust-anchor files, SSM deferred. Phase 4A.5-1 implemented on emulated AWS (Core `0.4.8`, Harness `0.6.1`, providers-aws `0.2.0`); real-account verification open (DT-50). Carry-forward: shared quota quarantine (DT-51). F11 superseded in active documentation (`CLAUDE_COMMON.md` §3).

### Revised development priority — local live model — 2026-10-13

Immediate goal: run the Agent Factory runtime locally with a real model API, without an AWS account. Execution modes LOCAL_MOCK, LOCAL_LIVE_MODEL, PANASA_PROTOTYPE, CUSTOMER_PRODUCTION; deployment environment and model execution mode are separate configuration dimensions; production controls are not weakened. Phase 4A.5-1 kept; DT-50 stays open pending a dedicated AWS test account; Phase 4A.5-2 not started for local testing; customer-owned AWS remains the production target. The model API provider of the available credit is not assumed (MG-D1). Plan: `P0_PHASE5_LOCAL_MODEL_GATEWAY_PLAN.md` (decisions MG-D1..D8 open).

### Phase 5 Model Gateway design — 2026-10-14

**MG-D1 confirmed: Amazon Bedrock.** Approved: boto3 Bedrock Runtime (not LiteLLM) with the Converse API; provider-neutral gateway interface; Bedrock adapter in `panasa-providers-aws` (SDK isolation kept); model ids and inference profiles via a local catalog; AWS temporary credentials / SSO only; SQLite local persistence; Harness keeps activation, authorization, guardrails, quotas, tools, HITL and audit; local test engine first, LangGraph via a separate adapter; $20 local allocation and $0.50 estimated maximum per run; synthetic data only; LOCAL_MOCK without AWS credentials; new LOCAL_BEDROCK mode (AWS credentials for inference only); DT-50 pending; no AWS infrastructure providers for local Bedrock testing. LiteLLM is not used for this path (supersedes R27's LiteLLM wording for the local Bedrock gateway). Implementation plan and open decisions MB-1..MB-4: `P0_PHASE5_BEDROCK_GATEWAY_PLAN.md`.

### Phase 5 Bedrock Gateway review and MG-B1..MG-B4 — 2026-10-14

**CONDITIONALLY APPROVED.**
- MB-1: three packages (`panasa-model-gateway`, `panasa-providers-local`, the Bedrock adapter in `panasa-providers-aws`).
- MB-2: Harness H-1..H-4 with corrections.
- MB-3: model, region and inference profile deferred to account preflight.
- MB-4: pin-only activation for LOCAL_MOCK and LOCAL_BEDROCK development only.

Corrections 1..10 are applied as follows:
1. trusted system instructions separate from untrusted content;
2. Harness quota authoritative; local ledger an additional limit, no double charging;
3. pin model, profile, prices and catalog version across resumes;
4. reject unknown pricing;
5. provider token limits and conservative estimates;
6. uncertain-billing holds kept;
7. all tool calls through Harness authorization, argument validation, HITL and audit;
8. local engines never in production;
9. LOCAL_MOCK without AWS credentials, SDK or network;
10. Bedrock SDK only in providers-aws.

**Implemented** (commits `26973f3`, `4d5d602`, `1ba85a4`, `e0f5ce0`; not pushed): Harness `0.7.1`, gateway `0.1.1`, providers-local `0.2.0`, providers-aws `0.3.0`; Core unchanged (`0.4.8`).

**Implementation-level choices** (details in `P0_PHASE5_MG_B1_B4_STATUS.md` §6):
- `InternalServerException` and `ModelErrorException` are uncertain billing and never retried (correction 6 over the plan text);
- `run_id` is passed in model options for the per-run cap;
- H-3 is enforced in the execution loop constructor.

No paid inference has been run. DT-50 remains pending. Next: MG-B5 (account preflight by the account owner) needs review.

### MG-B1..MG-B4 review — 2026-10-14

**ACCEPTED** (on the reported evidence). MG-B5 account preflight is approved for when AWS access becomes available. Operator runbook: `P0_PHASE5_MG_B5_OPERATOR_RUNBOOK.md`. No paid inference without explicit authorisation. DT-50, DT-51, DT-52 and DT-53 stay open until verified.

| ID | Decision |
|---|---|
| MGR-1 | `InternalServerException`, `ModelErrorException` and timeouts are billing-uncertain, with no automatic retry and the budget hold preserved, for the initial release. This is a **conservative local policy, not a statement about AWS billing behaviour** |
| MGR-2 | `run_id` in model options is approved, provided the identity is **Harness-generated and bound to tenant, agent and run**, and never forwarded to Bedrock. Current gap: `LoopRequest.run_id` is caller-supplied and the ledger keys on the raw id. Planned fix: H-5 in `P0_PHASE6_LOCAL_PRODUCT_PLAN.md` §3 |
| MGR-3 | Production refusal in the execution loop is approved; start-up and composition checks are kept for early failure (`compose_harness` builds the loop during start-up) |
| MGR-4 | The moto `GatedWriter` serialization is accepted for local emulation only; real DynamoDB concurrency verification stays open (DT-50) |

Next local milestone (LangGraph adapter, Runtime HTTP API, Factory API skeleton, UI, LOCAL_MOCK then LOCAL_BEDROCK end to end): plan only, in `P0_PHASE6_LOCAL_PRODUCT_PLAN.md` (decisions NP-D1..NP-D11, H-5). Not implemented until reviewed.

### Phase 6 Local Product approval — 2026-10-14

**CONDITIONALLY APPROVED.**
- Reuse the existing React UI without redesign; build compatible Factory API endpoints.
- All playground execution goes through the Runtime API and Harness.
- The Factory is the control plane; the Harness is the runtime security boundary.
- Runtime operator APIs stay separate from Factory storage.
- Add operator scopes `hitl:decide` and `run:read`, scoped to tenant, agent and resource.
- P4-D9 is preserved: no LangGraph checkpoint or interrupt as competing authorities.
- LangGraph integration is architecturally approved; import only after the dependency licence and security review clears.
- Pin FastAPI, uvicorn, PyJWT and one password-hashing library.

**H-5 implemented** (`9501669`):
- Harness-generated run ids (128 random bits);
- a domain-separated HMAC ledger reference bound to tenant, agent and run, derived from the customer subject key and persisted in the checkpoint;
- never sent to providers.

UI/API compatibility assessment (no API code yet): `P0_PHASE6_UI_API_COMPATIBILITY.md`, with decisions CA-D1..CA-D8.

### Phase 6 scope correction — orchestrators mandatory — 2026-10-15

**Orchestrator agent support is NOT deferred**: single agents and orchestrator agents are both in the first MVP, including version-pinned specialists, sequential, conditional, bounded-parallel delegation and aggregation, Harness enforcement at every delegation boundary, parent/child traceability, tree limits, no permission widening and checkpoint/resume with pending specialist HITL. CA-D7 ("422 for orchestrators") is superseded. Design, UI limitations and blockers OB-1..OB-7 / OD-1..OD-3: `P0_PHASE6_LOCAL_PRODUCT_PLAN.md` §10. No orchestrator execution path is implemented until those blockers are reviewed. Recorded finding: the Harness does not check the agent role today, so an orchestrator definition would run as a single agent (OB-1; fix H-6 proposed).

### Orchestrator Phase 1 approval — 2026-10-15

Both SINGLE_AGENT and ORCHESTRATOR_AGENT are mandatory in Phase 1.

| ID | Decision | Status |
|---|---|---|
| H-6 | Fail-closed refusal of orchestrator definitions at start and resume (typed reason `orchestration_not_available`, audited, no single-agent fallback, single agents unchanged) | **APPROVED and IMPLEMENTED** (`02b76fa`, Harness 0.8.1) |
| OB-2 | Minimal existing-UI change: save selected specialists and sequential/parallel mode, load and display them, reject orchestrators without specialists, preserve the UI design and API contracts | **APPROVED IN PRINCIPLE**; the UI repo must not be modified until its owner authorises a separate branch and a method preserving the 6 uncommitted entries |
| OA-1 | Specialists execute in separate runtimes and Harness instances; no specialist execution inside the orchestrator process | APPROVED |
| OA-2 | All delegation passes through authenticated, authorized runtime APIs | APPROVED |
| OA-3 | The Harness owns orchestration security, checkpoints and HITL; the engine stays pluggable; LangGraph cannot bypass Harness controls | APPROVED |
| OA-4 | Simple declarative routing conditions initially | APPROVED (draft.11 X11-2: `contains`, `not_contains`, `equals`, `starts_with`, `one_of`; no regex or code) |
| OA-5 | Aggregation defaults to concatenation, with optional model summarization | APPROVED; **supersedes OD-2** (plan §10.6) |
| OA-6 | UI-created orchestrators default to sequential execution with explicit specialist order | APPROVED; **supersedes OD-3's ordering/defaults** |
| OA-7 | No implicit fallback to another specialist | APPROVED: fallback only where a step explicitly says `on_failure="fallback"`; unmatched rules give `no_route` |
| OA-8 | Preserve pinned specialist versions while active workflows depend on them | APPROVED: includes non-terminal run trees, not only active orchestrators |
| D11 | Core draft.11 delegation contract | **APPROVED and IMPLEMENTED in Core 0.5.0** (contracts and kit only; no runtime delegation). See "draft.11 implementation approval" below |

Phase 1 acceptance criteria for both agent types and the unresolved blocker list: `P0_PHASE6_LOCAL_PRODUCT_PLAN.md` §11–§12.

### H-6 acceptance and draft.11 decisions — 2026-10-15

H-6 **ACCEPTED**. Both agent types remain mandatory in Phase 1.

| ID | Decision | Contract (final v2) |
|---|---|---|
| D11-1 | Runtime-owned WAITING_ON_SPECIALISTS coordination record in HITL persistence; not a human-review decision and never exposed as one | X11-10 `SpecialistWait` / `SpecialistWaitStore`, `PauseKind` |
| D11-2 | Default specialist ceiling MEDIUM; HIGH requires parent authorization, specialist authorization, initiating-principal authority and applicable HITL | X11-4 `DelegationGrant`, X11-5 `DelegationAcceptance`, `InitiatorAuthority` |
| D11-3 | Authenticated, integrity-protected delegation context in Phase 1 (not deferred) | X11-6 signed `DelegationAssertion` |
| D11-4 | Short-lived, scoped runtime-to-runtime credentials with independent specialist-side validation, expiry, rotation and revocation | X11-6 (≤120 s, audience pin, request digest, nonce, trust set with rotation and revocation) |
| D11-5 | Forward verified delegated user or service-principal identity, never credentials | X11-5 |
| D11-6 | Preserve pinned specialist versions and hashes throughout active orchestrator runs | X11-1, X11-3, §15 |
| D11-7 | Admin-managed local connector registry with approved operations, schemas and risk (resolves CA-D1) | X11-14 |
| D11-8 | H-6 refusal stays active until the orchestrator implementation passes the acceptance gates | §15 |

**Implementation sequence (approved):**
1. Finalise and review the draft.11 contract (**done and approved**: `P0_CORE_DRAFT11_DELEGATION_PROPOSAL.md`, review questions answered by D11-A1..A6).
2. Then: Core contracts and contract kit (**implemented**, Core 0.5.0; stopped for architecture review before step 3).
3. Authenticated runtime delegation APIs.
4. Harness orchestration graph on the local test engine.
5. Local connector registry and version-aware local deployment.
6. Factory API for both agent types.
7. LOCAL_MOCK end to end for single agent and orchestrator.
8. Existing UI after owner authorization.
9. LangGraph after dependency clearance.
10. Bedrock live tests after AWS authorization and preflight.

No engine may bypass Harness security, checkpointing, quota, HITL or audit.

### draft.11 implementation approval — 2026-10-15

Core `1.0.0-draft.11` / `0.5.0` **APPROVED for implementation**. Single Agent and Orchestrator Agent are both mandatory in Phase 1. The approval labels its decisions D11-1..D11-6; they answer the proposal's §18 review questions Q1..Q6 and are recorded here as **D11-A1..A6** so they are not confused with the H-6 acceptance decisions D11-1..D11-8 above.

| ID | Decision | Implemented as (Core 0.5.0) |
|---|---|---|
| D11-A1 (Q1) | Destructive tools are not delegable in Phase 1, regardless of HITL | `DelegableRisk` excludes DESTRUCTIVE (grant, acceptance, initiator); `effective_delegation_authority` drops DESTRUCTIVE operations; `DelegationReason.DESTRUCTIVE_NOT_DELEGABLE` |
| D11-A2 (Q2) | Initiator authority from verified scopes, roles and/or server-side authorization; principal type alone is insufficient; preserve effective authorization across every hop | `identity.high_risk_initiator_scopes`; `derive_initiator_authority` grants HIGH only from verified `SecurityContext.scopes`; `narrow_grant` is monotonic per hop |
| D11-A3 (Q3) | Assertion lifetime ≤120 s, 5 s tolerance; fresh assertion and nonce per request (including status and resume); stable logical delegation ids | `MAX_ASSERTION_LIFETIME`, `ASSERTION_CLOCK_TOLERANCE`; signed `operation` claim (delegate, status, cancel); single-use tenant-scoped nonce; `derive_delegation_key` (`dk1-`) |
| D11-A4 (Q4) | Per-specialist budget limits; equal split default; atomic run-tree reservation and durable reconciliation | `OrchestrationLimits.specialist_budgets`, `plan_slices` (equal split, capped), `TreeBudgetLedger` protocol (atomic, idempotent reserve; idempotent reconcile; overrun counted in full) |
| D11-A5 (Q5) | One customer-controlled signing key per tenant trust domain initially; bind each assertion to exact parent/specialist versions, hashes, audience, tenant, operation and request digest; rotation and revocation | `DelegationTrustDomain` / `TenantKeyTrustDomain` (key → tenant; several key ids for rotation; a key absent from the customer verifier is untrusted); claims carry issuer and audience pins, tenant, operation, request digest |
| D11-A6 (Q6) | Specialist output ≤32,000 characters in Phase 1; oversized results rejected with a typed reason unless an explicitly approved bounded-summary operation is used; never silently truncate | `SPECIALIST_OUTPUT_MAX_CHARS`; `DelegationResult.output` max length; `completed_result` → FAILED/`output_too_large`; the proposal's "truncate with a marker" text is withdrawn |

Boundaries kept: no runtime delegation, no Harness orchestration engine, H-6 still refuses every orchestrator (legacy and pinned), LangGraph gated, old project and UI repo untouched, nothing pushed or merged.

### Decisions

| ID | Question | Recommendation | Status |
|---|---|---|---|
| EV-D1 | Judge model and providers | A pinned, customer-configured judge model through the LiteLLM boundary, using only the approved providers (`bedrock`, `azure_openai`, `self_hosted`); external providers only with explicit customer approval; calibrated against human labels before gating | **APPROVED** 2026-10-09: customer-approved judge models through LiteLLM, configurable per evaluation suite |
| EV-D2 | Human-feedback API | New runtime API endpoint for ratings and corrections. This is a public API addition; any UI change needs a separate approval | **APPROVED (design only)** 2026-10-09: no public API is introduced without a separate review |
| EV-D3 | Confidence-source policy | Which sources may be used per agent; calibration maps are mandatory before a signal is used as a probability; uncalibrated or missing signals only add review | **APPROVED** 2026-10-09: validated and calibrated signals only; missing or uncalibrated confidence never bypasses mandatory HITL |
| EV-D4 | Evaluation contract timing | A separate contract draft (suite, report, job, sampling, budget, confidence signal, calibration map, feedback, result sink, audit events, definition `evaluation` section) when the Evaluation module is planned; not draft.4 | **APPROVED** 2026-10-09: evaluation contracts deferred to the Evaluation module phase |

### Conflicts (recorded, not silently resolved)

| ID | Conflict | Evidence | Recommendation | Status |
|---|---|---|---|---|
| EV-C1 | Langfuse default. Legacy per-agent `AgentConfiguration.langfuse_enabled` defaults to `True`; platform settings and R45/R46 default to off | Legacy `app/modules/registry/models.py:425`, legacy spec §4.3 (line 406) vs `app/config.py:241`, `app/modules/platform_settings/models.py:37`, R45; the legacy runtime does not read the per-agent flag | Effective enablement = customer platform setting (default **off**) **and** the per-agent flag. A legacy per-agent `True` never enables Langfuse alone. The projection keeps reporting the field as unmapped | **RESOLVED** 2026-10-09: enabled only when both platform and per-agent settings allow it; default off |
| EV-C2 | `noise_sensitivity` direction. Legacy F4 and code block when the score is **below** 0.65; RAGAS documents that for this metric **lower is better** (0–1) | Legacy F4; `app/modules/evaluation/models.py:29`, `gate.py:32`; RAGAS docs (Noise Sensitivity) | Values are preserved exactly as required. The legacy rule appears inverted: it would block better systems and pass noisier ones. Needs a product decision: keep legacy semantics, or record an intentional change (e.g. "block if above threshold" with a reviewed value) | **RECORDED AS DEFECT** 2026-10-09: confirm the pinned metric direction and prepare corrected regression tests; existing customer thresholds are not migrated silently |
| EV-C3 | Missing metric at the gate. The legacy gate blocks only on metrics present in the scores, so a missing blocking metric passes | `app/modules/evaluation/gate.py:32` (`name in scores`) | The new specification fails the gate when a blocking metric is missing (`11` §15.8). Record as an intentional change once approved | **APPROVED** 2026-10-09 as an intentional change: a missing blocking metric prevents the gate from passing |

### Runtime delegation slice — 2026-10-16

Core draft.11 accepted (`858b706`, `a55effc`, `60797bc`; D11-A1..A6 accepted). The minimum secure delegation slice is implemented on `p0/runtime-delegation-slice` (`P0_PHASE6_RUNTIME_DELEGATION_SLICE.md`): one pinned orchestrator → one pinned specialist, separate runtime and Harness instances, signed assertions verified independently by the specialist, durable local nonces and idempotency, pinned-version approval checks, narrowed delegated authority, lineage in execution state and checkpoint metadata, bounded untrusted results, typed refusals and correlated audit. H-6 is **not** lifted (the orchestrator runtime can only issue delegations). No AWS, Bedrock, UI or LangGraph involvement.

| ID | Item | Status |
|---|---|---|
| RD-1 | Core 0.5.1: checkpoint-metadata lineage plus engine-kit check | Implemented; for contract review |
| RD-2 | Core 0.5.1: `DelegationLedger` origin binding (`begin`/`lookup` signature change) | Implemented; **needs acceptance** (changes the 0.5.0 protocol) |
| RD-3 | Core 0.5.1: `ASSEMBLABLE_TRUST` (specialist output assemblable and droppable, never providable) | Implemented; **drop-vs-fail needs decision** |
| RD-4 | Harness `test_harness_source_never_handles_private_keys` allows exactly one `sign` call: the customer `DelegationSigner` in `sign_assertion` (no private-key API in Harness source) | Implemented; for review |
| RD-5 | Open decisions before the orchestrator graph | Parent durability, in-flight recovery, transport and HTTP pins, output drop policy, cancel semantics, usage reporting, production key layout (slice doc §6) |

### LangGraph approval (conditional) — 2026-10-16

LangGraph integration approved for Phase 1, conditional on the dependency licence and security review. Both agent types are required in the first local end-to-end MVP. The refreshed review and adapter design are in `P0_PHASE6_LANGGRAPH_REVIEW_AND_ADAPTER_DESIGN.md` (evidence `evidence/phase6_langgraph/`): 38 hash-pinned packages, 0 known vulnerabilities (pip-audit, PyPI and OSV), tracing control re-verified, Core/Harness pass on the adapter's pydantic 2.14.1. **Nothing has been added to a lock file.**

| ID | Item | Status |
|---|---|---|
| L1 | MPL-2.0 sign-off: `certifi` (CA bundle) and `orjson` (own source); both are hard transitive dependencies | **OPEN — legal owner** |
| L2 | Pin set: `langgraph==1.2.15` + `langgraph-checkpoint==4.3.0` (recommended) or `1.2.14` + `4.2.0` | **OPEN** |
| L3 | Orchestrator bounded fan-out: Core draft.12 `fan_out` contract (recommended) vs Harness-internal gather | **OPEN** |
| L4 | Adapter depends on runtime-core and LangGraph only | Proposed |
| L5 | Adapter `production_grade` only after both-engine suites and an image scan | Proposed |

P4-D2 remains conditional until L1 and L2 are decided.

### LangGraph adapter A1–A4 — 2026-10-16 ("proceed")

| ID | Status |
|---|---|
| L1 | **USER-DIRECTED TO PROCEED** for local development. MPL-2.0 obligations apply on distribution: **legal confirmation required before any customer distribution** |
| L2 | **DECIDED: set B** (`langgraph==1.2.15`, `langgraph-checkpoint==4.3.0`); 38 transitive versions fixed by constraints |
| L3 | **RESOLVED (2026-10-16, D12-1):** fan-out inside the Harness `dispatch` step; no Core `fan_out` contract |
| L4 | **IMPLEMENTED:** the adapter depends on runtime-core and LangGraph only |
| L5 | `production_grade = False` until an image scan; both-engine suites and adapter controls already green |

A1–A4 implemented (`P0_PHASE6_LANGGRAPH_REVIEW_AND_ADAPTER_DESIGN.md` §7). The Harness security suite passes on both engines. Stopped for architecture review before orchestrator execution through LangGraph. H-6 unchanged.

### LangGraph adapter acceptance and orchestrator graph — 2026-10-16

Accepted for local development: `langgraph==1.2.15`, `langgraph-checkpoint==4.3.0`. MPL-2.0 legal
confirmation and production image scanning remain mandatory before customer distribution or
production approval. SINGLE_AGENT and ORCHESTRATOR_AGENT both remain mandatory for Phase 1.
Implementation: `P0_PHASE6_ORCHESTRATOR_GRAPH.md`.

#### Decisions

| ID | Decision |
|---|---|
| D12-1 | Parallel fan-out runs inside the Harness `dispatch` step (`asyncio.Semaphore(max_parallel)`, stages of at most `max_parallel`). LangGraph sees one node, so no engine needs a fan-out primitive. Resolves L3 |
| D12-2 | Crash recovery is an engine contract (`ExecutionEngine.recover`, draft.12) with a lease of one step timeout plus 30 s and a compare-and-set claim. A re-run `dispatch` re-sends the same delegation keys, so no specialist executes twice |
| D12-3 | Run state stays within the 256 KiB payload bound minus 16 KiB headroom. A larger aggregate fails the run with `execution_limit_exceeded`; results are never truncated |
| D12-5 | Past the run-tree deadline, dispatch only collects (STATUS with the reserved envelope); new stages fail closed. Every STATUS call uses the reserved envelope, never a freshly computed one |
| D12-7 | Forwarded subjects require `accept_delegated_subjects` on the specialist; the local developer's subject is forwarded in LOCAL_MOCK, so the test specialists opt in and a negative test keeps the refusal |
| D12-8 | `langsmith` cannot be import-blocked under LangGraph (langchain-core imports it lazily during execution). Tracing is controlled by the production refusal and the no-egress guard, not by import blocking |
| D12-9 | H-6 stays the default. The controlled test activation is the only orchestrator path; the local composition (`LocalOrchestrator.start_test`) uses it and refuses without the variable |

#### Conflicts (recorded, not silently resolved)

| ID | Conflict | Proposed handling |
|---|---|---|
| D12-4 | The run-tree deadline is absolute (`tree_timeout_seconds` ≤ 3600), while specialist HITL defaults to `approval_timeout_hours` of 24. A long human review outlives the tree, and the parent then reports `review_timed_out` / `deadline_passed` | Architecture decision: either let a pending HITL wait suspend the tree clock, or cap HITL timeouts for delegated runs at the tree deadline |
| D12-6 | Parent-side model calls (LLM routing, summarisation) are re-executed if the parent crashes after the call and before its checkpoint. The gateway charges both calls, but the tree reconciles the parent slice once, so the tree undercounts that spend | Accept for Phase 1 (bounded to one call per crash), or reconcile parent calls per attempt |
| D12-10 | The gateway tree cap by `root_run_ref` (G-O1) is not implemented; tree limits are enforced by the Harness envelope only | Implement G-O1 before production approval |

### Phase 6 Stage C — Runtime HTTP, Factory API and recovery (2026-10-17)

Approved: Stage C contract extraction and design; final decisions 1–4 (O1 open until the UI
supports orchestrators; never grant delegation acceptance automatically; playground for admin,
developer and analyst, auditors read-only; Playwright for local E2E plus a manual walkthrough).
Implementation: `P0_PHASE6_STAGE_C_IMPLEMENTATION.md`.

| ID | Decision |
|---|---|
| D12-4 (resolved) | Draft.13: a pending specialist wait suspends the tree clock; deadlines count active time; `hard_deadline = tree_timeout + max_specialist_wait_seconds` (default 24 h, max 7 days, omitted from the canonical hash at its default) |
| D12-6 (resolved) | Draft.13: one write-ahead slice per parent model attempt; an unreconciled attempt after a crash is charged in full and audited (`agent.orchestration.model_attempt_charged`); at most 4 attempts per call |
| D13-1 | A specialist that died mid-run is settled once, after its lease, as FAILED `specialist_interrupted` (`DelegationLedger.abandon_stale`); never re-executed |
| D13-2 | Missing `delegation_acceptance` is reported as a save warning and refuses validation and deployment; the Factory never writes it |
| D13-3 | Specialist pins (exact version and hash) are part of the orchestrator version hash; an identical save including pins is a no-op |
| D13-4 | Local auth: stdlib HMAC token codec and scrypt (n=2^15, r=8, p=1), LOCAL_MOCK only, refused in production. PyJWT 2.13.0 not used (advisories) |
| D13-5 | Connector registry seeded with synthetic `lookup` (LOW) and `wire_transfer` (HIGH); grants come only from APPROVED operations |
| D13-6 | Guardrail policy defaults to local-rules and is stored explicitly in the version |
| D13-7 | The model catalog carries no provider field; the Factory maps the adapter to the legacy `model_provider` |
| D13-8 | Unenforced UI HITL settings (`trigger_conditions`, `threshold`, `reviewer_emails`, notifications, orchestration HITL) → 422 `hitl_setting_not_enforced`; `hitl.enabled` without a HIGH/DESTRUCTIVE tool → 422 |
| D13-9 | CORS limited to exact local UI origins; `*` and non-local origins refused at startup |
| D13-10 | Playwright 1.62.0 (Apache-2.0, no advisories) installed from sha512-verified tarballs without npm; existing Chromium build reused |

#### Conflicts (recorded, not silently resolved)

| ID | Conflict | Proposed handling |
|---|---|---|
| D13-11 | Factory-created orchestrators cannot delegate HIGH-risk work: initiator scopes (`high_risk_initiator_scopes`) are not configurable through the Factory | Architecture decision: map Factory roles to runtime initiator scopes |
| D13-12 | Superseded runtimes are retained indefinitely; a pinned specialist is restarted when a new orchestrator version pins it | Define a retention/reclaim policy before production |
| D13-13 | The local recovery sweep authenticates as the local developer | Production requires a dedicated recovery principal |

### Phase 6 gap closure — G-O1, D13-11, runtime lifecycle, recovery identity (2026-10-18)

Brief: "Phase 1 Gap Closure and Capability Review". Implementation:
`P0_PHASE6_GAP_CLOSURE.md`; capability matrix: `P0_PHASE6_CAPABILITY_GAP_MATRIX.md`; UI change
request: `P0_PHASE6_UI_CHANGE_REQUEST.md`.

| ID | Decision |
|---|---|
| D12-10 (resolved) | G-O1: Model Gateway `TreeSpendLedger` holds every attempt of a run tree against one cap keyed by the root run's H-5 reference; shared per tenant (`PANASA_TREE_LEDGER_FILE`); local only (refused in production) |
| D14-1 | Only the root run opens its tree, in `prepare`, before any delegation; `cap = tree_cost_budget_usd` (`None` = accounting only). Specialists take the tree from the verified assertion's `root_run_ref` |
| D13-11 (resolved) | HIGH delegation = admin-configured parent grant + admin-configured specialist acceptance (own new version) + VERIFIED initiator scope `agent:delegate_high_risk` + specialist HITL. No role implies the scope; it is granted per account by another admin |
| D14-2 | The local Factory presents the verified user to a runtime with a 60 s single-use HMAC principal token (per-runtime key); paused runs resume as their initiating user with no scopes. Production: customer OIDC (deferred) |
| D13-13 (resolved) | draft.14 recovery principal: OPERATOR with exactly `run:recover` for one tenant/agent; continues a crashed run as its checkpointed initiator (no scopes), verified by the subject binding; audited `recovered_by` |
| D13-12 (resolved) | Reference-aware retention: deployments never stop other runtimes; unchanged specs are never restarted; a needed specialist restart is refused while mid-step (`specialist_busy`); admin reclaim stops only runtimes with no retention reason, data kept |
| D14-3 | Reclaim is explicit (admin endpoint), not scheduled |

#### Conflicts and open decisions (recorded, not silently resolved)

| ID | Conflict | Proposed handling |
|---|---|---|
| D14-4 | Step 6 brief truncated after "Retrieval and" | Provide the remainder before RAG implementation |
| D14-5 | No local malware scanner for KB ingestion (R69 check 1) | Refuse-by-default, or approve a scanner dependency |
| D14-6 | Local embeddings: stdlib feature hashing is not semantic | Accept for LOCAL_MOCK, or approve a local embedding model dependency |
| D14-7 | Citations need a field in the Core chat response | Core draft.15 `citations[]` (source_ref, score) |


### F-3T audit event type (2026-11-12)

| ID | Change | Status |
|---|---|---|
| F3T-A1 | Core `AuditEventType.RUN_RECOVERED = "run.recovered"`, additive, for automatic recovery of crashed standard runs (`D16C_F3T_STANDARD_RUN_RECOVERY_POLICY.md` §6). Added to the approved-additions list in `runtime-core/tests/legacy_parity/test_audit_event_types.py`. No legacy event, result value or public API changes. | **APPROVED** 2026-11-12, with phases `attempted`/`completed`/`refused` and deterministic event ids |


### F3T-D2 and K2-F1 local implementation (2026-11-12)

| ID | Decision | Implemented as |
|---|---|---|
| F3T-D2 | Short-lived, tenant-scoped recovery identity record (local, disposable databases only) | Gated migration **0024** `run_recovery_identities`; `PgRecoveryIdentityStore`; Harness `RecoveryIdentityStore` and `PrincipalStatusCheck`. Automatic recovery stays refused at start-up in every environment |
| K2-F1 | Keep the deployment-pinned floor; add a customer-controlled durable monotonic floor | Gated migration **0025** `trust_version_floor` (raise-only for workloads, security-administration reset with reason and history); `PgTrustFloorStore`; `trust_floor.FlooredTrustFetcher` (unwired) |

Both migrations are GATED (pinned in `migrations.GATED`): no routine run applies them, so persistent environments keep schema 23 and services still accept it.

### F3T-D3, F3T-E1, K2-E1 local implementation; K2-E2 and T12 conditionally approved (2026-11-13)

| ID | Decision | Implemented as |
|---|---|---|
| F3T-D3 | A recovered standard run executes with **original ∩ current** scopes, and is revalidated before external operations | **Core change (approved):** `recovered_initiator_context(..., scopes=())` takes the effective scopes, defaulting to none, so orchestrator recovery is unchanged. The delegation scope and every operator scope are always stripped. The Harness holds a per-run `RecoveryGrant` while the recovered run executes, and re-reads the current authorisation before **every** external tool operation of that run (a superset of the privileged ones; HIGH/DESTRUCTIVE operations reach that point only after approval). Missing, inactive, no right to invoke, or a narrowed authorisation: denied before journalling, audited `tool.denied` (`recovery_*`), run fails closed. A wider current authorisation changes nothing. Ordinary runs are never revalidated |
| F3T-E1 | Automatic standard-run recovery in the **local runtime only** | `PANASA_RECOVER_STANDARD_RUNS`: default off. When on, refused unless `RUNTIME_ENVIRONMENT` is development or test, the store is PostgreSQL, the database carries the disposable test marker, and gated 0024 is activated (all checked before composition). The Harness refuses a recovery bundle in PRODUCTION (`provider:standard_recovery:not_approved`) and a half-supplied one anywhere. `LocalPrincipalStatus` (`principal_status.json`) stands in for the customer IdP; missing means unavailable, so refused. The runtime sweep recovers standard runs and prunes expired identities. New fault `exit_after_finish` |
| K2-E1 | Local trust-update execution path | `trust_updater_local.local_trust_updater` (development/test only; file parameter store; no AWS client possible) composes `TrustFloorUpdater` with `PgTrustUpdater`. Proven on a disposable database with 0025: verify before raise, exact scope, no workload or operations login can raise, fail-closed database and parameter-store failures, rotation, compromised-root revocation by two administrators. Not wired into any service |
| K2-E2 | Emergency reset runbook | `D16C_K2_E2_EMERGENCY_RESET_RUNBOOK.md`. Findings K2E2-F1 (no withdrawal), F2 (concurrent requests), F3 (evidence not superuser-proof; external immutable copy designed), F4 (two-person rule depends on login-to-person mapping). **Correction:** the earlier "even for the superuser" immutability claim was wrong and is corrected in the prior report |
| T12 | Complete backups, with documented controls | `D16C_T12_BACKUP_SECURITY.md`; `test_t12_backup_security.py` (role inventory, read-only backup role, dump and restore with isolation, expiry, tombstone and audit checks) |

Still not done: no persistent activation of 0024/0025 (DB-A); automatic recovery is not enabled anywhere persistent; trust v2 is not connected to services.

### K2-E2 closure: F1–F4 in gated 0025; recovered-run audit outcome (2026-11-13)

| ID | Decision | Implemented as |
|---|---|---|
| F3T-D3 (approved) | Revalidate authorisation before EVERY external tool call of a recovered standard run | As implemented in `e95613a`. Automatic recovery stays disabled outside disposable test environments |
| K2E2-F1 | Cancellation of a pending reset | `cancel_trust_floor_reset(request_id, reason)`: in-scope individual administrator; pending only; actor, person, time and reason recorded; never an approved reset; cancel and approve serialise on the request row; finished requests are immutable (trigger) |
| K2E2-F2 | At most one active reset per tenant and environment | Partial unique index on pending requests, plus an advisory lock; stale requests marked `expired` in the requesting transaction |
| K2E2-F3 | External immutable audit | `trust_audit_outbox` (chained, append-only, single acknowledgement); a separately registered exporter login; `trust_audit_export.TrustAuditExporter` (chain check, write-once, read-back, idempotent acknowledgement, stop on first failure); `LocalObjectLockStore` locally. **Failure policy:** no approval and no exit from `awaiting_new_document` without acknowledged evidence. No S3 adapter, no upload |
| K2E2-F4 | Individual administrator identity | `trust_security_admins` and scopes, registered only by `panasa_provisioner`. One login per person, one person per login, shared bootstrap login never registrable, person-level requester ≠ approver, scope enforced on request, approve, cancel and updater registration. History records login, person, client address and server process id |
| P5 | `run.recovered` `completed` must not report success for a run that failed | `completed` carries `run_status`/`run_error`, and is `error` when the recovered run failed. Phases and deterministic ids (F3T-A1) unchanged |

0025 was revised in place before any persistent activation and re-pinned. 0024 is unchanged.

### Final local security closure: K2E2-N1, F3a, F4a (2026-11-13)

| ID | Decision | Implemented as |
|---|---|---|
| K2E2-N1 | The shared bootstrap login must not hold EXECUTE on the emergency-reset functions | Gated 0025: request, approve, cancel and `register_trust_updater` are no longer granted to `panasa_secadmin`. `register_security_administrator` grants them to the registered individual login; `deregister_security_administrator` revokes them. The identity check inside the SECURITY DEFINER bodies stays (a direct grant alone is still refused). `initdb/10_roles.sh` is unchanged: the shared login keeps its K-2a functions (decision enforcement, readiness) and read access to evidence. Before/after effective inventory: `evidence/d16c_final_closure/n1_privileges_before_after.txt` |
| K2E2-F3a | Customer Object Lock destination and scheduled verifier | `panasa_providers_aws.trust_audit_s3`: `S3ObjectLockAuditStore` (preflight before first use; write-once `If-None-Match`; COMPLIANCE lock; SHA-256 checksum; SSE-KMS with the customer key in the logging account; `ExpectedBucketOwner`; read-back re-verifies content, chain, key digest and encryption), `TrustAuditVerifier` (read-only; chain from the bucket alone; missing, altered, conflicting/shadowed, unlocked, short retention, delete markers), `iam_policies()` templates. Exporter: `prev_digest` stored with each object, store calls off the event loop, named misconfiguration alert, `drain` with backoff for transient alerts only. Emulation only (moto); no AWS contact. Not wired |
| K2E2-F4a | Customer identity-provider contract | `panasa_providers_postgres.security_admin_identity`: ES256/RS256 assertion verification (issuer, audience, expiry, fresh `auth_time`, `jti`, MFA `amr` mapping, `acr`, individual account, person claim, shared deny list, scope claim) and `PgSecurityAdminProvisioner`, which accepts only a verified identity (no manual MFA input). Gated 0025: registration needs an assertion id and sha256 and an authentication at most 15 minutes old; assertions are single-use (`trust_identity_assertions`, append-only); one active login per IdP subject. Optional extra `identity` (cryptography 50.0.0, the version already pinned by the Harness and providers-aws) |

0025 was revised in place again before any persistent activation and re-pinned. 0024 is unchanged. Still open: K-1, K-2, C-1, PV-K1, H-6, O1, DB-A and real-VPC validation.

### Security acceptance readiness: K2E2-N2, F3a and F4a acceptance preparation (2026-11-14)

| ID | Decision | Implemented as |
|---|---|---|
| K2E2-N2 | Migration-role boundary: DETECT what cannot be prevented; ownership unchanged | `panasa_providers_postgres.evidence_integrity`: a read-only monitor (operations login) comparing a structural fingerprint of the 0025 evidence objects (columns, constraints, indexes, triggers with enabled state, RLS and policies, rules, ownership, function definitions, grants normalised into principal classes) with a baseline captured after activation and stored outside the database; live trigger checks; history/outbox/floor/request/revocation consistency; continuity against the external immutable copy (missing or replaced records, identity reset). AWS side: `custody_findings()` and a `MigrationRoleNoAccess` bucket-policy statement. Ownership of the evidence objects is not changed |
| K2E2-F3a (acceptance) | Real-AWS acceptance tests prepared, not run | `tests/test_trust_audit_s3_live.py` (skipped without `PANASA_F3A_LIVE_CONFIG`); `_sdk.acceptance_client_for_profile` (s3, kms, sns, sqs, sts only); `ScheduledVerification` with sanitised SNS alerts and recovery notices; bucket-policy `RequireWriteOnce` (assumes the `s3:if-none-match` condition key; verified by the acceptance test) |
| K2E2-F4a (acceptance) | IdP checklist, local fixtures only | `keys_from_jwks` (rotation through the published key set; private material, encryption keys, other key types or curves, weak RSA, algorithm mismatch and duplicate `kid` refused) plus checklist tests for skew boundaries, MFA mapping and provisioning separation of duties |
| Plan | One consolidated customer acceptance plan | `D16C_CUSTOMER_ACCEPTANCE_PLAN.md` (supersedes the packages document) |

No migration change this round (0024 and 0025 unchanged since `5c2429c`). Still open: K-1, K-2, C-1, PV-K1, H-6, O1, DB-A and real-VPC validation.

### AWS Emulator local integration (2026-11-15)

| ID | Decision | Implemented as |
|---|---|---|
| EMU-1 | The official AWS Emulator is an OPTIONAL local test backend, outside Factory Core and the Harness | `deploy/local/aws-emulator/` (pinned base digest, emulator 1.0.382-1, AWS signature and SHA-256 verified, 127.0.0.1 only, telemetry off) and `packages/providers-aws/tests/aws_emulator.py`. No `src/` change; default backend stays moto, so the gate and all workflows run without it |
| EMU-2 | `AWS_TEST_BACKEND` = `moto` (default) or `emulator`; `real` is not a fixture backend | Emulator mode: fresh container per test, loopback TLS endpoint only, real credentials removed, empty AWS config, SDK-wide endpoint, non-loopback sockets refused, STS account check aborts; never a fallback |
| EMU-3 | Emulator results are never evidence of AWS security | IAM/KMS boundaries, Object Lock compliance, cross-account custody and VPC isolation remain in `D16C_CUSTOMER_ACCEPTANCE_PLAN.md` |

Documentation: `D16C_AWS_EMULATOR_LOCAL_TESTING.md`.

### Architecture review: local milestones accepted (2026-11-16)

| ID | Decision |
|---|---|
| AR-1116-1 | `ca8c190` (ClamAV re-pin) and `80dc887` (AWS Emulator integration) accepted as completed local milestones (report-based review). Phase 1 (local testing) accepted |
| AR-1116-2 | Next milestone: Panasa AWS non-production readiness (Phase 2). Preparation may proceed; AWS deployment, persistent migrations, push/merge and customer VPC activity each need explicit approval |
| AR-1116-3 | H-6 stays enabled. Single-agent and orchestrator execution must be validated in Panasa AWS before the customer VPC, through a separate H-6 acceptance decision, never by bypassing H-6 |

Readiness package: `D16E_PANASA_AWS_NONPROD_READINESS.md` (gaps G1–G6, workstreams W1–W12, proposed H6-NP scope, decisions E-1..E-7). Still open: K-1, K-2, C-1, PV-K1, H-6, O1, DB-A and real-VPC validation.

### D16E: Panasa AWS non-production preparation (2026-11-17)

Instruction "D16E: Panasa AWS Non-Production Preparation" authorises local development, configuration, documentation and testing only. Recorded decisions (conditional approvals are NOT acceptance):

| ID | Decision | Status |
|---|---|---|
| E-1 | Local preparation of G1–G6 (IaC, images, sign-in, signature mirror, shared network, roles) | Approved for local work; nothing applied |
| E-2 | AWS Cognito User Pools as the proposed IdP for Factory users in Panasa non-production (OIDC/OAuth 2.0; local mock auth stays development/test only) | Approved as the proposal; live Cognito not used |
| E-3 | Private ClamAV signature mirror before relying on ClamAV in AWS (14-day freshness unchanged) | Approved for local implementation |
| E-4 | Audit-bucket rehearsal retention | **Not explicitly decided.** The proposal (1 day COMPLIANCE) is the module default only |
| E-5 | H6-NP scope (one pinned orchestrator, two pinned specialists, API only, one window) | Approved for preparation; the AWS test window needs its own approval |
| E-6 | No UI-driven orchestrator tests | O1 not granted; API only |
| E-7 | Separate workload and logging accounts | Approved for the design |

Conflicts and findings recorded during D16E (details in `D16E_IMPLEMENTATION_REPORT.md`):

| ID | Finding | Handling |
|---|---|---|
| D16E-C1 | The instruction names `README_START_HERE.md`; the repository's entry file is `START_HERE.md` | Read `START_HERE.md`; no file created |
| F-E1 | `trust_audit_s3.iam_policies()` generated a deny-only bucket policy, but custody is always cross-account, so every export would have been refused | Fixed: `ExporterCrossAccountWrite` / `ExporterCheckDestination` Allow statements; Terraform mirrors the generated statements (drift test) |
| D16E-C2 | `deploy/aws/k2_trust` pins the AWS provider `~> 5.0`; the new stacks use `~> 6.0` | K-2 applied from its own security-owned root (`security-trust`); module unchanged |
| D16E-C3 | `k1_signing`/`k2_trust` create managed policies and unbounded roles, which the least-privilege apply role cannot | K-1/K-2 are security-owned stacks applied by the key administrator, not the pipeline (matches acceptance plan items 1–2) |
| D16E-C4 | Cognito mode (`PANASA_FACTORY_AUTH=cognito`): `/api/v1/auth/login` and `/api/v1/auth/refresh` return 410 `login_via_identity_provider`; every other request/response shape unchanged. The UI sign-in flow (hosted UI / PKCE) waits for O1 | Intentional compatibility change, Cognito mode only; local mode unchanged |
| D16E-C5 | Cognito access tokens carry no `amr`: MFA is a pool-level guarantee (`mfa_configuration = "ON"`, asserted by `PANASA_COGNITO_REQUIRE_POOL_MFA=true`), not a per-token proof | Recorded limit; evidence is pool configuration plus Cognito sign-in logs |

### D16E container remediation (2026-11-17)

G2 review: conditionally accepted, security gate failed. Approved in "D16E — Container Remediation and Final Local Verification":

| ID | Decision | Status |
|---|---|---|
| G2-R1 | Re-pin the Python 3.12 slim base to the reviewed Python 3.12.16 digest (`python:3.12-slim@sha256:5e2bdb1b…`) | Approved; implemented and gated |
| G2-R2 | Remove pip/ensurepip from the final images if builds, start-up and checks stay functional | Approved; implemented and gated |
| G2-R3 | Pin Hatchling (and its build dependencies) to exact reviewed versions via `build-constraint-dependencies` | Approved; implemented and gated |
| G2-R4 | F-E4 minimal opt-in listener: loopback default; `0.0.0.0` only with `PANASA_LISTEN_SCOPE=task-network`, never in local-mock mode; Decision Authority unchanged | Approved; implemented and gated. `ensure_local` and production restrictions unchanged |
| G2-R5 | Vulnerability-exception mechanism: fail closed, CVE-specific, signed, expiring | Approved; implemented and gated |
| G2-R6 | Remaining HIGH findings are **not** approved; a proposed exception register goes to separate security approval. The deployment security gate stays blocked until every finding is resolved or explicitly accepted | Recorded |

Recorded deployment blockers (unchanged by this round): persistent account directory and revocation list for Cognito mode; F-E2 file-based secrets vs ECS environment injection; F-E3 no AWS deployer for agent runtimes; Factory local-only start-up (`ensure_local`). Panasa AWS deployment is **not approved**.

Final local verification (2026-11-17), code-tree digest `b1411a72…`, 1,294 files:

- Full gate: ALL GATES PASSED (attempt 5).
- AWS Emulator: 461 passed, 12 skipped.
- Persistent databases unchanged.
- Images still show 61 HIGH each (19 distinct CVEs, 0 critical), so the vulnerability gate fails.
- The proposed exception register (unsigned) awaits security approval.

Gate attempts 1–4 failed for environmental reasons and are preserved in `evidence/d16e/failed_attempts/`. Attempt 4 hit Windows MAX_PATH from the longer temp root.

Open: K-1, K-2, C-1, PV-K1, H-6, O1, DB-A and real-VPC validation.

### Architecture review: D16E local milestone accepted (2026-11-18)

| ID | Decision |
|---|---|
| AR-1118-1 | `c62294e` accepted as the completed D16E local preparation milestone (report-based review): full gate passed, AWS Emulator 461 passed / 12 skipped, persistent databases unchanged. Accepted **with open deployment blockers**; this does not declare G1–G6 complete |
| AR-1118-2 | Per-area status: G1 and G5 locally accepted; G3 local integration accepted; G6 static validation accepted; H6-NP test preparation accepted; G4 partially complete; G2 incomplete and security-blocked |
| AR-1118-3 | The vulnerability exception register stays unapproved until the security owner reviews the 19 distinct CVEs and accepts each residual risk individually. The mechanism design is accepted and must fail closed for expired, unsigned, unapproved or mismatched exceptions |
| AR-1118-4 | Passing Terraform validation and emulator tests does not justify activating CI/CD or enabling real AWS credentials |
| AR-1118-5 | Next milestone recommended: D16F (AWS Deployment Integration and Security Closure), local only. Implementation starts only after its scope and approval boundaries are recorded and approved |
| AR-1118-6 | Panasa AWS deployment and customer VPC deployment remain blocked |

D16F scope, constraints, decisions (D16F-C1..C6) and approval boundaries: `D16F_SCOPE_AND_APPROVAL_BOUNDARIES.md` (approved 2026-11-18, see below). Still open: K-1, K-2, C-1, PV-K1, H-6, O1, DB-A and real-VPC validation.

### D16F architecture approval and documentation baseline (2026-11-18)

| ID | Decision |
|---|---|
| AR-1118-7 | D16F scope and approval boundaries approved for **local implementation only**. Not an AWS deployment approval. A new decision conflicting with C1–C6 stops implementation pending architecture approval |
| AR-1118-8 | D16F-C1: shared Harness runtime for Panasa non-production. The legacy per-agent ECS topology (legacy §51.5/§58) is **superseded for this environment only**; it remains documented, is not deleted, and enterprise/customer-hosted topology is unchanged. Intentional compatibility change for Panasa non-production deploy behaviour |
| AR-1118-9 | D16F-C2: service-specific Secrets Manager retrieval through least-privilege ECS task roles (named ARNs, no wildcards); secure file-based interfaces preserved; fail closed |
| AR-1118-10 | D16F-C3: PostgreSQL persistent account directory through a new gated migration, not applied to persistent databases without separate approval. 0019 untouched; 0024/0025 stay gated |
| AR-1118-11 | D16F-C4: directory-status authorisation (membership, roles, status) on every authenticated request, fail closed, plus Cognito global sign-out on revocation. JWT expiry or global sign-out alone is never relied on |
| AR-1118-12 | D16F-C5: configuration-driven, allowlisted Bedrock model selection through LiteLLM (R27/R37); no model IDs in code |
| AR-1118-13 | D16F-C6: remediate CVEs with newer pinned versions of the current base image first; strict scanning unchanged; residual risk needs separate, individual security-owner approval; a base-image change needs its own approval |

Conditions, acceptance criteria, security boundaries and unresolved dependencies: `D16F_SCOPE_AND_APPROVAL_BOUNDARIES.md` §4. Panasa AWS deployment and customer VPC deployment remain **not approved**. Real AWS validation, protected UI changes, production H-6 activation and persistent database migrations remain separately gated.

### Open conflict found during D16F implementation (2026-11-18): D16F-C7, awaiting approval

| ID | Conflict |
|---|---|
| D16F-C7 | C2 (each service reads its own secrets from Secrets Manager into tmpfs) and C4 (Cognito global sign-out from the Factory) need the AWS SDK inside the Factory and Decision Authority containers. Existing guarantees forbid that: the Factory never imports `boto3`/`panasa_providers_aws` (`control-plane/tests/test_boundaries.py`), and R5 requires `boto3`, `botocore` and `panasa-providers-aws` to be absent from the Decision Authority's installed closure (`decision-authority/tests/test_isolation.py`). Fargate does not offer tmpfs volumes shared between containers, so an init container would need task ephemeral (disk) storage, contrary to C2's memory/tmpfs condition. Implementation of the secret-delivery step is complete and tested in `panasa_providers_aws.secret_files`; wiring it into the images and ECS module is paused pending a decision. Boundary tests are unchanged |

| ID | Decision (2026-11-18, user) |
|---|---|
| AR-1118-15 | D16F-C7 resolved: **separate start-up step**. `panasa-providers-aws` is installable slim (base = `boto3`, `cryptography`; the Harness, model gateway and Runtime Core move to its `runtime` extra) and is added to the Factory and Decision Authority images as an optional `aws` extra. The container entrypoint `panasa_providers_aws.launch` delivers secrets to tmpfs, then `exec`s the service, so service processes never load the SDK. Boundary tests change from "not installed" to "never loaded by the service" for `boto3`/`botocore`/`panasa-providers-aws` only; the Harness, model gateway, LangGraph, LiteLLM and the rest stay absent from the Decision Authority (R5 otherwise unchanged). The single exception: the Factory process loads `panasa_providers_aws.cognito_sign_out` (one module, one file, identity-provider mode only) for C4 global sign-out |
| AR-1118-16 | D16F F2 scope (user, 2026-11-18): **one shared Harness runtime service per tenant**, created at tenant onboarding and never per agent. It loads that tenant's published, integrity-checked agent definitions by version. Per-tenant database credentials and row-level security stay exactly as today; one process never holds two tenants' credentials. The runtime changes from one pinned agent per process to many agents of one tenant per process |

### D16F F2 implementation record (2026-11-18, local only)

| ID | Record |
|---|---|
| AR-1118-17 | F2 implemented locally under AR-1118-16 with no new trust model. **Runtime:** `PANASA_RUNTIME_MODE=tenant-host` (`runtime/src/panasa_runtime_api/tenant_host.py`) serves many agents of ONE tenant. Each agent version is composed by the unchanged single-agent path (`compose_runtime`), so the Harness still verifies the pinned artifact, its definition hash and its activation (signed activation in production) per agent, and each agent keeps its own credential, operator trust, stores and audit binding. The tenant and its database credential come from the deployment environment only; per-agent keys in that environment are refused; no request carries a tenant. **Control channel:** `/control/agents/{agent}/versions/{v}` (PUT/DELETE/GET), authenticated by the tenant's own control credential (a file, constant-time compare); it activates, replaces and deactivates versions and never executes an agent. Agent routes are the unchanged single-agent API under `/agents/{agent}/v{v}`; root `POST /delegations` is routed only by the assertion's exact audience pin to the tenant's matching agent, whose own receiver verifies it. **Limits:** active agents, in-flight requests per tenant and per agent (429, no queue). **Factory:** `PANASA_FACTORY_RUNTIME_TOPOLOGY` = `per-agent` (default; local supervision unchanged) or `per-tenant` (`tenant_supervisor.py`): provisioning a tenant runtime (onboarding, Factory start-up) is separate from deploying an agent; a deployment into an unprovisioned tenant fails `tenant_runtime_not_provisioned` and never provisions. **IaC:** `modules/tenant_runtime` + `environments/nonprod/tenant-runtime` (one ECS service per tenant, its own runtime login and control credential); `modules/agent_runtime` and `agent-runtime-example` are marked SUPERSEDED for Panasa non-production and kept. Customer-hosted topology unchanged. Report: `D16F_F2_IMPLEMENTATION_REPORT.md` |
| AR-1119-1 | F2 review follow-up (2026-11-19, local only). **R1:** reviewed; the Harness verifies the customer-signed activation at start-up and per run, the Decision Authority re-verifies it for decisions; no code change; tests added. **R4:** `RuntimeComposition.owned_pools`/`aclose`; one tenant pool set per composition, lent (`compose_runtime(env, pools=)`) or opened after the start-up preconditions (in `LocalRunner.start` / where the orchestrator first builds stores; refusal order unchanged), used by every store, the tree-spend ledger, the recovery precheck and the orchestrator's registry (providers-local builders take an optional `pools`); closed on partial failure and on app shutdown. **R5:** providers-postgres `ResolvedTenantPools(acquire_timeout=)` (opt-in hard budget, `PoolExhaustedError` before any transaction), `stats()` (open/idle/in_use/waiting/max) and `BorrowedPools` (lend without ownership); the tenant host owns one budgeted pool and lends it; `close()` drains in-flight requests before closing compositions, then the pool. **API:** budget exhaustion returns 503 `runtime_busy` (new; only reachable with a budgeted pool; every other dependency failure keeps its existing response). **IaC:** `modules/tenant_runtime` `limits.db_max_connections` / `db_acquire_timeout_seconds`. **R3:** design only. Report: `D16F_F2_IMPLEMENTATION_REPORT.md` §8 |

### Items raised by F2 for architecture review (not decided by implementation)

| ID | Item | Status |
|---|---|---|
| D16F-F2-R1 | **Activation verifier.** Reviewed (2026-11-19): enforcement already holds, no correction needed and no second approval system added. Authorisation is the CUSTOMER-signed activation record (customer trust anchors, P4A5-1). The **Harness** verifies it at start-up (`load_runtime_definition`; production requires verifier + activation source) and before every new run, resume and sensitive tool action (`verify_activation_now`: revoked/expired/unknown/unreachable/mismatched refuse, audited). The **Decision Authority** independently re-verifies the same record, customer revocations and checkpoint readiness before accepting any HITL or reconciliation decision (`activation_trust`, `activation_revocation`, `revocation_readiness`). The tenant host and the Factory cannot authorise: the activation body carries only the hash and orchestrator pins (extra fields refused). New tenant-host tests: no pin-only permission → refused by the Harness (`activation:activation_record_source_missing`, `activation:verifier_missing`); production → refused; smuggled authorisation fields → 422; a withdrawn activation refuses the next run of that agent only (503) while other agents serve. Existing evidence: `providers-aws/tests/test_activation_runtime.py`, `test_activation_store.py`, `decision-authority/tests/test_activation_revocation.py`, `test_decision_authority.py` | Closed (evidence; AR-1119-1) |
| D16F-F2-R2 | **Local default topology.** `per-agent` stays the local default so existing local behaviour and evidence are unchanged; the non-production platform sets `per-tenant`. Both topologies run the full Factory end-to-end suite | Review may make `per-tenant` the local default |
| D16F-F2-R3 | **AWS publication transport and agent credential delivery.** Locally the Factory reaches a tenant runtime on loopback and shares the agent directory (definitions, per-agent credentials, operator trust) through the filesystem, as per-agent supervision already did. On ECS the Factory and tenant runtimes are separate tasks: publication needs a private, authenticated non-loopback channel (service discovery + TLS) and the per-agent files need a delivery path (e.g. publish the artifact in the activation body, credentials from Secrets Manager). Not implemented: needs F3/F5 and a design decision | Open (AWS blocker); design proposed for approval: `D16F_F2_R3_ARTIFACT_DELIVERY_DESIGN.md` (decisions D-R3-1..6) |
| D16F-F2-R4 | **Pools not closed.** Found wider than first recorded: on PostgreSQL every composition opened 2 pool sets (stores + the model gateway's tree-spend ledger) and an orchestrator 3 (+ a second store bundle for its registry); only the stores pool was closed, and the per-agent app never closed any. Fixed (AR-1119-1): one pool set per composition (`compose_runtime` opens it, `RuntimeComposition.aclose` closes it once; released on partial initialisation failure; app lifespan closes after drain); shared tenant runtime lends its pool (never closed by a composition) | Fixed locally |
| D16F-F2-R5 | **Per-tenant database connections.** Fixed (AR-1119-1): the shared tenant runtime owns ONE budgeted pool for its tenant (`PANASA_TENANT_DB_MAX_CONNECTIONS`, default 10, 1-100; `PANASA_TENANT_DB_ACQUIRE_TIMEOUT_SECONDS`, default 5, max 60), lent to every composition; exhaustion → 503 `runtime_busy` before any statement runs; metrics at `GET /control/resources`. Maximum per tenant runtime = the budget, independent of active agents (was up to `max_agents` × 3 pools × 10). Same tenant login; never shared across tenants; `max_connections` unchanged | Fixed locally; capacity sizing per environment remains |

### Architecture review: F2 follow-up accepted; R3 directions approved (2026-11-20)

| ID | Decision |
|---|---|
| AR-1120-1 | Commit `b126ff9` accepted as the completed F2 follow-up milestone (local). **R1** approved: preserve the customer-signed activation and independent verification. **R4** approved: keep the lifecycle and server-side connection regression tests. **R5** approved: keep strict per-tenant isolation and hard limits. **503 `runtime_busy`** approved, returned before agent execution begins, with `Retry-After`, bounded retries and monitoring; no automatic retry of non-idempotent operations unless an idempotency contract exists. **Default 10 connections** approved for local/non-production; tune by load testing and the F5 capacity assessment. **R2:** keep `per-agent` as the local default; Panasa non-production selects `per-tenant` explicitly. **R3** design accepted in principle with the six directions below, for a LOCAL-only implementation; AWS and customer VPC deployment stay blocked |
| D-R3-1 | **Publisher.** In customer-owned environments the customer-controlled CI/CD publishes. The Panasa Factory may publish only to Panasa's own non-production artifact store, under a restricted publisher identity |
| D-R3-2 | **Pull.** The tenant Harness runtime retrieves approved artifacts; the Factory never pushes files into running tasks |
| D-R3-3 | **Keys.** Tenant-scoped KMS keys for the non-production design, with tenant-scoped IAM and encryption context; cost and quotas to be validated before adopting the same model for every customer |
| D-R3-4 | **Object Lock.** GOVERNANCE mode on a dedicated non-production artifact bucket with a documented retention period. COMPLIANCE mode and long-term retention need a separate decision (security and compliance review for regulated customers). Governance mode is not compliance-grade immutability |
| D-R3-5 | **Desired versions.** PostgreSQL is the authoritative control-plane state for desired active versions, versioned and audited; object-store listings are never the source of truth (supersedes the design's DynamoDB option) |
| D-R3-6 | **Secrets.** No tokens, private keys or credentials in the artifact store; the existing approved secret-delivery mechanisms only |

Additional R3 requirements (confirmed before implementation, AR-1120-1): the Factory cannot forge customer activation approvals; the runtime validates tenant, agent, version, definition hash and the signed authorisation; Object Lock protects bytes but authorises nothing; publishing does not activate; revocation prevents new execution while the artifact stays stored; retrieval fails closed when trust or revocation checks cannot complete; the desired-version store has concurrency control; artifact retention and audit-log retention are separate policies.

### D16F R3 implementation record (2026-11-20, local only)

| ID | Record |
|---|---|
| AR-1120-2 | R3 implemented LOCALLY under AR-1120-1; no new trust model. **Core:** `panasa_runtime_core.config.artifact_store` (content addresses `tenants/<t>/artifacts/sha256-<definition hash>.json`, `tenants/<t>/catalogs/sha256-<bytes>.json`; write-once; `verify_published` against the exact pin; `FileArtifactStore`). **Desired state:** GATED migration **0027** `agent_publications` (+ append-only `agent_publication_events`, runtime-written `agent_publication_status`), row-level security for both logins; the Factory publishes and changes intent, the runtime only reads intent and reports status; pins immutable (trigger); every change advances `generation` by one and `PgPublicationStore.change` applies only at the generation the caller read (`StalePublicationError` otherwise). **AWS:** `panasa_providers_aws.artifact_store` (S3, one tenant per store, tenant KMS key + encryption context, write-once, GOVERNANCE retention, every read re-verified, `ExpectedBucketOwner`, `iam_policies` for publisher and runtime) — PREPARED, NOT WIRED. **Runtime:** `PANASA_TENANT_DELIVERY=reconcile` (`reconciler.py`): pulls desired versions and artifacts, verifies, activates through the unchanged host path (Harness verifies the pin and the signed activation), retires what is no longer desired, reports observed status; the control channel's PUT/DELETE are disabled in that mode; restart rebuilds the active set; fails closed. **Factory:** `PANASA_FACTORY_ARTIFACT_DELIVERY=artifact-store` (per-tenant only): stores artifacts, records desired `active`/`inactive` with optimistic concurrency, waits for the runtime's report; refuses to provision without 0027 or to adopt a runtime fed another way. **503 conditions:** `Retry-After: 1` on 503 `runtime_busy` and on the host's 429; `exhausted` and `rejected_busy` counters at `/control/resources`. Report: `D16F_R3_IMPLEMENTATION_REPORT.md` |

### Items raised by R3 for architecture review (not decided by implementation)

| ID | Item | Status |
|---|---|---|
| D16F-R3-R1 | **Factory S3 publisher wiring needs a boundary exception.** The Factory may not import `panasa_providers_aws` except the one approved exception (AR-1118-15). Publishing to the S3 store from the Factory (D-R3-1, Panasa non-production) needs a second, narrow exception (proposed: one module importing only `panasa_providers_aws.artifact_store`) or a publisher process outside the Factory. Locally the Factory publishes to the file store | Decided AR-1123-1 (narrow exception); implemented AR-1123-2 |
| D16F-R3-R2 | **Runtime S3 retrieval wiring** belongs to the AWS runtime composition (F5): `PANASA_ARTIFACT_STORE=s3` is refused (`tenant_host_artifact_store_not_available`) until then | Implemented AR-1123-8 (local; emulator evidence only) |
| D16F-R3-R3 | **No Terraform yet** for the artifact bucket (Object Lock GOVERNANCE, versioning, retention), per-tenant KMS keys or the publisher/runtime policies; the policy documents exist in code (`iam_policies`) and are unit-tested only | Implemented AR-1123-2 (mocked tests only, not applied) |
| D16F-R3-R4 | **Write-once idempotency by JSON value.** The Factory serialises the same stored artifact differently in different code paths (key order). A write under an existing address is idempotent when it is the identical JSON value (and the FIRST stored bytes are kept); different content is refused. Catalogs remain byte-addressed | Accepted AR-1123-1 |
| D16F-R3-R5 | **Revocation locally.** Locally activation is pin-only (no customer signature to revoke), so "revocation" is exercised as the desired state turning `inactive` (retired at once) plus the Harness's per-run activation check (R1 tests); signed revocation is proven on the AWS activation adapter only | Closed locally by AR-1123-8 (signed activation and revocation composed in the tenant host; emulator test keys; real AWS gated) |

### R3 completion decisions and record (2026-11-23, local only)

| ID | Decision / record |
|---|---|
| AR-1123-1 | User decisions on the R3 review items. **D16F-R3-R1:** approve a SECOND, narrow Factory boundary exception: one Factory module (`artifact_publisher.py`) may import `panasa_providers_aws.artifact_store` and nothing else from that package, running under a restricted publisher identity. **Next step:** complete R3 locally (publisher wiring plus mocked Terraform for the non-production artifact bucket, per-tenant KMS keys and publisher/runtime policies; no apply). **D16F-R3-R4:** accept write-once idempotency by identical JSON value for definition artifacts (first stored bytes kept; catalogs byte-exact) |
| AR-1123-2 | Implemented under AR-1123-1. **Factory:** `artifact_publisher.py` (`PANASA_FACTORY_ARTIFACT_STORE=file\|s3`; `s3` needs artifact-store delivery and `PANASA_FACTORY_ARTIFACT_BUCKET`, `_BUCKET_OWNER`, `_REGION`, `_KMS_KEYS` (tenant -> key ARN), `_RETENTION_DAYS`; one S3 store per tenant built lazily through `panasa_providers_aws.artifact_store.platform_store`; unconfigured tenant refused; refuses to start if the slim providers-aws is missing); `tests/test_boundaries.py` lists exactly two exceptions. **providers-aws:** `platform_store` (task-role S3 client, no endpoint override); `s3` added to the platform client allow-list. **Terraform:** `modules/artifact_store` (bucket with Object Lock GOVERNANCE, versioning, owner-enforced, public access blocked, TLS-only; one rotating KMS key per tenant usable only via S3 with that tenant's encryption context, delegated by role-name pattern; bucket policy: tenant prefixes only, write-once, tenant key only, publisher and runtimes only through the S3 gateway endpoint, retention controls break-glass only; publisher and per-tenant runtime task policies); platform stack creates it, attaches the publisher policy to the control-plane task role as a separate resource (no cycle) and publishes `platform/artifact_bucket` and `tenants/<t>/artifact_kms_key_arn`; the Factory's S3 settings are set only when `artifact_delivery = "artifact-store"` (default `control`). `modules/tenant_runtime` `artifact_delivery = "reconcile"` reads its own key and the bucket, grants read-only access to its own prefix and key and sets the pull environment (default `control`). **Both switches stay `control` until F5 wires the runtime's S3 retrieval.** Report: `D16F_R3_IMPLEMENTATION_REPORT.md` §8 |

### Architecture review: R3 local milestone accepted (2026-11-23)

| ID | Decision / record |
|---|---|
| AR-1123-3 | **R3 local implementation accepted** (commit `7a7fc48`, local only, not pushed or merged). Locally complete only: not AWS-validated, not deployment-ready. Panasa AWS and customer VPC deployment remain **not authorized**. F5 local planning and implementation **recommended**, within the approved D16F scope and with no new architectural conflicts. Separately gated, unchanged: real AWS IAM/KMS/Object Lock validation, persistent migrations (0024–0027), container CVE acceptance, CI/CD activation, production H-6. Still open: K-1, K-2, C-1, PV-K1, H-6, O1, DB-A, real-VPC validation |
| AR-1123-4 | **Test stability item TS-1 (open).** `providers-postgres` `test_takeover_transfers_ownership_only_after_expiry_and_never_increments` failed once under full-suite load (0.3 s lease elapsed before the takeover assertion; evidence `evidence/d16f/gate_r3c_attempt1_timing/`). Passing 6/6 in isolation does not prove reliability under load, so the item stays open and is not closed by the rerun. The test is not modified or weakened; any fix must keep the same ownership/no-increment assertions (e.g. a controllable clock rather than a wider wall-clock margin) and needs review |
| AR-1123-5 | **Object Lock follow-up checks requested by the review, verified in code (static reading; real AWS enforcement NOT validated).** (1) *Logical identity is immutable:* keys are content-addressed, `tenants/<tenant>/artifacts/sha256-<definition hash>.json` and `tenants/<tenant>/catalogs/sha256-<sha256 of bytes>.json` (`artifact_store.py` `_key`); the publisher writes with `IfNoneMatch="*"`, and the bucket policy `WriteOnce` denies any `s3:PutObject` without `s3:if-none-match`, so no new version can be written under an existing key; reads verify the stored SHA-256 and tenant metadata. (2) *Normal roles cannot bypass retention:* bucket policy `ProtectRetention` denies `s3:BypassGovernanceRetention`, object/version delete, legal hold, Object Lock/versioning/policy/encryption/lifecycle changes to every principal except the break-glass role; the publisher and runtime task policies additionally deny these explicitly; the publisher holds `s3:PutObjectRetention`, which in GOVERNANCE mode can extend but not shorten retention without the denied bypass permission. **Residual (accepted as documented, not hidden):** GOVERNANCE is not absolute WORM — the break-glass role (and the account root, which bucket policies cannot fully constrain) can override retention; this is the D-R3-4 trade-off. Whether `s3:if-none-match` conditional-write enforcement and these denies behave as written must be proven in the separately gated real-AWS validation |
| AR-1123-6 | **Next milestone F5 (local), required evidence:** the end-to-end sequence Factory publishes → S3 artifact store with the tenant KMS key → tenant runtime retrieves and verifies (hash, tenant, agent, version) → customer-signed activation verified → agent becomes executable, demonstrated against the emulator with the delivery switches enabled in the local configuration only. Required negative tests: cross-tenant access, tampered artifact, revoked activation, missing KMS permission, stale active-version record. Also in scope: runtime-side secure configuration, PostgreSQL connection-capacity assessment, failure/rollback/recovery tests. Publishing never equals activation; the Factory gains no authority to sign activation records |
| AR-1123-7 | User decisions on the F5 plan (`D16F_F5_PLAN.md`). **F5-D1 = A:** the runtime gets an optional `aws` extra (`panasa-providers-aws==0.3.11`, slim SDK); `tenant_host` may import only `panasa_providers_aws.artifact_store`, lazily, only in `reconcile` + `s3` mode, enforced by a boundary test; the runtime store is read-only. boto3/botocore enter the runtime image dependency set (lock change, rebuild, new scan); CVE acceptance stays separately gated. **F5-D2 = A:** compose the existing AWS activation adapter (DynamoDB activation records + ECDSA verification) into the tenant host's AWS composition, emulator test keys only; the Factory receives no signing key or permission and a Factory-authored record must be refused |
| AR-1123-8 | Implemented under AR-1123-7 (local only; report `D16F_F5_IMPLEMENTATION_REPORT.md`). **Runtime:** `aws_delivery.py` is the only runtime module referencing `panasa_providers_aws`, limited to `artifact_store` (read-only `runtime_store_from_env`) and `factory` (`signed_activation`) — the decision text named `artifact_store` only; `factory` is the existing provider entry point that F5-D2's activation adapter requires, recorded here for review. `PANASA_ARTIFACT_STORE=s3` accepted in `reconcile` delivery (preflight at start-up, fail closed); `PANASA_TENANT_ACTIVATION=pin-only` (default) or `signed` (no pin-only fallback: `PANASA_ALLOW_PIN_ONLY` forced off); orchestrators refused in signed mode (H-6 unchanged). `runtime[aws]` extra (+ dev group) and dev `moto==5.2.2`; runtime `uv.lock` adds boto3 1.43.78 and closure, same versions as providers-aws (markupsafe pinned to 3.0.3) — **the runtime image now contains the AWS SDK; container scan and CVE acceptance remain separately gated**. **providers-local:** caller-supplied signed activation path. **Findings fixed (static reading; real IAM gated):** preflight bucket-setting reads missing from publisher and runtime policies; publisher `s3:GetObject` under an upload-only condition key. **Evidence:** `runtime/tests/test_tenant_s3_signed_pg.py` (sequence + negative cases on moto and the AWS Emulator, real disposable PostgreSQL), `runtime/tests/test_boundaries.py`. One pre-existing test case (`tenant_host_artifact_store_not_available`) replaced by the new refusals it anticipated; one Terraform assertion widened to admit exactly the new bucket-settings statement. Capacity assessment §5 of the report (≈10 tenants worst case on `db.t4g.medium` at default budgets; options for review). Terraform switches still `control` |

### Architecture review: F5 local milestone accepted (2026-11-23)

| ID | Decision / record |
|---|---|
| AR-1123-9 | **F5 local implementation accepted** (commit `0627095` and its preceding local commits stay unpushed until the next controlled Git approval). Not AWS-validated; Panasa AWS and customer VPC deployment **not authorized**. **F5-D1 approved** on condition the final runtime image is rescanned and the CVE gate is retained. **AR-1123-8 approved:** runtime imports limited to `panasa_providers_aws.artifact_store` and `.factory`, enforced by tests. **Signed activation approved and REQUIRED for AWS non-production, with no pin-only fallback, enforced as a deployment invariant (not only a Terraform default):** in AWS mode a missing, invalid or inaccessible customer trust anchor refuses tenant runtime start-up. Orchestrators stay refused in signed mode; H-6 is not weakened. **Database capacity: conditional** — `db.t4g.medium` is not approved as final sizing from estimates; measure the real connection budget in an approved test environment (including Factory, audit, recovery and maintenance connections), test saturation, evaluate reduced tenant pool limits before RDS Proxy, then size; keep 10 connections per tenant for local development; AWS pool limits and instance size are environment-specific. **Terraform activation switch incomplete** until customer trust-anchor delivery is designed and tested. Modified tests accepted. Secret scanning: pattern scan only, additional validation required. **F6 (local preparation) recommended:** trust-anchor delivery, signed-mode enforcement in AWS configuration, capacity model and load-test preparation, real-AWS security acceptance-test preparation (execution separately approved), container and CI/CD security readiness. Not combined with production H-6, protected UI work or persistent migrations. Open: K-1, K-2, C-1, PV-K1, O1, DB-A, H-6, container security, real-AWS validation, TS-1 |
| AR-1124-1 | User decisions on the F6 plan (`D16F_F6_PLAN.md`). **F6-D1 = A:** customer-owned Secrets Manager secret per tenant for the activation trust-anchor document, delivered by the existing `secret_files` step to a read-only tmpfs file; written only by the customer's trust-publisher role (Factory and runtime denied writes); Terraform pins the document's SHA-256 (`PANASA_TRUST_ANCHORS_SHA256`) and the runtime refuses a mismatching document; rotation = new secret version + digest change (two-party). **F6-D2 = A:** signed activation is mandatory (pin-only refused at start-up) when the tenant host uses S3 artifact delivery OR runs under ECS (task metadata variable); the Terraform module always sets `signed` with no off switch; local development keeps pin-only. **F6-D3 = A:** opt-in live acceptance suite (`*_live.py` pattern), refused unless explicitly enabled against a named non-production account with per-principal profiles; locally only its refusal paths run, with no AWS calls |
| AR-1124-2 | Implemented under AR-1124-1 (local only; report `D16F_F6_IMPLEMENTATION_REPORT.md`). **Runtime:** `signed_required` invariant (S3 delivery or ECS metadata ⇒ pin-only refused); pinned anchor digest `PANASA_TRUST_ANCHORS_SHA256` checked before the adapter loads (mandatory under the invariant). **Terraform:** platform `activation.tf` (activation table with a writer-only resource policy; per-tenant anchor secret written only by the customer trust publisher, policy/lifecycle by break-glass only — so Terraform cannot alter it after creation without break-glass; AWS-managed DynamoDB key, open for review); `tenant_runtime` always signed, anchor via `secret_files`, required `activation_anchor_sha256`, GetItem on its own partition only. **Acceptance suite** prepared and gated (`f6_live_config`, `test_f6_security_live.py`, own SDK allow-list), not run. **Container:** runtime rebuilt with the AWS SDK and rescanned offline (DB 2026-11-16): identical to the D16E remediated baseline (C0/H61, 0 Python findings); `vuln_gate` FAIL as before; 2 fixable HIGH (`zlib1g`) need a base-image refresh; nothing approved or signed. **CI/CD:** 22 action references still `@PIN_REQUIRED` (no SHA guessed); local secret/SAST tooling gap recorded. **Capacity:** `pg_capacity.py` (census/model/saturate, read-only) run locally; procedure for the approved environment documented; no sizing decision. Two Terraform exact-list assertions updated to include exactly the new anchor parameter |

### Architecture review: F6 local milestone accepted (2026-11-24)

| ID | Decision / record |
|---|---|
| AR-1124-3 | **F6 local implementation accepted** (commit `efc3281`, local only, based on the reported evidence; not formal QA, not production readiness). This does not authorize Git push or merge, AWS deployment, persistent migrations (0024–0027 stay gated) or production activation. **Activation table encryption:** the AWS-managed DynamoDB key is **approved for Panasa non-production**. Customer-managed KMS encryption is to be a configurable enterprise option that customers can enforce; existing service-specific keys must not be reused; no per-tenant key for the shared table; the key type must be explicit in Terraform and documentation. **Concerns to address:** (A) normal key rotation and emergency key revocation need separate procedures; a compromised key must not stay trusted because a replacement deployment failed; (B) signed activation must not rest on the ECS metadata variable alone; removing an environment variable must not open an unsigned path in AWS (deployment configuration, start-up validation and infrastructure policy); (C) break-glass restrictions must be tested against secret replacement, DR, drift reconciliation and tenant decommissioning. **Live acceptance suite** accepted as preparation; before execution: region allowlist, expected role ARNs, dedicated restricted resources, production protection, cleanup (including Object Lock retention), audit evidence for every expected denial; `approval_ref` is tracking, not proof. Execution separately gated. **Container (C0/H61) and CI/CD (22 unpinned actions) are blockers**; the 61 HIGH are not accepted automatically: fix available vulnerabilities first, then assess the rest individually. **Capacity:** the saturation test is not a performance test; keep sizing configurable; no RDS Proxy or larger instance without workload measurements. **F7 (security hardening and deployment-readiness preparation) planning approved; implementation pending plan review.** Still tracked separately: K-1, K-2, C-1, PV-K1, O1, DB-A, H-6, TS-1, container security, CI/CD activation, real-AWS validation; the AI security coverage review (Data, Model, LLM Application, Agent, Supply Chain, Runtime) is a separate later review |
| AR-1124-4 | **F7 plan submitted** (`D16F_F7_PLAN.md`, plan only, no implementation changes). Verified while planning (static reading): the activation table uses the AWS-managed key (`server_side_encryption { enabled = true }`, no key ARN), not the AWS-owned key; anchors are loaded once at task start, so a running task keeps a compromised key until restart (concern A confirmed), although a stolen key alone cannot write records (writer-only table policy) and every run re-verifies the record signature; the tenant host defaults `PANASA_TENANT_ACTIVATION` to `pin-only` when absent and every signed-mode trigger is an environment variable (concern B confirmed); no Terraform restricts task-definition registration for the tenant runtime; anchor-secret replacement or tenant removal would fail midway through apply because `DeleteSecret` is break-glass only (concern C). Decisions requested: F7-D1 (customer-managed key option), F7-D2 (four-layer bypass hardening incl. image profile and no default mode), F7-D3 (one-way revocation poll with a fail-closed stale bound, plus revoke-by-key tool), F7-D4 (grype stays the image gate, Trivy added), F7-D5 (local load driver). Network/external activities N-1..N-10 listed for separate approval |
| AR-1124-5 | **F7 plan approved for local implementation** (recorded before implementation). **Decisions:** F7-D1 = A (optional customer-managed DynamoDB key with enterprise enforcement); F7-D2 = A (all four bypass layers); F7-D3 = A (60 s revocation polling, configurable 15-minute fail-closed rule, authorised revocation tool); F7-D4 = A (grype stays the container gate, Trivy added); F7-D5 = A (nine-scenario performance plan and local load driver, existing dependencies only). **Conditions — revocation:** polling may revoke but never add trust; revocations cannot be reversed by rollback, replay, restart or an older document; revocation information is authenticated, tenant-scoped and freshness-checked; missing, invalid or stale information is handled safely; the stale threshold is configurable within approved limits; enforced for new runs, checkpoint resumes, delegated executions and sensitive tool calls; in-progress behaviour defined and tested; the revocation tool runs under an authorised customer identity and produces audit evidence; no customer private signing key in the Factory or Harness. **Bypass:** the AWS release image rejects pin-only whatever the environment says; local pin-only only when explicitly configured; task-definition modification restrictions MANDATORY (not optional) for real AWS deployments; review ECS task-definition registration, service modification, image replacement, `iam:PassRole` and pipeline identities; a development image must not be usable to bypass signed activation; negative tests for missing, modified and conflicting variables. **Break-glass/DR:** deletion protection and procedures for anchor-secret recovery, table restoration, drift, decommissioning and break-glass; restored backups cannot reactivate revoked keys or records; documented procedure for redirecting the runtime to a restored table; break-glass restricted, time-limited and audited. **Live acceptance:** W5 safeguards; the approval file is not authorisation; no live execution. **Toolchain:** local improvements and inactive CI configuration; grype gate kept; no claim of complete SAST from lint rules; rebuild and rescan after Dockerfile changes, reporting database age and limits; no exceptions approved. **Performance:** throughput, p50/p95/p99, errors, connections, pool waits, resources, tenant isolation; saturation testing distinguished from workload testing; no sizing or RDS Proxy. Still unauthorised: push/merge, AWS deployment or live testing, migrations 0024–0027, network base-image refresh, unapproved downloads, CI activation, exception approval, live DAST/penetration testing, H-6 production, customer VPC deployment. Gates unchanged: K-1, K-2, C-1, PV-K1, O1, DB-A, H-6, TS-1, container security, real-AWS validation |
| AR-1124-6 | Implemented under AR-1124-5 (local only; report `D16F_F7_IMPLEMENTATION_REPORT.md`). **F7-D3:** one-way runtime revocation. Harness `trust_revocation.py` plus `AsymmetricSignatureVerifier.bind_revocations`/`revocation_denial`: customer-signed, tenant-scoped, sequence-monotonic, cumulative documents; deployer-pinned floor `PANASA_TRUST_REVOCATION_MIN_SEQUENCE`; poll 60 s (30–900); stale bound 900 s (120–3600, at least two polls) after which every key is untrusted (`trust_revocation_stale`). `HarnessRuntime.verify_activation_now` checks the record key's revocation at every new run, resume, tool call and delegation. In-progress runs finish the current model step and fail closed at the next tool call. providers-aws `SecretRevocationSource` (task role, own secret). The tenant host polls before reconciling and returns 503 with Retry-After on agent and delegation routes, and 503 from `/ready`, while stale. Customer-side `deploy/local/trust/revoke_by_key.py` (writer identity only, evidence file; `reconcile-restore` stops restored backups re-activating records); runbook `docs/operations/TRUST_ROTATION_AND_REVOCATION.md`. **F7-D2:** L1 image profile (`PANASA_IMAGE_PROFILE`, default `aws`, root-owned read-only `/etc/panasa/image-profile`); L2 mode explicit (no default) plus ECS execution-env and container-credential triggers; L3 `modules/deployment_guard` MANDATORY in the platform stack (ECS task definition and service changes, `iam:PassRole` and ECR image writes only by the pipeline roles and break-glass; SCP output; alarm) plus a mandatory ECR repository push policy; L4 start-up JSON line and `unsigned-start` / `revocation-poll-failed` alarms. **F7-D1:** `modules/activation_trust` (F6 resources moved with `moved` blocks): explicit AWS-managed key by default; supplied or dedicated key; `require_customer_managed_keys`. **Break-glass/DR:** `prevent_destroy`; `decommissioned_tenants`; break-glass writes need MFA no older than 1 hour; alarm on break-glass assumption. **W5:** live gate hardened (region allowlist, exact role ARNs, approval file that is tracking only, resource scope, cleanup manifest and tool, denial evidence); criteria 8 → 11, not run. **W6:** ruff `S` gates all 11 non-legacy projects (not complete SAST); inactive CI gains Trivy, trufflehog, provenance, SBOM attestation and verify-before-apply; grype remains the image gate. **W7:** performance plan, load driver, local runs (no sizing); three runtime error-handling findings recorded, not fixed. **Verification:** gate ALL PASSED first run (tracing-on 0 unexplained); emulator 676 passed / 24 skipped plus runtime 22/22; Terraform 10 stacks valid, module tests all pass; locks consistent; databases unchanged; secret pattern scan clean. **Container:** full rebuild needs network (failure kept). The evaluation image (F6 plus the profile step) scans identical to F6 (C0/H61, DB 2026-11-16); `vuln_gate` FAIL; nothing approved. **Deviations:** (1) `terraform init` in three new module directories downloaded hashicorp/aws 6.74.0; re-pinned to the committed 6.73.0 offline and retested; (2) no full image rebuild. Earlier tests changed, none weakened: explicit pin-only in test environments; revocation reference in signed fixtures; F6 static checks follow the moved resources; three Terraform exact lists add exactly the revocation parameter; live skip count 11 |

### Architecture review: F7 conditionally accepted (2026-11-24)

| ID | Decision / record |
|---|---|
| AR-1124-7 | **F7 commit `84eabcc` conditionally accepted as a local implementation milestone.** Not final security acceptance, AWS deployment approval, production readiness, or permission to push. All gates are retained. **F7.1 (security closure and release readiness)** is to be planned first: A durable revocation (restart/replica/concurrency safety, no rollback through older secret versions, freshness not extended by re-reading, fail closed; evaluate a dedicated revocation authority; recovery when the only activation key is compromised); B record-level revocation evidence independent of the activation table's backup lifecycle (restore without the original table, concurrent revocation, incomplete evidence fails closed, tenant isolation, audit; no persistent migration); C the deployment guard's real enforcement boundary (identity, resource, SCP output, attached SCP, detective; new roles, pipeline role, image signing and digest, ECS overrides and mounts, break-glass, MFA key applicability; no AWS-enforcement claims from mocked tests); D fixes for the three F7 runtime findings (503 `runtime_busy` only before execution; post-side-effect failures distinguished, no automatic retries; 503 for agents still initialising, 404 kept for unknown agents; revocation before response delivery; regression tests); E driver tenant-identity verification and new scenarios (no sizing; proposed acceptance criteria); F six-category AI security coverage matrix (assessment only). A separate, narrow approval request for N-1, N-2 and N-3/N-4 (destinations, artefacts, integrity, repository changes); the full release image to be rebuilt from a clean checkout; the F7 evaluation image never promoted; grype remains the gate; no automatic exceptions, including Debian `wont-fix`. Future Terraform initialisation must use pre-established lock files (no provider download). Not authorised: push/merge, network downloads, base-image refresh, CI/CD activation, AWS credentials/live calls, Terraform apply, migrations 0024–0027, customer signing/activation, exceptions, DAST/penetration testing, H-6 production, Panasa AWS / customer VPC deployment. K-1, K-2, C-1, PV-K1, O1, DB-A, H-6, TS-1 open |
| AR-1124-8 | **F7.1 plan submitted** (`D16F_F7_1_PLAN.md`, plan only) with the approval request `docs/security/RELEASE_READINESS_APPROVAL_REQUEST.md`. Confirmed by code reading (static; no real AWS): **A** in-memory revocation state, so a rollback window exists until the deployer raises the floor; replicas can diverge; concurrent publishers are not checked across restarts; re-reading the same document refreshes freshness and `expires_at` is optional; no revocation-signing authority. **B** record revocation lives only in the table, and restore reconciliation needs the source table. **C** the pipeline apply role cannot create several F6/F7 resources (no DynamoDB, EventBridge, metric-filter, ECR repository-policy or resource-policy actions; partly pre-existing from F6) and explicitly denies `iam:CreatePolicy`/`iam:AttachRolePolicy`, so the guard's managed-policy attachment is not deployable by the pipeline; the SCP is output only; the detective rule's PassRole match, `anything-but` sessionIssuer and `aws.iam` source in eu-west-2 are ineffective by analysis; the break-glass MFA conditions lock out SAML/Identity Center sessions (mechanism undefined); `ecs:ExecuteCommand` is not in the guard; no runtime image-signature admission exists on ECS. **D** all three runtime findings confirmed, plus no revocation re-check before response delivery. **E** the driver checks status codes only. Decisions F71-D1..D10 requested |
| AR-1124-9 | **F7.1 plan (`7c9a513`) approved for local implementation** (recorded before implementation; F7 stays conditionally accepted; no AWS or production approval). **F71-D1:** customer-owned S3 Object Lock revocation ledger for key- and record-level revocation, reusing the audit-bucket / trust-audit patterns. Requirements: conditional write-once publication; no logical replacement or unauthorised delete markers (Object Lock alone is not protection against logical replacement); detect missing entries, conflicting sequences and incomplete listings; verify historical signatures across key rotation; cumulative state across restarts and replicas; concurrent publishers never lose revocations; fail closed when evidence cannot be verified; tenant-scoped IAM/KMS; documented and tested maximum propagation delay; bounded ledger growth and startup reconstruction; no additional infrastructure without approval. **F71-D1a:** separate customer logging account, COMPLIANCE mode; retention configurable with cost/recovery/operations documented; no real bucket creation or irreversible retention. **F71-D1b:** retire the secret channel after ledger verification, with a transition and rollback that cannot restore revoked trust; never two authoritative sources. **F71-D2:** separate activation and revocation signing authorities REQUIRED in AWS signed mode; combined usage only in explicitly configured local development; the revocation authority never grants activation; tests for compromised activation and revocation keys, historical verification and rotation; no customer private key in the Factory or Harness. **F71-D3:** mandatory expiry plus heartbeat (validity 24 h, poll 60 s, connectivity freshness 15 min; bounds retained); document expiry distinct from connectivity; re-reading never extends validity; tests for expiry, frozen documents, failed polling, clock skew and recovery. **F71-D4:** separate trust-publisher and approval-writer roles; ledger-first publication, then table reconciliation; revocation reported complete only once durable independent evidence exists; publisher/table failure, interruption, duplicates, concurrency, restore without the original table or during revocation, missing evidence; the runtime refuses an activation revoked by either source; immutable activation identity and generation. **F71-D5:** customer-attached SCP model, restricted inline policies, corrected detective controls; document the enforcement boundary for organisation member and standalone accounts, pipeline-managed, operator and new roles, root and break-glass; no SCP enforcement claim until verified; cover ECS Exec, command/entrypoint/environment overrides, mounts and every role-passing API. **F71-D6:** support `iam_user_mfa` and `identity_center` (preferred, subject to customer approval); no IAM-user MFA keys on federated sessions without verified applicability; short sessions, restricted trust, attributable identity, audit; both tested locally. **F71-D7:** least-privilege apply-role additions only; customer security-bootstrap permissions separated from workload deployment; the pipeline can never grant itself access or remove its restrictions; boundaries retained. **F71-D8:** execution-phase-aware errors: before side effects 503 `runtime_busy` + Retry-After (`retry_safe=true` only when established); after a side-effect boundary 503 `run_interrupted` with run id, `retry_safe=false`, no Retry-After, recovery through the journal; review request idempotency and SDK retries; never repeat uncertain external operations; no unproven audit-fallback claims. **F71-D9:** final activation verification before response delivery; withhold and audit; post-side-effect semantics where external operations occurred; no claim that running operations are reversible; streaming out of scope. **F71-D10:** draft criteria only; saturation criterion = zero UNEXPECTED 5xx (controlled 503s measured separately); driver canaries, identity checks, cross-tenant negative checks, noisy neighbour, checkpoint interruption, replicas, revocation during execution, saturation and recovery; no sizing/RDS Proxy. **AI coverage matrix** to be completed (assessment only). **N-1..N-4** architecturally recommended; network operations wait for explicit project-owner authorisation; Bandit and Semgrep required in the toolchain proposal; TruffleHog without verification calls; Semgrep telemetry off; review transitive action dependencies and downloaded scripts; record all destinations first; verify locked-wheel hash enforcement; evaluation image never promoted. **Order:** enforcement and apply role, runtime resilience, durable revocation, performance, matrix, verification, report. Terraform locks established before initialisation (offline provider directory); verify the final committed tree; report TS-1. Gates closed as before |
| AR-1124-10 | Implemented under AR-1124-9 (local only; report `D16F_F7_1_IMPLEMENTATION_REPORT.md`). **F71-D1/D1a/D1b:** Harness ledger verifier (whole-ledger integrity incl. logical replacement via object versions and delete markers, contiguity, chain, cumulative entries, regression and floor, union semantics, bounded checkpoint reconstruction, propagation bound = poll interval + one read); providers-aws `revocation_ledger.py` (version listing, checked reads, conditional write-once publisher, preflight, IAM model) via `factory.revocation_ledger_source`; Terraform `modules/revocation_ledger` (logging account, COMPLIANCE, configurable retention, write-once bucket policy, per-tenant read and KMS scoping), prepared and mocked only; the secret channel is retired (code, environment, IAM removed; secrets frozen). **F71-D2:** anchor `usage`/`retired_at`; separate authorities required in AWS signed mode; historical verification of retired revocation keys; the customer tool re-verifies with the Harness verifier and refuses combined anchors. **F71-D3:** mandatory expiry (24 h default), document expiry separate from connectivity staleness (15 min). **F71-D4:** activation revocation by immutable id refused by either source; ledger-first tool with re-read, idempotency, conflict retry, restore reconciliation from the ledger alone. **F71-D5/D6/D7:** inline guard on pipeline-managed roles, SCP/operator snippet as outputs only, corrected detectives (role-passing request parameters, `userIdentity.arn`, us-east-1 IAM rule), ECS Exec/task sets/Scheduler/targets covered; break-glass `iam_user_mfa` / `identity_center`; least-privilege apply-role additions; trust policies moved to a customer security-bootstrap role; `DEPLOYMENT_ENFORCEMENT_MAP.md`. **F71-D8/D9:** side-effect boundary, `RunInterruptedError`, 503 `runtime_busy`/`dependency_unavailable` before and 503 `run_interrupted` (`retry_safe=false`, no Retry-After) after; cluster exhaustion at acquire and at pool creation; operator view backpressure; release-time activation check (withheld and audited). **D4:** 503 `agent_initializing`, 404 otherwise. **F71-D10:** driver canaries, identity and cross-tenant checks, new scenarios; draft AC-1..AC-8 (AC-4 reconciled for `dependency_unavailable`). **AI coverage matrix** (43 controls) with an F7.1 status-change section. **Verification:** gate ALL PASSED (attempt 1 interrupted by the session ending, preserved); emulator 729 passed plus 2 start-up timeouts green on rerun, runtime e2e 23/23; Terraform 10 stacks valid, all module tests pass, no provider download; locks consistent; databases unchanged; secret scan clean. **Open:** security-bootstrap coupling decision (platform outputs trust policies; the logging stack with the ledger needs the bootstrap role or its own stack); performance findings 3, 4, 6, 7 (operator-view audit gaps under pool pressure, journal entries left `started`, acquire-timeout lower bound, run attribution of tool audit events); orchestrator resume/recover not wrapped; AWS behaviours to verify live. Gates unchanged |
| AR-1124-11 | **F7.2 plan (`D16F_F7_2_PLAN.md`) approved for local implementation** (2026-11-26; no further planning cycle). **F72-D1:** independent security-evidence stack owned by the security-bootstrap role (11th stack, implemented locally). **F72-D2:** independent durable audit outbox deferred; unsupported guaranteed-outbox claims removed. **F72-D3:** strict no-resend for uncertain external operations, including tools advertising idempotency. **F72-D4:** migration 0028 prepared and tested on disposable databases only (grants and index performance reviewed). **F72-D5:** `run_interrupted` instead of an unaudited successful response. **F72-D6:** provisional 2 s admission timeout and the proposed range. **F72-D7:** acceptance testing; exact AC-1..AC-11 in the completion report. **Mandatory conditions:** mandatory execution audit separated from best-effort telemetry; durable run identity before external side effects; final execution state and mandatory audit in the same PostgreSQL transaction; release only after confirmed commit and final authorization verification; reconcile uncertain transaction outcomes before repeating finalization; interrupted and unresolved runs visible to authorized operators; correlation ids validated, no sensitive data in audit; critical-write reserve inside the existing bounded tenant budget, no uncontrolled extra pools, normal execution never consumes it; pool exhaustion, cluster-wide exhaustion and complete database unavailability tested separately, no guaranteed persistence claimed in an outage; journal before send; never resend an uncertain operation automatically; review hidden retries in HTTP clients, provider SDKs and tool executors; uncertain outcomes resolved only by authorised read-only lookup or human reconciliation; lease renewal and fencing; expired-lease takeover never resends; journal reconciliation only on saved evidence of the exact attempt and outcome; same guarantees for standard and orchestrator execution/recovery, specialist execution/resume, delegation, cancellation and recovery-worker takeover; Core Contract v1 and public API compatibility preserved; never `retry_safe=true` after an ownership or side-effect boundary unless positively established; security-evidence stack with independent ownership, restricted exporter permissions, tenant isolation, immutable retention, duplicate-export handling, export-lag monitoring and reconciliation; the workload pipeline can never modify or remove the evidence boundary. **Priority:** P0 first, verified on real disposable PostgreSQL with controlled synthetic external operations. No persistent migration, no Terraform apply; all gates closed (K-1, K-2, C-1, PV-K1, O1, DB-A, H-6, TS-1 tracked separately) |
| AR-1124-12 | Implemented under AR-1124-11 (local only; report `D16F_F7_2_IMPLEMENTATION_REPORT.md`, commit SHA in the report). **F72-D1:** 11th stack `environments/nonprod/security-evidence` (revocation ledger moved from logging; new `modules/evidence_monitoring` per-tenant export-lag/failure/reconciliation alarms; per-tenant exporter policies as outputs; security-bootstrap may manage but never delete/disable `panasa-<env>-evidence-*` alarms). **F72-D2:** `GuaranteedAuditSink` claims no persistence and now uses `write_required`. **F72-D3:** `may_resend` — resend only after a definite `NOT_EXECUTED`; takeover never resends (settles `unknown` + one item); lease renewal and fencing during a send; evidence-based journal settlement on the exact attempt (`tool.outcome_reconciled`, approved additive event type). **F72-D4:** gated migration 0028 (`5a0cad7b…981f`), disposable databases only. **F72-D5:** atomic finalisation (`RunFinalizer`, additive) with a deterministic final event on a critical-write reserve inside the tenant budget; unaudited success refused as `run_interrupted`; terminal sweep settles abandoned and unfinalised runs exactly once; operator view reads durable state. **F72-D6:** admission 2 s in [0.5, 10], critical 5 s in [1, 15], reserve `min(2, budget/2)`. **F72-D7:** AC-1..AC-11 met locally (AC-7/AC-8 baseline-gated). **Deviation:** the audit evidence bucket stays in the logging stack (its policy already forbids deletion/retention changes); exporter roles are policy outputs, not created by Terraform. **Gate-found defect fixed:** pre-boundary interruption audit made best effort; `retry_exhausted` retries only cluster refusals. Gate ALL PASSED (incl. tracing-on); no persistent migration, no Terraform apply, no push; all gates still closed |
| AR-1124-13 | **F7.2 architecture acceptance and consolidated F7 closure** (2026-11-26). F7.2 implementation `138d549` and documentation `6120afd` **conditionally accepted as the local development baseline** — not AWS deployment, production security or formal QA acceptance; no further broad F7.3 milestone. **Closure scope (implemented locally, record `D16F_F7_CONSOLIDATED_ACCEPTANCE.md`):** (1) mandatory-audit boundary corrected — requests rejected before admission are best effort; every ADMITTED run (durable checkpoint: step entered or checkpoint loaded) records its interruption through the mandatory path, bounded by one critical-reserve attempt; specialist resume, cancellation and recovery interruptions are now audited (no sink was bound before); (2) expired paused executions settled by the EXISTING terminal sweep (`review_expired`, `specialist_wait_expired`): atomic final state + final event, pause cleared, review claimed, late approval never reactivates, compare-and-set serialises sweeps/resumes, journal untouched; a settlement event-id collision with the pause event (dropped by PostgreSQL deduplication) found on real PostgreSQL and fixed; (3) security evidence: audit bucket stays in the logging stack (accepted); `exporter` workload added to `tenancy.provision`; executable provisioning/verification procedure with missing/duplicate-export reconciliation (disposable database only); **open decision:** the audit bucket/key policies admit one exporter principal, so per-tenant exporter roles need a generator+template+custody-verifier change (option A recommended) or a single exporter role (option B) — prototype reverted, no assertion weakened; (4) N-1..N-4 request updated against the final tree (cosign rehearsal signing, signed provenance); (5) isolated performance rerun; provisional timeouts retained; AC-7/AC-8 baseline-gated. All gates stay closed; K-1, K-2, C-1, PV-K1, O1, DB-A, H-6, TS-1 tracked separately; next milestone: controlled release security validation |
| AR-1124-14 | **Consolidated F7 local acceptance and evidence-delivery closure** (2026-11-27). Commits `7a76741` and `aa8c747` accepted as the current LOCAL DEVELOPMENT BASELINE, including the mandatory-audit boundary correction, expired paused execution recovery, the isolated performance results and the reported local verification — not production security acceptance or AWS deployment approval; no further broad F7 phase. **Option A approved** (per-tenant exporter IAM roles; a shared environment exporter role rejected as the default enterprise architecture). **Implemented locally:** generator `iam_policies(..., tenant_exporter_role_arns)` with per-tenant statements confined to `panasa-trust-audit/<tenant>/run-audit.*`, every writer named (no wildcard principal), 25 tenants per bucket (17.2 KB measured; sharding beyond); bucket policy template (plain `${var}`), KMS key policy (`TenantExportersEncryptViaS3`, via S3 for this bucket only), security-evidence identity policy narrowed to the run-audit stream and its KMS encryption-context condition corrected to the BUCKET ARN (S3 Bucket Keys; the F7.2 object-ARN condition could never match); custody checks `custody_findings(..., tenant_exporter_role_arns)` and `bucket_policy_findings`; Terraform validations and size precondition; drift tests retained and extended. **Audit exporter worker** `run_audit_export.py` (no existing run-audit worker; reuses the trust-audit store contract, S3 Object Lock store, chain rule and verifier; scheduled by the customer's existing mechanism): incremental, durable monotonic progress checked against the store, deterministic identity, write-once + read-back before progress, idempotent re-delivery, stops at gaps/broken links, concurrent-instance safe, lag/failure metrics, independent reconciliation; no exactly-once claim. **Database outage:** a real outage made `/chat` answer 500 (driver errors outside the OSError classification) — fixed with `DatabaseUnavailableError`; admitted runs are found and settled afterwards and no uncertain operation is resent; no durable outbox introduced. Migration 0028 stays gated (disposable databases only; least privilege, tenant isolation, index usability and provisioning compatibility verified). N-1..N-4 recommended for project-owner approval; **no network operation performed** (not authorised). Provisional 2 s admission timeout retained; AC-7/AC-8 baseline-gated; no sizing. All gates closed; K-1, K-2, C-1, PV-K1, O1, DB-A, H-6, TS-1 tracked separately. Next milestone: controlled release validation and AWS non-production readiness |
| AR-1124-15 | **Final local F7 acceptance and release security validation** (2026-11-27). Commits `abddf03` and `423d294` accepted as the current local development baseline (evidence delivery, per-tenant exporter authorization, audit exporter worker, database outage recovery, reported verification). **F7, F7.1, F7.2 and the evidence-delivery integration are CLOSED as local development milestones**; no further broad F7 phase. Evidence buckets: the 25-per-bucket figure is a PROVISIONAL implementation cap, not an AWS limit; provisioning validates the ACTUAL generated policy size and a one-bucket-per-tenant mapping (`plan_evidence_buckets`, logging output `tenant_evidence_buckets`); explicit per-tenant principals and prefix restrictions retained; real-AWS acceptance must cover cross-account exporter authorization, cross-tenant denial, run-audit vs reset-evidence isolation, KMS context with S3 Bucket Keys, Object Lock enforcement, custody verification, onboarding/offboarding, delivery and reconciliation (not claimed from emulator tests). **N-1..N-4 authorised and executed** within the documented scope (`D16F_RELEASE_SECURITY_VALIDATION_REPORT.md`): tools and databases verified; base `python:3.12-slim` refreshed to `191083cd…` (repo-info verified); three images rebuilt from clean commit `f84e427`, byte-reproducible; SBOMs; grype gate **FAIL** (82 HIGH without fix, 0 CRITICAL, 0 fixable per grype; zlib1g resolved; 27 new not-fixed OpenSSL rows); Trivy-only fixable HIGH `libzstd1` CVE-2026-124851 flagged for remediation; secret scans 0 live credentials; Bandit 0 HIGH; Semgrep 6 false-positive warnings; product locks 0 vulnerabilities; actions pinned to verified SHAs and scanner images to digests (workflows inactive); disposable-key signing, SBOM and SLSA v1 provenance attestations verified with negative tests. No exception approved, nothing pushed, no CI activation, no AWS access. Next milestone: controlled Git and CI verification, then AWS non-production acceptance |
| AR-20261210-P2R1-F01 | **SEC-F01 tool-argument schema semantics implemented** (2026-12-10, local only, under AR-20261210-P2R1-FINAL-IMPLEMENTATION-01 §1). Approved decisions D-F01-1 (refuse absent `None` / empty `{}` schema: `schema_not_configured`, `schema_empty_ambiguous`), D-F01-2 (object schemas closed by default at every level; malformed schemas fail closed, `schema_unsupported`) and D-F01-4 (`additionalProperties: true` only with a signed `ToolBinding.unrestricted_arguments` policy whose approver differs from its author and whose every operation is LOW). Enforced by `ToolSettings` model validation (every construction path: definition validation, Factory publish, signed activation, runtime load) and again at run time in the Harness (defence in depth). **Intentional compatibility change:** a pre-P2R1 stored definition with an empty schema keeps its exact canonical bytes and hash (new fields are hash-neutral when absent) and is now REFUSED, never reinterpreted; legacy schema-less or implicitly open tools need an explicit migration (FEATURE_PRESERVATION_MATRIX, P2-R1 section). Legacy adapter no longer converts a missing schema to `{}`. Product test `test_phase5_mgb1.py` pinned the old semantics and was updated (history preserved). D-F01-3 stays deferred to P2-R2. Stored tenant definitions in persistent databases were not scanned (not authorised). |
| AR-20261210-P2R1-F03 | **SEC-F03 checkpoint integrity implemented, PARTIALLY REMEDIATED** (2026-12-10, local only, under AR-20261210-P2R1-FINAL-IMPLEMENTATION-01 §2). **D-F03-1:** HMAC payload sealing (`HmacCheckpointSealer`, harness `CheckpointIntegrityGuard`), reusing the subject key ring. **Gap 1:** distinct refusal `checkpoint_integrity_unverified_legacy` for unsealed pre-P2R1 checkpoints, plus read-only `panasa-db checkpoint-readiness --tenant` (exit 6 `DRAIN_REQUIRED`). **D-F03-2:** gated migration 0029 (append-only payload rows; DELETE revoked from runtime); the Postgres payload reference is now content-addressed `payloads/{run}/{seq}/{sha256[:32]}`. **Gap 2:** gated migration 0030. The Decision-Authority binding of approval-bound checkpoints: a write-once review commitment, recorded only through the SECURITY DEFINER `commit_review_checkpoint`, with the digest computed by the database and re-checked at claim and decision. Ordinary checkpoints are NOT routed through the Decision Authority. **Compatibility:** the DA and runtime operator decide routes return 409 `checkpoint_commitment_mismatch`. A pause whose commitment cannot be recorded interrupts the run (`RunInterruptedError`, cause `checkpoint_commitment_mismatch`). Reviews pending at 0030 activation are unclaimable. Unsealed legacy checkpoints are refused (drain first). New Core contracts `CheckpointCommitment`, `CommitmentState` and `CheckpointCommitmentError` (exported), and the optional `CheckpointCommitmentProvider` capability protocol (not exported as a capability). 0029/0030 are applied ONLY to disposable databases. Persistent activation needs separate approval. **Residual (reproduced by the independent suite):** a compromised runtime holding its key file can still inject history on a store without 0030. Further residuals: compromise at the pause, non-review checkpoints, and consistent rollback. See `P2R1_SEC-F03_RESIDUAL_RISK.md`. |
