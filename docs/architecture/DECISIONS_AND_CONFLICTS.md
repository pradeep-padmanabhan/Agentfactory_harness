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
| Runtime/registry coupling | Section 51 runtime reads DynamoDB registry; F8 says no registry access | Agent runtime loads its own immutable customer-local config only | PROPOSAL recorded below ("Runtime definition source"); pending approval before implementation |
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
| D2 | Are the original five agent types (`conversational`, `task`, `rag`, `multi-step`, `orchestrator`) still a contractual requirement? | Implement `standard` + `orchestrator` initially; keep contract extensible; nothing treated as removed. | **For two:** legacy spec §39.1 (line 5297, 2026-08-19) — "Standard \| Orchestrator ONLY … RAG and Tool Executor are NOT agent types", `Literal["standard","orchestrator"]`, "Previously: conversational \| task \| rag \| multi-step \| orchestrator"; legacy control-plane `AgentType` matches; legacy runtime never reads `agent_type`. **For five:** F10 phase 2 (line 4402, marked FROZEN), Section 31 phase 2 (line 2957), §4.1 schema. §39's supersession note names Sections 18/22/23 only, not F10. | Product owner confirms §39.1 supersedes F10/§31 on agent types. |
| D4 | Canonical mapping of overlapping `AgentConfiguration` fields | Evidence + proposal in `D4_CONFIG_FIELD_MAPPING.md`. Nothing ambiguous is implemented until reviewed. | See that document; includes a live legacy defect (LF-1). | Review of the proposed mapping per field pair. |
| D3 | Runtime definition source | Proposal below. | Legacy runtime reads `panasa-agents` + `panasa-agent-versions` at startup and `panasa-agents` on every request. | Approval of proposal + compatibility plan. |
| D7 | Fix other legacy runtime defects (L4–L9 in analysis) in the new path | Proposed yes; each to get its own row when its module is implemented. | `P0_RUNTIME_CORE_ANALYSIS.md` §7. | Per-module review. |
| D9 | Playground long-term execution path | No change in P0. | Playground and deployed runtime share no execution code. | Post walking-skeleton decision. |

### Runtime definition source (D3) — proposal

**Proposal.** The deployed agent runtime loads an **immutable, versioned Agent Definition artifact** created by the Factory at deployment/activation time and stored in customer-controlled infrastructure (e.g. customer object store or config store). It has **no required runtime connection to the Factory registry tables.**

- The artifact is the "Agent Configuration JSON" the legacy Deployment Package Generator already produces (legacy §52.1 output 1), extended to carry the Agent Definition and its hash.
- Integrity: the runtime verifies the artifact against the deployment-pinned hash (legacy R68 / `AGENT_CONFIG_HASH`, same canonicalisation) and refuses to start on mismatch.
- **Config-only activation** (CLAUDE_COMMON §4A) must not require redeploying compute: activation writes a new immutable version and atomically moves an agent-scoped "active version" pointer after customer approval. The runtime picks it up on restart or a bounded refresh; version and hash are validated on every switch.
- **Mutable operational state is separate** from the definition and served through a narrow, agent-scoped, read-mostly interface (not the registry): API-key secret reference and rotation window, key revocation flag, JWT trust settings, monthly spend counter. These must change without a new definition version.

**Compatibility implications (to resolve before implementing Phase 3):**

1. Legacy runtime reads the agent record on **every request** for key revocation, rotation grace and spend. Revocation must still take effect immediately → the operational-state interface must preserve per-request (or very short TTL) reads.
2. Legacy runtime **writes** spend (`current_month_spend_usd`) back to `panasa-agents`, which the control plane reads. Moving spend elsewhere changes a control-plane read path → needs a sync or a shared customer-side store.
3. Legacy loader falls back to `current_version` when `live_version` is unset (first health check). The new pointer model must define the equivalent bootstrap.
4. Existing deployed agents carry `AGENT_ID`, `TENANT_ID`, `AGENT_CONFIG_HASH` and table-name env vars. A compatibility adapter that reads the existing tables must remain available until those agents are redeployed.
5. The JSON-string `configuration` attribute and hash canonicalisation must remain byte-compatible for existing agents.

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
