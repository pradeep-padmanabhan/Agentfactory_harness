# Phase 6 Stage C: Factory API contract extraction (Step 1) and design (Step 3)

**Status:** FOR ARCHITECTURE REVIEW.
- Step 2 (local authentication) is implemented: `dc72a06` (code) and `ac23976` (tests).
- No Factory API endpoint is implemented. Implementation starts only after this document is reviewed.

**Method:**
- Read-only inspection of the legacy control plane snapshot, `legacy-reference/agent-factory-api/app/` (written `L/` below).
- Read-only inspection of the existing UI repository, `…\Agent  builder factory UI\panasa-agent-builder-ui\src\` (written `U/`, HEAD `0f4a3c8`, 6 uncommitted entries untouched).
- Every row below cites `file:line` evidence.
- Key claims were re-checked directly:
  - the wizard never sends `orchestration`;
  - HITL approve posts no body;
  - legacy reads only `decision_reason`;
  - the UI cannot display `{"detail":{"errors":[…]}}`.

**Rule applied throughout:** legacy behaviour is a compatibility reference, not an authorization specification. Where legacy is insecure, the design deviates. Each deviation is listed in §4 as an intentional compatibility change.

---

## Part A — Contract extraction (Step 1)

### A0. Cross-cutting facts

| Topic | Legacy | UI |
|---|---|---|
| Base path | Routers under `/api/v1` (`L/api/v1/__init__.py:26-27`) | `${VITE_API_URL ?? http://localhost:8000}/api/v1` (`U/api/http.ts:5-13`) |
| Authentication | `HTTPBearer`, HS256 access JWT. User reloaded from the DB on every request; inactive or missing → 401 (`L/modules/auth/dependencies.py:25-58`). A missing header gives FastAPI's default 403 | `Authorization: Bearer` on every call. On 401 it refreshes once and replays, otherwise logs out. 403 is not handled (`U/api/http.ts:22-76`) |
| Tenant | From the DB user row (`L/dependencies.py:55-56`); never from a header or claim | Sends `X-Tenant-Id` from its local store (`U/api/http.ts:28`). **Must be ignored** |
| Roles | `admin\|developer\|analyst\|auditor`. `require_role` always adds admin. Read = dev/analyst/auditor; write = developer (`L/modules/auth/dependencies.py:61-74`, `L/api/v1/agents.py:89-90`) | `canWrite = developer\|\|admin` (`U/pages/AgentDetail.tsx:95`). The UI also knows a `viewer` role that legacy lacks (`U/types/agent-wizard.ts:55`) |
| Error bodies | Plain string; `{error, message}` (502/409); config-validator 422 `{"errors":[…]}`; Pydantic 422 `[{loc,msg,type}]`; **plain-text 500** (no handlers, `L/main.py:284-306`) | `axiosErrorDetail` shows a string, `{message}`, or an array of `{field\|loc, message\|msg}`. It **cannot show** `{errors:[…]}`, `{referenced_by}` or text 500 (`U/lib/utils.ts:15-50`) |
| Pagination | Cursor only on `GET /agents` (`limit` 1..200, `cursor`, `next_cursor`). The cursor is unsigned base64. Filters run after `Limit`, so pages can be short or empty (`L/modules/registry/store.py:518-535,72-78`). Every other list is a bare `{items}` with no paging, silently truncated at 1 MB | Never follows `next_cursor`; pickers request `limit=100` |
| Null vs absent | Every `None` is serialised as explicit `null` | Many components test `=== null` and **crash or show "undefined" when a field is absent** (see A7 and A10) |

### A1. Agent creation and editing

| Method + path | Request | Response | Role (legacy) | UI caller | Gaps and security |
|---|---|---|---|---|---|
| `POST /agents` | `{name*, description*, business_purpose*, agent_type*: standard\|orchestrator, configuration*: AgentConfiguration, tags={}, changelog?}` (`L/api/v1/agents.py:156-166`) | 201 `{agent_id, version, status, created_at, api_key?}`; `api_key` only in prototype mode (`:169-179`, `:455-465`) | write | `U/api/agents.ts:46` ← `U/pages/AgentWizard.tsx:317` | The UI drops `api_key` (`U/types/agent.ts:325-330`). No length limits on identity fields. `agent_id = slug(name)-6hex`, allocated by a cross-tenant `scan(Limit=1)`, so collisions are possible (`L/modules/registry/store.py:50-56,268-278`) |
| `GET /agents` | `status?`, `limit` 1..200 = 50, `cursor?` | `{items: AgentRecord[], next_cursor}` | read | `U/api/agents.ts:30` ← AgentList, Dashboard, Step3Resources, Step6Orchestration | Short or empty pages; unsigned cursor; DEPRECATED agents are listed |
| `GET /agents/{id}` | – | `{agent, configuration, capability_contract}` (`:224-227`) | read | AgentDetail `:102`, AgentWizard `:273,320`, Step8Test `:78` | The UI dereferences many fields without guards (A10) |
| `PUT /agents/{id}` | `{configuration* (FULL), change_description*, name?, description?, business_purpose?, tags?}` (`:235-246`) | `{agent_id, version, status, updated_at}` | write | AgentWizard `:326`, AgentDetail `:130` | Always creates N+1 and sets DRAFT, **even for a DEPRECATED agent (resurrection)** (`L/modules/registry/store.py:585-602`). `agent_type` is sent by the UI but silently dropped (immutable) |
| `DELETE /agents/{id}` | – | `{agent_id, status: DEPRECATED, updated_at}` (soft delete) | write | AgentDetail `:146`, AgentList `:45` ("Archive") | No reference check: a pinned specialist can be deprecated under an active orchestrator |
| `POST /agents/{id}/clone` | `{name*}` | 201 detail | write | `CloneAgentModal.tsx:30` | – |

### A2. SINGLE_AGENT vs ORCHESTRATOR_AGENT

- **Legacy:**
  - `agent_type ∈ {standard, orchestrator}` (`L/modules/registry/models.py:15`). Retired values are mapped only on read (`:39-56`). The type is immutable after create.
  - The request contract is **identical** for both types. Nothing ties the type to the configuration: an orchestrator may have `orchestration=null`, and a standard agent may carry `sub_agents`.
- **UI:**
  - Sends only `standard|orchestrator` (`U/pages/AgentWizard.tsx:150`).
  - The `AgentType` union still includes `rag|tool_executor` (`U/types/agent.ts:20`).
  - Edit maps any other value to `standard` (`AgentWizard.tsx:117`).
- The strings `SINGLE_AGENT` and `ORCHESTRATOR_AGENT` appear in neither codebase. They are our Phase 1 names for `standard` and `orchestrator`.

### A3. Specialist selection, ordering and execution mode

**What legacy accepts** (`OrchestrationConfig`, `L/modules/registry/models.py:208-246`):
- `is_manager`
- `routing_strategy` (free string)
- `sub_agents[{agent_id, agent_name, capability_description, allowed_actions}]`
- `fallback_agent_id`
- `max_delegation_depth` (cap of 5 documented but not enforced)
- `pipeline_config.steps[]`
- `parent_orchestrator_id`
- `sub_agent_ids[]`
- `execution_mode` (free string; the comment says `sync|async`)
- `hitl_enabled`

There is **no explicit order field**; order is list order.

**What legacy validates:**
- Only DFS cycles over `sub_agents[].agent_id` (`L/modules/registry/store.py:815-850`).
- It does **not** check that a referenced id exists, is in the same tenant, is not DEPRECATED, or is not the agent itself.
- `sub_agent_ids`, `pipeline_config`, `fallback_agent_id` and `parent_orchestrator_id` are never cycle-checked.

**What the UI collects:**
- `sub_agent_ids` in click order, from an unfiltered `listAgents({limit:100})` that includes self, orchestrators and DEPRECATED agents (`Step3Resources.tsx:100-105,187-221`).
- `parent_orchestrator_id` (`Step6Orchestration.tsx:20-41`).
- `execution_mode: sequential|parallel` (`U/types/agent-wizard.ts:62,127-130`). This vocabulary does not match legacy's.

**What the UI sends:**
- **Nothing.** `toCreateAgentRequest` never includes `orchestration` (`AgentWizard.tsx:141-184`, re-checked).
- On edit the stored `orchestration` passes through unchanged via a spread, and the draft edits are discarded (`:332-333`). `agentToWizardDraft` never reads `orchestration` back (`:47-139`).
- **Consequence:** no orchestrator can be created or edited through the existing UI. This is OB-2, approved in principle but blocked on the UI owner.

**Helper endpoints** (graph, validate, orchestrators, parent-orchestrators, sub-agents) exist in neither codebase.

### A4. Model, tool, knowledge-base, memory, guardrail and HITL configuration

- **Legacy `AgentConfiguration`** (`L/modules/registry/models.py:370-481`):
  - Required: `model_id`, `model_provider` (free string) and `system_prompt`. Everything else has a default.
  - The model has no `extra="forbid"`, so unknown fields are silently dropped (`:370`).
  - Full field list:

    | Area | Fields |
    |---|---|
    | Model | temperature, max_tokens, top_p, context_window_k, fallback_model_string, model_advanced |
    | Guardrails and policies | `guardrails{6 bools, blocked_topics}`, `policies[]`, `guardrail_policy_id` |
    | Knowledge base | `knowledge_base{…}`, top-level `kb_id` |
    | Tools | `tools[]`, `tool_policies[]` (default-deny, risk), `tool_instances[{connector_id, …}]`, `mcp_servers[]`, `skills[]`, `skill_ids[]` |
    | HITL | `human_review`, `hitl{enabled, trigger_conditions, reviewer_emails, timeout_hours, threshold}` |
    | Memory | `memory{memory_type, persistent_memory_ttl_days, max_session_turns}` |
    | Output | `output_schema` |
    | Limits | rate_limit_rpm, rate_limit_rpd, monthly_budget_usd, token_budget_daily |
    | Persona | persona fields |
    | Trigger and access | `trigger`, `access` |

- **Legacy config validator** (`L/modules/registry/config_validator.py:67-109`). It checks only:
  1. `tools[].tool_id` is approved.
  2. Each tool has a policy.
  3. No wildcard scope.
  4. No credential-shaped values.

  It never checks `tool_instances[].connector_id`, `kb_id`, `guardrail_policy_id`, `skill_ids` or `model_id` for existence or tenant ownership; its `tenant_id` argument is unused. The project-scoped routes skip the validator entirely (`L/api/v1/projects.py:300-384`).
- **What the wizard sends on create** (`AgentWizard.tsx:157-182`):
  - Model fields.
  - The **first** selected `kb_id` only.
  - `guardrail_policy_id`.
  - `tool_instances`.
  - `output_schema`.
  - `memory{memory_type, 30, 50}`.
  - The three limits.
- **Collected but never sent:**
  - skills;
  - persona;
  - trigger (and its shape mismatches legacy's);
  - `access.invoke_roles`;
  - all orchestration fields;
  - the **Step 7 HITL** configuration (its shape mismatches legacy `hitl`).

  `tools`, `tool_policies`, `policies` and `knowledge_base` are never sent, so legacy's tool checks never fire for wizard agents.
- **What the wizard sends on edit** (`:326-350`):
  - It spreads the stored configuration and overwrites the same subset.
  - The `hitl.enabled` toggle has an effect only if `hitl` already exists.

### A5. Validation, activation and local deployment

| Method + path | Request | Response | Role | UI caller | Gaps and security |
|---|---|---|---|---|---|
| `POST /agents/{id}/generate-iac?validation_mode=local\|panasa_vpc\|customer_vpc` | – | 200 `{agent_id, version, tool, iac_version, s3_key, modules[], validation_report{passed, checks[{name,passed,detail}], tool, generated_at}, validation_mode, environment_note?}`; 422 with `detail = report`; 403 for a disabled mode (`L/api/v1/agents.py:300-309,1170-1232`) | write | `Step9Publish.tsx:108`, `AgentDetail.tsx:162` | Validates the **current** version |
| `GET /agents/{id}/iac/status` | – | `{agent_id, version, status: not_started\|completed\|failed, stages[{name, status}], validation}`; never emits `pending` (`:1255-1296`) | read | `Step9Publish.tsx:101` (one-shot; progress is faked with a timer) | – |
| `POST /agents/{id}/deploy` | – | `{agent_id, version, deployment_id: DEP-…, status, branch, pull_request_id: str\|null}`; 502 `{error, message}` | write | `Step9Publish.tsx:120`, `AgentDetail.tsx:154` | **No server-side requirement that validation passed, and no status gate** (DEPRECATED or DEPLOYING agents can deploy) (`:1317-1344`). Every publish action calls `onSaveDraft` (PUT) first (`Step9Publish.tsx:107,119`), so the deployed version is N+1, which was **never validated** |
| `GET /agents/{id}/deployments` | – | `{items: DeploymentRecord[]}` | read | `DeploymentHistory.tsx:56` (polls every 10 s while non-terminal) | Query uses `agent_id` only; tenant is checked first |
| `GET /deployments/{id}` | – | `DeploymentRecord`: `stages{KEY: {stage, status, started_at, completed_at, output_summary, blocking_issue}}`, `status`, `current_stage`, `failure_reason`, `failed_stage`, … (`L/modules/deployment/models.py:58-147`) | read | `DeploymentStatus.tsx:35` (polls every 10 s until `ACTIVE\|FAILED\|BLOCKED`) | The UI lacks `PENDING_APPROVAL`, so it **polls forever** on it (`U/types/deployment.ts:38`) |
| `POST /agents/{id}/rollback` | `{target_version*, reason*}` | `{agent_id, version, status, rolled_back_from_version, updated_at, deployment_id, branch, pull_request_id}`; **also deploys immediately** (`:1088-1122`) | write | `VersionTimeline.tsx:51` (via `window.prompt`) | Deploys unvalidated configuration |

**Stage keys** (`L/modules/deployment/models.py:58-70`; UI `U/types/deployment.ts:1-13`), in order:
`VALIDATING, CHANGE_IMPACT, GENERATING_IAC, SECURITY_SCANNING, EVALUATING, TERRAFORM_VALIDATE, TERRAFORM_PLAN, POLICY_CHECK, APPLYING, DEPLOYING, HEALTH_CHECK`.

**Activation:**
- `ACTIVE` and `live_version` are set only by `POST /internal/deployment-complete`. That endpoint uses one global shared secret and **trusts tenant, agent, version and deployment ids from the request body** (`L/api/v1/internal.py:39-123`).
- `version_status` is only ever written as `DRAFT`, so the timeline badges never change (`L/modules/registry/versioner.py:100`).

### A6. Playground execution

**`POST /agents/{id}/playground[?mock=true]`** (`L/api/v1/playground.py:383-589`)
- **Request:** `{message*, session_id?, overrides?{disable_guardrails, temperature, clear_memory}}`.
- **Response:** `{session_id, blocked, message, run_status, metrics{…}}`.
- **Role:** read (dev, analyst, auditor); overrides are admin only.
- **UI callers:** `U/api/agents.ts:161-175` ← `Playground.tsx:189-217` (AgentDetail and Step8Test).

**Required `metrics` shape** (`U/types/playground.ts:16-72`, `Playground.tsx:38-153`):
- `latency{guardrail_ms, retrieval_ms, llm_ms, total_ms}` (ints).
- `tokens{input_tokens, output_tokens, kb_context_tokens, memory_context_tokens}` (int|null).
- `estimated_cost_usd` (float|null).
- `guardrail_decisions[{layer, action, confidence}]`.
- `tool_calls[{name, duration_ms, success, cached}]`.
- `kb_retrievals` (**explicit `null`** or an object).
- `memory{session_entries, long_term_entries_used}`.
- `routing_decision` (string|null).

**Gaps and security:**
- **Model execution happens inside the control plane** (litellm). This bypasses the Harness, so tools, HITL and quota do not apply. It is superseded by NP-D4: the playground goes through the Runtime.
- `run_status` is ignored by the UI, so a paused run renders as a normal reply.
- `session_id` is client-chosen and becomes a storage key, with no tenant check on read (`L/modules/playground/store.py:63-87`).
- analyst and auditor can incur model cost; there is no size or rate limit.
- 502 echoes `str(exc)`.
- Mock mode skips guardrails for every role.

### A7. Agent details, version history, runs and run status

| Method + path | Response | Role | UI caller | Gaps |
|---|---|---|---|---|
| `GET /agents/{id}/versions` | `{items[{version, version_status, change_description, changed_by, created_at, deployment_result, rolled_back_from_version}]}`, newest first | read | `AgentDetail.tsx:108` | `version_status` is always DRAFT |
| `GET /agents/{id}/versions/{v}` | full version record | read | unused | – |
| `GET /agents/{id}/versions/{v}/diff` | `{agent_id, from_version: v-1\|null, to_version, config_diff{changed[{field,from,to}], added[{field,value}], removed[{field,value}]}, impact_analysis{impact_level: LOW..CRITICAL, required_validations[], matched_rules[]}}` | read | `VersionTimeline.tsx:46` | Diffs against v-1, not the live version; configuration only; lists diffed by index |
| `GET /agents/{id}/runs?status_filter&trigger&version&limit` | `{items: RunRecord[]}`, no cursor | read | `RunsList.tsx:165-169` | The query key omits `statusFilter`, so changing the filter does not refetch (UI defect). The legacy filter runs after `Limit`. An unbounded `limit` produces a text 500 |
| `GET /agents/{id}/runs/summary?window_days=N` | `{window_days, total_runs, success_rate\|null, avg_latency_ms\|null, error_count, total_tokens, estimated_cost_usd}` | read | `RunsList.tsx:172-175` | An unbounded `window_days` causes an unbounded scan or a 500 |
| `GET /agents/{id}/runs/{run_id}` | `RunRecord` | read | unused (detail is rendered from the list) | – |
| `GET /agents/{id}/runs/{run_id}/logs` | `{lines[{timestamp, level, message}]}` | read | `LogsTab.tsx:38-40` | – |
| `POST /agents/{id}/runs/seed-demo` | 403 unless enabled | write | `RunsList.tsx:177-182` | – |

**`RunRecord`** (`L/modules/runs/models.py:150-191`; UI `U/types/runs.ts:88-103`):
- `run_id, agent_id, tenant_id, version, trigger, started_at`.
- `status`: `SUCCESS|FAILED|RUNNING|PARTIAL|HITL_PENDING`. The UI lacks `HITL_PENDING`, so its badge renders undefined.
- `duration_ms|null`, `cost_usd|null` (**explicit null**; absent values render "NaN").
- `activity[{level, message, occurred_at, elapsed_ms|null}]`.
- `steps[{step_id, name, component, status, start_offset_ms, duration_ms|null, model_id|null, input_tokens|null, output_tokens|null, cost_usd|null, retry_count|null, error|null, rag|null}]`.
- `spans[{span_id, parent_span_id: null for roots (explicit), name, start_offset_ms, duration_ms, status, attributes{}, tags{}}]`.

**Server-side visibility gap:** spans and logs are hidden from analyst and auditor only by the UI; legacy returns them to every read role.

### A8. HITL reviews and operator decisions

| Method + path | Legacy request / response | Role | UI caller | Gaps and security |
|---|---|---|---|---|
| `GET /hitl/reviews?review_status` | `{items: HitlReviewRecord[]}`, no paging | read | `U/api/hitl.ts:9-12` ← `HitlReviews.tsx:111-114` (filters on the client) | Field names differ. The UI reads `agent_name`, `reason`, `resolved_at`, `resolved_by` and a status in `pending\|approved\|rejected`. Legacy returns `trigger_condition`, `reviewed_*`, and also `info_requested` |
| `GET /hitl/reviews/{id}` | record | read | unused | – |
| `POST /hitl/reviews/{id}/approve` | body `{decision_reason?}` is **required** (`L/api/v1/hitl.py:47-48,128-136`) | write | posts **no body** (`U/api/hitl.ts:19-24`, re-checked), so legacy returns **422** | – |
| `POST …/reject` | `{decision_reason?}` | write | sends `{reason}`, so the reason is lost | – |
| `POST …/request-info` | `{decision_reason?}` | write | sends `{question}`, so the question is lost | – |
| `POST /hitl/reviews` | `{agent_id, trigger_condition, context_summary}` | **read roles** | not called | Analysts can create reviews |

**Other legacy security gaps:**
- `resume_context`, which holds tool arguments and messages, is returned to every reader (`L/modules/hitl/models.py:71-81`).
- There is no reviewer list or self-approval check.
- A check-then-put race allows two decisions (`L/modules/hitl/store.py:108-134`).
- Decisions are not audited.
- `timeout_hours` is never enforced.

### A9. Authentication, authorization and tenant scoping

| Method + path | Request | Response | Errors | UI |
|---|---|---|---|---|
| `POST /auth/login` | `{email, password}` | `{access_token, refresh_token, expires_in}` | 401 bad credentials; **403 "User is inactive" after a correct password** (state leak); bcrypt runs only for known users (enumeration by timing); no rate limit | `U/pages/Login.tsx:33-46` (every error shows one message) |
| `POST /auth/refresh` | `{refresh_token}` | new pair | 401 echoes `str(TokenError)` | `U/api/http.ts:63-70` |
| `GET /auth/me` | Bearer | `{id, email, role, tenant_id, is_active}` | 401/403 | Login, `ProtectedRoute.tsx:12-22` |

**Legacy tokens:**
- HS256 with a single secret.
- Claims `sub, tenant_id, role, type, iat, exp`; **no `iss`, `aud` or `jti`**.
- Access 30 min; refresh 30 days.
- Refresh is stateless: no rotation or revocation, so an old refresh token stays valid.

**UI token handling:**
- Tokens live in **localStorage** (`U/store/useAuthStore.ts:14-31`).
- There is no single-flight refresh.
- `ProtectedRoute` does not clear tokens on error.
- `AdminRoute` is client-only.

**Legacy gate differences from the UI:**
- Guardrail-policy and skill writes are **admin only** in legacy.
- The UI lets developers try them (`Skills.tsx:97-98`, `ResourceSlideOver.tsx:130-139`).

### A10. Error formats, pagination and UI-required default fields

**Fields the UI requires** (absent → crash or "undefined"):
- `configuration.tool_instances` (array) and `configuration.skills` (array) (`AgentWizard.tsx:70,86`; `Step8Test.tsx:95-96`).
- `configuration.output_schema`: `null` or an object, **never absent** (`:97-103`).
- `configuration.memory` (`:345`).
- `configuration.rate_limit_rpm` present (`AgentDetail.tsx:586`).
- `hitl.reviewer_emails` whenever `hitl` is set (`:642`).
- `human_review.approval_timeout_hours` (`:611`).
- `trigger.trigger_type` (`:563`).
- `impact_level ∈ LOW..CRITICAL`; `version_status` and `agent.status` within the UI's maps.
- `next_cursor` on `GET /agents`.
- Health `services` with all five keys and `status` as a string (`Dashboard.tsx:9-15,110-137`).
- RunRecord nullables as explicit null.

**Platform:**
- `GET /platform/health`:
  - Shape: `{status, version, mode, services{database, cache, storage, model_router, observability}}`.
  - Unauthenticated, and `status` is always "ok".
  - Caller: `Dashboard.tsx:46-50`.
- `GET /platform/models`:
  - Shape: `{models[{model_id, model_provider, display_name, supports_knowledge_base}]}`.
  - Static and unauthenticated.
  - Callers: `Step4Intelligence.tsx:31-33`, `AgentDetail.tsx:112`.

**Edit-bootstrap lists:**
- All four are fetched in one `Promise.all` with `getAgent`, so **any failure blocks editing** (`AgentWizard.tsx:269-298`):
  - `GET /connectors`;
  - `/platform/knowledge-bases`;
  - `/platform/guardrail-policies`;
  - `/platform/skills`.
- Each returns `{items:[…]}` with no paging.
- The connector GLOBAL partition is a plain string, so a tenant literally named "GLOBAL" would own the global catalog.

**Other endpoints called from the main pages:**
- `GET /platform/prompts` (Step2Identity).
- `POST /platform/task-planner/analyze-architecture` (Step1).
- KB create and presigned upload, `POST /platform/guardrail-policies`, `POST /platform/skills`, `POST /connectors` (ResourceSlideOver).

### A11. UI defects to report to the UI owner (not fixed: the UI repository is read-only)

1. Orchestration fields are collected but never sent or read back (OB-2).
2. The Step 7 HITL configuration is never persisted.
3. Only the first selected knowledge base is sent.
4. HITL approve posts no body; reject and request-info use the wrong field names.
5. `run_status` / `HITL_PENDING` are not handled in the Playground or Runs.
6. `PENDING_APPROVAL` is missing, so the deployment page polls forever.
7. The Runs filter does not refetch (query key).
8. Every 422 `{errors}` shows "Failed to save draft."
9. The one-time `api_key` is dropped.
10. `ProtectedRoute` keeps tokens after an error, there is no single-flight refresh, and tokens are stored in localStorage.
11. Edit mode silently ignores a role change.
12. Publish creates a new version before each validate or deploy call.

---

## Part B — Factory API design (Step 3)

### B1. Principles

- **The Factory is the control plane only.**
  - It stores definitions, validates, projects, deploys locally, and proxies to runtimes over loopback HTTP.
  - It never imports Harness execution, the model gateway or provider code (enforced by an import-boundary test).
  - It never opens runtime stores (NP-D7).
- **LOCAL only in this milestone.** Every component refuses to construct outside development/test plus `PANASA_DEPLOYMENT_TARGET=local`, exactly like Step 2.
- **Tenant and role** come only from the current account record (Step 2 binding). `X-Tenant-Id` is ignored. Every query is keyed by `(tenant_id, …)`; a resource of another tenant gives the same 404 as an unknown id (no existence oracle).
- **H-6 is unchanged.**
  - Orchestrators can be created, validated, versioned and pinned.
  - A local orchestrator deployment starts its runtime only through the controlled test activation, and only when the Factory is configured for it (`PANASA_ORCHESTRATOR_TEST_ACTIVATION=enabled-incomplete`, development/test only).
  - Otherwise deploy returns 409 `orchestration_not_available`.

### B2. Storage (SQLite, local data directory)

| Table | Key | Content |
|---|---|---|
| `accounts`, `used_refresh_tokens` | Step 2 | – |
| `agents` | `(tenant_id, agent_id)`; `agent_id` unique **globally** (constraint, never a scan) | name, description, business_purpose, role (`standard\|orchestrator`, immutable), status, current_version, live_version, tags, created/updated by and at |
| `agent_versions` | `(tenant_id, agent_id, version)` | Immutable row:<br>- `legacy_configuration` (the full legacy `AgentConfiguration` with defaults; this is what the UI reads back);<br>- `definition_artifact` (the Core `DefinitionArtifact` from the projection);<br>- `definition_hash`;<br>- `config_hash`;<br>- `change_description`, `changed_by`, `created_at`;<br>- `version_status` (DRAFT → VALIDATED → LIVE → SUPERSEDED, or ROLLED_BACK);<br>- `validation_report`;<br>- `rolled_back_from_version` |
| `specialist_pins` | `(tenant_id, orchestrator_id, orchestrator_version, specialist_id)` | Pinned specialist version and definition hash, plus order (derived at save). Used for the O2 checks and the O9 "keep serving" rule |
| `connector_registry` | `(scope, connector_id, operation)`; scope = `global` (reserved, never a tenant id) or a tenant id | Admin-managed approved operations: risk (LOW/MEDIUM/HIGH/DESTRUCTIVE), status APPROVED/DEPRECATED/REJECTED, input schema (CA-D1, D11-7). Synthetic local executors only (CA-D6) |
| `deployments` | `(tenant_id, deployment_id)`, unique | DeploymentRecord in the legacy shape (stage dict) |
| `runtimes` | `(tenant_id, agent_id, version)` | Local supervisor state: port, pid, status, data directory. Runtime credentials are files in that directory; the Factory reads them, the database never stores them |
| `audit_log` (JSONL) | – | Control-plane events (codes and ids only) |

### B3. Agent definitions and immutable versioning

- **`POST /agents`**
  - Validates identity: lengths, non-empty, and a role in `{standard, orchestrator}`.
  - Normalises the legacy configuration with every default the UI needs (A10).
  - Converts orchestration (B4).
  - Runs the **structured validation** (B6).
  - Projects with `project_legacy_configuration`, provenance `legacy_projection` (CA-D2).
  - Stores v1 and its artifact and hash. Status DRAFT.
  - The response is the legacy shape. `api_key` is omitted: runtime credentials are local files and are never returned (see §4).
- **`PUT /agents/{id}`**
  - Creates a new version **only if the configuration or identity actually changed** (config-hash comparison). An identical PUT returns the current version unchanged. This stops the UI's "save draft before validate or deploy" from producing a never-validated N+1 (A5).
  - An `agent_type` that differs from the stored role → 422. It is never silently ignored.
  - PUT on a DEPRECATED agent → 409 (no resurrection).
- **`DELETE`** soft-deprecates. It is refused with 409 `{"detail":"agent_pinned_by_active_orchestrator"}` while any non-DEPRECATED orchestrator version pins the agent or a run tree depends on it (O9, OA-8).
- **Versions and diff:** legacy shapes.
  - The diff is computed against the **previous version**, which matches what the UI expects, and identity fields are included.
  - `impact_level` uses a reduced rule table.
  - `version_status` is now real.
- **Rollback** creates v(N+1) from the target configuration (R23) with a status of DRAFT. It **does not deploy implicitly**; the UI's existing deploy action follows. This is a deviation from legacy.

### B4. Orchestrators: specialist pins and activation validation

- **Input.** We accept the legacy `configuration.orchestration`:
  - `sub_agents[]` or `sub_agent_ids[]`, in list order;
  - `execution_mode: sequential|parallel` (`sync` → sequential, `async` → parallel, recorded);
  - `fallback_agent_id`;
  - `max_delegation_depth` (refused above 5);
  - `routing_strategy` (`llm|rules|round_robin`, plus `pipeline` mapped to sequential);
  - the draft.11 fields `rules`, `sequence`, `aggregation` and `limits`, which are API-only.
- **Conversion to pins (at save).** Each specialist id resolves to that specialist's **ACTIVE version** in the same tenant (OD-3) and becomes a Core `SpecialistRef(agent_id, version, definition_hash, order)`.
  - The stored legacy configuration keeps exactly what the client sent.
  - The pins live in the projected definition (and therefore in its hash) and in `specialist_pins`.
- **Save-time refusals** (each is a 422 field error):
  - an orchestrator without specialists;
  - self-reference;
  - unknown, foreign-tenant or DEPRECATED specialists;
  - a specialist with no ACTIVE version;
  - a cycle over **every** reference field (`sub_agents`, `sub_agent_ids`, `fallback_agent_id`, `parent_orchestrator_id`), checked inside the same write transaction;
  - depth over 5;
  - a fallback outside the pinned set;
  - a ceiling wider than the specialist's definition allows;
  - a standard agent that carries `orchestration.sub_agents`.
- **Deploy-time re-check:** every pin must still be ACTIVE with the same hash (O2, D11-6).
- **Acceptance identity.** When an orchestrator pins a specialist, the specialist must already accept delegation from that orchestrator id (`identity.accept_delegation_from`).
  - The Factory does **not** silently edit the specialist.
  - Validation reports `specialist_does_not_accept_orchestrator`, and the user (or an API call) must create a new specialist version that accepts it. That version is visible in the diff (OB-6).

### B5. Approved connector registry

- **Admin-managed.** New endpoints: `GET/POST /admin/connector-operations` (admin) and the existing `GET /connectors` (read roles) returns approved connectors in the legacy `ConnectorRecord` shape.
- **At projection,** the Factory turns wizard `tool_instances[].connector_id` into `legacy_operation_grants` **only for APPROVED operations of the global scope or the caller's tenant**, carrying the registered risk. Everything else is default-denied by the Harness.
  - HIGH and DESTRUCTIVE operations require approval in the Harness.
  - DESTRUCTIVE operations are never delegable.
- An unknown or foreign `connector_id` is a 422.
- The other edit-bootstrap lists return `{items: []}`:
  - `/platform/knowledge-bases`;
  - `/platform/skills`;
  - `/platform/guardrail-policies` (a single local-rules item).

  `/platform/prompts` returns `{items: []}`. Their write endpoints return 501 with a fixed body (CA-D8).

### B6. Structured validation errors (CA-D4)

- **422 body:** `{"detail": [{"field": "<dotted path>", "message": "<text>", "code": "<reason_code>"}]}`. The existing UI can display this array form.
- **Other errors:**
  - 401 `{"detail":"Not authenticated"}` for a **missing or invalid** bearer. This is 401, not FastAPI's 403, so the UI's refresh path works.
  - 403 `{"detail":"Forbidden"}`.
  - 404 `{"detail":"Not found"}`.
  - 409 `{"detail":"<reason_code>"}`.
  - 501 `{"detail":"Not implemented in this milestone"}`.
  - **500 always returns JSON** `{"detail":"Internal error"}`, through an exception handler. No exception text is ever returned.
- **`generate-iac?validation_mode=local`** runs real validation only:
  - schema;
  - projection;
  - model route in the gateway catalog;
  - guardrail resolution;
  - tool grants from the registry;
  - specialist pins (orchestrators);
  - Core `validate_definition`.

  It returns the legacy report shape with `modules: []` and `environment_note: "local — no infrastructure generated"` (CA-D3), and marks the version `VALIDATED` with its `definition_hash`. `panasa_vpc` and `customer_vpc` → 403 (disabled).

### B7. Local activation and deployment

- **`POST /agents/{id}/deploy`** deploys the current version only if it is `VALIDATED` **with the same definition hash**. Otherwise it returns 409 `validation_required`.
  - An agent already DEPLOYING gets 409.
  - A DEPRECATED agent gets 409.
- **The local deployer** (in the Factory, with no Harness imports) runs:
  1. **Write artifacts.** The pinned artifact and catalog go into a new runtime data directory per `(agent, version)`, plus the agent and operator credentials.
  2. **For orchestrators:** the specialist artifacts, the public-key trust file, the pinned endpoint map, and the test-activation variable.
  3. **For specialists:** the approved orchestrator pins and the trust file.
  4. **Start and probe.** The supervisor starts `python -m panasa_runtime_api` (the same process used by the Stage B tests) on a loopback port, then probes `/ready` and checks that its pin and hash match.
  5. **Switch.** Only then does `live_version` switch. The previous version's runtime keeps serving until that point (R22).
  6. **Retire.** An older version's runtime stays up while an active orchestrator version pins it (O9, OA-8).
- **Stages.** The deployer reports the legacy keys:
  - `VALIDATING` (re-validate the pins);
  - `GENERATING_IAC` (artifact and runtime directory);
  - `DEPLOYING` (process start);
  - `HEALTH_CHECK` (`/ready` and pin match);
  - every other key `SKIPPED` with `output_summary: "not applicable locally"`.

  It always ends `ACTIVE`, `FAILED` or `BLOCKED`, so the UI stops polling. `PENDING_APPROVAL` is never used (F1/R06: no manual gate).
- **Factory start:** the supervisor restarts the runtimes of ACTIVE versions. The Stage B recovery sweeps then continue any crashed orchestrator runs.

### B8. Runtime HTTP integration

| Factory endpoint | Runtime call | Mapping |
|---|---|---|
| `POST /agents/{id}/playground` | `POST /chat` on the agent's **live** runtime (NP-D4) | **Session id:** the Factory derives the runtime `session_id` as `pg-<user>-<hash of client session>`, so a client-chosen string is never a shared key.<br>**Status:** 202 → `run_status: "HITL_PENDING"` with `message: "Approval required — review <id> in HITL Reviews"`, and `run_status` added (A6).<br>**Overrides:** accepted, **never applied**, audited (CA-D5).<br>**Mock:** `?mock=true` only when the runtime is LOCAL_MOCK (otherwise 409).<br>**Metrics:** filled from runtime counters; latencies that are not measured separately are `0`; `kb_retrievals: null`.<br>**Roles:** read roles may use the playground (legacy), within the runtime's quota |
| `GET /hitl/reviews` | `GET /operator/reviews` on each of the tenant's runtimes (operator token) | Mapped to UI names: `agent_name`, `reason` (= trigger code), `context_summary` (= tool name and code; **never arguments**), lowercase `status`, `requested_at`, `resolved_at`, `resolved_by` |
| `POST /hitl/reviews/{id}/approve` and `/reject` | `POST /operator/reviews/{id}/decision`, then resume | Write roles only. No body required; reject accepts `reason` **or** `decision_reason`.<br>**After the decision:** for a standard agent, `POST /approvals/{id}/resume`. For a specialist review inside an orchestration, the Factory resumes the parent wait (`SWAIT-…`) found through the specialist run's lineage (the runtime exposes `root_run_id` in its run summary).<br>The decision is atomic in the runtime; a second decision → 409. Audited.<br>`request-info` → 501 |
| `GET /agents/{id}/runs`, `/runs/{run_id}`, `/runs/summary` | `GET /operator/runs` (run:read) | Built into the legacy `RunRecord` with explicit nulls:<br>- `status` from Harness codes, plus `HITL_PENDING`;<br>- `activity` = codes rendered as fixed text, `steps` per model/tool step from audit events;<br>- `spans: []`.<br>`limit` bounded 1..200; `window_days` bounded 1..90. `logs` → `{lines: []}`; `seed-demo` → 403 |
| `GET /platform/health` | Factory database plus runtime `/health` | The full five-key shape; `status` is `degraded` when any service is in error. **Requires authentication** (deviation: legacy was open) |
| `GET /platform/models` | Gateway catalog file (R37) | The catalog routes only. Requires authentication |

### B9. Authentication, authorization and tenant scoping

- `POST /auth/login`, `/auth/refresh` and `GET /auth/me` use the Step 2 service.
  - Login always returns a **generic 401** for a bad password, an unknown user **or an inactive account**: no state leak, equal cost.
  - Simple per-account plus per-client failure throttling (local).
  - Refresh tokens are rotated and single use.
- **Role matrix:**
  - Read = admin, developer, analyst, auditor.
  - Write (create, update, delete, validate, deploy, rollback, clone, HITL decisions) = admin, developer.
  - Connector registry writes = admin.
  - Playground = read roles, but analyst and auditor runs are labelled in audit.
- **Every handler** goes through a single dependency that returns a `Principal` bound to the account. Repository functions require `tenant_id` and never accept it from a request.

### B10. Audit and lifecycle

- **Agent status:**
  - `DRAFT` → `VALIDATED` (validation passed for this hash) → `DEPLOYING` → `ACTIVE`, or `FAILED` / `BLOCKED`.
  - A PUT moves the agent back to `DRAFT` with a new version; the live version keeps serving.
  - `DEPRECATED` is terminal for writes.
- **Version status:** `DRAFT` → `VALIDATED` → `LIVE` → `SUPERSEDED`, plus `ROLLED_BACK` for the source of a rollback.
- **Control-plane audit events:** ids and codes only. Never prompts, configuration values or arguments.
  - `factory.login.succeeded`, `factory.login.failed`
  - `agent.created`, `agent.updated`, `agent.deprecated`
  - `agent.validated`, `agent.validation_failed`
  - `agent.deploy.requested`, `agent.deploy.succeeded`, `agent.deploy.failed`
  - `agent.rollback.created`
  - `hitl.decision.recorded`
  - `playground.override_ignored`
  - `connector.operation.approved`
- **`GET /admin/audit-log`** (admin) merges these events with the runtime run summaries (codes only), in the legacy `{items[{occurred_at, actor, event_type, agent_id, summary}]}` shape.

### B11. Phase 1 scope and order (after review)

1. FastAPI application shell:
   - auth endpoints;
   - error handlers;
   - role and tenant dependency;
   - import-boundary test.
2. Agents and versions (both roles):
   - normalisation;
   - structured validation;
   - projection;
   - orchestration conversion and pins;
   - connector registry.
3. Validate (`generate-iac` local) and the local deployer and supervisor; deployments; rollback.
4. Playground proxy, HITL aggregation, runs, platform.
5. API-level end-to-end tests with the **exact UI payloads**, in LOCAL_MOCK, on both engines:
   - SINGLE_AGENT and ORCHESTRATOR_AGENT (orchestrators through the API, since OB-2 blocks the UI);
   - real process restarts;
   - cross-tenant and privilege-escalation negatives.
6. A UI compatibility matrix produced by running the unchanged UI against the Factory. This needs a browser session; it is a manual step unless Playwright is approved (NP-D10).

**Out of scope** (501 or empty lists): projects, knowledge-base and skill writes, task planner, prompts, cost dashboards beyond run summaries, observability export, deployment settings, credentials rotate/reveal, LOCAL_BEDROCK.

---

## Part C — Intentional compatibility changes (to record in DECISIONS_AND_CONFLICTS)

| ID | Legacy behaviour | Factory behaviour | Reason |
|---|---|---|---|
| FC-1 | 422 `{"detail":{"errors":[…]}}` | 422 `{"detail":[{field, message, code}]}` | The UI can display it (CA-D4) |
| FC-2 | Missing bearer → 403 (FastAPI default) | 401 | The UI refresh path handles 401 only |
| FC-3 | Plain-text 500 | JSON 500 with a fixed body | No leak; the UI can render it |
| FC-4 | A changed `agent_type` on PUT is silently dropped | 422 | No silent no-op |
| FC-5 | PUT on DEPRECATED resurrects the agent; deploy has no gate | 409 | Lifecycle integrity |
| FC-6 | Deploy and rollback promote unvalidated configuration | Deploy requires the exact validated hash; rollback creates a DRAFT and does not deploy | R50-style integrity without a manual gate |
| FC-7 | An identical PUT creates a new version | Returns the current version | Stops the UI's save-before-publish from bypassing validation |
| FC-8 | `api_key` returned at create (prototype) | Not returned; local runtime credentials are files under the Factory's control | Secrets never leave through the API; the UI drops the key anyway |
| FC-9 | Orchestration references unchecked; orchestrator without sub-agents allowed | Pins resolved and checked at save and deploy; empty orchestrator → 422 | O2, CA-D7 |
| FC-10 | HITL approve requires a body; reject reads only `decision_reason` | No body required; `reason` accepted | Matches what the UI actually sends |
| FC-11 | Health, models and other platform reads unauthenticated | Require authentication | Disclosure |
| FC-12 | Login reveals an inactive account after a correct password; bcrypt only for known users | Generic 401; equal cost | Enumeration |
| FC-13 | Playground calls the model inside the Factory and accepts admin `disable_guardrails` | Proxies to the Runtime and Harness; overrides never applied | NP-D4, CA-D5 |
| FC-14 | Client `session_id` used as a storage key | Server-derived per user | Isolation |
| FC-15 | `/internal/deployment-complete` trusts ids from the request body | Not implemented locally: the deployer observes `/ready` itself | No body-trusted activation |

## Part D — Open questions for the reviewer

1. **OB-2:** orchestrator creation from the UI still needs the UI owner. Until then orchestrators are API-only. Confirm that this satisfies O1 for Phase 1, or keep O1 open.
2. **Specialist acceptance (B4):** confirm that the Factory must *report* a missing `accept_delegation_from` rather than create the specialist version itself.
3. **Playground roles:** keep legacy (analyst and auditor may run the playground) or restrict to write roles.
4. **UI walkthrough evidence:** manual browser walkthrough with screenshots, or approve Playwright (NP-D10).
