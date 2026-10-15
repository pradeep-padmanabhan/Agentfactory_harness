# Phase 6 — Existing UI / Factory API compatibility assessment

Status: **assessment only, for architecture review before substantial API development.** No API code has been written.

Approval basis: Phase 6 Local Product approval, 2026-10-14. H-5 is done: commit `9501669`.

**Method.** The existing UI repo was read-only throughout: `E:\Generic Agent Creation\Worspace\Agent  builder factory UI\panasa-agent-builder-ui` (two spaces in the folder name), HEAD `0f4a3c8`, 6 uncommitted entries left untouched. The work covered:
- reading the API client (`src/api/*.ts`), the request builders and every consuming component;
- reading the legacy Factory API snapshot (`legacy-reference/agent-factory-api`) and the Core projection (`runtime-core/.../config/legacy_adapter.py`);
- verifying the key claims directly against the source, with file and line references below.

## 1. Verdict

The existing UI **can** drive a LOCAL_MOCK agent end to end without UI changes, but only if the backend fills several gaps the UI does not cover. Two of these are **product and governance decisions**, not implementation details:

1. **The wizard never sends tool policies.** `toCreateAgentRequest` sends `tool_instances` (connector ids) only (`src/pages/AgentWizard.tsx:141-184`). Under Core default-deny, **every wizard-selected tool is invisible to the model**. Someone other than the wizard must decide which operations are allowed and at what risk (CA-D1).
2. **The wizard's HITL step is never persisted.** Step 7's `HitlConfig` is component state only (`AgentWizard.tsx:255`, passed to `Step7HITL`); nothing sends it on create, and the update path only toggles an *existing* `hitl.enabled` (`:346-348`). HITL therefore can come only from **tool risk** (HIGH/DESTRUCTIVE → approval), which is the Core design anyway (CA-D1).

Everything else is a compatibility shape the backend can meet without misrepresenting what happens. That includes deploy (gated in the wizard behind `generate-iac`), runs, audit and spend.

## 2. Gaps

Severity:
- **B** — blocks a verification item without a decision;
- **C** — would crash a page if the shape is wrong (backend must comply);
- **S** — backend can satisfy; noted for scope.

| ID | Area | Finding (evidence) | Sev | Proposed handling |
|---|---|---|---|---|
| G1 | Tools | Only `tool_instances[{connector_id, timeout_ms, …}]` are sent; never `tools[]` or `tool_policies[]` (`AgentWizard.tsx:171,186-197`). Projection binds them, but with no policy they are default-denied (`legacy_adapter.py:421-442`); legacy validation checks only `tools[]`, so it passes | **B** | CA-D1: a **local connector registry** (admin-approved, per operation, with risk). The Factory derives policies at projection through `legacy_operation_grants`. No UI change |
| G2 | HITL | The Step 7 config is never persisted (`AgentWizard.tsx:255`); HITL can only follow from tool risk | **B** | CA-D1: HIGH/DESTRUCTIVE operations in the registry require approval (Core rule). The Step 7 settings are recorded as an intentional, visible limitation |
| G3 | Projection path | Projection always emits `provenance="legacy_projection"` with policy origin `LEGACY_PROJECTED`; new wizard agents arguably should be `provenance="factory"` | B | CA-D2 |
| G4 | Deploy gate | Step 10 enables Deploy only after `POST /agents/{id}/generate-iac?validation_mode=local` succeeds (`Step9Publish.tsx:105-143`), and it reads `GET /agents/{id}/iac/status` (`stages[]` required when not `not_started`) | C | CA-D3: a **local validation** response in the same shape: `checks[]` for schema, projection, model route, guardrail resolution, tool policies and legacy validator; `modules: []`, `environment_note: "local — no infrastructure generated"`. No Terraform |
| G5 | Deploy stages | `DeploymentStatus`/`StageTracker` expect 11 fixed IaC stage keys; polling stops only on `ACTIVE`, `FAILED` or `BLOCKED` (otherwise it polls forever) | C | The local deployer reports real local work under the matching keys (`VALIDATING`, `GENERATING_IAC` = projection/artifact, `DEPLOYING` = runtime start, `HEALTH_CHECK`), marks the rest `SKIPPED` with `output_summary: "not applicable locally"`, and always ends in a terminal status |
| G6 | 422 errors | The legacy `{"detail":{"errors":[…]}}` is **not rendered** by the UI. `axiosErrorDetail` handles only `detail: string`, `{message}` or an array (`src/lib/utils.ts:15-50`); the user sees "Failed to save draft." | C | CA-D4: return a Pydantic-style array `[{loc|field, msg}]` (or `{message}`). This deviates from legacy's body, which the UI could not show either |
| G7 | Playground HITL | The UI has no `run_status` or HITL handling (`Playground.tsx`); a paused run shows only `message` | S | The Factory returns `message: "Approval required — review <id> in HITL Reviews"`, with `blocked: false`. After approval and resume, the outcome appears in Runs |
| G8 | Playground metrics | If `metrics` is present, these are required: `tokens{input,output}`, `latency{guardrail_ms, retrieval_ms, llm_ms, total_ms}`, `guardrail_decisions[]`, `tool_calls[]`, `memory{session_entries, long_term_entries_used}`; `kb_retrievals` null or object; `estimated_cost_usd` number or null (`MetricsPanel:29-154`) | C | Fill from runtime-reported codes and counts only; latencies the Harness does not measure separately are `0` with a note (recorded difference, plan §8.5) |
| G9 | Playground overrides | Admins always send `overrides{disable_guardrails, temperature}` (`Playground.tsx:199`). Legacy lets an admin disable guardrails | **B** | CA-D5: **never** disable guardrails (Harness boundary). Recommend: accept the field, never apply it, and say so in `message` metadata; or refuse with 422 (which breaks admin playground use) |
| G10 | Edit bootstrap | Editing runs `Promise.all` over `/connectors`, `/platform/knowledge-bases`, `/platform/guardrail-policies`, `/platform/skills`; any failure blocks editing ("Could not load this agent for editing") | C | Implement all four list endpoints: connectors from the local registry, guardrail policies (`local-rules`), knowledge bases and skills as `{items: []}` |
| G11 | Detail shape | The UI spreads the full returned `configuration` back on update; crash risks: `tool_instances`/`skills` must be arrays, `output_schema` must be `null` or an object (never absent), `hitl.reviewer_emails` must exist when `hitl.enabled`, `rate_limit_rpm` must be present (`AgentWizard.tsx:70-104`, `AgentDetail.tsx:642`) | C | Store and return the **full legacy `AgentConfiguration` with defaults**, exactly as legacy did |
| G12 | Runs | Run detail renders from the list item: `activity[]`, `steps[]`, `spans[]` are required; each step needs a string `component`, numeric fields `null` rather than absent, `error` null or the full object; spans need `attributes{}` and `tags{}` (`RunsList`, `TraceTree:101`) | C | Runtime operator `run:read` returns a RunRecord built from audit events and ledger/quota counters: `activity` codes only, `steps` per model/tool step, `spans: []`. No content (R30) |
| G13 | Spend | No cost endpoint: the cost dashboard calls `/runs/summary?window_days=N` per agent (`total_runs`, `total_tokens`, `estimated_cost_usd`, `success_rate`) | S | From runtime quota totals plus the per-run ledger (`run_ref` is known to the runtime from the checkpoint) |
| G14 | Audit | `GET /admin/audit-log` (admin only): `{items:[{occurred_at, actor, event_type, agent_id, summary}]}` | S | Merge Factory control-plane events (config, deploy, login) with runtime audit events from the operator API (ids and codes only) |
| G15 | Models | Wizard default `anthropic.claude-3-5-sonnet-20241022-v2:0` / `bedrock`; Step 4 filters `/platform/models` by provider and falls back to free text on error; only `mock` and `bedrock` adapters exist | S | `/platform/models` lists **catalog routes only** (R37). In LOCAL_MOCK, mock routes may carry real model ids. Saving refuses a `model_id` with no catalog route (422), so `azure_openai`/`self_hosted` agents are refused clearly, not at run time |
| G16 | Connector execution | Wizard connectors carry `endpoint_template` and credentials needs; `LocalToolProvider` runs only two synthetic tools | B | CA-D6: the milestone uses **synthetic local connectors** (deterministic, offline) registered in the local registry. Real HTTP connectors (egress allowlist, credentials, SSRF) are a later phase |
| G17 | Orchestrator | The wizard sends `agent_type: "orchestrator"` but **never** `orchestration`/`sub_agent_ids`/`execution_mode` (LF-2, re-verified `AgentWizard.tsx:141-184,326-350`) | **B** | **Superseded 2026-10-15:** orchestrators are MVP scope (plan §10). A UI-created orchestrator without sub-agents is refused with 422 (never downgraded); creation through the UI needs blocker OB-2's decision |
| G18 | HITL list | `/hitl/reviews` items need `review_id`, `agent_name`, `reason`, `status` (**lowercase** `pending/approved/rejected`), `context_summary`, `requested_at`, `resolved_at`, `resolved_by`; approve has no body, reject sends `{reason}`, request-info sends `{question}` | S | Map from the runtime reviewer API (`hitl:decide`). `reason` = trigger code; `context_summary` = tool name and code (never arguments); request-info returns 501 |
| G19 | Versions | The diff view requires `config_diff{changed, added, removed}` and `impact_analysis{impact_level, required_validations}` | S | Deterministic diff; impact from a reduced rule table. Rollback creates v(N+1) (R23) |
| G20 | Health | `status` must be a string (`.toUpperCase`); `services{…}` required | C | Always return the full shape; component values `ok`/`disabled`/`error` |
| G21 | Auth | Login, refresh, me; `X-Tenant-Id` is sent but redundant; roles `admin/developer/analyst/auditor`; write = developer/admin; the 401 refresh-and-retry flow; `expires_in` unused | S | As legacy: tenant from the user record, header ignored; local SQLite users, `bcrypt`, HS256 JWT (secret in the local data directory) |
| G22 | Endpoints never called | `getRun`, `getHitlReview`, `getVersion` are defined but unused | — | Implement only if cheap; not required |
| G23 | Out of the minimal flow | Task planner (Step 1 "Build with AI") already degrades to manual entry; prompts, projects, cost/observability admin pages, upgrade, telemetry config | — | 501 or empty lists; the UI degrades (listed per page in the plan, §5.4) |

**UI defect noticed (not ours to fix):** `RunsList` query key omits `statusFilter` (`RunsList.tsx:166`), so changing the filter does not refetch. Report it to the UI owner; the UI repo is not modified.

## 3. Verification items versus gaps

| Requested demonstration | Achievable without UI change? | Depends on |
|---|---|---|
| Create agent through the existing UI | Yes | G6, G10, G11, G15 |
| Save and validate the definition | Yes | G4 (local validation report), G6 |
| Run the agent through the Runtime API | Yes, through the playground proxy after local deploy | G4, G5, G7, G8, G9 |
| Enforce user and agent permissions | Yes: roles, tenant from JWT, per-agent runtime API key, operator scopes | G21; Core `hitl:decide`/`run:read` (NP-D11) |
| Deny unauthorized tools | Yes: unregistered or ungranted connectors are default-denied by the Harness (`tool.denied`) | G1 |
| Pause and resume HITL | **Only with CA-D1** (a HIGH-risk operation in the local registry); the playground shows the pause as text | G1, G2, G7, G18 |
| Persist and resume runs | Yes: runtime SQLite checkpoints; resume after Factory approval | G18 |
| Display audit and spend | Yes, with backend-built summaries (codes only) | G12, G13, G14 |
| Restart without losing state | Yes: Factory and runtime SQLite; the supervisor restarts the runtimes of ACTIVE agents on Factory start | G5 |
| LOCAL_MOCK without AWS credentials | Yes (MG-B3 evidence) | — |

## 4. Decisions requested

| ID | Question | Recommendation |
|---|---|---|
| **CA-D1** | Source of tool policies and HITL for wizard-created agents | A **local connector registry** managed by an admin role: per connector operation, risk level and status (APPROVED/DEPRECATED/REJECTED). At projection the Factory passes `legacy_operation_grants` for approved operations only; HIGH/DESTRUCTIVE operations require approval in the Harness. The wizard's Step 7 settings are not enforced, and that is stated. A UI change that sends `hitl`/`tool_policies` would need the UI owner and a separate approval |
| **CA-D2** | Legacy projection versus a Factory-native definition for new agents | Use `project_legacy_configuration` as the single, already-tested mapping in this milestone (provenance `legacy_projection`). Revisit when the Factory owns a native definition editor |
| **CA-D3** | `generate-iac` locally | Keep the endpoint and shape, but in local mode run **real validation only** and generate no infrastructure; the report says so explicitly |
| **CA-D4** | 422 body | Pydantic-style array, which the UI can display. Record as an intentional compatibility change from legacy's `{detail:{errors}}` |
| **CA-D5** | Admin `disable_guardrails` override | Never honoured. Accept-and-ignore (admin playground keeps working; the response states that the override was ignored), or refuse (422). Recommend accept-and-ignore with an audit event |
| **CA-D6** | Connector execution | Synthetic local connectors only in this milestone; real HTTP connectors in a later approved phase (egress allowlist R17/R66, credentials R55) |
| **CA-D7** | Orchestrator agents | **Superseded 2026-10-15:** orchestrators are mandatory MVP scope. Accept `configuration.orchestration` (legacy contract); refuse orchestrators without sub-agents (422); UI creation per OB-2; design and blockers in plan §10 |
| **CA-D8** | Endpoint subset | §2 rows marked C or S. Everything else returns 501 with a fixed body, or empty lists where the UI requires a successful call (G10) |

## 5. Dependency review (requested: review and pin)

Resolved **offline** from the local uv cache in a scratch project outside the repository, with licences read from installed package metadata:

| Package | Version | Licence | Pulled by |
|---|---|---|---|
| fastapi | 0.141.1 | MIT | — |
| starlette | 1.6.0 | BSD-3-Clause | fastapi |
| anyio | 4.15.1 | MIT | starlette |
| annotated-doc | 0.0.5 | MIT | fastapi |
| idna | 3.20 | BSD-3-Clause | anyio |
| uvicorn | 0.52.4 | BSD-3-Clause | — (not `[standard]`) |
| h11 | 0.16.0 | MIT | uvicorn |
| click | 8.4.2 | BSD-3-Clause | uvicorn |
| colorama | 0.4.6 | BSD | click (Windows) |
| PyJWT | 2.13.0 | MIT | — |
| **bcrypt** (recommended) | 4.2.1 | Apache-2.0 | — (no further dependencies) |
| argon2-cffi (alternative) | 25.1.0 | MIT | adds `argon2-cffi-bindings` (MIT), `cffi` (MIT-0), `pycparser` (BSD-3-Clause) |

- **No `certifi`, `orjson`, `httpx` or `requests`** in this set, so no MPL-2.0 exposure.
- Recommendation: **bcrypt**. It matches legacy, has no transitive dependencies and the licence is permissive.
- Not yet done: a vulnerability audit. `pip-audit`/OSV need network access; it will run before the dependencies enter any package lock.
- The scratch resolution picked pydantic `2.13.5`; the actual pin must match each package's existing lock (P4-D10 discipline).

## 6. Next step (after this review)

Implement in this order, each step gated and committed separately:
1. Core draft.11 `hitl:decide`/`run:read`.
2. Runtime HTTP API.
3. Factory API skeleton covering the §2 C/S subset.
4. Local connector registry and the local deployer.
5. The UI walkthrough and API-level end-to-end evidence for §3.

LangGraph stays blocked until the dependency licence and security review clears.
