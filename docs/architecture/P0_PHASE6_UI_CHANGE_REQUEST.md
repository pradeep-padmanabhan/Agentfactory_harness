# UI change request: minimal changes for O1 (orchestrators in the existing React UI)

**For:** the owner of `panasa-agent-builder-ui`.
**From:** the Factory/runtime team.
**Date:** 2026-10-18.

## Status

- **The UI repository has not been modified.** It is at `0f4a3c8` with 6 uncommitted entries, unchanged.
- No change starts until the UI owner authorises a protected branch.
- Until then, orchestrators are created and tested through the Factory API.
- **O1 stays open** until the Playwright walkthrough and a manual browser walkthrough of the changed UI both pass.

Paths below are relative to `panasa-agent-builder-ui/src/`. API contracts are those of the Factory API (`control-plane`, Factory 0.3.0). All bodies are JSON.

## 1. Create and edit orchestrators (closes OB-2; required for O1)

**Files:**
- `pages/AgentWizard.tsx` (`toCreateAgentRequest` and the edit bootstrap)
- `components/agent-wizard-v2/Step6Orchestration.tsx`
- `types/agent-wizard.ts`
- `types/agent.ts`

**Today:**
- The wizard collects orchestration fields but never sends them, and never reads them back.
- In edit mode, a change of role is silently ignored.

**Change:**
- When the role is orchestrator, send `agent_type: "orchestrator"` and `configuration.orchestration`:

```json
{
  "sub_agents": [
    {"agent_id": "orders-1a2b", "agent_name": "Orders",
     "capability_description": "answers order questions",
     "grant": {"max_risk": "MEDIUM"}}
  ],
  "execution_mode": "sequential",
  "strategy": null,
  "max_delegation_depth": 2,
  "fallback_agent_id": null,
  "limits": {"tree_cost_budget_usd": 1.0, "max_parallel": 4}
}
```

- **`sub_agents` order is the execution order.** Allow reordering; send the array in order.
- **`execution_mode`** is `sequential` or `parallel`.
  - Any other routing needs an explicit `strategy`: `rules`, `llm` or `round_robin`. `rules` also needs `rules`.
  - The legacy `routing_strategy` alone is refused with `unsupported_configuration`.
- **The specialist picker** lists only the tenant's **ACTIVE**, **standard** agents (`GET /api/v1/agents?status=ACTIVE`).
  - Nested orchestrators are refused: `nested_orchestrator_not_supported`.
- **Pinning:**
  - The server pins each specialist's **live version and hash** at save.
  - Show the pinned version from `GET /api/v1/agents/{id}/versions/{v}` → `specialist_pins[].version`.
  - **Never** show "latest". A newer specialist version is picked up only by an explicit re-save, which creates a new orchestrator version.
- **Readback:** `GET /api/v1/agents/{id}` returns `configuration.orchestration` exactly as stored. Populate Step 6 from it in edit mode.
- **Role change in edit mode:** a different `agent_type` is refused with 422 `immutable`. Display the error; do not ignore it.
- **Specialist acceptance warning:**
  - A save that pins a specialist which does not yet accept this orchestrator returns `201`/`200` with `warnings[]`, code `specialist_does_not_accept_orchestrator`.
  - Display the warnings. Validation and deployment are refused until the specialist's own new version accepts.
  - The UI must not add the acceptance on the specialist's behalf.

## 2. Structured validation errors

**Files:**
- `api/http.ts`
- every form that saves; today they all show "Failed to save draft."

**Contract:**
- 422 → `{"detail": [{"field": "...", "message": "...", "code": "..."}]}`.
- 403 for a policy refusal → the same list shape, for example code `delegation_policy_requires_admin`.
- 409 → `{"detail": "<code>"}`.

**Change:** show `message` next to `field` where the form has one, and the code otherwise.

## 3. HITL settings: persist or explicitly refuse

**Files:**
- `components/agent-wizard-v2/Step7HITL.tsx`
- `pages/AgentWizard.tsx`

**Today:** the Step 7 settings are never sent, so they are silently lost.

**Contract:** human review is required by **tool risk**. A HIGH or DESTRUCTIVE operation always pauses.

- The Factory refuses settings it does not enforce, with 422 `hitl_setting_not_enforced`. These are:
  - `hitl.trigger_conditions`
  - `hitl.threshold`
  - `hitl.reviewer_emails`
  - `human_review.trigger_conditions`
  - `human_review.notification_sns_arn`
  - `orchestration.hitl_enabled`
- It accepts `hitl.enabled` and `hitl.timeout_hours` (1..168).
- `hitl.enabled` without any HIGH or DESTRUCTIVE tool is refused with `hitl_enabled_without_review_trigger`.

**Change:**
- Send only the accepted fields.
- Remove or disable the unenforced inputs, or keep them and surface the 422.
- They must never be dropped silently.

## 4. `HITL_PENDING` and the HITL pages

**Files:**
- the Playground component used by `pages/AgentDetail.tsx`
- `types/playground.ts`
- `api/hitl.ts`
- `pages/HitlReviews.tsx`
- `types/hitl.ts`

**Playground:**
- Handle `run_status: "HITL_PENDING"` and `approval_review_id`.
- Show a pending state with a link to the review.
- The Factory also puts a fallback text in `message`.

**Decisions:**
- `POST /api/v1/hitl/reviews/{review_id}/approve` and `/reject`.
- The body is optional: `{"reason": "..."}`. Reject sends `reason`, not the current field name.
- `request-info` is not supported and returns 409 `{"detail": "..."}`. Show it as unsupported.

**Stale counts:**
- After a decision, invalidate both the pending list and the count query.
- Observed: "Pending (n)" and the empty-state text disagree until a refetch.

## 5. Send every selected knowledge base

**Files:** `pages/AgentWizard.tsx`, `types/agent-wizard.ts`

**Today:** only the first selected KB is sent.

**Change:** send all of them. No KB exists locally yet; the Factory refuses KB references with `unknown_knowledge_base` until the RAG provider exists (see the capability matrix §5).

## 6. Tokens and refresh

**Files:** `store/useAuthStore.ts`, `api/http.ts`, `pages/Login.tsx`, `ProtectedRoute`

**Today:**
- Access and refresh tokens are stored in `localStorage`.
- There is no single-flight refresh, so concurrent 401s each start a refresh.
- Refresh tokens are **single use**: the second concurrent refresh is refused and logs the user out.
- Tokens are kept after an authentication error.

**Change:**
- One in-flight refresh, shared by all waiting requests.
- Clear tokens on 401 after the refresh fails.
- Prefer memory storage, with refresh on reload, over `localStorage`. If `localStorage` stays, record it as an accepted risk.

## 7. Other items found in the extraction (A11)

These are lower priority, but they are needed for an honest walkthrough:
- `PENDING_APPROVAL` is missing, so the deployment page polls forever. Local deployments never use it; treat unknown statuses as terminal.
- The Runs filter query key omits the status filter, so the list does not refetch.
- **Publish creates a new version before validate or deploy.** The Factory makes an identical save a no-op, but a changed save before deploy creates a new, unvalidated version that then fails validation.
- The one-time `api_key` field is never returned by the Factory. Remove the UI handling of it.

## 8. New administrative surfaces (optional for O1, useful for operators)

| Endpoint | Role | Purpose |
|---|---|---|
| `GET /api/v1/admin/accounts` | admin | Accounts of the tenant with `runtime_scopes` |
| `PUT /api/v1/admin/accounts/{user_id}/runtime-scopes` `{"scopes": ["agent:delegate_high_risk"]}` | admin, not self | Grant or revoke HIGH-risk initiator authority (D13-11) |
| `GET /api/v1/admin/runtimes` | admin | Running runtimes and why each is retained |
| `POST /api/v1/admin/runtimes/reclaim` | admin | Stop runtimes with no retention reason (data kept) |

HIGH-risk policy changes are **admin only**:
- `grant.max_risk: "HIGH"` on an orchestrator specialist;
- `delegation_acceptance[].max_risk: "HIGH"` on a specialist.

A developer's save that changes HIGH policy returns 403 `delegation_policy_requires_admin`. `DESTRUCTIVE` is never delegable (422 `destructive_not_delegable`).

## 9. Acceptance evidence required to close O1

1. **Protected branch** in the UI repository, authorised by the UI owner.
2. **Playwright** (`e2e/ui`, extended):
   - create specialists and an orchestrator in the wizard;
   - reorder specialists;
   - sequential and parallel runs;
   - save and reload;
   - validate and deploy;
   - Playground answer with lineage in Runs;
   - a structured 422 displayed;
   - a specialist HITL pause, approval and completion;
   - HITL count consistency.
   - Run on both engines.
3. **Manual browser walkthrough** by a person, with the same steps and screenshots.
4. No 5xx from the API during either walkthrough.
