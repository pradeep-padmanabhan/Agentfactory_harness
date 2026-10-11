# Phase 4A.3 — Core draft.8 and capability integration (implemented)

> Status: **IMPLEMENTED 2026-10-12, awaiting architecture review.** Not a production approval.
> Branch `p0/phase4a3-capabilities` from `p0/phase4a3-integration-plan` @ `b14d452`. Runtime Core `0.4.4` / contract `1.0.0-draft.8`; Agent Harness `0.4.0`.
> Plan and approved decisions: `P0_PHASE4A3_INTEGRATION_PLAN.md` (D43-1..D43-9). LangGraph adapter still blocked (P4-D2).

## 1. Runtime Core draft.8 (commit `5c8a81e`)

| ID | Implemented |
|---|---|
| C8-1 | `GuardrailRequest` / `GuardrailResponse` require `policy: GuardrailRef` and `run_id` |
| C8-2 | `GuardrailStage.CONTEXT`, `GuardrailContextRequest` (untrusted history, retrieved or tool content only), `GuardrailProvider.check_context` (fails closed) |
| C8-3 | Audit type `guardrail.context_blocked` |
| C8-4 | `RAGQuery.knowledge_base` (required); `RetrievalResult` ≤ 200 000 characters in total |
| C8-5 | `QuotaProvider.reserve` / `reconcile` / `release`, `BudgetReservation`, `UsageRecord`: atomic reservations (spent + held + amount ≤ budget), idempotent per id, unknown cost never recorded as zero |
| C8-6 | `PlanningSettings(enabled=False)`; PLANNING REQUIRED only when enabled |
| C8-7 (Task 3) | `GuardrailException` (legacy-projected only, no policy, same tenant/agent, ≤ 90 days) and audit type `guardrail.exception_used`; production validation: missing policy is an ERROR unless an active exception exists |

`GuardrailRef`, `KnowledgeBaseRef`, `ProviderRef` moved to `contracts.references` and re-exported unchanged. New kits: guardrail fail-closed (DT-34), RAG scoping (DT-35), atomic reservations, idempotent reserve/reconcile, release (DT-38), each with a broken-provider proof. Legacy `AGENT_CONFIG_HASH` unchanged; the 300-configuration legacy fuzz is unchanged (0 hash or role mismatches). Definition hashes of new artifacts change (new `planning` field).

## 2. Capability integration (commit `7270e5d`)

```text
entry gate (start AND resume, before the HITL claim): guardrail posture · rate limit · budget
prepare:  input guardrail ─BLOCK→ legacy refusal text, END (no model/tool/memory/RAG call)
          memory recall (scope from SecurityContext) → RAG (definition KB)
          → context guardrail per item → advisory plan (guarded) → labelled user-role context
model:    reserve budget (fails closed) → model → reconcile tokens + cost (idempotent)
          final text → output guardrail ─BLOCK→ refusal text, nothing remembered
                                       └ALLOW/TRANSFORM→ memory save → END
tools:    unchanged authorisation and HITL; every successful result → context guardrail
```

| Requirement (Task 3) | Where |
|---|---|
| New production agents need an approved guardrail policy | `start_harness` / `resume_definition`: refused (`guardrail_policy_required`) |
| Legacy exceptions: customer approval, expiry, audit | Definition field (signed through activation); active check at start-up, every run and resume; `guardrail.exception_used` at start-up and per run; expired → refused |
| Enabled Memory/RAG fail closed | `MEMORY_ERROR` / `RAG_ERROR`; memory without a subject fails closed |
| Untrusted content cannot override instructions or authorise tools | Context guardrail; labelled user-role messages; Core `ModelContext` enforces the system position; tools only via execution-time authorisation |
| Plans cannot expand permissions | Plan is advisory text; `available_tools` = exposed operations only; tool calls re-authorised; HIGH still needs HITL |
| Atomic budget reservations | Provider contract + kit; concurrent-run test |
| Idempotent cost recording across retries and resumes | Reservation ids unique per model call; reconcile idempotent; tests |
| Isolation at every boundary | Unchanged guards; all new state in `RunState.data` passes the filter |
| Legacy refusal text | `This request cannot be processed.` for input and output blocks |
| No secrets, bindings or trusted objects exposed | Providers receive `SecurityContext` and Core request models only (test) |

## 3. Verification

| Check | Result |
|---|---|
| Runtime Core | **1243 passed** (+29); mypy strict, ruff check/format clean |
| Engine contract kit | 16 checks pass (reference engine and through `GuardedPayloadStore`) |
| Legacy parity | 106 passed; legacy fuzz unchanged |
| Agent Harness | **221 passed** (+35 capability tests); mypy strict, ruff clean |

Test coverage required by the approval: guardrail provider failures and bypass attempts; cross-tenant RAG and cross-user Memory; prompt injection through retrieved, remembered and tool content; unauthorised tool calls suggested by a plan; concurrent budget reservations (calls held open: exactly 2 of 5); duplicate usage reconciliation; resume and retry cost accounting; runtime-object leakage; legacy parity and existing security regressions.

## 4. Security findings (fixed during this phase)

1. **Tool-less agents could not run:** Core requirements disable State when no tool needs approval, but the engine checkpoints every step through State. Every run of such an agent would have failed. The Harness now always requires State for loop execution.
2. **Concurrency test initially proved nothing:** sequential interleaving let reconciliations free holds; the test now holds all model calls open to prove the atomic bound.

## 5. Production requirement: immediate cross-replica activation revocation (Task 3)

Today a replica verifies the ACTIVE definition's signed activation at start-up; resumes re-verify the paused run's original activation. A customer revoking the active activation therefore stops new runs on a replica only when it restarts. **Requirement before production:** every replica must stop starting new runs under a revoked activation immediately. Options (decision A43-1): (a) re-verify the activation record on every new run (one read of the customer activation source; strongly consistent store required); (b) an activation-revocation invalidation message (like RP-5) plus a periodic authoritative check. Recommended: (a), mirroring the key-generation check (P4A2-D1).

## 6. Remaining decisions and limits

| ID | Question | Recommendation |
|---|---|---|
| A43-1 | Activation revocation propagation (§5) | Re-verify on every new run |
| A43-2 | Session memory now needs an authenticated or delegated subject (Core `MemoryScope`); the legacy runtime keyed session memory by session only | Keep (LD-3); document as an intentional change |
| A43-3 | Reservation amount per model call is a deployment setting (`QUOTA_MODEL_CALL_RESERVATION_USD`, default 0.10) rather than a model-priced estimate | Accept for now; price-based estimate with the LiteLLM gateway (Phase 5) |
| A43-4 | Reconciliation failure keeps the hold (over-reserves, never under-counts) | Accept; reconciliation job in the real quota adapter |
| A43-5 | Untrusted context beyond 96 000 characters is dropped without an audit event | Accept; add a telemetry counter |
| A43-6 | Planning output is labelled `UNTRUSTED_RETRIEVED` (Core has no plan trust value); Core `ContextProvider` is not called (its request cannot carry memory/RAG items) | Add `ContentTrust.UNTRUSTED_PLAN` and a context-provider input model in a later draft |
| A43-7 | `guardrail.exception_used` is written at start-up and on every run | Accept (accountability over volume) |

Deferred tests: DT-34..DT-38 Harness side done with deterministic doubles; real guardrail, RAG, planning and quota providers pending. DT-39 (activation revocation) added.
