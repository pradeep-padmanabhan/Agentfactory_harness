# Phase 4A.3 — capability integration plan (Guardrails, Quota/Cost, Memory, RAG, Planning)

> Status: **PLAN — awaiting architecture review.** No capability integration implemented; no Runtime Core public contract changed.
> Branch `p0/phase4a3-integration-plan` from `p0/phase4a2-execution-loop` @ `f6f79c9`. Runtime Core `0.4.3` / `1.0.0-draft.7`; Agent Harness `0.3.0` (+ approved regression tests, commit `e1c8c89`).
> LangGraph adapter remains blocked (P4-D2).

## 1. Baseline reviewed

| Area | Runtime Core 0.4.3 contract | Agent Harness 0.3.0 today |
|---|---|---|
| Guardrails | `GuardrailProvider.check_input/check_output` → `GuardrailDecision` (ALLOW / BLOCK / TRANSFORM, reason code); providers must fail closed; definition `GuardrailSettings(policy: GuardrailRef, flags)`; GUARDRAILS REQUIRED when a policy is configured; audit `guardrail.input_blocked/output_blocked` | Not called |
| Quota / cost | `QuotaProvider.check(sc, QuotaLimits)` → `QuotaDecision` (rate limit may fail open with `rate_limit_unavailable`; budget never fails open); `record_cost(sc, cost_usd | None)`; definition `LimitSettings` (rpm, rpd, monthly budget; token/cost budgets declared but unenforced); QUOTA REQUIRED when limits are set; audit `rate_limit.exceeded`, `budget.exceeded`; error codes `RATE_LIMIT`, `BUDGET_EXCEEDED` | Not called; `ModelReply` has token counts but no cost |
| Memory | `MemoryProvider.search/save` with `MemoryScope` built only from `SecurityContext` (tenant + agent + subject; never checkpointed, F-5); `MemorySettings(memory_type, ttl_days, max_session_turns)`; MEMORY REQUIRED unless `none` | Not called |
| RAG | `RAGProvider.retrieve(RAGQuery, sc)` → bounded `RetrievalResult` (≤ 50 chunks, ≤ 100 000 chars each); `RAGSettings(knowledge_base: KnowledgeBaseRef, top_k, …)`; RAG REQUIRED when configured | Not called |
| Planning | `PlanningProvider.plan(PlanningRequest)` → `ExecutionPlan` (≤ 50 advisory steps); OPTIONAL; no definition setting | Not called |
| Context | `ContextProvider.build_context` → `ModelContext` with trust-labelled segments (R65: only TRUSTED_SYSTEM in the system position); CONTEXT REQUIRED | Loop builds messages itself (system prompt + conversation) |
| Recovery | `RecoveryProvider.handle(FailureContext, ExecutionState)` → RETRY / FALLBACK / ABORT / ESCALATE | Not called |

Legacy order (reference `services/agent-runtime/orchestrator.py`, `main.py`): rate limit + monthly budget at `/chat` **and** `/approvals/{id}/resume` → input guardrail (BLOCK returns the normal response with the fixed text `This request cannot be processed.`; TRANSFORM replaces the message) → memory load → RAG retrieve → model/tools (cost recorded after **every** model call) → output guardrail (BLOCK replaces the response with the fixed text; TRANSFORM replaces it) → memory save of guarded input and final response. Legacy guardrails fail closed; legacy RAG and memory errors fail the request.

## 2. Target loop with capabilities

```text
start(request, sc) / resume(run_id, review_id, sc)
 ① QUOTA.check(limits)            rpm/rpd/budget (start AND resume, legacy parity)
 ② GUARDRAIL input  (start only)  BLOCK → completed with fixed refusal text; TRANSFORM → replaces message
 ③ MEMORY.search    (start only)  scope from SecurityContext; untrusted history
 ④ RAG.retrieve     (start only)  query = guarded message; definition KB only; untrusted
 ⑤ GUARDRAIL context              memory + retrieved content before it reaches the model (R65)
 ⑥ PLANNING (optional)            advisory text only, untrusted; never authorises anything
 ⑦ model step  ── QUOTA budget re-check before each model call (fail closed)
               ── QUOTA.record_cost after each model call (best effort, idempotent)
 ⑧ tools step  ── unchanged: execution-time authorisation, HITL, approved_call_matches
               ── GUARDRAIL context on every tool result before the next model call
 ⑨ GUARDRAIL output on the final text  BLOCK → fixed refusal text; TRANSFORM → replaces
 ⑩ MEMORY.save guarded input + final response (after ⑨; never tool payloads)
```

Steps ②–⑥ run as graph steps (`guard`, `context`) before `model`, so they are checkpointed, bounded by iterations and covered by `guard_step`. Every value they add to `RunState.data` passes the isolation filter. `MemoryScope`, `SecurityContext` and capability objects are never stored.

## 3. Capability integration matrix

| Capability | Priority | Loop step | Inputs from | Output into | Tenant / subject scoping | Definition source | Requirement |
|---|---|---|---|---|---|---|---|
| **Guardrails** | **Mandatory control** | ② input, ⑤ context, ⑧ tool results, ⑨ output | user message, memory, chunks, tool results, final text | decision code; transformed text replaces content | `SecurityContext`; provider enforces tenant/agent; policy from the VERIFIED definition only | `GuardrailSettings.policy` | REQUIRED when a policy is set (Core); see D43-1 for production |
| **Quota / cost** | **Mandatory control** | ① entry, ⑦ before/after model calls | `LimitSettings`, model cost | allow / refuse; cost record | `SecurityContext` tenant + agent | `LimitSettings` | REQUIRED when limits set (Core); see D43-2 |
| **Memory** | Feature | ③ search, ⑩ save | `MemoryScope.from_security_context` | untrusted history segment | tenant + agent + subject from `SecurityContext` only (LD-3); persistent memory needs a subject | `MemorySettings` | REQUIRED unless `none` |
| **RAG** | Feature | ④ retrieve | guarded user message | untrusted retrieved segments (bounded) | provider enforces tenant/agent from `SecurityContext`; KB only from the definition | `RAGSettings.knowledge_base` | REQUIRED when configured |
| **Planning** | Optional | ⑥ | guarded request, exposed tool names | untrusted advisory text | `SecurityContext` | none today (D43-5) | OPTIONAL; off unless enabled |
| Context | Assembly | before ⑦ | system prompt, segments | model messages | — | prompt | REQUIRED (Core) — see D43-6 |

## 4. Security and failure-mode matrix

| Capability | Provider error / unavailable | Negative decision | Bypass protections | Audit (ids and codes only) | Telemetry |
|---|---|---|---|---|---|
| Guardrails | **Fail closed**: treat as BLOCK (`guardrail_call_failed`) | Input BLOCK: run completes with fixed refusal text, no model/tool/RAG call. Output BLOCK: fixed refusal text replaces response. Context BLOCK: chunk/tool result replaced by a reason code, never forwarded | Policy comes only from the verified definition; transformed text re-enters through the isolation filter; no guardrail output can call tools or alter policy | `guardrail.input_blocked`, `guardrail.output_blocked`; context blocks need a type (C8-3) | `guardrail.check` span: stage, outcome, reason_code |
| Quota | rpm/rpd store down: **fail open** (`failed_open`, Core contract, R29/R39); budget store down: **fail closed** (`BUDGET_EXCEEDED`) | RATE_LIMITED → `RATE_LIMIT` error (no run started / resumed); BUDGET_EXCEEDED → `BUDGET_EXCEEDED` | Limits only from the verified definition; check before any model call; resume is metered like start | `rate_limit.exceeded`, `budget.exceeded`; failed-open noted in telemetry | cost_usd, tokens per call |
| Memory | Search error: **fail the run** (`MEMORY_ERROR`, legacy parity; D43-3). Save error: response unaffected, telemetry + audit-safe warning, no retry with content in logs | Scope error (no subject) → no persistent memory; never fall back to a request-supplied user id | `MemoryScope` only from `SecurityContext`, rebuilt on resume, never checkpointed; content enters as untrusted history and is guarded (⑤) | none (operational) | memory.search span: kind, count |
| RAG | **Fail the run** (`RAG_ERROR`, legacy parity; D43-3) | Empty result: continue | KB from the definition only; filters never from model output; size-bounded; content untrusted and guarded (⑤); ingestion-time scanning stays R69 | none (operational) | rag.retrieve span: chunk count |
| Planning | Continue without a plan (advisory; D43-5) | — | Plan text is untrusted; plan steps never authorise or schedule tools; tool calls still go through execution-time authorisation and HITL | none | planning.plan span |
| All | Capability object missing at run time despite REQUIRED → `INTERNAL_ERROR`, nothing executed | — | Providers receive `SecurityContext` only: never `StepContext`, binder, key ring, verifier or checkpoint payloads; registry resolution in the deployment environment (production-ready providers only); outputs cannot change the definition, activation, tool policy, approvals or checkpoint metadata | — | Core redaction allow-list only |

**Non-bypass invariants (item 9)** — each becomes a regression test in the implementation phase:
1. No capability runs before `StepContext` exists (signed activation verified, G1).
2. No capability output reaches the tool step except as model input; only the tool step executes tools, only for exposed operations, only after HITL where required.
3. No capability writes `RunState` fields other than `data`, and all `data` passes the isolation filter (checkpoint security, draft.7 hash binding untouched).
4. Resume re-runs ① quota and re-establishes identity; memory scope is rebuilt, never restored (DT-18).

## 5. Proposed Runtime Core contract changes (draft.8 — for separate review, not applied)

| ID | Change | Why |
|---|---|---|
| C8-1 | `GuardrailRequest` / `GuardrailResponse` gain `policy: GuardrailRef` and `run_id` | The provider cannot know which customer policy to apply; correlation for audit |
| C8-2 | `GuardrailStage.CONTEXT` (or a `ContentTrust` field) for retrieved, memory and tool-result content | R65 requires guardrails on ALL content entering the model context; today only input/output stages exist |
| C8-3 | Audit event type `guardrail.context_blocked` | Context-stage blocks are otherwise unaudited |
| C8-4 | `RAGQuery.knowledge_base: KnowledgeBaseRef` and a total-size bound on `RetrievalResult` | The provider cannot know which KB to search; bounded state size |
| C8-5 | `QuotaProvider.record_cost(sc, cost, *, usage_id, input_tokens, output_tokens)` | Idempotent cost recording across retries/resumes; token accounting for the declared token budget |
| C8-6 | `PlanningSettings(enabled: bool = False)` on `AgentDefinition` | Planning must be explicitly enabled per definition (today no setting exists) |

Harness-only additions (no Core change): `ModelReply.cost_usd`, graph steps `guard`/`context`, context-segment → message mapping.

## 6. Test plan and deferred tests

| Capability | Tests in the implementation phase | Existing DT | New DT (proposed) |
|---|---|---|---|
| Guardrails | input BLOCK/TRANSFORM/ALLOW; output BLOCK/TRANSFORM; provider error = BLOCK; context guard on memory, chunks, tool results; fixed refusal text parity; no model/tool call after input BLOCK; audit has codes only | DT-16 (readiness) | **DT-34** guardrail kit against the real provider (fail closed, policy binding); **DT-37** indirect injection via RAG/tool/memory blocked |
| Quota | rate limit at start and resume; failed-open path; budget fail closed; budget re-check before each model call; cost recorded per call, idempotent on resume; unknown cost (`None`) no-op | DT-11 | **DT-38** idempotent cost recording against the real store |
| Memory | scope from context only; cross-tenant/agent/subject isolation; JWT body user id refused; session vs persistent; rebuilt on resume; save after output guard; never tool payloads | DT-07, DT-08, DT-09 (BLOCKED on LD-3), DT-18 | — |
| RAG | KB from definition only; tenant isolation; bounded size; guarded content; error = RAG_ERROR | — | **DT-35** RAG tenant-isolation kit against the real provider |
| Planning | advisory only: a plan naming an unexposed tool never executes it; disabled by default | — | **DT-36** plan cannot authorise tools |
| Cross-cutting | non-bypass invariants 1–4; checkpoints carry no scope/provider objects; legacy parity of refusal texts and status codes | DT-13, DT-31 | — |

## 7. Real provider integration review (item 8)

| Provider | Requirements confirmed | New findings |
|---|---|---|
| HITL (DT-05) | Durable single-use claim; expiry enforced (`TIMED_OUT`); digest bound to the exact call; cross-tenant refusal; unknown review never approved | Legacy also pauses **whole conversations** for review (`hitl.pre_check`, `CONVERSATION_REVIEW`); the loop only pauses tool calls — needs design (D43-7) |
| State (DT-12) | Atomic compare-and-set; tenant/agent-scoped load; persists `definition_hash` (draft.7); payload store encrypted and wrapped by `GuardedPayloadStore`; retention ≤ checkpoint lifetime | Resume must locate checkpoints even when the active version does not need State (fixed in `e1c8c89`); deployments must therefore always provide State if any version could pause |
| Customer signing (DT-24) | Asymmetric customer keys (Ed25519 / ECDSA P-256 DER); trust-anchor document; runtime holds no private key | Revoking an activation must be visible immediately to every replica (activation-record source strongly consistent); signing-key rotation needs overlap in the trust document |
| Secret store (DT-30, DT-33) | Versioned ≥ 32-byte keys; generation counter (P4A2-D1); strongly consistent reads; durable revoke; retention ≥ policy; IAM limited to the runtime role | — |

## 8. Implementation sequence (proposed)

1. **4A.3-a Guardrails** (mandatory): input, context, output stages; fixed refusal texts; fail closed. Needs C8-1..C8-3 or an interim mapping (D43-4).
2. **4A.3-b Quota / cost** (mandatory): entry checks on start and resume, budget re-check per model call, cost recording. Needs `ModelReply.cost_usd`; C8-5 for idempotency.
3. **4A.3-c Context assembly** with trust segments.
4. **4A.3-d RAG**, then **4A.3-e Memory** (persistent memory still blocked on LD-3), then **4A.3-f Planning** (if C8-6 approved).

## 9. Open decisions requiring approval

| ID | Question | Recommendation |
|---|---|---|
| D43-1 | Must PRODUCTION refuse to start without a guardrail policy? (Legacy allowed none; Core only warns.) | Yes for new agents; legacy agents get a migration warning and a dated exception |
| D43-2 | Must PRODUCTION always resolve a Quota provider (cost recording even without limits)? | Yes |
| D43-3 | Memory-search and RAG errors: fail the run (legacy) or degrade? | Fail the run (legacy parity, predictable) |
| D43-4 | Guardrails before draft.8: implement input/output now and defer the context stage until C8-1..C8-3 are approved, or wait for draft.8? | Approve draft.8 first; implement all stages together |
| D43-5 | Planning: advisory-only and off by default until C8-6 | Yes |
| D43-6 | `ModelContext` cannot carry provider-shaped tool turns (LD-1): the Context provider builds the prefix (system, memory, retrieved); the loop appends structured tool turns | Approve |
| D43-7 | Legacy conversation-level HITL pre-check (`CONVERSATION_REVIEW`) — include in the loop design? | Yes, as a separate step after input guardrails, in a later sub-phase |
| D43-8 | Budget check before every model call (stricter than legacy's per-request check) | Yes; overspend bounded by one model call |
| D43-9 | Approve draft.8 contract changes C8-1..C8-6 for separate implementation review | Approve as a set |
