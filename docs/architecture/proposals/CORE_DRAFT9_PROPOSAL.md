# Runtime Core draft.9 — proposed contract changes (FOR SEPARATE REVIEW, not applied)

> Status: **APPROVED 2026-10-12 and IMPLEMENTED** as Runtime Core `0.4.5` / `1.0.0-draft.9` (see `../P0_CORE_DRAFT9_INTEGRATION.md`). Text below is the original proposal.
> Source: Phase 4A.3 architecture decision A43-6 (plan trust and context assembly), plus contract gaps found while implementing A43-1 and A43-2.
> Proposed versioning: package `0.4.5`, contract `1.0.0-draft.9`.

## 1. Changes

| ID | Change | Why (current workaround) |
|---|---|---|
| D9-1 | `ContentTrust.UNTRUSTED_PLAN`; `GuardrailContextRequest` accepts it | Plans are model-generated advice, not retrieved documents. The Harness labels plan text `UNTRUSTED_RETRIEVED` today |
| D9-2 | Bounded context inputs on `ContextRequest`: `memory: tuple[MemoryItem, ...]` (≤ 200), `retrieved: tuple[RetrievedChunk, ...]` (≤ 50), `tool_history: tuple[ToolTurn, ...]` (≤ 64), `plan: ExecutionPlan \| None`, `max_untrusted_chars: PositiveInt` | `ContextProvider` cannot receive memory/RAG/tool items, so the Harness assembles context itself and never calls the REQUIRED Context capability |
| D9-3 | `ToolTurn` (assistant tool calls with call ids + matching tool results) and `ModelContext.tool_turns`, so a Context provider can produce provider-valid tool messages (LD-1) | `ModelContext` segments are plain text and cannot carry tool-call structure |
| D9-4 | `ModelContext.dropped: tuple[DroppedContext, ...]` (trust, count, characters, reason code); validator: `system` and the user turn are never dropped; total untrusted size ≤ `max_untrusted_chars` | A43-5 requires dropped content to be reported; the Harness reports it through telemetry today |
| D9-5 | `MemoryQuery` semantics: for `MemoryKind.SESSION` the provider returns only items of `query.session_id`; new kit `check_memory_session_isolation` | The draft.8 contract scopes by tenant/agent/user and kind only; the Harness filters by session as defence in depth (A43-2) |
| D9-6 | `ActivationStatusSource.status(identity, version) -> ActivationStatus` (`ACTIVE` / `REVOKED` / `UNKNOWN`, with the definition hash), strongly consistent; `UNKNOWN` and `REVOKED` both refuse | A43-1 re-reads and re-verifies the full signed record on every new run, resume and sensitive action; a status read is cheaper and makes revocation explicit rather than "record missing" |
| D9-7 | `BudgetReservation` reports `reserved_usd`; `reconcile` returns an outcome with `overrun_usd` when actual cost exceeds the hold; kit check that overruns are counted in full (never capped at the hold) | A43-3: the Harness reports cost above the hold through telemetry only |

## 2. Compatibility

- D9-1, D9-5 and D9-7 are additive or tighten semantics; D9-2..D9-4 change `ContextRequest` / `ModelContext` (contract-breaking within the draft series).
- No change to activation signing, checkpoint binding (draft.7), guardrail, RAG or quota reservation semantics (draft.8).
- Legacy `AGENT_CONFIG_HASH` unaffected.

## 3. Harness follow-up after approval

Call the Context capability with bounded inputs (D9-2..D9-4) instead of local assembly; label plans `UNTRUSTED_PLAN`; drop the session filter workaround once the real memory provider passes `check_memory_session_isolation`; switch A43-1 checks to `ActivationStatusSource`; turn the overrun telemetry into reconciliation outcomes.

## 4. Decisions requested

| ID | Question | Recommendation |
|---|---|---|
| D9-Q1 | Approve D9-1..D9-7 as one draft | Approve |
| D9-Q2 | `ActivationStatusSource` as a new Protocol vs. a stronger contract on `ActivationRecordSource` | New Protocol (status reads stay cheap; record reads stay for start-up) |
| D9-Q3 | Versioning | `0.4.5` / `1.0.0-draft.9` |
