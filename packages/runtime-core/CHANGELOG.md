# Changelog — panasa-agent-runtime-core

## 0.1.0 — contract 1.0.0-draft.1 (P0 Phase 1)

Added
- Framework-neutral contracts (Pydantic v2, frozen, `extra="forbid"`) and runtime-checkable
  Protocols for: authentication, security context, request/response, execution state,
  context (R65 trust boundary), tools (LD-1 call-id pairing, structured outcomes incl.
  approval-required), guardrails (ALLOW/BLOCK/TRANSFORM), HITL (LD-2 closed review status,
  idempotent resume), memory (LD-3 identity-derived scope), RAG, quota/rate-limit/budget,
  audit events (legacy event types + `subject.delegated`), state, recovery, planning,
  evaluation, telemetry conventions.
- Common error model: `ErrorCode` (incl. `AUTHENTICATION_ERROR`, `BUDGET_EXCEEDED`),
  exception hierarchy with fixed content-free messages, legacy-compatible HTTP mapping.
- Tests: unit, reusable provider contract kits, LD-1/LD-2/LD-3 regression, legacy parity,
  security (import boundary, secret leakage).

Not included (later phases): Capability Registry, Agent Definition / config loading /
legacy mapping (blocked on D2/D3/D4), LangGraph and LiteLLM adapters, health/readiness,
telemetry implementation.
