# Phase 4A.3 architecture decisions A43-1..A43-7 — implementation status

> Status: **ACCEPTED 2026-10-12 (A43-1..A43-5, A43-7, subject to integration verification); A43-6 approved and implemented as Core draft.9** — see `P0_CORE_DRAFT9_INTEGRATION.md`.
> Branch `p0/phase4a3-decisions` from `p0/phase4a3-capabilities` @ `3520503`. Runtime Core unchanged (`0.4.4` / `1.0.0-draft.8`); Agent Harness `0.4.1`.

| ID | Decision | Implementation | Regression tests |
|---|---|---|---|
| A43-1 | APPROVED: authoritative activation status on every new run and resume; fail closed on unknown or revoked; review sensitive tool actions | `HarnessRuntime.verify_activation_now` reads and verifies the signed record from the customer activation source before every new run, every resume (including the active version) and immediately before every approval-gated tool executes. Missing, expired, invalid or unreachable → `ActivationRefusedError` (audited `agent.activation_refused`); resume → `activation_invalid`; sensitive tool → denied | revoked, expired, unreachable source; all replicas; resume of active version; revocation between resume and sensitive action |
| A43-2 | APPROVED: tenant, agent, authenticated user and session scope; delegated rules; never trust caller identity | Scope only from `SecurityContext`; delegated subjects only when the definition enables delegation (customer-approved origin), else fail closed; session memory filtered to the current session; `LoopRequest` has no user field | delegation off/on, session binding, no caller identity |
| A43-3 | CONDITIONAL: $0.10 default development-only; not a maximum call cost; bounded tokens or conservative reservation | `QUOTA_MODEL_CALL_RESERVATION_USD` required in PRODUCTION (documented as a hold the customer sizes to the worst-case cost at `max_tokens`); every model request carries `max_tokens`; a reply above it fails the run after its usage is accounted; cost above the hold → telemetry | production requires reservation; dev default; `max_tokens` option; bound exceeded; cost above hold |
| A43-4 | APPROVED: hold preserved, durable idempotent retry, operational recovery and alerting | 3 idempotent attempts; then the hold stays, `PendingReconciliation` (ids and counters only) is recorded in the customer recovery store, alert `quota_reconciliation_deferred` (or `_failed` if the store fails); `replay_reconciliation` for operators (tenant-bound, idempotent); PRODUCTION loop requires recovery store and alerts | persistent / transient failure, store failure, replay, production requirement |
| A43-5 | APPROVED: safe telemetry for dropped content; never discard mandatory context | Only optional untrusted context is capped; metrics `context.items_dropped` and `context.items_blocked` with allow-listed reason codes; system prompt, user turn and tool results are never capped | dropped and blocked reporting; mandatory context intact |
| A43-6 | PREPARE draft.9 | `proposals/CORE_DRAFT9_PROPOSAL.md` (D9-1..D9-7); no Core change | — |
| A43-7 | APPROVED: audit every exception use with safe fields | `guardrail.exception_used` at start-up, every run and every resume; attributes `run_id`, `exception_id` only | start-up, run and resume; no approver or reason in events |

## Verification

Runtime Core 1243 passed (unchanged); Agent Harness **243 passed** (+22); mypy strict and ruff clean in both; 16 engine checks pass.

## Remaining risks

1. **Activation reads per run:** a resume reads the activation twice and a sensitive action once more. Cost and latency depend on the customer activation source; D9-6 proposes a cheaper status read.
2. **Reservation sizing is the customer's responsibility:** an undersized hold lets one call overrun the budget by (actual − hold); it is reported, not prevented, until D9-7 and a priced gateway estimate (Phase 5).
3. **Token bound depends on the gateway:** the Harness detects but cannot prevent a gateway ignoring `max_tokens`; usage is still accounted.
4. **Operator replay needs an authenticated operator context** for the tenant/agent; the operator tooling is outside this phase.
5. **Session isolation** relies on the Harness filter until the real memory provider passes the proposed D9-5 kit.
