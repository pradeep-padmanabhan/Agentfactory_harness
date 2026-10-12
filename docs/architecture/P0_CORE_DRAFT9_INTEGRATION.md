# Runtime Core draft.9 and Harness integration — implementation status

> Status: **IMPLEMENTED 2026-10-12 — awaiting architecture review.**
> Branch `p0/core-draft9` from `8b0782e`. Runtime Core `0.4.4 → 0.4.5`, contract `1.0.0-draft.8 → 1.0.0-draft.9` (version continuity confirmed: no 0.4.5 or draft.9 existed). Agent Harness `0.4.1 → 0.5.0`.
> Not pushed or merged. Old project untouched. No LangGraph adapter (P4-D2 legal approval pending). No cloud adapters.

## 1. Commits

| Commit | Content |
|---|---|
| `e2ee202` | Runtime Core 0.4.5 / draft.9 (D9-1..D9-7 + total context limit), Core tests; Harness pin bump with a behaviour-preserving shim |
| `cb3f955` | Agent Harness 0.5.0: draft.9 integration; test fixtures (activation status derived from signed records) |
| `c87c4fa` | Harness integration and negative tests |
| (this commit) | Documentation: this file, provider plans, deferred-test register, draft.9 proposal status |

## 2. Core draft.9 (Task 1)

| Item | Implementation |
|---|---|
| 1. Plan classification | `ContentTrust.UNTRUSTED_PLAN`; `GuardrailContextRequest` accepts it; never allowed in the system position |
| 2. Bounded context inputs | `ContextRequest.memory` (≤ 200), `retrieved` (≤ 50), `tool_history` (≤ 64), `plan`, `max_untrusted_chars`, `max_context_chars` |
| 3. Structured tool turns | `ToolTurn(assistant_text, calls, results)` validated with `validate_tool_result_pairing` (one result per call id, no orphans, no duplicates); `ModelContext.tool_turns` |
| 4. Dropped context | `ModelContext.dropped: tuple[DroppedContext, ...]`; `DroppedContext` refuses mandatory trust classes (system, user, tool) |
| 5. Session memory | `MemoryProvider.search` semantics (SESSION → only `query.session_id`); reference fake updated; kit `check_memory_session_isolation` |
| 6. Activation status | `ActivationStatusProvider`, `ActivationStatus`, `ActivationState`, `activation_digest`, `check_activation_status` (fail closed); in-memory fake; kit `check_activation_status_reflects_revocation` |
| 7. Overruns | `reconcile → ReconcileOutcome(applied, reserved_usd, counted_usd, overrun_usd)`; full cost counted; repeat returns the original amounts with `applied=False`; kit `check_reconcile_counts_overrun_in_full` |
| 8. Total limit | `assemble_model_context`: mandatory content never dropped; mandatory content above `max_context_chars` → `ContextOverflowError` (an `ExecutionLimitExceededError`); **no compaction** (none approved) |
| 9. Compatibility | Additive defaults on all new fields; `ReconcileOutcome` truthiness equals `applied`; existing security checks, kits, engine kit and legacy parity unchanged |

## 3. Harness integration (Task 2)

| Requirement | How it is met | Tests |
|---|---|---|
| Plans never authorise tools | Plan text is an `UNTRUSTED_PLAN` segment, context-guarded, rendered as an advisory user-role message; tool execution checks only exposed operations, policy and HITL | `test_plan_is_classified_untrusted_plan_and_never_authorises_tools`, existing DT-36 tests |
| Trust classifications retained | Checkpoints store `context_segments` with their trust; reload accepts only memory/retrieved/plan trust (a checkpoint cannot smuggle system content) | `test_context_items_keep_their_trust_classification_in_checkpoints`, `test_checkpoint_cannot_smuggle_system_content_into_the_context` |
| Memory scope | Tenant + agent + authenticated (or permitted delegated) user from `SecurityContext`; session filter kept as defence in depth over the D9-5 provider contract | `test_cross_session_memory_never_reaches_the_model_even_from_a_leaky_provider`, `test_memory_of_another_user_or_tenant_is_never_recalled` |
| Exact activation identity | `verify_activation_now` → `check_activation_status` against the run's `VerifiedActivation` (digest of the exact signed record); also at start-up | stale / unknown / revoked / unreachable status tests |
| Unknown or unreachable status fails closed | Production requires the provider (`activation_status_required`); errors, `UNKNOWN`, `REVOKED`, mismatch and expiry refuse and are audited | same + `test_production_requires_an_activation_status_provider` |
| Structurally valid model/tool messages | Tool history rebuilt as `ToolTurn`s before every model call; malformed history → `InternalError`; duplicate call ids in a reply → `model_error` after usage is accounted | `test_malformed_tool_turns_fail_closed` (6 cases), duplicate-id test |
| Full usage incl. overruns | `RunControls.reconcile` returns the outcome; overrun telemetry `quota.reconciliation.overrun`; provider counts full cost | overrun, duplicate/replay, concurrency tests |
| No trusted runtime objects | Unchanged boundaries (`ModelRequest.build`, `GuardedToolProvider`, `guard_step`, `GuardedPayloadStore`); context segments are plain JSON | `test_no_trusted_runtime_objects_in_prompts_or_checkpoints`, existing leakage tests |
| Total context limit | `MODEL_CONTEXT_MAX_CHARS` (optional, 1 000..10 000 000; default 400 000); overflow fails before the model call and before any reservation | overflow, drop-reporting and growing-history tests |

## 4. Verification (Task 4)

| Check | Result |
|---|---|
| Runtime Core pytest | **1280 passed** (was 1243; +33 draft.9 contract tests, +4 parametrised) |
| Agent Harness pytest | **277 passed** (was 243; +34) |
| Engine contract checks | 30 engine-kit tests pass (16 checks unchanged) |
| Legacy parity | 106 passed (unchanged) |
| mypy --strict / ruff check / ruff format | clean in both packages |
| Requested negative tests | cross-session memory, stale activation status, malformed tool turns, context overflow, duplicate reconciliation, concurrent budget reservations — all present in Core and Harness suites |

## 5. Contract compatibility issues

| # | Issue | Impact | Handling / proposal |
|---|---|---|---|
| C9-1 | `QuotaProvider.reconcile` returns `ReconcileOutcome` instead of `bool` | Draft.8 providers still type-check only through truthiness | Harness treats a `bool` reply as not reconciled → recovery entry + alert (safe: the provider's own idempotency prevents a double count on replay). Providers must be updated |
| C9-2 | New `ContentTrust.UNTRUSTED_PLAN` | Exhaustive matches over `ContentTrust` in providers (e.g. guardrail adapters) must handle it | Documented in the changelog |
| C9-3 | SESSION memory semantics tightened | A provider returning other sessions' items is now non-conforming | Kit catches it; Harness filter remains |
| C9-4 | The Harness does **not** call the `CONTEXT` capability; it uses Core's reference `assemble_model_context` | The CONTEXT provider stays resolved but unused; a provider would control the system position | Decision requested: keep Core reference assembly as the only path, or allow providers with a rule that `system` must equal the definition's prompt |
| C9-5 | `ActivationStatus` requires hash, environment and digest even for `UNKNOWN` | Providers fill placeholders for unknown identities | Proposal for a later draft: optional identity fields when `state` is `UNKNOWN` |
| C9-6 | Limits are characters, not tokens (`max_context_tokens` exists on `ContextRequest` but is not used) | Character limits only approximate the model window | Token-accurate limits need the model gateway tokenizer (Phase 5) |
| C9-7 | `trust` is not an allow-listed telemetry attribute | Dropped-context metrics carry the reason code only | Optional: add `trust` to the Core redaction allow-list in a later draft |
| C9-8 | Checkpoint data key `context` → `context_segments` | Older checkpoints | Resume with their rendered context (tested) |
| C9-9 | Production start-up now requires an activation-status provider | Deployment change | Customer adapter (provider plan §1) |

## 6. Remaining production blockers

1. Real customer adapters (plans in `P0_PRODUCTION_PROVIDER_PLANS.md`): activation status (DT-39), State CAS (DT-12), HITL single-use and expiry (DT-05), quota store, recovery store and operator authorisation (DT-11, DT-38, DT-40, DT-44), customer signing/KMS and image signing (DT-24). Each needs a separate cloud-adapter review.
2. Model gateway (Phase 5): provider-valid tool message shapes (DT-01/02), token-accurate context limits (DT-43), priced reservation estimates (DT-42).
3. Decision C9-4 on the CONTEXT capability (DT-45).
4. LangGraph adapter blocked on P4-D2 legal review (MPL-2.0); DT-29, DT-31 adapter path.
5. Factory save/build validation (DT-27) and runtime API walking skeleton (DT-13, DT-16, DT-17) — not started.
6. Real guardrail, RAG, planning and memory providers (DT-08, DT-34..DT-37, DT-41).
