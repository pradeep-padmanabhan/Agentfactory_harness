# Phase 4A.2 — Core draft.7, key invalidation (RP-5) and the framework-neutral execution loop

> Status: **IMPLEMENTED 2026-10-11, awaiting architecture review.** Not a production approval.
> Branch `p0/phase4a2-execution-loop` from `p0/phase4a1-execution-prep` @ `166cdbf`. Runtime Core `0.4.3` / contract `1.0.0-draft.7`; Agent Harness `0.3.0`.
> No LangGraph (P4-D2 conditional), no Factory save/build integration, no customer cloud adapters.

## 1. Runtime Core draft.7 (commit `bd41914`)

Applied `proposals/CORE_DRAFT7.patch` unchanged, plus:
- `Checkpoint.definition_hash` required; a resume is refused before any claim or step when metadata lacks the hash (does not validate) or it differs from the payload.
- Engine kit gains `check_engine_checkpoint_metadata_hash_bound` (**16 checks**); a broken engine skipping it is caught. `InMemoryStateProvider.tamper` test hook.
- `run.resume_refused` audit type; ECDSA P-256 DER documented on `SignatureAlgorithm`.
- All draft.6 guarantees (G1–G4) unchanged; legacy parity unchanged.

## 2. RP-5 key invalidation (commit `8914ee5`)

| Requirement | Design |
|---|---|
| Invalidate caches across replicas after rotation/revocation | `KeyInvalidation` message → `KeyInvalidationListener.handle` → `SecretStoreKeyRing.invalidate` (cache dropped; next use reloads) |
| Never transmit key material | Message fields: `event_id`, `kind`, `key_version`, `generation`, `issued_at`; extra fields forbidden |
| Authoritative fresh check on every resume | Unchanged: every resume reloads the ring |
| No stale or revoked key for new runs | **New:** `SubjectKeySecretStore.generation()` (strongly consistent, monotonic, no key material) is read before every new run (`ensure_authoritative`); any difference reloads. Correct even when every message is lost |
| Fail closed without authoritative status | Unreadable generation or store → no key served; new runs `DependencyUnavailableError`, resumes `subject_key_store_unavailable` |
| Missed / delayed / duplicate / forged messages | Missed: generation check. Delayed: ignored as already reflected. Duplicate: ignored (bounded event-id memory). Forged: can only cause a reload, never trust |
| Revocation guard | `revoke_subject_key_version` reads authoritative state before refusing to revoke the current version (a dropped cache could otherwise report no current version) |

Messaging adapters (event bus, queue) are customer-specific and out of scope; `announce_key_change` publishes best-effort and alerts on failure.

## 3. Execution loop (commit `e752828`)

`HarnessExecutionLoop` implements `ExecutionLoop` on any Core `ExecutionEngine`:

```text
start(LoopRequest, SecurityContext)
  runtime.step_context (verified definition + activation, deployment environment)
  graph:  model ──tool calls──► tools ──► model … ──no tool calls──► END
          (every step guard_step-wrapped; checkpoints via GuardedPayloadStore)
resume(run_id, review_id, SecurityContext)
  load checkpoint (draft.7 metadata) → original definition re-verified → resume context
  → payload: review id must match pending, subject binding must match   ← before the claim
  → HITL decision (from provider) → single-use claim → engine.resume (State CAS)
  any refusal → run.resume_refused (reason + correlation)
```

| Requirement | Where enforced |
|---|---|
| 1. Start with verified definition and activation | `HarnessRuntime.step_context` (Core `StepContext` G1) |
| 2. Trusted execution context | `StepContext`; `SecurityContext` from the caller's authentication only |
| 3. Guarded model gateway | `ModelRequest.build` → `ModelGateway.complete` |
| 4–5. Only approved tool operations; policy, risk, HITL | Execution-time check against `exposed_operations` (default-deny, active migration exceptions only); `needs_approval` → HITL; runs only on APPROVED + `approved_call_matches`; HITL/State REQUIRED by Core resolution |
| 6. Isolation at all boundaries | model request, tool arguments and results, step results, checkpoints; a leak attempt fails the run |
| 7. Bounded iterations, end turn, safe errors | Engine `max_iterations`; end turn on no tool calls; `model_error`, `tool_error`, `execution_limit_exceeded`, internal errors without text |
| 8. Pause/resume bound to definition hash, settings, subject | draft.7 metadata hash + G3 payload hash + settings + subject binding |
| 9. No duplicate/concurrent resume | HITL single-use claim AND engine State compare-and-set (tested with a broken HITL claim) |
| 10. Safe audit and observability | `agent.invoked`, `tool.invoked/denied/failed`, `human.approval.requested/granted/rejected/timeout`, `run.resume_refused`; ids and codes only; telemetry via Core redaction |

## 4. Verification

| Check | Result |
|---|---|
| Runtime Core | **1214 passed**; mypy strict, ruff check/format clean |
| Engine contract kit | **16 checks** pass on the reference engine and through `GuardedPayloadStore`; broken-engine proofs incl. the new metadata-hash check |
| Legacy parity | 106 passed (event-type list extended only by approved `run.resume_refused`) |
| Agent Harness | **173 passed** (+49: RP-5 17, loop 32); mypy strict, ruff clean |

Negative tests present: unsigned production execution; cross-tenant and cross-user resume (refusal does not burn the claim); definition-hash mismatch; revoked keys; missing, delayed, duplicate, forged and invalid invalidation messages; secret-store outage; duplicate and concurrent resume (also with a broken HITL claim); unauthorised tools (denied, unexposed, unknown); changed call after approval; rejected/timed-out approvals; runtime-object and content leakage (user message, tool result, audit, telemetry, checkpoints); model and tool failures; iteration limit; expired checkpoint.

## 5. Security findings during this phase (fixed)

1. **Revocation guard on a dropped cache:** after an invalidation, `current_version()` reports 0, so "is this the current version?" could pass for the real current version. Fixed by an authoritative read first; regression test added.
2. **Leak attempt downgraded to a tool error:** a tool result carrying a binding was converted to `tool_failed` (nothing leaked). Now the leak attempt fails the run.
3. **Claim burning:** checking identity only inside the engine would let a refused caller consume the single-use HITL claim. The loop checks review id and subject binding before claiming; test proves the legitimate user can still resume.

## 6. Remaining risks and limits

- New-run latency: one secret-store generation read per new run (no key material). Customer stores must support it cheaply and consistently (DT-30/DT-33).
- Guardrails, memory, RAG, planning and quota are not wired into the loop yet (later phases); their capability providers are resolved but unused.
- Only the reference engine drives the loop; the LangGraph adapter must pass the 16-check kit (DT-29).
- Telemetry uses the Core allow-list only; no cost or token metrics yet.
