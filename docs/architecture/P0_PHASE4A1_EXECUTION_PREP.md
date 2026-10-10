# Phase 4A.1 — framework-neutral execution preparation

> Status: **IMPLEMENTED 2026-10-10, awaiting review.** Not a production approval.
> Branch `p0/phase4a1-execution-prep` from `p0/phase4a-harness-foundation` @ `169c564`. Agent Harness `0.2.0`; Runtime Core `0.4.2` unchanged (draft.7 proposed separately: `proposals/CORE_DRAFT7_PROPOSAL.md`).
> No execution loop, no LangGraph, no Factory save/build integration. P4-D2 remains conditional.

## 1. Execution-loop interfaces (design)

`agent_harness.loop` fixes the seams; nothing implements `ExecutionLoop` yet (an architecture test enforces it).

```text
LoopRequest ─► ExecutionLoop.start / resume
   HarnessRuntime ─► verified definition, StepContext (deployment environment only)
   GraphSpec on a Core ExecutionEngine (reference engine now; LangGraph adapter later, P4-D9)
     every step wrapped by guard_step:
       input_guardrail → context → model (ModelGateway.complete(ModelRequest))
       → tool_policy (default-deny, per operation, R64)
       → [HIGH/DESTRUCTIVE → HITL pause → checkpoint via GuardedPayloadStore]
       → tool (GuardedToolProvider; only APPROVED + exact call match, LD-2)
       → output_guardrail → respond
   ─► LoopResult(status, response | review_id | error_code)
```

| Interface | Contract |
|---|---|
| `ModelGateway.complete(request: ModelRequest) -> ModelReply` | The single model boundary (LiteLLM adapter, Phase 5). Accepts only `ModelRequest`, which can only be built through the isolation filter |
| `ModelReply` | Text, tool calls (`ToolCall`), token counts, finish reason; no provider objects |
| `ExecutionLoop.start(LoopRequest, SecurityContext)` / `.resume(run_id, ResumeInput, SecurityContext)` | `SecurityContext` comes from the authentication step only; resume re-authenticates (F-5) and is classified on refusal |
| `LoopResult` | `completed`, `pending_review` (with `review_id`), `failed` (`error_code`), `cancelled` |

## 2. Isolation enforcement at every boundary (DT-31)

Enforcement is structural, not advisory: the only way across each boundary runs `ensure_boundary_safe`.

| Boundary | Enforced by | Check |
|---|---|---|
| Model prompt | `ModelRequest.build` (token-guarded constructor) | messages (role allow-list), tool specs (`ToolDefinition` only), options |
| Tool arguments | `GuardedToolProvider.execute` | `ToolCall.arguments` before the provider runs |
| Tool result → state/model | `GuardedToolProvider.execute` | `ToolResult.content` after the provider returns |
| Step result → checkpoint | `guard_step` | `StepResult.data` before the engine sees it |
| Persistence | `GuardedPayloadStore.put` | payload must parse as `RunState`; `data` plain JSON; `subject_binding` is the only field allowed to hold a binding |

Regression tests (`tests/security/test_boundaries.py`): runtime objects, subject bindings and reserved keys refused at each boundary; tool provider never called with leaked arguments; a leaking step fails the run and nothing leaked reaches a checkpoint; normal checkpoints hold no subject id, principal id or key bytes; the Core engine kit passes through `GuardedPayloadStore`.

## 3. Resume-refusal audit integration (C4A-3)

`agent_harness.resume_refusal` provides one reason per refusal:

| Reason | Raised by |
|---|---|
| `capability_environment_mismatch` | resume with capabilities resolved for another environment |
| `checkpoint_expired` | checkpoint older than `max_checkpoint_lifetime` |
| `identity_mismatch` | tenant/agent of the context differs from the run |
| `activation_invalid` | original definition's activation missing, expired or invalid |
| `definition_unavailable` | original definition no longer in the store |
| `subject_key_store_unavailable` | key ring could not be re-read |
| `subject_key_revoked` / `subject_key_expired` / `subject_key_unknown` | engine refused the binding and the key version is revoked / expired / unknown |
| `subject_mismatch` | engine refused the binding and the key version is valid (another user) |
| `checkpoint_mismatch` | any other engine refusal (wrong review id, duplicate resume, version/hash mismatch) |

The event (`build_resume_refused_event`): `action=run.resume`, `resource=run:<run_id>`, `result=denied`, principal = authenticated caller, `request_id`, attributes `reason_code`, `run_id`, `definition_version`, `key_state`, `key_version`. Never the end-user subject, its binding or any content. Emission waits for the draft.7 event type.

## 4. Multi-replica revocation propagation (C4A-1)

Decision: keep the synchronous key-ring contract. Requirements:

| # | Requirement | Status |
|---|---|---|
| RP-1 | A revoked key version must never verify a resume on any replica after the revocation is durably recorded | **Implemented:** `resume_step_context` re-reads the ring from the secret store on every resume (fresh check), so revocation is effective for resumes immediately on all replicas (`test_revocation_on_another_replica_blocks_resume_immediately`) |
| RP-2 | The secret-store adapter's `load` must be a strongly consistent read of revocation state (read-after-write) | Integration requirement for DT-30 |
| RP-3 | Only non-current versions can be revoked (rotate first), so new bindings are never made under a revoked version by the revoking replica | Implemented (Core + Harness) |
| RP-4 | Bounded staleness for NEW runs: another replica may bind new runs under the just-superseded version for up to the cache TTL (≤ 5 min) after a rotation | Accepted residual: those bindings verify only while that version is retained and not revoked; if it is revoked, those runs fail closed on resume |
| RP-5 | Emergency revocation of a compromised key: rotate, then revoke the old version; optionally push a cache invalidation (e.g. customer event bus) to shorten RP-4 to zero | Optional enhancement, not implemented |
| RP-6 | Secret-store unavailability fails closed for resumes (`subject_key_store_unavailable`) and for new runs once the snapshot expires | Implemented |

## 5. Integration requirements for real providers

| Provider | Requirements | Proven by |
|---|---|---|
| **State** (DT-12) | Atomic compare-and-set on `Checkpoint.sequence` (e.g. DynamoDB conditional write); loads scoped to tenant + agent; payload store encrypted and wrapped by `GuardedPayloadStore`; after draft.7, persist `definition_hash`; retain checkpoints at most `max_checkpoint_lifetime` | Core state kits (`check_state_compare_and_set`, `check_state_cross_tenant_refused`); engine kit through `GuardedPayloadStore` |
| **HITL** (DT-05) | Durable single-use claim; approval expiry enforced (`EXPIRED`/`TIMED_OUT` never execute, LD-2); request lifetime from `LifetimeGuard.approval_timeout_hours`; exact tool-call binding (`approved_call_matches`) | Core HITL kits |
| **Secret store** (DT-30) | Versioned subject keys ≥ 32 random bytes; supersede/revoke timestamps; strongly consistent reads (RP-2); durable `revoke`; versions kept for at least `KeyRetentionPolicy.minimum_retention` after supersession; access limited to the runtime role; values never logged | Core `key_ring_kit` via `SecretStoreKeyRing`; Harness ring tests |
| **Customer signing** (DT-24) | Customer KMS/HSM asymmetric key (Ed25519 or ECDSA P-256), signing the canonical activation payload; ECDSA signatures DER-encoded; public keys distributed to the runtime as the trust-anchor document; the runtime holds no private key | Harness signing tests (incl. DER compatibility) |

## 6. Verification

| Check | Result |
|---|---|
| Runtime Core (unchanged) | 1208 passed; mypy strict and ruff clean |
| Agent Harness | 124 passed (+22: boundaries 10, resume refusal 9, ECDSA DER 3); mypy strict and ruff clean |
| Core engine kit through `GuardedPayloadStore` | All 15 checks pass |
| Draft.7 patch (isolated copy) | 1211 passed; mypy strict and ruff clean; not applied |

## 7. Remaining risks

1. RP-4 bounded staleness for new runs after a rotation (≤ 5 min).
2. Isolation is structural only for code that uses the boundary types; the future loop implementation must be reviewed against §2 (DT-31 architecture test of the loop remains open).
3. Resume-refusal events are not emitted until draft.7 is approved.
4. Checkpoints from 0.4.2 are not readable after draft.7 (no production data affected).
