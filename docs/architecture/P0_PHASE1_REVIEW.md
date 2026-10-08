# P0 Phase 1 — Final compatibility and security review

> Status: **RESOLVED in Phase 1.1** (branch `p0/phase1.1-contract-hardening`, contract `1.0.0-draft.2`). F-1, F-2, F-3, F-4, F-6, F-7 fixed with regression tests; F-5 documented as an architecture rule (`00_AGENT_RUNTIME_CORE.md` §15). Provenance of `SecurityContext` tracked as DT-17.
> Date: 2026-10-08 · Branch `p0/phase1-core-contracts` @ `f39066f`
> Method: empirical probe against the committed contracts (scratchpad script, not in the repo),
> plus code review. No Phase 1 code was modified.

## 1. Summary

- **Legacy compatibility: no issues.** Every legacy deployed-agent response state, error status and body, and audit event type is represented. Nothing in the existing project, frontend or FastAPI routes changed.
- **Serialization:** JSON schema generation succeeds for all 44 models. JSON round-trip succeeds for every representative model except two:
  - `MemoryScope` and `MemoryQuery` cannot be rebuilt from JSON. This is intended (LD-3), but it has transport and checkpoint consequences; see F-5.
  - `Credentials` is lossy, which is acceptable but has one sharp edge; see F-4.
- **Protocol compatibility:** the 14 Protocols are framework-free. `isinstance` on a `@runtime_checkable` Protocol checks method names only. Signature and async checking currently exist only in the test kits, so the Registry must enforce them at registration (Phase 2).
- **Registry independence: confirmed.** The contracts import only pydantic and the standard library. The Registry can be built on them without LangGraph, LiteLLM, AWS or any concrete provider.
- **Security boundary: 3 HIGH and 3 MEDIUM findings.** None breaks the legacy API. All affect the Core v1 guarantees and should be fixed **before** Phase 2 builds on these contracts. The proposed fixes are listed as "Phase 1.1" and need approval.

## 2. Findings

| ID | Severity | Finding | Evidence (probe) | Contract impact of fix |
|---|---|---|---|---|
| F-1 | **HIGH** | `model_copy(update=...)` bypasses all validators. | A `ReviewDecision` copied from PENDING to APPROVED has no `decided_at`, yet `permits_execution` returns True. `SecurityContext` was copied to a different tenant, and to an invalid DELEGATED+JWT combination. `ToolResult` was copied with an empty `call_id`. | Copies with `update` are re-validated. Behaviour changes only for invalid copies. Not legacy-breaking. |
| F-2 | MEDIUM | `MemoryScope.model_construct(...)` builds a scope from plain strings, bypassing the trusted-construction guard (LD-3). `model_copy(update={"subject_id": ...})` also works (F-1). | `model_construct` was allowed; `subject_id` was rewritten to `victim`. | `MemoryScope.model_construct` raises; F-1 closes the copy path. |
| F-3 | **HIGH** | Containers inside "frozen" models are mutable after validation. `frozen=True` only blocks attribute reassignment. | After construction, the key `prompt` was injected into `AuditEvent.attributes`, bypassing the R30/R61 denylist. `ToolCall.arguments` changed from `123` to `999` after construction, which is a check/approve-then-execute (TOCTOU) risk. `AgentRequest.metadata` was also mutated. | Dict and list fields are deep-frozen (immutable `dict`/`list` subclasses; prototype verified to serialize and round-trip). Python type is unchanged for readers; mutation now raises. Not legacy-breaking. |
| F-4 | MEDIUM | `Credentials` JSON dump masks the token as `"**********"`. Re-validating that JSON yields a *valid* `Credentials` whose token is literally the mask. | Round-trip result was "ok-but-not-equal". | Reject the mask value, and document that Credentials are never serialized. |
| F-5 | LOW (design note) | `MemoryScope`/`MemoryQuery` cannot be rebuilt from JSON. A future out-of-process Memory transport or a LangGraph checkpoint containing them would fail. | Round-trip fails, by design. | No change. Rule to document: memory requests are rebuilt from the resumed `SecurityContext`, never checkpointed or deserialized. |
| F-6 | **HIGH** | A tool approval is not bound to the exact call. `PendingReview` and `ReviewDecision` carry no digest of the approved `ToolCall` (tool name and arguments), so an approval could be used to execute a different or mutated call. The old runtime stored the call itself. | Contract review. | Add a required `tool_call_digest` (canonical-JSON SHA-256) to `HITLRequest`/`PendingReview`/`ReviewDecision` for TOOL_APPROVAL, plus a helper `tool_call_digest(call)`. The executor must recompute it before running. Additive field, required only for tool approvals. |
| F-7 | MEDIUM | The contract kits do not test **cross-tenant** refusal for HITL (`get_decision`, `claim_resume`) or State (`load`). The old runtime keyed reviews by `tenant_id`. | Kit inventory. | Add kits `check_hitl_cross_tenant_refused` and `check_state_cross_tenant_refused`. Test-only. |
| F-8 | INFO | Models with dict or list fields are unhashable. | `AgentRequest`, `ToolCall`, `ToolResult` and `AuditEvent` are unhashable. | No impact on the Registry, whose keys are capability names. F-3's frozen containers would make them hashable. |
| F-9 | INFO | `AgentResponse.output_text` has no length bound. | Contract review. | Optional bound (e.g. 1,000,000 chars) for symmetry with the inputs. |

### What cannot be fixed inside Pydantic, and is therefore a documented boundary

In-process Python code can always construct any object, including a `SecurityContext`. The fixes above make **every construction and copy path validate**, but *provenance* is enforced architecturally:

1. Only the runtime API's authentication step constructs a `SecurityContext`, through an `Authenticator`.
2. The Harness and Registry pass that object through. Capability providers receive it and must never construct or modify one.
3. Phase 2 adds an architecture test: no capability package may import `SecurityContext` constructors outside type annotations. This is enforced later per package.

## 3. Proposed Phase 1.1 — contract hardening (needs approval; before Phase 2)

| Change | Files | Tests added |
|---|---|---|
| F-1: `CoreModel.model_copy` re-validates when `update` is given | `contracts/common.py` | Copies that would violate each validator are rejected (ReviewDecision, SecurityContext, ToolResult, MemoryScope) |
| F-2: `MemoryScope.model_construct` raises | `contracts/memory.py` | LD-3 regression: `model_construct` and copy-with-update rejected |
| F-3: deep-frozen `dict`/`list` for all container fields | `contracts/common.py` (`FrozenDict`, `FrozenList`, `deep_freeze`), field annotations in `requests`, `tools`, `audit`, `rag`, `evaluation`, `responses` | Post-construction mutation raises (top-level and nested); JSON round-trip unchanged; no serializer warnings |
| F-4: `Credentials` rejects the mask token | `contracts/auth.py` | Round-tripping a masked dump fails validation |
| F-6: `tool_call_digest` + helper; required for TOOL_APPROVAL | `contracts/tools.py`, `contracts/hitl.py` | LD-2: digest mismatch → not executable; digest stable across key order; arguments mutation detected |
| F-7: cross-tenant kits | `tests/contract/kits.py`, `reference_fakes.py` | Reference providers refuse other-tenant access; a broken fake is caught |
| F-5: document the "rebuild, never deserialize" rule | `contracts/memory.py` docstring, `00_AGENT_RUNTIME_CORE.md` §15 | — |

Version: contract `1.0.0-draft.2` (still draft, so no frozen consumers are affected).

## 4. Confirmations requested by the review

| Item | Result |
|---|---|
| Public Pydantic schema generation | 44/44 models OK |
| JSON round-trip | OK, except the F-4/F-5 cases above (both intentional, with documented rules) |
| Provider Protocol compatibility | All 14 Protocols framework-free; reference providers pass the shape kit; Registry must reuse the shape check at registration |
| Registry without LangGraph/LiteLLM/AWS/concrete providers | Confirmed. The Registry needs only `contracts`, `errors` and the standard library (`importlib.metadata` for allowlisted discovery) |
| Deferred tests tracked | Consolidated in `DEFERRED_TEST_REGISTER.md` (17 items, owners and trigger phases) |
| D2, D3, D4 | Remain open |
