# Runtime Core draft.10 — proposed contract changes (FOR SEPARATE REVIEW, not applied)

> Status: **APPROVED and IMPLEMENTED 2026-10-12** as Runtime Core `0.4.6` / `1.0.0-draft.10` (`../P0_PHASE4A4A_RESOLUTIONS.md`). Text below is the original proposal.
> Source: Phase 4A.4 planning (`../P0_PHASE4A4_PROVIDER_PLAN.md` §6) and decision C9-4 (approved 2026-10-12: Core owns trusted context assembly; the Context capability is advisory).
> Proposed versioning: package `0.4.6`, contract `1.0.0-draft.10`.

## X10-1 Context capability is advisory (C9-4)

```python
class PreparedItem(CoreModel):
    trust: ContentTrust            # memory / retrieved / plan only (OPTIONAL_TRUST)
    content: str                   # bounded
    source_refs: tuple[SourceRef, ...]   # >= 1; a compacted item cites every source
    rank: NonNegativeInt

class PreparedContext(CoreModel):
    items: tuple[PreparedItem, ...]
    dropped: tuple[DroppedContext, ...] = ()

class ContextProvider(Protocol):
    async def prepare_context(self, request: ContextRequest) -> PreparedContext: ...
```

Rules: items may only carry optional trust classes (validator); compaction may merge items of **one** trust class only (labels are never mixed or upgraded); the provider never sees or returns the system prompt, the user turn or tool turns as trusted content; Core `assemble_model_context` remains the only constructor of `ModelContext` and enforces the total limit; the Harness re-applies the context guardrail to every prepared item. `build_context` is removed (no production provider exists). New kit `check_context_provider_is_advisory`.

## X10-2 Typed UNKNOWN activation status

```python
class KnownActivationStatus(CoreModel):        # ACTIVE or REVOKED, current fields
    kind: Literal["known"] = "known"
    ...identity, definition_hash, environment, activation_digest, state, checked_at

class UnknownReason(StrEnum):
    NOT_FOUND = "not_found"

class UnknownActivationStatus(CoreModel):
    kind: Literal["unknown"] = "unknown"
    tenant_id: TenantId
    agent_id: AgentId
    version: PositiveInt
    reason: UnknownReason
    checked_at: AwareDatetime

ActivationStatus = Annotated[KnownActivationStatus | UnknownActivationStatus, Field(discriminator="kind")]
```

`check_activation_status` refuses `UnknownActivationStatus` with `activation_status_unknown` (unchanged reason code). Store unavailability stays an exception (never a status). Kit `check_activation_status_unknown_is_typed`. Draft.9 placeholder responses are refused after migration.

## X10-3 New kits

`check_reconcile_returns_outcome` (a `bool` or any non-`ReconcileOutcome` reply fails), `check_hitl_expired_approval_never_claimable`, `check_state_concurrent_create_single_winner`, `check_activation_status_unknown_is_typed`, `check_context_provider_is_advisory`.

## X10-4 Audit event types

`quota.reconciliation.deferred`, `quota.reconciliation.replayed`, `quota.contract_violation`, `subject_key.rotated` — ids and codes only.

## X10-5 Operator principal

`PrincipalType.OPERATOR` with explicit scopes (`quota:reconcile`, `subject_key:revoke`). Operator contexts are issued only by an operator authenticator, are bound to one tenant/agent, carry no subject, and are refused by the agent run path (`StepContext`).

## Compatibility

X10-1 and X10-2 are contract-breaking within the draft series (no production providers exist yet). X10-3..X10-5 are additive. No change to activation signing, checkpoint binding, guardrail, RAG, reservation semantics, definition hashes or legacy `AGENT_CONFIG_HASH`; legacy parity unaffected.

## Decisions requested

| ID | Question | Recommendation |
|---|---|---|
| X10-Q1 | Approve X10-1..X10-5 as one draft | Approve |
| X10-Q2 | Remove `build_context` rather than deprecate | Remove (no implementations outside test stubs) |
| X10-Q3 | Versioning | `0.4.6` / `1.0.0-draft.10` |
