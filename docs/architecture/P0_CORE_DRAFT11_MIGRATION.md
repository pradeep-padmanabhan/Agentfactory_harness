# Runtime Core draft.11 — migration and compatibility

**Version:** contract `1.0.0-draft.10` → `1.0.0-draft.11`; Core `0.4.8` → `0.5.0` (2026-10-15).
**Scope:** contracts and contract kit only. No runtime delegation exists; the Harness still refuses every orchestrator (H-6).
**Contract:** `P0_CORE_DRAFT11_DELEGATION_PROPOSAL.md` (v3, §19 lists implementation notes). **Decisions:** `DECISIONS_AND_CONFLICTS.md` (D11-1..8, D11-A1..A6).

## 1. What does not change

| Area | Guarantee | Evidence |
|---|---|---|
| Single-agent definition hashes | Byte-identical to draft.10 | `tests/legacy_parity/test_draft11_compatibility.py`: golden hashes computed by the committed draft.10 code (Core 0.4.8, `1082d2c`) for standard, tools, HITL and legacy-orchestrator definitions |
| Legacy-orchestrator definition hashes | Byte-identical (still never activatable) | Same golden test |
| Existing checkpoints | Parse unchanged; round-trip to identical JSON | Fixtures `tests/fixtures/draft10_checkpoints/*.json`, serialised by draft.10 code |
| New root-run checkpoints | Serialise exactly as draft.10 (no `lineage` key), so a rolled-back Harness can still read them | `test_root_run_state_serialises_exactly_as_draft10` |
| Standard-agent capabilities | `DELEGATION` is DISABLED; nothing else changes | `test_standard_agents_never_require_delegation` |
| Harness behaviour | Unchanged; H-6 refuses legacy **and** pinned orchestrators with `orchestration_not_available`, and the model is never called | Harness `tests/security/test_h6_orchestrator_refusal.py` |

How hash stability works: `CoreModel.CANONICAL_OMIT_IF_DEFAULT` names fields that are left out of the canonical definition document while they hold their default value. `OrchestrationSettings` (`specialists`, `strategy`, `sequence`, `rules`, `aggregation`, `limits`) and `IdentitySettings` (`accept_delegation_from`, `high_risk_initiator_scopes`) use it. A field that holds a non-default value is hashed normally, so pins are covered by the orchestrator's hash.

## 2. Package versions

| Package | From | To | Reason |
|---|---|---|---|
| `panasa-agent-runtime-core` | 0.4.8 | **0.5.0** | draft.11 contracts; pydantic floor `>=2.11` (`Field(exclude_if)`) |
| `panasa-agent-harness` | 0.8.1 | 0.8.2 | Core pin only; no code change |
| `panasa-model-gateway` | 0.2.0 | 0.2.1 | Core and Harness pins only |
| `panasa-providers-local` | 0.3.0 | 0.3.1 | Pins only |
| `panasa-providers-aws` | 0.3.1 | 0.3.2 | Pins only |

All internal dependencies stay exact pins, and every `uv.lock` was regenerated offline. No new third-party dependency was added; Core remains pydantic-only.

## 3. Additions (all additive)

| Kind | Additions |
|---|---|
| Modules | `contracts.delegation`, `contracts.delegation_provider`, `contracts.lineage`, `contracts.run_tree`, `contracts.specialist_wait`, `config.specialist_pins`, `testing.delegation`, `testing.delegation_kit` |
| Definition | `SpecialistRef`, `DelegationGrant`, `OrchestrationStrategy`, `RoutingCondition`, `Rule`, `SequentialStep`, `Aggregation`, `SpecialistBudget`, `OrchestrationLimits`; `OrchestrationSettings` pinned shape; `DelegationAcceptance`; `IdentitySettings.accept_delegation_from` / `high_risk_initiator_scopes` |
| Enums | `CapabilityName.DELEGATION`; `ContentTrust.UNTRUSTED_AGENT`; `PauseKind`; 10 audit event types (`agent.delegation.*`, `agent.specialist_wait.*`); `OperatorScope.HITL_DECIDE`, `RUN_READ`; closed `DelegationReason` |
| State | `ExecutionState.lineage` (optional, omitted when absent) |
| Registry | `ResolvedCapabilities.delegation`; `NoOpDelegationProvider` (OPTIONAL resolution only; always FAILED/`specialist_unavailable`) |
| Catalog | `ToolRegistryRef.input_schema`, `output_schema`, `reviewed_by_ref`, `reviewed_at` |
| Validation | `specialist_not_pinned` (ERROR) for legacy orchestrations; `check_specialist_pins` |

## 4. Behaviour changes that adopters must handle

1. **`InterruptRequest.kind` is `PauseKind`.** It is a superset of the `ReviewKind` string values, so stored data parses. Code that switches on the kind must handle `WAITING_ON_SPECIALISTS`, and must never send it to a human-review API (`PauseKind.is_human_review` is False).
2. **Exhaustive enum matches** over `CapabilityName`, `ContentTrust`, `AuditEventType` and `OperatorScope` must add the new members. `GuardrailContextRequest` now accepts `UNTRUSTED_AGENT`.
3. **Orchestrator definitions.**
   - The legacy shape (`sub_agents`) still parses and keeps its hash, but `validate_definition` reports `specialist_not_pinned` (ERROR). Such orchestrators can never activate.
   - To migrate, re-save each orchestrator with `specialists` pinned by agent id, version and definition hash. That creates a new orchestrator version (R23). The Factory resolves pins through `SpecialistPinResolver`.
   - Mixing both shapes is refused (`mixed_orchestration_shapes`); an empty orchestration is refused (`orchestration_shape_required`).
4. **Orchestrator capability requirements.** `DELEGATION` and `STATE` are REQUIRED for any definition with orchestration. A deployment without a real delegation provider cannot resolve an orchestrator. Today H-6 refuses before that point anyway.
5. **Operator contexts.** `hitl:decide` and `run:read` may be granted unbound or bound to one resource (`run:read:<run_id>`). Both forms are operator-only: a non-operator `SecurityContext` holding either is refused at issue.
6. **`require_operator_scope`** has a new optional `resource=` argument. Existing calls are unchanged.

## 5. What adapter authors must implement later (not in this milestone)

Production adapters for these protocols must pass `panasa_runtime_core.testing.delegation_kit` before use. The kit includes negative tests showing each check catches a broken implementation.

| Protocol | Key obligations |
|---|---|
| `NonceCache` | Atomic single use; tenant-scoped; retained until `expires_at + 5 s` |
| `DelegationLedger` | Atomic NEW once per (tenant, audience pin, key); DUPLICATE never re-executes; CONFLICT on a different digest |
| `TreeBudgetLedger` | Atomic all-or-nothing reservation that can never over-commit under concurrency; idempotent per key; reconciliation once, counting overrun in full |
| `SpecialistWaitStore` | Owner-only (tenant, agent, run); operators refused; settle once, claim once; EXPIRED latched |
| `DelegationTrustDomain` | Key bound to exactly one tenant and one algorithm; revoked or unknown keys untrusted |
| `SpecialistPinResolver` | Tenant-scoped lookup; never an oracle for other tenants |

## 6. Not yet implemented (next milestones, after architecture review)

- Authenticated runtime delegation APIs (`POST /delegations`, status, cancel) and the parent-side `DelegationProvider`.
- Harness orchestration graph (reserve, dispatch, wait, reconcile, aggregate) and removal of the H-6 refusal once O1–O10 pass.
- `Checkpoint`-metadata lineage, gateway tree cap by `root_run_ref`, and legacy-projection mapping of orchestrators to pins.
- Production adapters for the protocols in §5.

## 7. Core 0.5.1 (runtime delegation slice, 2026-10-16)

| Change | Compatibility |
|---|---|
| `Checkpoint.lineage` (optional, omitted when `None`) | Root-run checkpoints are byte-identical to draft.10. **Engine adapters must write `ExecutionState.lineage` into checkpoint metadata and refuse a resume whose metadata lineage differs** (new kit check `check_engine_checkpoint_lineage_bound`) |
| `DelegationLedger.begin(..., origin)` and `lookup(..., origin)` | **Breaking for `DelegationLedger` implementations written against 0.5.0** (none outside this repository). `delegation_origin(claims)` gives the origin |
| `ASSEMBLABLE_TRUST` | `assemble_model_context` and `DroppedContext` accept `UNTRUSTED_AGENT` segments; Context providers still propose `OPTIONAL_TRUST` only |
| Versions | Core 0.5.1, Harness 0.9.0, gateway 0.2.2, providers-local 0.4.0, providers-aws 0.3.3 (exact pins, offline locks) |

The slice itself is described in `P0_PHASE6_RUNTIME_DELEGATION_SLICE.md`.

## 8. Core 0.6.0 — contract 1.0.0-draft.12 (orchestrator graph, 2026-10-16)

| Change | Compatibility |
|---|---|
| `ExecutionEngine.recover(spec, steps, run_id, ctx, settings, *, stale_before)` | **Breaking for engine adapters**: every engine must implement it. It continues a crashed RUNNING run with no pending pause whose last checkpoint is older than `stale_before`; it applies the same identity bindings as `resume` (definition, version, hash, settings, checkpoint hash, lineage, subject) and claims by compare-and-set so exactly one recoverer proceeds. It raises `CheckpointError` for fresh, paused or terminal runs and `AuthorizationError` for another subject. New kit checks: `check_engine_recover_continues_after_a_crash`, `check_engine_recover_refuses_fresh_paused_and_terminal_runs`, `check_engine_recover_single_winner`, `check_engine_recover_identity_bound`. The reference engine and the LangGraph adapter (0.2.0) implement it |
| `RoundRobinCursor.advance(tenant_id, agent_id, run_id, size) -> int` | New protocol (`contracts.orchestration`). Must be idempotent per run id (a repeated call for the same run returns the same position). Kit: `check_cursor_rotates`, `check_cursor_concurrent_distinct` |
| `apply_reservation`, `apply_reconciliation` (`contracts.run_tree`) | New pure functions. `TreeBudgetLedger` implementations should use them rather than re-implementing the arithmetic; the in-memory fake and the SQLite ledger do |
| `AuditEventType.ORCHESTRATION_ROUTED`, `ORCHESTRATION_RECOVERED` | Additive (`agent.orchestration.routed`, `agent.orchestration.recovered`) |
| Versions | Core 0.6.0, Harness 0.10.0, gateway 0.2.3, providers-local 0.5.0, providers-aws 0.3.4, langgraph-adapter 0.2.0 (exact pins, offline locks) |

Harness-level additions (not Core contract): `OrchestratorExecutionLoop`, `LoopResult.usage`
(`RunUsage`), the `SPECIALISTS_PENDING` and `NOT_RECOVERABLE` resume refusal reasons, and
`ParentContext` / `DelegationIssuer.send` for graph-driven delegation. The graph is described
in `P0_PHASE6_ORCHESTRATOR_GRAPH.md`.

## 9. Core 0.7.0 — contract 1.0.0-draft.13 (Stage C, 2026-10-17)

- `OrchestrationLimits.max_specialist_wait_seconds` (default 86400, max 604800; omitted from the
  canonical form at its default, so existing definition hashes are unchanged).
- `TreeBudget.hard_deadline` and `paused_at`; `EnvelopeSlice.hard_deadline`; helpers
  `effective_deadline`, `apply_suspend_clock`, `apply_resume_clock`.
- Ledger protocol additions that every adapter must implement: `lookup_slice` (returns
  `SliceRecord`), `suspend_clock`, `resume_clock`.
- `DelegationLedger.abandon_stale` and `DelegationReason.SPECIALIST_INTERRUPTED`.
- New audit event type `agent.orchestration.model_attempt_charged`.
- Contract kits extended; both local ledgers pass them.

## 10. Core 0.8.0 — contract 1.0.0-draft.14 (recovery identity, 2026-10-18)

- `OperatorScope.RUN_RECOVER = "run:recover"`: the recovery principal's ONLY scope.
- `is_recovery_principal(context, tenant_id, agent_id)` and
  `recovered_initiator_context(recovery, initiator, *, tenant_id, agent_id, now)` in
  `contracts.delegation`: the rebuilt context carries the checkpointed initiator with NO
  scopes; callers must verify it against the run's subject binding.
- Harness 0.13.0: `OrchestratorExecutionLoop.recover` accepts the recovery principal and
  audits `recovered_by`. Every other path still refuses operators.
- Adapter authors: a production recovery worker must authenticate a dedicated workload
  identity that yields exactly this context shape.
