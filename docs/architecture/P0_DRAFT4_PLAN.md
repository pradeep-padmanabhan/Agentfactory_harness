# P0 draft.4 — Contract bundle: implementation plan

> Status: **APPROVED 2026-10-09 with conditions** (see `proposals/CONTRACT_DRAFT4_PROPOSAL.md` rev. 3 status and §9).
> Date: 2026-10-09
> Contract specification: `proposals/CONTRACT_DRAFT4_PROPOSAL.md` rev. 3 (decisions approved 2026-10-09).
> Package: `packages/runtime-core` → version `0.4.0`, contract `1.0.0-draft.4`.
> Proposed branch: `p0/draft4-contracts`, from `p0/phase3.1-projection-hardening` once the documentation is committed.
> Not in scope: Phase 4 (LangGraph adapter), Evaluation/Observability capabilities, control-plane changes, the old project.

## 1. Scope

Implement in runtime-core only, as contracts, validation logic, reference fakes and kits:

| § | Content |
|---|---|
| 7 | `EXECUTION_LIMIT_EXCEEDED`; audit events `tool.migration_exception_used`, `agent.activation_refused` |
| 2 | Tool-registry types (Option B), two new `CatalogResolver` methods, `ProjectionOptions.grandfathered_legacy` and `.migration_exceptions`, `MigrationException` |
| 4 | Per-operation `ToolPolicy` (`OperationPolicy`, `PolicyReview`, `ToolEffect`), `ToolBinding.operations`, `AgentDefinition.provenance`; effective-risk rules; projection and validation updates |
| 3 | `VerifiedDefinition`; loader signatures |
| 5 | Activation records, `SignatureVerifier` / `ActivationRecordSource` Protocols, `verify_activation` |
| 6 | Engine contracts in `framework/engine.py` (types and Protocols only), `Checkpoint.sequence`, `StateProvider.save(expected_sequence)`, `SubjectBinding` + `SubjectBinder` Protocol |

**No new dependencies.** No cryptography in Core: signature verification and subject binding are Protocols with test doubles only. No execution engine: only an in-memory **reference fake** for the engine kit, in `tests/`.

## 2. File-by-file changes

| File | Change |
|---|---|
| `errors/codes.py`, `errors/http_mapping.py` | `EXECUTION_LIMIT_EXCEEDED` (500, safe message, not retryable) |
| `contracts/audit.py` | Two new `AuditEventType` values |
| `contracts/state.py` | `Checkpoint.sequence`; `StateProvider.save(checkpoint, expected_sequence)`; `CheckpointConflictError` (maps to `CHECKPOINT_ERROR`) |
| `contracts/subject.py` (new) | `SubjectBinding` type; `SubjectBinder` Protocol (`bind(security_context) -> SubjectBinding \| None`); constant-time `bindings_equal` |
| `config/catalog.py` | `ToolRisk` moved here (re-exported from `agent_definition`); `OperationName`, `INVOKE`, `ToolRegistryStatus`, `ToolRegistryRef`; `resolve_tool_registry`, `resolve_connector_operations` |
| `config/agent_definition.py` | `PolicyOrigin`, `PolicyReview`, `MigrationException`, `ToolEffect`, `OperationPolicy`, new `ToolPolicy`; `ToolBinding.operations`; `AgentDefinition.provenance`; validators (unique operations, effective ≥ declared, review rules, exception expiry ≤ 90 days); **provider tool-name rule table** and model-visible name validation (pattern, length, uniqueness; reject, never truncate — D4-Q5) |
| `config/legacy_adapter.py` | Registry resolution per operation; status × grandfathering table; risk raise + warning; migration-exception handling; new problem/warning codes: `unregistered_tool`, `unapproved_tool`, `deprecated_tool`, `risk_raised_to_registry_floor`, `migration_exception_invalid` |
| `config/validation.py` | `to_requirements` and `needs_approval` use `effective_risk`; new checks: operations exist in the binding, scope within `allowed_scopes`, exception validity |
| `config/verified.py` (new), `config/sources.py` | `VerifiedDefinition` (token-guarded); loaders return it; `load_active_definition(source, activation)` |
| `config/activation.py` (new) | `ActivationRecord`, `SignatureAlgorithm`, `SignedActivationRecord`, `canonical_activation_payload`, `SignatureVerifier`, `ActivationRecordSource`, `VerifiedActivation`, `verify_activation`, `ActivationVerificationError` (reason codes only) |
| `framework/engine.py` (new), `framework/__init__.py` | `GraphSpec`, `Transition`, `RunState`, `StepResult`, `InterruptRequest`, `ResumeInput`, `EngineStatus`, `EngineOutcome`, `StepContext` (non-serialisable), `ExecutionStep`, `ExecutionEngine`, `CheckpointPayloadStore`, `MAX_STATE_DATA_BYTES` |
| `__init__.py`, `pyproject.toml`, `README.md`, `CHANGELOG.md` | 0.4.0 / draft.4 |
| `tests/legacy_parity/fake_catalog.py` | Registry entries for fixture tools and connector operations; configurable statuses, missing entries, exceptions |
| `tests/contract/reference_fakes.py`, `kits.py` | In-memory compare-and-set `StateProvider`, payload store, reference engine, test `SignatureVerifier`, test `SubjectBinder`; kits for registry echo, CAS, payload isolation, engine semantics |
| Tests | See §4. Existing tests updated only where the contract shape changes (policy shape, loader return type, `save` signature, contract version); no assertion is weakened |

## 3. Migration approach

| Area | Approach |
|---|---|
| **Contract version** | Exact-match rule: every reference provider, fake and test descriptor moves to draft.4 in the same commit. There are no external providers yet |
| **Definitions and hashes** | No artifact has been deployed, so the definition-hash change needs no data migration. Legacy fixtures (stored configurations and legacy hashes) are **not** regenerated; `AGENT_CONFIG_HASH` parity is re-asserted |
| **R-MAP suite** | Re-baselined to the new policy shape. Expected outcomes may only become **stricter** (e.g. unregistered tools blocked). Each changed expectation is listed in the report with its reason |
| **Legacy agents (control plane, later)** | (1) Registry backfill per connector operation, customer-approved (draft.4 §2.5); (2) the migration report shows registered, deprecated, rejected and unregistered operations; (3) time-limited, audited migration exceptions only for grandfathered agents; (4) signed activation per agent at cut-over (DT-20, DT-24). None of this is implemented in this phase |
| **Rollback** | Not merging the branch restores draft.3 / 0.3.1. No persisted state changes |

## 4. Tests

| Area | Tests |
|---|---|
| §7 | Error mapping and safe message; audit event values; legacy-parity error and audit tables unchanged for existing values |
| §2 | Registry status × grandfathering table (every cell); unregistered blocked; exception: valid, expired, too long, wrong tenant/agent/tool/operation, attempt on `REJECTED`; resolver echo and failure for both new methods; connector operations must echo `connector_id` |
| §4 | No defaults for `effect` or `declared_risk`; effective ≥ declared; risk raised with warning (legacy) and rejected (new); excepted operation ≥ HIGH; HITL + State REQUIRED when any operation is HIGH/DESTRUCTIVE; `requires_human_approval` only adds; unlisted operation not exposed; model-visible name collisions rejected |
| §3 | `VerifiedDefinition` can't be constructed, copied or pickled outside the loaders; loaders still refuse a pin mismatch or a missing version (no fallback) |
| §5 | Every refusal row of draft.4 §5, including an untrusted key named in the payload, a valid signature from an untrusted key, a verifier error, an environment mismatch and expiry; canonical payload is stable; the test verifier is refused in PRODUCTION |
| §6 | Contract validators (`GraphSpec`, `EngineOutcome` invariants, JSON-only and size-capped `RunState.data`); `StepContext` refuses serialisation; CAS kit (stale sequence refused, concurrent saves: one winner); payload-store isolation; engine kit against the reference fake: iteration counting (a pause consumes none), limit → `EXECUTION_LIMIT_EXCEEDED`, single pending interrupt, duplicate/wrong-review resume refused, cross-tenant/agent/subject resume refused, timeout, cancellation |
| Global | Full suite; mypy strict; ruff check/format; import boundary (pydantic-only); secret scan; legacy hash parity; the 300-configuration legacy fuzz re-run (hash parity 300/300, no uncaught exceptions) |

## 5. Implementation order (one commit per step)

1. §7 error code and audit events.
2. §2 + §4 together (shared types), including projection, validation and the R-MAP re-baseline.
3. §3 `VerifiedDefinition`.
4. §5 activation verification.
5. §6 engine contracts, `Checkpoint`/`StateProvider` change, subject binding.
6. Version bump, CHANGELOG, final gates, report.

## 6. Acceptance criteria

1. Every item in §1 is implemented as contract + validation + fakes + kits, with the tests in §4.
2. `CONTRACT_VERSION == "1.0.0-draft.4"`, package `0.4.0`, no new runtime dependency.
3. All gates pass; legacy hash parity and fuzz results are reported.
4. Default-deny, pinned verification, HIGH/DESTRUCTIVE ⇒ HITL + State, and explicit legacy compatibility are each demonstrated by a named test.
5. Old project unchanged; no push or merge; Phase 4 not started.

## 7. Remaining risks

| Risk | Impact | Mitigation |
|---|---|---|
| Bundle size (many sections in one contract version) | Long review; contract churn later | One commit per section; the report maps each test to the proposal section |
| Registry backfill dependency | At cut-over, every wizard agent's tools are blocked until their operations are registered or excepted | Expected and intended (D4-Q1b); the migration report makes it visible; proposed entries are shipped for global connectors |
| Legacy executors are per tool, not per operation | One legacy tool Lambda may serve several operations; operation selection inside the executor is undefined | Legacy projection uses the single `invoke` operation; multi-operation execution is defined with the Tool Runtime module (DT-10) |
| Model-visible names `{tool}__{operation}` exceed provider limits | The definition is rejected at validation, so the customer must choose shorter tool or operation names | D4-Q5: reject invalid or colliding names; never truncate or rewrite |
| Reference engine fake diverges from LangGraph semantics | Phase 4 adapter fails the kit | Intended: the kit defines the semantics, and the adapter must pass the same kit |
| CAS requires conditional writes in the customer's state store | Some stores may lack them | Provider contract requires them; DynamoDB conditional writes and SQL row versions satisfy it |
| Subject-binding key management overlaps LD-3 | Inconsistent key handling | Same customer-held, versioned HMAC key (LD-3 recommendation); `SubjectBinder` is an adapter |
| No real signer or verifier exists after draft.4 | Production can't start on the new runtime | Correct fail-closed behaviour; verifier adapter is a cloud-adapter deliverable (DT-24) |
