# Changelog — panasa-agent-runtime-core

## 0.4.8 — activation lifecycle audit types (2026-10-12)

Contract `1.0.0-draft.10` unchanged.

Added
- Audit types `agent.activation_signed`, `agent.activation_recorded`,
  `agent.activation_revoked` (Phase 4A.5-1; ids and codes only).

## 0.4.7 — CS-1 approval expiry (2026-10-12)

Contract `1.0.0-draft.10` unchanged in shape; HITL expiry semantics made precise (CS-1).

Added
- `APPROVAL_EXPIRY_MARGIN` (5 s), `CLOCK_DRIFT_ALARM` (1 s), `is_expired(expires_at, now)`.
- Kit `check_hitl_expiry_is_early_and_never_reverts` (early expiry inside the margin; expiry
  survives a clock moving backwards and a late decision; never claimed as an approval).

Changed
- `HITLProvider.get_decision` contract text: expiry with the CS-1 margin; expiry is monotonic.
- `InMemoryHITLProvider`: applies the margin, latches expiry, ignores decisions after expiry.
- Import-boundary test also forbids `aioboto3`, `aiobotocore`, `s3transfer`, `moto` and
  `panasa_providers_aws`.

## 0.4.6 — contract 1.0.0-draft.10 (approved 2026-10-12)

Specification: `docs/architecture/proposals/CORE_DRAFT10_PROPOSAL.md` (X10-1..X10-5), approved
in the Phase 4A.4 review (C9-4: Core owns trusted context assembly).

Changed (contract-breaking within the draft series)
- X10-1: `ContextProvider` is advisory: `prepare_context(ContextRequest) -> PreparedContext`
  (`PreparedItem`: memory / retrieved / plan trust only, unique cited sources, rank).
  `build_context` removed. `validate_prepared_context` refuses invented or cross-class
  sources, relabelling and oversize results; `prepared_segments` feeds Core
  `assemble_model_context`, still the only constructor of `ModelContext`.
- X10-2: `ActivationStatus` is a discriminated union of `KnownActivationStatus` (ACTIVE or
  REVOKED for one exact activation; `UNKNOWN` refused) and `UnknownActivationStatus`
  (`reason: not_found`). Provider errors stay exceptions (`activation_status_unavailable`);
  untyped answers are refused as unavailable. `check_activation_status` returns
  `KnownActivationStatus`.
- `InMemoryHITLProvider` evaluates expiry on read (pending or unclaimed approval past
  `expires_at` → `TIMED_OUT`; a claimed review keeps its claimed decision); optional clock.

Added
- X10-3 kits: `check_reconcile_returns_outcome`, `check_hitl_expired_approval_never_claimable`,
  `check_state_concurrent_create_single_winner`, `check_activation_status_unknown_is_typed`,
  `check_context_provider_is_advisory`.
- X10-4 audit types: `subject_key.rotated`, `quota.reconciliation.deferred`,
  `quota.reconciliation.replayed`, `quota.contract_violation`.
- X10-5: `PrincipalType.OPERATOR`, `OperatorScope` (`quota:reconcile`, `subject_key:revoke`),
  `OPERATOR_SCOPES`, `require_operator_scope`, `ensure_agent_run_principal`. Operator
  contexts need operator scopes only and no subject; other principals cannot hold operator
  scopes; `StepContext` refuses operators; memory scope refuses them (no subject).
- `ACTIVATION_STATUS_ADAPTER`, `ContextPreparationError`, `request_sources`,
  `MAX_PREPARED_ITEMS`.

Unchanged: activation signing, checkpoint binding, guardrail, RAG and reservation semantics;
definition hashes; legacy `AGENT_CONFIG_HASH`; the 15 legacy audit event types.

## 0.4.5 — contract 1.0.0-draft.9 (approved 2026-10-12)

Specification: `docs/architecture/proposals/CORE_DRAFT9_PROPOSAL.md` (D9-1..D9-7), approved
in the Phase 4A.3 review (2026-10-12) together with a total model-context limit.

Changed (contract-breaking within the draft series)
- D9-2: `ContextRequest` carries bounded `memory` (≤ 200), `retrieved` (≤ 50),
  `tool_history` (≤ 64 `ToolTurn`), `plan`, `max_untrusted_chars` and `max_context_chars`.
- D9-3/D9-4: `ModelContext.tool_turns` and `ModelContext.dropped` (`DroppedContext`; only
  optional trust classes — memory, retrieved, plan — may be reported dropped).
- D9-7: `QuotaProvider.reconcile` returns `ReconcileOutcome` (`applied`, `reserved_usd`,
  `counted_usd`, `overrun_usd`); the full actual cost is counted even above the hold; a
  repeat returns the original amounts with `applied=False`. Truthiness equals `applied`, so
  draft.8 callers using the result as `bool` keep working.

Added
- D9-1: `ContentTrust.UNTRUSTED_PLAN`; `GuardrailContextRequest` accepts it.
- `ToolTurn` (call/result pairing validated by call id), `ContextOverflowError`
  (subclass of `ExecutionLimitExceededError`), `assemble_model_context` (mandatory content
  never dropped; overflow fails safely; no compaction), `optional_segments`, `plan_text`,
  `OPTIONAL_TRUST`, `DEFAULT_MAX_UNTRUSTED_CHARS`, `DEFAULT_MAX_CONTEXT_CHARS`.
- D9-5: `MemoryProvider.search` semantics — SESSION memory only for `query.session_id`;
  `InMemoryMemoryProvider` follows it; kit `check_memory_session_isolation`.
- D9-6: `ActivationStatusProvider` (strongly consistent), `ActivationStatus`,
  `ActivationState` (ACTIVE / REVOKED / UNKNOWN), `activation_digest`,
  `check_activation_status` (fails closed: missing or unreachable provider, UNKNOWN,
  REVOKED, status for a different activation, expired record);
  `testing.activation.InMemoryActivationStatusProvider`; kit
  `check_activation_status_reflects_revocation`.
- D9-7: `reconcile_outcome`; kit `check_reconcile_counts_overrun_in_full`;
  `InMemoryQuotaProvider.overrun_usd`.

Unchanged: activation signing, checkpoint binding (draft.7), guardrail, RAG and reservation
semantics (draft.8); legacy `AGENT_CONFIG_HASH`; definition hashes.

## 0.4.4 — contract 1.0.0-draft.8 (approved 2026-10-12)

Specification: `docs/architecture/P0_PHASE4A3_INTEGRATION_PLAN.md` §5 (C8-1..C8-6) and the
Phase 4A.3 approval (C8-7, Task 3).

Changed (contract-breaking within the draft series)
- C8-1: `GuardrailRequest` / `GuardrailResponse` require `policy: GuardrailRef` and `run_id`.
- C8-2: `GuardrailStage.CONTEXT`, `GuardrailContextRequest` (untrusted history, retrieved
  or tool content only) and `GuardrailProvider.check_context` (fails closed).
- C8-4: `RAGQuery.knowledge_base: KnowledgeBaseRef` (required); `RetrievalResult` bounded to
  `MAX_RETRIEVAL_CHARS` (200 000) in total.
- C8-5: `QuotaProvider.reserve` / `reconcile` / `release`; `BudgetReservation`,
  `UsageRecord`, `ReservationId`. Reservations are atomic and idempotent per id; reconcile
  is idempotent; unknown cost is never recorded as zero. `record_cost` kept.
- C8-6: `PlanningSettings(enabled=False)` on `CapabilitySettings`; PLANNING is REQUIRED when
  enabled and DISABLED otherwise (was OPTIONAL).
- C8-7: `GuardrailException` / `GuardrailSettings.legacy_exception` (legacy-projected
  definitions only, no policy, same tenant/agent, at most 90 days). `validate_definition`
  in PRODUCTION: no guardrail policy is an ERROR unless an active legacy exception exists
  (WARNING `guardrail_exception_in_use`).
- `GuardrailRef`, `KnowledgeBaseRef`, `ProviderRef` moved to `contracts.references`
  (re-exported unchanged from `config.catalog` and `config`).
- Definition hashes of new artifacts change (new `planning` field); legacy
  `AGENT_CONFIG_HASH` is unchanged.

Added
- Audit types `guardrail.context_blocked` (C8-3) and `guardrail.exception_used` (C8-7).
- Kits: `check_guardrail_fails_closed`, `check_rag_scoped_to_tenant_agent_and_kb`,
  `check_budget_reservations_atomic`, `check_reservation_and_reconcile_idempotent`,
  `check_release_frees_the_hold`; `InMemoryRAGProvider`; atomic `InMemoryQuotaProvider`.

Unchanged: G1-G4 guarantees, draft.7 checkpoint hash binding, engine kit (16 checks).

## 0.4.3 — contract 1.0.0-draft.7 (approved 2026-10-11)

Specification: `docs/architecture/proposals/CORE_DRAFT7_PROPOSAL.md` (C4A-2, C4A-3, C4A-4).

Changed (contract-breaking within the draft series)
- `Checkpoint.definition_hash` (required). Engines refuse a resume, before any claim or
  step, when the metadata hash is missing (metadata does not validate) or differs from the
  payload's `ExecutionState.definition_hash`.

Added
- `AuditEventType.RUN_RESUME_REFUSED = "run.resume_refused"` (reason code and correlation
  attributes only; never the subject or its binding).
- `SignatureAlgorithm` documents encodings: Ed25519 raw 64 bytes; ECDSA P-256 DER
  `ECDSA-Sig-Value` (raw `r || s` not accepted).
- Engine kit `check_engine_checkpoint_metadata_hash_bound` (16 checks);
  `InMemoryStateProvider.tamper` test hook.

Unchanged: every draft.6 guarantee (G1-G4), legacy `AGENT_CONFIG_HASH`, legacy audit values.

## 0.4.2 — contract 1.0.0-draft.6 (security hardening G1–G4)

Specification: `docs/architecture/P0_CORE_042_HARDENING.md` (approved 2026-10-10).

Security
- G1: `StepContext` is the trusted execution boundary for activation. It refuses a
  definition without activation in a PRODUCTION resolution, a signed environment that
  differs from the registry-resolved one, an activation that does not match the
  definition, or an expired activation (re-checked on every run/resume); the security
  context must belong to the definition. Closes the load_pinned_definition bypass.
- G2: `ProtectedKeyMaterial`; `HmacSubjectBinder` and key rings refuse pickle, copy and
  deepcopy; the binder refuses unprotected rings.
- G3: `ExecutionState.definition_hash` (required); run and resume bind version AND hash.
- G4: `KeyRetentionPolicy` (minimum retention of superseded key versions covers approval,
  resume and checkpoint lifetimes plus a >= 24 h margin); `SubjectKeyRing.retention_period()`;
  `RevocableSubjectKeyRing` and audited `revoke_subject_key` (`subject_key.revoked`);
  expired/revoked keys fail closed.

Changed (contract-breaking within the draft series)
- `ExecutionState.definition_hash` required; `DefinitionHash` moved to `contracts.common`
  (still importable from `config.artifact`).
- `HmacSubjectBinder(keys, *, retention)`; `SubjectKeyRing` gains `retention_period()`.
- `StepContext` requires registry-issued `ResolvedCapabilities` and an executable definition.
- New audit event type `subject_key.revoked`; `MAX_APPROVAL_TIMEOUT_HOURS` (720) shared by
  `HITLRequest` and `HITLSettings`.

Added
- `testing.key_ring_kit` (`run_key_ring_kit`); engine kit `check_engine_run_identity_bound`
  (15 checks) and a same-version/different-hash resume case; broken-engine regressions for
  engines that skip version, hash or settings checks.

Unchanged: legacy `AGENT_CONFIG_HASH`, legacy audit event and result values.

## 0.4.1 — contract 1.0.0-draft.5 (security fixes R4-1..R4-5, P4-D7)

Plan: `docs/architecture/P0_CORE_041_SECURITY_PLAN.md` (approved). Closes the five
findings of the draft.4 review probe.

Security
- R4-1: `ProjectionOptions.legacy_operation_grants` (required). A legacy ALLOW policy on a
  registry-derived connector covers exactly the customer-confirmed operations; no grant
  means no permission (`legacy_policy_needs_operation_confirmation`), an unknown granted
  operation is an error (`grant_for_unregistered_operation`). Registry additions never
  expand a migrated agent's permissions.
- R4-2: `VerifiedDefinition` can only be produced by the pinned/active loaders (the issuer
  is private; `activation` is typed `VerifiedActivation | None`); AST regression test.
- R4-3: `config.load_runtime_definition` and `require_verified_activation`: PRODUCTION
  start-up requires a signed, verified activation; every refusal is audited
  (`agent.activation_refused`) and an audit failure never weakens a refusal.
- R4-4: `config.validate_tool_registry` applies registry checks to Factory-created and
  migrated definitions alike (exists, echoes, same operation, APPROVED, risk floor,
  allowed scopes); grandfathering only for legacy projections; resolver errors fail closed.
- R4-5: per-run subject binding. `SubjectBinder.bind(security_context, run_id)` /
  `.matches(...)`; reference `HmacSubjectBinder` over a versioned `SubjectKeyRing`
  (keys >= 32 bytes, never stored, logged or in repr/errors; length-prefixed input;
  retired or unknown key versions fail closed). Two runs of one subject are unlinkable.

Changed (contract-breaking within the draft series)
- `StepContext(security_context, capabilities, definition, subject_binder)`: carries the
  binder, not a precomputed binding. Engines own `RunState.subject_binding`: `run`
  refuses a caller-supplied binding and binds; `resume` requires `matches`.
- `SubjectBinder` protocol signature (see R4-5); `ProjectionOptions` gains a required field.
- `subject_binding` is a denied audit attribute phrase.

Added
- `panasa_runtime_core.testing` (P4-D7): contract kits, engine kit (14 checks incl.
  per-run binding and key rotation), reference engine and providers, activation and
  subject-binding doubles, builders. pydantic + stdlib only; architecture test keeps
  runtime modules from importing it.

## 0.4.0 — contract 1.0.0-draft.4 (draft.4 bundle, approved 2026-10-09)

Specification: `docs/architecture/proposals/CONTRACT_DRAFT4_PROPOSAL.md` rev. 3;
plan: `docs/architecture/P0_DRAFT4_PLAN.md`.

Added
- Errors and audit: `ErrorCode.EXECUTION_LIMIT_EXCEEDED` (HTTP 500, not retryable) and
  `ExecutionLimitExceededError`; audit event types `tool.migration_exception_used`,
  `agent.activation_refused`.
- Tool registry (Option B): `ToolRegistryRef` per operation with `connector_id`,
  `ToolRegistryStatus` (legacy values), `OperationName`, `INVOKE`, risk ordering;
  `CatalogResolver.resolve_tool_registry` and `.resolve_connector_operations`.
- Per-operation tool policy: `ToolPolicy(effect, operations, data_scope, review)`,
  `OperationPolicy` (declared and effective risk; effective = max(declared, registry)),
  `PolicyReview`/`PolicyOrigin`, `MigrationException` (at most 90 days, HIGH minimum risk,
  active window), `ToolBinding.operations`, `AgentDefinition.provenance`.
- Provider tool-name rules (bedrock, azure_openai, self_hosted): invalid or colliding
  model-visible names are rejected, never truncated; `exposed_operations` default-deny view.
- `VerifiedDefinition`: token-guarded result of the pinned loaders; the only accepted form.
- Activation: `ActivationRecord`, `SignedActivationRecord`, `canonical_activation_payload`,
  `SignatureVerifier`, `ActivationRecordSource`, `VerifiedActivation`, `verify_activation`,
  `ActivationVerificationError` (customer-controlled keys; Core holds none).
- Engine contracts (`panasa_runtime_core.framework`): `GraphSpec`, `Transition`, `RunState`,
  `StepResult`, `InterruptRequest`, `ResumeInput`, `EngineOutcome`, `EngineStatus`,
  `StepContext`, `ExecutionStep`, `ExecutionEngine`, `CheckpointPayloadStore`.
- `SubjectBinding`, `SubjectBinder` (in `contracts.subject`), `bindings_equal`.

Changed (contract-breaking within the draft series)
- `ToolPolicy` shape (old `allowed`/`risk`/`scope` replaced); no implicit allow.
- `ToolRisk` moved to `config.catalog` (still importable from `config.agent_definition`).
- `load_pinned_definition` returns `VerifiedDefinition`; `load_active_definition` requires a
  `VerifiedActivation` (an unsigned `ActiveVersionPointer` can no longer activate).
- `ProjectionOptions` requires `grandfathered_legacy`, `migration_exceptions`, `as_of`.
- `Checkpoint.sequence` required; `StateProvider.save(checkpoint, expected_sequence)` is
  compare-and-set.
- `validate_definition(..., as_of=...)` flags inactive migration exceptions.

Unchanged: legacy `AGENT_CONFIG_HASH`; default-deny; HIGH/DESTRUCTIVE ⇒ HITL + State;
three model providers; no new runtime dependency (pydantic only).

## 0.3.1 — contract 1.0.0-draft.3 unchanged (P0 Phase 3.1, projection hardening)

Fixed (findings from `docs/architecture/P0_PHASE3_REVIEW.md`):
- P3-F1: a `CatalogResolver` result whose id differs from the requested id is rejected with
  `resolver_mismatch:<kind>` (knowledge base, connector, guardrail policy) instead of being
  bound.
- P3-F2: wildcard tool scopes `*`, `all`, `admin` (any case, surrounding whitespace
  ignored) are rejected: `invalid_scope` in projection, and `ToolPolicy` validation fails
  for definitions built directly. Partial patterns such as `project:*` remain valid.
- P3-F8: a policy naming a tool that is not bound is dropped with warning
  `policy_for_unbound_tool` and listed as unmapped (it grants nothing), instead of failing
  projection with `unknown_tool_policy`. A policy without a tool name fails with
  `invalid_value`.
- P3-F12: an exception raised inside a resolver becomes `resolver_failed:<kind>`. The
  exception is not chained and its message is never recorded; all other problems are still
  reported. Cancellation and interrupts (`BaseException`) propagate.

Behaviour change for callers: resolver exceptions no longer propagate out of
`project_legacy_configuration`; they are reported in `ProjectionError.problems`.

Added (test support only): tenant scoping and fault injection in the test `FakeCatalog`;
catalog contract checks `check_catalog_echoes_requested_id`, `check_catalog_unknown_is_none`,
`check_catalog_cross_tenant_refused`.

No new public types, fields or Protocol methods. No dependency changes. Legacy
`AGENT_CONFIG_HASH` unchanged.

## 0.3.0 — contract 1.0.0-draft.3 (P0 Phase 3, additive)

Added: `panasa_runtime_core.config`
- `AgentDefinition` v1:
  - role `standard | orchestrator` (D2), with the exact legacy agent-type normalisation;
  - the existing three model providers;
  - capability, limit and identity settings;
  - LD-3 delegation disabled unless enabled with an explicit origin.
- Definition Artifact (D3): artifact with definition hash and legacy source hash, deployment
  pin, approved active-version pointer.
  - `FileDefinitionSource` / `InMemoryDefinitionSource`.
  - `load_pinned_definition`: exact pinned version only, no fallback.
  - `OperationalStateSource` contract.
  - `RuntimeConfig.from_env` reads no Factory registry tables.
- Integrity: `legacy_config_hash`, byte-compatible with legacy `AGENT_CONFIG_HASH`;
  `definition_hash`; `verify_artifact`.
- Legacy projection (D4 rev. 2):
  - old/new field pairs are mapped and conflicts rejected, with all problems reported;
  - knowledge-base, guardrail-policy, connector and executor references are resolved via
    `CatalogResolver`, and unresolved ones are errors;
  - unmapped fields are reported;
  - LF-1 is fixed for the runtime.
- `to_requirements`: Agent Definition → Phase 2 `CapabilityRequirements`. HIGH/DESTRUCTIVE
  tool policies make HITL and State REQUIRED. Also `validate_definition`.
- Tests: R-MAP-01..18 on legacy-generated fixtures (`tests/fixtures/legacy_configurations`),
  config unit tests, definition-source contract kit, security tests.

No new dependencies. No error-code changes.

## 0.2.0 — contract 1.0.0-draft.2 unchanged (P0 Phase 2)

Added
- `panasa_runtime_core.registry`: Capability Registry.
  - Registration with Protocol-conformance, exact draft-version and uniqueness checks.
  - Allowlisted entry-point discovery, disabled unless `discover()` is called.
  - Resolution matrix: REQUIRED / OPTIONAL / DISABLED × environment; security-critical
    capabilities never resolve to NoOp or non-production providers in PRODUCTION.
  - Lifecycle: telemetry first, then security-critical, then the rest; rollback on REQUIRED
    failure; timeouts; idempotent stop; health aggregation.
  - Fail-safe NoOp/dev providers. There are no NoOps for authentication, guardrails, quota or audit.
- `panasa_runtime_core.telemetry`: `BasicTelemetryProvider` on standard-library logging.
  - Always bound; replaceable through the Registry; falls back automatically if a replaced
    OPTIONAL provider fails to start.
  - Records execution ids, timing and errors. Errors carry type and code only, never the
    message or traceback.
  - Allowlisted keys plus safe value shapes; credential-prefixed values are dropped.
- Tests: registry, telemetry, lifecycle, discovery, NoOp contract, registry boundaries,
  frozen-container structural check.

Follow-up (Phase 2 review)
- Safe WARNING `telemetry.fallback` (ids and reason code only) when a full telemetry provider
  fails to start and basic telemetry takes over; telemetry health reports DEGRADED
  `telemetry_fallback_basic`. `BasicTelemetryProvider.warn()` added (outside the Protocol).

No contract or error-code changes. No new dependencies.

## 0.1.1 — contract 1.0.0-draft.2 (P0 Phase 1.1, contract hardening)

Security fixes from `docs/architecture/P0_PHASE1_REVIEW.md`. Draft contract; no frozen
consumers. Legacy deployed-agent wire contracts unchanged (legacy-parity tests pass).

Changed (contract-tightening)
- F-1: `model_copy(update=...)` re-validates; copies can no longer violate validators.
- F-2: `model_construct` disabled on every contract.
- F-3: dict/list fields deep-frozen (`FrozenDict`, `FrozenList`), including defaults
  (`validate_default=True`). Serialisation unchanged.
- F-4: `Credentials` rejects mask-only tokens, so a masked dump cannot be loaded back.
- F-6: `tool_call_digest(call)`; `PendingReview`/`ReviewDecision` carry `tool_call_digest`
  (required for, and only for, TOOL_APPROVAL); `ReviewDecision.kind` is now required;
  `approved_call_matches(decision, call)` is the execution gate; `HITLRequest.tool_call`
  is allowed only for TOOL_APPROVAL.
- Identity: `SecurityContext.issue(...)` is the only construction path. Direct construction,
  deserialization, copy-with-update, `model_construct` and pickling are rejected.
  `MemoryScope` likewise cannot be deserialized, copied with changes or pickled (F-5 rule).

Added
- Contract kits: `check_hitl_binds_tool_call`, `check_hitl_cross_tenant_refused`,
  `check_state_cross_tenant_refused` (F-7); reference `InMemoryStateProvider`.
- Regression tests: `test_f1_*`, `test_f2_*`, `test_f3_*`, `test_f4_*`, `test_f6_*`,
  `test_f7_*`, `test_identity_integrity.py`.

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
