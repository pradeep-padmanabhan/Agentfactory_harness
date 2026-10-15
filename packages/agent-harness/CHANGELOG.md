# Changelog — panasa-agent-harness

## 0.8.1 — H-6 orchestrator refusal (2026-10-15)

Added
- Fail-closed refusal of `orchestrator` definitions until the orchestration path exists:
  start-up refuses (`HarnessStartupError(['orchestration_not_available'])`, audited
  `agent.activation_refused`); resume of a run whose original definition is an
  orchestrator refuses (`ResumeRefusalReason.ORCHESTRATION_NOT_AVAILABLE`, audited
  `run.resume_refused`, the review claim is not burnt); new runs refuse defensively
  (`OrchestrationUnavailableError`). Never a fallback to single-agent execution.
  Single-agent execution is unchanged.

## 0.8.0 — H-5 run identity (2026-10-14)

Breaking
- `LoopRequest` has no `run_id`: the Harness generates every run id (128 random bits,
  `run-<32 hex>`) and returns it in `LoopResult`. A caller-supplied `run_id` is refused.

Added
- `run_identity`: `new_run_id`, `ledger_run_ref`. The spend-ledger reference is a
  domain-separated HMAC-SHA256 bound to tenant, agent and run, derived from the current
  customer subject key (`lr1-v<version>-<hex>`), computed once at run start and stored in the
  checkpoint (stable across resume, restart and key rotation). `HarnessRuntime.ledger_run_ref`
  fails closed without a usable key.

Changed
- Model options carry `run_ref` instead of `run_id` (internal: gateway ledger only, never
  forwarded to a provider). Audit and telemetry contracts unchanged (they keep `run_id`).

## 0.7.1 — Phase 5 MG-B2 support (2026-10-14)

Added
- `options["run_id"]` on every model request (an identifier for the model gateway's
  per-run local spend limit; adapters never forward it).
- `ModelReplyRejectedError(usage)`: a billed but unusable reply (unknown tool name,
  malformed tool input). The Harness reconciles the usage once, then fails the run.

## 0.7.0 — Phase 5 MG-B1: model-gateway integration (2026-10-14)

Runtime Core `0.4.8` (unchanged).

Added
- H-1: `PANASA_DEPLOYMENT_TARGET` (`local`/`panasa_aws`/`customer_aws`) and
  `PANASA_MODEL_MODE` (`mock`/`bedrock`). PRODUCTION requires both, and refuses `local`
  and `mock`. TEST refuses `bedrock`. Outside production, `mock` requires `local`.
  Development/test default to LOCAL_MOCK.
- H-2: every `ModelRequest` carries the definition's model selection (provider, model id,
  temperature, top_p, max_tokens, stop sequences, optional timeout/retries/fallback).
  `ModelReply.route_pin` is stored on the first call and sent back as
  `options["model_pin"]` on every later call, including after a resume; a changed pin
  fails the run (`model.route_pin.mismatch`) after its usage is accounted.
- H-3: PRODUCTION refuses an engine factory that does not declare
  `production_grade = True`, and any model gateway that declares `local_test_only`.
- H-4: `CostEstimatingGateway.estimate_max_cost`. The hold is
  `max(fixed reservation, estimate)`. An unknown estimate (`None`, error, non-number,
  negative) refuses the call before any hold or model call.
- `ModelBillingUncertainError`: the hold is kept (never released or reconciled
  automatically), with a `quota.reconciliation.deferred` audit (`billing_uncertain`) and a
  `quota_billing_uncertain` alert; the run fails.
- `arguments.check_tool_arguments`: a fail-closed JSON Schema subset. Every tool call is
  validated against its binding's `input_schema` before HITL and execution. Invalid
  arguments (`invalid_tool_arguments`) and unsupported schemas (`tool_schema_unsupported`)
  are denied and audited (`tool.denied`).

Changed
- `RunControls.reserve(amount_usd=None)`.

## 0.6.1 — compromised-key rejection (2026-10-12)

Runtime Core `0.4.8`.

Added
- Trust-anchor documents accept `revoked_key_ids`: compromised or retired customer keys are
  never trusted, even while still listed (revocation wins); revoking every anchor refuses
  the document. `AsymmetricSignatureVerifier.revoked_key_ids`, `key_algorithms()`.

## 0.6.0 — Phase 4A.4-b provider-neutral composition (2026-10-12)

Runtime Core `0.4.7` / contract `1.0.0-draft.10`.

Added
- `composition`: `ProviderFactory`, `ProviderBundle`, `ProviderRegistration`,
  `ProviderConfigurationError`, `bundle_problems`, `compose_harness`. PRODUCTION refuses a
  missing mandatory provider or security dependency, any provider or dependency declared not
  production-ready, a non-customer-anchored verifier, a mismatched registration, a provider
  for another contract version and an unresolvable capability (codes only).
- `clock`: `TimeReference`, `ClockDriftMonitor` (CS-1 alarm above 1 s; never refuses).
- `controls.QuotaSafety`: an untyped reconciliation reply is a contract violation — the hold
  is kept, the usage recorded for replay, `quota_contract_violation` alerted,
  `quota.contract_violation` audited, and every further reservation and new run on this
  process is refused until restart. Deferred reconciliations are audited
  (`quota.reconciliation.deferred`). Operator replay refuses untyped replies.

Changed (intentional)
- RV-1: the authoritative activation status is read immediately before EVERY tool call (not
  only approval-gated ones). A refused check denies the call (audited `tool.denied`) and
  fails the run (`policy_blocked`); previously an approval-gated refusal denied the tool and
  let the run continue.
- A draft.8-style boolean reconciliation reply is no longer treated as a deferral.

## 0.5.1 — Core draft.10 compatibility (2026-10-12)

Runtime Core `0.4.6` / contract `1.0.0-draft.10`.

Changed
- `replay_reconciliation` requires an OPERATOR context with `quota:reconcile` for exactly the
  entry's tenant/agent (X10-5); agent principals are refused.
- Operator contexts are refused at `start`/`resume` entry, before any provider read, and by Core `StepContext`.
- Test fixtures return `KnownActivationStatus` / `UnknownActivationStatus` (X10-2).

Not yet (Phase 4A.4-b): production refusal of untyped reconciliation replies and emission of
the new `quota.*` / `subject_key.rotated` audit events; the Harness still does not call the
Context capability (Core assembly only).

## 0.5.0 — Core draft.9 integration (2026-10-12)

Runtime Core `0.4.5` / contract `1.0.0-draft.9`.

Added
- Activation status (D9-6): `HarnessDependencies.activation_status`
  (`ActivationStatusProvider`), REQUIRED in production (`activation_status_required`);
  checked at start-up and by `verify_activation_now` against the exact verified activation
  (record digest). REVOKED, UNKNOWN, unreachable, mismatched or expired → refused and
  audited. Outside production without a provider, the signed record is re-verified.
- Total model-context limit `MODEL_CONTEXT_MAX_CHARS` (optional; default Core
  `DEFAULT_MAX_CONTEXT_CHARS`); `HarnessRuntime.model_context_max_chars`.
- `controls`: `segments_to_data` / `segments_from_data` (trust kept in checkpoints; only
  memory, retrieved and plan content accepted), `render_context`, `tool_turns_of`
  (validated `ToolTurn`s), `RunControls.report_dropped`.

Changed
- Context assembly uses Core `assemble_model_context` on every model call: mandatory
  content (system prompt, user turn, tool turns) is never dropped; overflow fails the run
  (`execution_limit_exceeded`) before the model call; optional context dropped as the
  history grows is reported once and stays dropped.
- Plans are `UNTRUSTED_PLAN` (D9-1) through the context guardrail and the context; they
  never authorise a tool.
- The tool history is validated before every model call (D9-3); a model reply with
  duplicate call ids fails the run after its usage is accounted.
- `RunControls.reconcile` returns `ReconcileOutcome | None`; overruns are reported
  (`quota.reconciliation.overrun`) and counted in full by the provider (D9-7). A provider
  returning a draft.8 `bool` is treated as not reconciled (recovery + alert).
- Checkpoint data key `context` → `context_segments`; checkpoints written before this
  version resume with their already-rendered context.

## 0.4.1 — Phase 4A.3 decisions A43-1..A43-5, A43-7 (2026-10-12)

Runtime Core `0.4.4` unchanged.

Added
- `HarnessRuntime.verify_activation_now` (A43-1) before every new run, resume and
  approval-gated tool action; `ActivationRefusedError`.
- Memory delegation rule and session binding (A43-2).
- `max_tokens` on every model request; token-bound and over-hold telemetry; production
  requires `QUOTA_MODEL_CALL_RESERVATION_USD` (A43-3).
- Reconciliation retries, `PendingReconciliation`, `ReconciliationRecovery`,
  `replay_reconciliation`; production loop requires recovery and alerts (A43-4).
- Context-cap and context-block telemetry (A43-5); exception-use audit on every resume (A43-7).

## 0.4.0 — Phase 4A.3 capability integration (approved 2026-10-12)

Runtime Core `0.4.4` / contract `1.0.0-draft.8`.

Added
- `controls.RunControls`: guardrails at input, untrusted-context (memory, retrieved,
  tool results, plan) and output; legacy refusal text; budget reservation before every
  model call, release on failure, idempotent reconciliation with tokens and cost; memory
  recall/save scoped by `SecurityContext`; RAG with the definition's knowledge base;
  advisory planning; bounded untrusted context (`MAX_CONTEXT_CHARS`).
- Loop graph v2 (`prepare -> model <-> tools`); entry gate (rate limit / budget) on start
  and resume; guardrail-exception audit per run.
- `HarnessRuntime`: State and (in production) Quota always required; production guardrail
  posture (policy required; legacy exception only when active, audited);
  `model_call_reservation_usd` (`QUOTA_MODEL_CALL_RESERVATION_USD`).
- `ModelReply.cost_usd`.

Fixed
- Agents without tools could not run (State was disabled while the engine checkpoints).

## 0.3.0 — Phase 4A.2 execution loop (approved 2026-10-11)

Runtime Core `0.4.3` / contract `1.0.0-draft.7`.

Added
- `invalidation` (RP-5): `KeyInvalidation` (no key material), publisher/listener contracts,
  dedupe and already-reflected handling; `SubjectKeySecretStore.generation()` and
  `SecretStoreKeyRing.ensure_authoritative()` before every new run.
- `execution.HarnessExecutionLoop`: model ⇄ tools graph on any Core `ExecutionEngine`;
  default-deny per-operation tool authorisation; HITL for HIGH/DESTRUCTIVE/flagged
  operations with `approved_call_matches`; guarded model/tool/step/checkpoint boundaries;
  bounded iterations; safe error codes; resume under the original definition with
  pre-claim identity checks and State compare-and-set; `run.resume_refused`, tool and run
  audit events; redacted telemetry.

Changed
- `ExecutionLoop.resume(run_id, review_id, security_context)`: the decision is read from the
  HITL provider, never accepted from the caller.
- `HarnessRuntime.resume_definition` / `resume_step_context` accept draft.7 `Checkpoint`
  metadata; `HarnessRuntime.now()`; `LifetimeGuard.require_resumable` accepts a checkpoint.
- `revoke_subject_key_version` checks authoritative state before refusing to revoke the
  current version, and can publish an invalidation.

## 0.2.0 — Phase 4A.1 execution preparation (approved 2026-10-10)

Runtime Core `0.4.2` unchanged. The proposed Core draft.7 change set is a separate patch
for review (`docs/architecture/proposals/CORE_DRAFT7.patch`).

Added
- `boundaries`: `ModelRequest` (only constructor runs the isolation filter),
  `GuardedToolProvider` (arguments before, result content after), `guard_step`
  (`StepResult.data`), `GuardedPayloadStore` (only a valid `RunState` with plain-JSON `data`
  is persisted; passes the Core engine kit).
- `loop`: framework-neutral interfaces `ModelGateway`, `ModelReply`, `ExecutionLoop`,
  `LoopRequest`, `LoopResult` (no implementation).
- `resume_refusal`: `ResumeRefusalReason`, `ResumeRefusedError`/`ResumeForbiddenError`
  (subclasses of Core `CheckpointError`/`AuthorizationError`), `classify_resume_refusal`,
  `ResumeRefusal.audit_attributes`, `build_resume_refused_event`.

Changed
- `HarnessRuntime.resume_step_context` raises typed refusals with a reason and re-reads the
  key ring from the customer secret store on every resume (C4A-1 fresh check): a revocation
  on any replica blocks resumes immediately.
- ECDSA P-256 DER encoding covered by compatibility tests (C4A-4).

## 0.1.0 — Phase 4A foundation (approved 2026-10-10)

Uses Runtime Core `0.4.2` (contract `1.0.0-draft.6`) without changes to it.

Added
- Trusted deployment configuration (I-9): `RUNTIME_ENVIRONMENT` must be explicit and exact;
  `PANASA_ALLOW_PIN_ONLY` refused in production; key-retention policy from deployment
  variables (Core defaults are the safe maximum).
- `AsymmetricSignatureVerifier` / `TrustAnchor` / `load_trust_anchors` (I-3): Ed25519 and
  ECDSA P-256 (DER) over customer public keys; private keys, wrong curves and algorithm
  mismatches refused.
- `SecretStoreKeyRing` (I-6, DT-30): snapshot from the customer secret store, cache TTL at
  most five minutes, stale snapshot serves nothing; `KeyVersionState` distinguishes current,
  retained, expired, revoked and unknown; passes Core `key_ring_kit`.
- `revoke_subject_key_version` + `GuaranteedAuditSink`: durable store revocation first, then
  local effect and `subject_key.revoked`; on audit failure the event goes to a durable outbox
  with an operational alert; the revocation always stays in force.
- `LifetimeGuard` (DT-32): approval lifetimes not covered by the policy are refused;
  checkpoints past `max_checkpoint_lifetime` never resume.
- `ensure_boundary_safe` (I-8, DT-31): plain-JSON allow-list for model prompts, tool
  arguments and execution payloads; trusted runtime objects and subject bindings refused.
- `start_harness` / `HarnessRuntime` (DT-26): fail-closed start-up; step contexts only for
  capabilities resolved in the deployment environment; paused runs resume under their
  original, re-verified definition (P4-D8) or fail safely.
