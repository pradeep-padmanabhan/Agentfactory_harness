# Phase 6 — Authenticated runtime delegation (minimum secure vertical slice)

**Status:** implemented on branch `p0/runtime-delegation-slice`, not pushed or merged. Stopped for architecture review before the full orchestrator graph.
**Scope:** one pinned orchestrator delegates one request to one pinned specialist. Each runs in its own runtime and Harness instance. H-6 is **not** lifted.
**Contract:** Core `1.0.0-draft.11` (`P0_CORE_DRAFT11_DELEGATION_PROPOSAL.md`). Core `0.5.1` adds what this slice needed (§4).

## 1. Packages

| Package | Version | Change |
|---|---|---|
| `panasa-agent-runtime-core` | 0.5.0 → **0.5.1** | Checkpoint-metadata lineage (engine writes and verifies it, plus an engine-kit check); `DelegationLedger.lookup` and origin binding; `ASSEMBLABLE_TRUST` |
| `panasa-agent-harness` | 0.8.2 → **0.9.0** | Delegation issuer, receiver, delegated-run grant, signer protocol; loop narrowing and resume lineage checks |
| `panasa-providers-local` | 0.3.1 → **0.4.0** | SQLite nonce cache and ledger, agent registry, Ed25519 key-file signer, in-process JSON transport |
| `panasa-model-gateway` | 0.2.1 → 0.2.2 | Pins only |
| `panasa-providers-aws` | 0.3.2 → 0.3.3 | Pins only |

New third-party dependencies: none. `providers-local` now declares `cryptography==50.0.0` directly; it was already a pinned Harness dependency.

## 2. Design

```
initiator ──► DelegationIssuer (orchestrator runtime; issues only, H-6 refuses its runs)
                 │  re-verify own activation · resolve APPROVED specialist pin
                 │  stable dk1 key · fresh nonce · sign (customer key) · audit requested
                 ▼
          transport (JSON bytes; the parent SecurityContext never crosses)
                 ▼
          DelegationReceiver (specialist runtime)
                 │  Core verify_delegation_assertion (13 ordered checks)
                 │  issuer pin APPROVED with exact hash · ledger begin (key + digest + origin)
                 │  SecurityContext issued HERE: SERVICE principal, delegation:invoke scope
                 │  effective authority = grant ∩ acceptance ∩ initiator ∩ exposed (no DESTRUCTIVE)
                 ▼
          HarnessExecutionLoop.start_delegated (the specialist's own Harness: guardrails,
          quota, tool policy, argument validation, HITL, checkpoints, audit)
```

**Parent side** (`agent_harness.delegation_issuer`)
- `start_delegation_issuer_runtime` applies every `start_harness` check (activation, lifetimes, guardrail posture, subject keys) but accepts only a **pinned** orchestrator.
- The handle can never run the orchestrator: `step_context` and `resume_definition` keep the H-6 refusal.
- `ParentRun` is token-guarded, so callers cannot forge the initiator's authority.
- Delegation keys are HMAC-derived from the subject key for (tenant, agent, parent run, step, index). A retry is therefore never a second delegation.
- Every request (delegate, status, cancel) gets a fresh assertion and nonce. The assertion lives 60 s, within the 120 s maximum.
- Lost requests or replies return `FAILED/specialist_unavailable` and are safe to retry with the same key.

**Specialist side** (`agent_harness.delegation_receiver`, `agent_harness.delegated_run`)
- Verification runs first, then the issuer check, then idempotency. Nothing executes on refusal.
- The `DelegatedRunGrant` is token-guarded and built only from verified claims. It carries the lineage, the parent's service principal and the effective authority.
- The loop stores the authority in run state and narrows tool exposure at every step (prepare, model, tools). This survives pause and resume.
- `status` resumes a paused delegated run **once**, and only after the specialist's own human review is decided.
- `cancel` marks a pending delegation cancelled. Terminal outcomes never change.
- Results above 32,000 characters are rejected (`output_too_large`), never truncated.

**Loop rules** (`agent_harness.execution`)
- A context holding `delegation:invoke` can never use `start`; delegated runs go only through `start_delegated`.
- On resume, all of the following are refused with `delegation_mismatch`:
  - checkpoint-metadata lineage that differs from the payload's;
  - a delegated run resumed by anyone other than its verified parent principal;
  - a normal run resumed by a delegated context.

**Local providers** (`panasa_providers_local.delegation`)
- Durable SQLite nonce cache and ledger (`BEGIN IMMEDIATE`).
- `LocalAgentRegistry`, which records the exact stored artifact hash on approval and supports revocation.
- `LocalDelegationSigner`, an Ed25519 key file that is never production grade.
- `LocalDelegationTransport`, which routes by exact audience pin over JSON bytes.

## 3. Security evidence

Harness tests are in `tests/security/test_delegation_slice.py`; local tests in `providers-local/tests/test_delegation_local.py`; Core tests in `tests/security/test_draft11_runtime_slice.py`.

| Acceptance criterion | Evidence |
|---|---|
| Correct pinned specialist executes once | `test_pinned_specialist_executes_once_with_lineage` (one model call, lineage in checkpoint metadata); `test_specialist_runs_under_a_scoped_service_principal`; local `test_local_mock_delegation_end_to_end_without_aws` |
| Forged or expired assertions fail | `test_claims_altered_after_signing_are_refused`, `test_signature_from_another_key_is_refused` (wrong key and unknown key id), `test_revoked_delegation_key_is_refused`, `test_expired_assertion_is_refused` |
| Wrong tenant, version, hash or audience fails | `test_wrong_tenant_version_hash_or_audience_is_refused` (4 cases), `test_issuer_hash_must_be_the_approved_orchestrator`, `test_unapproved_specialist_is_never_contacted`, `test_unapproved_orchestrator_is_refused_by_the_specialist`, local `test_revoked_specialist_approval_is_refused_before_sending` |
| Replayed nonces fail | `test_replayed_assertion_is_refused_and_does_not_execute`; local `test_restart_never_re_executes_or_re_admits` (the nonce stays durable across a specialist restart) |
| Repeated delegation keys return the original outcome without re-execution | `test_repeated_key_returns_original_outcome_without_re_execution` (fresh nonce each time, one execution); local restart test |
| Same key with changed body fails | `test_same_key_with_changed_body_is_a_replay_conflict`, `test_body_tampered_in_transit_is_refused` |
| Unauthorized or destructive tools fail | `test_default_ceiling_exposes_only_medium_or_lower_tools` (not exposed to the model and denied at execution), `test_destructive_is_never_exposed_even_with_every_high_condition` |
| Effective permissions only narrow | `test_effective_permissions_only_narrow` (7 cases: each missing HIGH condition, operation subsets, unknown operations); `test_high_risk_delegation_still_requires_the_specialists_hitl`, `test_rejected_review_never_runs_the_tool` |
| Cross-tenant runtime access fails | `test_another_tenants_key_cannot_reach_this_tenant` (`tenant_mismatch`), the tenant case above (`issuer_mismatch`), `test_a_delegated_context_cannot_start_a_normal_run`, `test_status_from_another_parent_run_learns_nothing` |
| Specialist output cannot become trusted system instructions | `test_specialist_output_cannot_become_system_instructions` (UNTRUSTED_AGENT segment; refused as system; assembled only as untrusted), `test_oversized_specialist_output_is_rejected_not_truncated`; Core `test_specialist_output_is_assemblable_but_never_providable` |
| Checkpoint lineage cannot be forged or changed on resume | `test_checkpoint_lineage_cannot_be_changed_on_resume` (forged and removed metadata: refused, audited `delegation_mismatch`, tool never runs), `test_a_normal_caller_cannot_resume_a_delegated_run`, `test_request_input_can_never_set_lineage`; Core engine-kit `check_engine_checkpoint_lineage_bound`, which catches engines that do not write lineage and engines that do not verify it |
| Parent and specialist audit events are correlated | `test_parent_and_specialist_audit_events_are_correlated` (same `delegation_key`, `root_run_id`, `correlation_id`, `parent_run_id`, `depth`; no request or answer text in any attribute), `test_refusals_are_audited_with_typed_codes` |
| Network failures and retries do not duplicate execution | `test_network_failure_and_retry_never_duplicates_execution` (lost request and lost reply), `test_concurrent_retries_execute_once` |
| Local test execution works without AWS credentials | providers-local `conftest` removes every AWS variable and blocks the network; the delegation tests also block `panasa_providers_aws`, `boto3` and `botocore` imports |
| H-6 not lifted | `test_h6_still_refuses_the_orchestrator_itself`; Harness `test_h6_orchestrator_refusal.py` unchanged and passing |
| Production gating | `test_production_refuses_non_production_signers_and_missing_issuer_checks`, `test_issuer_runtime_requires_a_pinned_orchestrator` |
| Durable local providers pass the draft.11 kit | `test_sqlite_nonce_cache_passes_the_kit`, `test_sqlite_ledger_passes_the_kit`, `test_local_trust_domain_is_tenant_bound` |

## 4. Core 0.5.1 additions (for contract review)

1. **`Checkpoint.lineage`.** Optional metadata, omitted for root runs, so root checkpoints stay byte-identical to draft.10.
   - The reference engine writes it and refuses a resume whose metadata lineage differs from the payload's.
   - New engine-kit check `check_engine_checkpoint_lineage_bound`; the LangGraph adapter must pass it.
2. **`DelegationLedger.lookup(..., origin)`.** `begin` gains an `origin` argument (`delegation_origin(claims)`: the issuer pin plus the root and parent run ids).
   - Status and cancel carry no body, so lookups are bound to the origin. A different origin is CONFLICT on `begin` and gets no answer from `lookup`.
   - **This changes the 0.5.0 protocol signature.** No production adapter exists yet.
3. **`ASSEMBLABLE_TRUST`** (`OPTIONAL_TRUST` ∪ `UNTRUSTED_AGENT`).
   - `assemble_model_context` and `DroppedContext` accept specialist output as optional, untrusted context.
   - Context providers still propose `OPTIONAL_TRUST` only.

## 5. Remaining gaps

| # | Gap | Effect today | Planned |
|---|---|---|---|
| G1 | The parent run is in-memory (`ParentRun`); the orchestrator has no checkpoint while H-6 holds | After a parent process restart, the parent cannot retry or poll its earlier delegations with the same key. The specialist still never executes twice | Orchestrator graph milestone |
| G2 | A key admitted (NEW) whose result was never recorded (specialist crash mid-run) stays "in progress" | Retries get `specialist_unavailable` indefinitely; never a duplicate execution | Lease plus recovery from the child run |
| G3 | `DelegationUsage` is not populated (the loop does not return token, cost or step counts) | Results report zero usage; nothing reconciles against the tree | Run-tree spending milestone |
| G4 | No network transport: in-process JSON transport only | Separate Harness instances, but in one process | Runtime HTTP API (needs the FastAPI/uvicorn dependency review) |
| G5 | No production adapters: KMS signer, durable nonce cache, ledger and registry for AWS | Production refuses (local signer not production grade; receiver needs an issuer resolver) | Production providers milestone |
| G6 | Single hop only | The issuer refuses delegated initiators; nested orchestrators are refused | Orchestrator graph milestone |
| G7 | `cancel` does not withdraw the specialist's own pending human review | The review can still be decided, but the run is never resumed (status returns CANCELLED) | Decide cancel semantics |
| G8 | Status-driven resume is pull-only | The parent must poll after a human decision | WAITING_ON_SPECIALISTS coordination (deferred) |
| G9 | A non-string specialist answer is serialised to JSON text | Bounded by 32,000 characters like any answer | Output-schema handling in the graph milestone |
| G10 | In local modes activation is pin-only; the agent registry approval stands in for activation | Development only | Signed activation in production as today |

## 6. Architecture decisions needed before the full orchestrator graph

1. **Parent durability (G1).** Checkpoint the orchestrator run through the normal engine, which means designing the conditions for lifting H-6. Or keep a separate parent delegation journal.
2. **In-flight recovery (G2).** Lease length; whether the specialist may report the child run's terminal state from its checkpoint for an unrecorded key.
3. **Transport.** Approve the HTTP framework pins; transport authentication (mTLS between runtimes vs. assertion-only over TLS); the assertion header format.
4. **Specialist output under context limits.** May an `UNTRUSTED_AGENT` segment be dropped (reported) when the parent context is full, as `ASSEMBLABLE_TRUST` allows today? Or must the run fail?
5. **Cancel semantics (G7).** Should cancel also expire the specialist's pending review?
6. **Origin binding.** Accept the `DelegationLedger.begin/lookup(origin)` signature change in the approved contract.
7. **Usage reporting (G3).** What specialists report (tokens, cost, steps) and how the parent reconciles it against the tree budget.
8. **Production keys.** The KMS key layout per tenant trust domain, and its rotation and revocation runbook.
