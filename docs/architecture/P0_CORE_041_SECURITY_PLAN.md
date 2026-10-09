# Runtime Core 0.4.1 — security-fix plan (R4-1..R4-5, P4-D7)

> Status: **APPROVED 2026-10-09.** Package `0.4.1`, contract `1.0.0-draft.5` (D41-Q1 decided). D41-Q2..Q4 as recommended.
> Date: 2026-10-09 · Baseline: Runtime Core `0.4.0`, contract `1.0.0-draft.4` (`p0/draft4-contracts` @ `b19ca87`).
> Source: `P0_DRAFT4_REVIEW.md` §3 (findings, probe evidence); decisions of 2026-10-09 (R4-1..R4-5 open and **mandatory before Agent Harness integration**; P4-D7 approved).
> Independent of Phase 4 (the LangGraph adapter does not depend on these fixes). Must be complete before any Agent Harness integration.
> Proposed branch: `p0/core-041-security` from `p0/draft4-contracts`.

## 1. Versioning (decision D41-Q1)

R4-1, R4-3, R4-4 and R4-5 add or change public contract surface (`ProjectionOptions`, start-up API, validator, `SubjectBinder` signature). The registry matches contract versions exactly, so the contract label must change.

**Recommendation:** contract `1.0.0-draft.5`, package `0.5.0`. The approved name "0.4.1" stays the name of this fix set. Alternative: keep package `0.4.1` and contract `1.0.0-draft.5`.

## 2. Fixes

### Step 1 — R4-2: no ordinary path can forge `VerifiedDefinition` (no contract change)

| Item | Content |
|---|---|
| Change | `config/verified.py`: rename `issue_verified_definition` → `_issue_verified_definition`. Type `activation` as `VerifiedActivation \| None` (import from `config.activation`; no cycle). `config/activation.py`: the issue token stays module-private |
| Files | `config/verified.py`, `config/sources.py` (caller), tests |
| Security controls | AST architecture test: `_issue_verified_definition` and both `_ISSUE_TOKEN`s are referenced only in their defining module and in `config/sources.py`; no public name returns a `VerifiedDefinition` except the two loaders; `panasa_runtime_core.testing` (step 6) obtains definitions only through the loaders |
| Tests | Probe from the review becomes a regression test: importing a public issuer fails; constructing with any token fails; all existing `VerifiedDefinition` tests unchanged |
| Acceptance | Review probe `forge_via_issue_verified_definition` no longer possible through any public name |
| Residual | Python cannot stop a caller that deliberately imports private names. The architecture test enforces the rule across all runtime packages (DT-22) |

### Step 2 — R4-3: signed activation enforced at the production start-up boundary

| Item | Content |
|---|---|
| Change | New `config/startup.py`: `async def load_runtime_definition(config: RuntimeConfig, *, source, activation_source, verifier, audit, now) -> VerifiedDefinition`. **PRODUCTION:** requires a verifier, loads the signed record, `verify_activation`, `load_active_definition`. Any failure → `ActivationVerificationError` **and** an `agent.activation_refused` audit event (reason codes only). **DEVELOPMENT/TEST:** the signed path is preferred; the pin-only path is allowed and logged (D41-Q3). Guard `require_verified_activation(verified, environment)` raises in PRODUCTION when `verified.activation is None` (for any caller holding a `VerifiedDefinition`) |
| Files | `config/startup.py` (new), `config/__init__.py`, tests |
| Security controls | The single start-up entry point; the Harness must use it (DT-22, DT-26); refusal is audited; no secret or record value in errors or audit |
| Tests | PRODUCTION: missing verifier / record / invalid signature / environment mismatch → refused and audited; pin-only definition rejected by the guard; DEV: pin-only allowed and logged; audit event has only allowed attributes |
| Acceptance | Review probe `pin_only_load_without_activation_possible` is refused at the production boundary; DT-26 runtime-core part done |

### Step 3 — R4-4: registry checks for Factory-created and migrated agents

| Item | Content |
|---|---|
| Change | New `validate_tool_registry(definition, resolver, *, grandfathered_legacy: bool, as_of) -> tuple[ValidationProblem, ...]`. For every operation of every ALLOW policy: resolve `registry_tool_id` (`resolve_tool_registry`), echo check, the entry's `operation` must equal the policy operation, status APPROVED (DEPRECATED only if grandfathered, with a warning), `effective_risk ≥ registry risk_level`, `data_scope` within `allowed_scopes`. Operations without a registry entry are valid only under an active migration exception (grandfathered only). Resolver errors fail closed (`resolver_failed:tool_registry`) |
| Where enforced | Factory save and artifact build (control plane, DT-27). The runtime does not re-query the registry (D3: no Factory tables at runtime); the customer-signed activation binds the validated definition |
| Files | `config/validation.py`, `config/__init__.py`, tests |
| Security controls | Same rules for Factory-created and migrated agents; fail closed |
| Tests | Factory definition with an unknown, rejected, deprecated (non-grandfathered), operation-mismatched or under-floor `registry_tool_id` → error; scope outside allowlist → error; valid definition → no errors; legacy-projected definitions pass the same validator |
| Acceptance | Review probe `factory_def_with_unverified_registry_id_valid` is caught by the validator |

### Step 4 — R4-1: exact approved operations pinned; registry additions never expand permissions

| Item | Content |
|---|---|
| Change | `ProjectionOptions.legacy_operation_grants: Mapping[ToolName, tuple[OperationName, ...]]` (required, may be empty), taken from the customer-confirmed migration report. Rules: (a) a legacy tool with the single `invoke` operation is unchanged; (b) for a multi-operation connector, a legacy ALLOW policy covers **exactly** the granted operations; with no grant it covers none, so the policy is dropped with warning `legacy_policy_needs_operation_confirmation` and the tool stays denied; (c) a granted operation that is not registered → problem `grant_for_unregistered_operation`; (d) operations registered later are never added unless the customer grants them in a new, approved projection. The report lists every operation granted per policy |
| Files | `config/legacy_adapter.py`, `config/__init__.py`, test `FakeCatalog`, tests |
| Security controls | Permissions are pinned by explicit grants plus the definition hash plus the signed activation; the registry state alone never grants anything |
| Tests | The review probe (register `delete_project`, re-project) → `delete_project` **not** granted; grants honoured exactly; empty grants on a multi-operation connector → denied with warning; unregistered grant → error; single-`invoke` tools unchanged; 300-configuration fuzz still hash-identical |
| Acceptance | DT-25 runtime-core part done |

### Step 5 — R4-5: no cross-user run correlation or disclosure

| Item | Content |
|---|---|
| Change | `SubjectBinder.bind(security_context, run_id) -> SubjectBinding \| None`, with binding = HMAC(customer key, version, run_id ‖ subject). Different runs of one user get unrelated values. `DENIED_ATTRIBUTE_PHRASES` gains `subject_binding` (audit), and the telemetry redaction denies it too, so bindings never appear in audit or telemetry attributes |
| Files | `contracts/subject.py`, `contracts/audit.py`, `telemetry/redaction.py`, engine kit / reference engine (binding per run), tests |
| Security controls | Checkpoints hold only per-run bindings; no attribute path discloses them |
| Tests | Two runs of the same user → different bindings (test binder); same run → identical on resume; audit/telemetry attribute keys containing `subject_binding` rejected; engine kit unchanged in behaviour |
| Acceptance | Review probe `same_binding_in_every_run_of_same_subject` → false |
| Note (D41-Q4) | The LD-3 audit attribute `subject_hash` deliberately stays per tenant, so investigators can follow one user's actions inside the customer's access-controlled audit store. Changing that is part of the LD-3 decision, not this fix |

### Step 6 — P4-D7: `panasa_runtime_core.testing`

| Item | Content |
|---|---|
| Change | Move the engine kit, reference engine, in-memory `StateProvider`/`CheckpointPayloadStore`, the HMAC test `SignatureVerifier`, the test `SubjectBinder` and the contract kits from `tests/` into `src/panasa_runtime_core/testing/`. No pytest import (kits raise `ContractViolationError`); pydantic-only |
| Security controls | Architecture test: no non-testing module of runtime-core (or, later, the Harness or adapter source) imports `panasa_runtime_core.testing`. Test doubles stay refused in PRODUCTION (`is_production_grade = False`; registry non-production rule). The package obtains `VerifiedDefinition` only through the loaders (R4-2) |
| Tests | Existing kit tests import from the new location; the import-boundary test covers `testing`; `uv tree --no-dev` stays pydantic-only |
| Acceptance | The adapter (Phase 4) can run `panasa_runtime_core.testing.engine_kit.ALL_CHECKS` without importing runtime-core's `tests` package |

### Step 7 — Version, changelog, gates

Contract `1.0.0-draft.5` (D41-Q1); CHANGELOG; full suite, mypy strict, ruff, import boundary, secret scan; the 300-configuration legacy fuzz; the review probe re-run (all five findings refuted).

## 3. Decisions for approval

| ID | Question | Recommendation |
|---|---|---|
| D41-Q1 | Version label | **DECIDED:** contract `1.0.0-draft.5`, package `0.4.1` |
| D41-Q2 | Source of legacy operation grants | Customer-confirmed per tool in the migration report; required option with no default; empty means no multi-operation permissions |
| D41-Q3 | Pin-only loading outside production | Allowed in DEVELOPMENT/TEST only, logged; never in PRODUCTION |
| D41-Q4 | LD-3 audit `subject_hash` | Stays per tenant (investigations); per-run bindings apply to checkpoints; final under the LD-3 decision |

## 4. Acceptance (whole fix set)

1. All five review probes refuted by regression tests.
2. Existing tests pass, with changes only for the approved signature changes.
3. Legacy hashes unchanged (fixtures + 300-configuration fuzz).
4. pydantic-only; no new dependency; mypy strict, ruff and format clean.
5. DT-25, DT-26 and DT-27: runtime-core parts done; DT-22: architecture tests extended. The Harness and control-plane parts stay open.
6. Old project unchanged; no push or merge.

## 5. Implementation note — safe HMAC key handling for R4-5 (2026-10-09)

Approved requirement: "per-run subject binding and safe HMAC key handling". Key rotation makes a precomputed binding insufficient: after rotation, the current key version differs from the version stored in a paused run's binding. Implementation therefore:

- `SubjectBinder.bind(security_context, run_id)` creates a binding with the **current** key version, and `SubjectBinder.matches(security_context, run_id, stored)` re-computes with the **stored** version (constant-time comparison). A retired or missing key version fails closed: no match, so the resume is refused safely.
- `StepContext` carries the `SubjectBinder` (not a precomputed value), and the engine calls `bind` at run start and `matches` on resume. This is a draft.5 engine-contract change; the engine kit is updated accordingly.
- Core provides `HmacSubjectBinder` (standard-library `hmac`/`hashlib`, no dependency) over a `SubjectKeyRing` Protocol, which the customer secret-store adapter implements:
  - keys of at least 32 bytes;
  - versioned;
  - never logged, never in `repr`, never in errors.
- The HMAC input is length-prefixed and covers domain, tenant, agent, run id and subject, so a binding cannot be replayed across tenants, agents or runs.
