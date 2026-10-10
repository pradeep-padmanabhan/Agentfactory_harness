# Runtime Core 0.4.2 — security hardening (G1–G4) and production integration requirements

> Status: **IMPLEMENTED 2026-10-10, awaiting architecture review.** Package `0.4.2`, contract `1.0.0-draft.6`.
> Approval: "Runtime Core 0.4.2 Approval" (2026-10-10): G1–G3 fixes, broken-engine regression test, key-retention policy (G4), integration requirements.
> Source: 0.4.1 verification report (gaps G1–G4). Branch `p0/core-042-hardening` from `p0/core-041-security` @ `8e90a93`.
> Out of scope (unchanged): Agent Harness, LangGraph adapter (P4-D2 conditional on the MPL-2.0 legal review).

## 1. Fixes

| Gap | Fix | Where | Regression tests |
|---|---|---|---|
| **G1** pin-only definition could reach a PRODUCTION engine when `load_runtime_definition` was bypassed | `StepContext` (the only way an engine receives a definition) refuses a definition that is not executable in the environment resolved by the Capability Registry: no activation in PRODUCTION (`activation_required`), signed environment ≠ resolved environment, activation ≠ definition, activation past `not_after` (re-checked on every `run`/`resume`). The environment comes from registry-issued `ResolvedCapabilities` (type-checked, token-guarded) and is cross-checked against the customer-signed record; `StepContext` has no environment argument. The security context must belong to the definition's tenant/agent | `framework/engine.py` | `tests/security/test_g1_execution_boundary.py` |
| **G2** `HmacSubjectBinder` could be pickled/copied, exposing key bytes | `ProtectedKeyMaterial` mixin: pickling (all protocols), copy, deepcopy refused; redacted repr. The binder inherits it, is immutable, and refuses any key ring that does not declare the same protection | `contracts/subject.py` | `tests/security/test_g2_key_material_protection.py`; `testing.key_ring_kit` |
| **G3** resume bound the version label only | `ExecutionState.definition_hash` (required). `run` refuses an initial state whose version, hash or settings differ from the context; `resume` refuses (`CheckpointError`) any version, hash, settings, run-id or sequence mismatch before claiming or executing a step | `contracts/execution.py`, `contracts/common.py` (`DefinitionHash`), reference engine, engine kit | `tests/security/test_g3_definition_hash_binding.py`; engine kit `check_engine_run_identity_bound` + same-version/other-hash resume case |
| Kit gap | Broken engines that skip the version+hash, hash, or settings check (run and resume) are caught; skipping only the version is still safe because the hash covers it | `tests/contract/test_engine_kit.py` | 6 broken-engine cases + 2 defence-in-depth cases |
| **G4** key retention not tied to approval expiry | §2 below | `contracts/subject.py`, `contracts/audit.py`, `contracts/hitl.py` | `tests/security/test_g4_key_retention.py` |

**Residual (documented, not a code gap):** outside PRODUCTION a pin-only definition is accepted, and the resolution environment is chosen by the deployment's bootstrap. A production deployment that mis-declares itself DEVELOPMENT/TEST could run pin-only definitions; a production-signed activation would still be refused there (`environment_mismatch`). Requirement I-9 (§3) closes this operationally.

## 2. Subject-key retention policy (G4, approved)

A key version is **current** until a rotation supersedes it. A superseded version stays usable for `matches` for the ring's declared `retention_period()`, then **expires**. `HmacSubjectBinder(keys, retention=policy)` refuses a ring whose retention is shorter than:

```
minimum_retention = max(max_approval_lifetime + max_resume_window, max_checkpoint_lifetime) + safety_margin
```

| Parameter (`KeyRetentionPolicy`) | Default | Bound | Meaning |
|---|---|---|---|
| `max_approval_lifetime` | 720 h (platform maximum `MAX_APPROVAL_TIMEOUT_HOURS`) | > 0, ≤ 720 h | Longest HITL approval lifetime any agent in the deployment may request (`covers_approval_timeout(hours)`) |
| `max_checkpoint_lifetime` | 720 h | > 0 | How long a paused checkpoint is kept and may be resumed |
| `max_resume_window` | 24 h | ≥ 0 | Time between a human decision and the resume call that consumes it |
| `safety_margin` | 7 days | ≥ 24 h | Clock skew, retries, operational delay |

With defaults the minimum retention is 912 h (38 days).

Rules:

1. **Rotation never invalidates a legitimate paused run:** every version is retained for at least `minimum_retention` after it stops being current; further rotations do not shorten it. The current version never expires.
2. **Explicit revocation only:** `revoke_subject_key(ring, version, audit=…, revoked_by=…, reason_code=…)` takes effect first, then writes `subject_key.revoked` (`key_version`, `reason_code`; no key material). An audit failure is raised to the operator but never undoes the revocation. The current version cannot be revoked (rotate first). Paused runs bound under a revoked version can no longer resume.
3. **Fail closed:** expired, revoked, unknown or too-short keys never match; resume is refused with `AuthorizationError` before any step runs.
4. The approval lifetime requested by any agent (definition `HITLSettings.timeout_hours`, `HITLRequest.timeout_hours`) must be covered by the deployment policy (I-6).

## 3. Production integration requirements (confirmed)

| # | Requirement | Owner | Deferred test |
|---|---|---|---|
| I-1 | Factory save and artifact build call `validate_tool_registry` against the live tool registry; any ERROR blocks save/build; grandfathering only for legacy projections; the result is recorded with the artifact that the customer then signs | control plane | DT-27 |
| I-2 | Production activation uses a real customer-controlled `SignatureVerifier` (asymmetric, customer KMS/HSM keys, `is_production_grade=True`); the runtime holds public keys only; the HMAC test verifier stays refused in PRODUCTION | cloud adapters + customer approval workflow | DT-24 |
| I-3 | Production HMAC subject keys come from an approved customer secret store: random, ≥ 32 bytes, versioned, cached ≤ 5 min, never logged; the ring adapter inherits `ProtectedKeyMaterial`, implements `retention_period()` and `revoke()`, and passes `testing.key_ring_kit.run_key_ring_kit`; revocation goes through `revoke_subject_key` | cloud adapters + agent-harness | DT-30 |
| I-4 | State: atomic compare-and-set on `Checkpoint.sequence` (e.g. DynamoDB conditional write) and tenant/agent-scoped load; encrypted checkpoint payload store | state-engine | DT-12 |
| I-5 | HITL: enforces approval expiry (returns `EXPIRED` after `expires_at`) and single-use claim; a resume is consumed once | hitl module | DT-05 |
| I-6 | The Harness caps every HITL request timeout and checkpoint TTL to the deployment `KeyRetentionPolicy` (`covers_approval_timeout`, `max_checkpoint_lifetime`) and refuses a definition whose `timeout_hours` it does not cover | agent-harness | DT-32 |
| I-7 | Real providers (State, HITL, Tools, Memory, Quota, Catalog, key ring) pass their contract kits; the LangGraph adapter passes `engine_kit.ALL_CHECKS` | each package CI | DT-05, DT-08, DT-10, DT-11, DT-12, DT-29, DT-30 |
| I-8 | The Agent Harness never places `StepContext`, `SubjectBinder`, key-ring objects or `RunState.subject_binding` into LLM prompts, tool arguments, telemetry or audit attributes | agent-harness | DT-31 |
| I-9 | The Harness bootstrap takes the runtime environment from deployment configuration (`RuntimeConfig.from_env`), never from request input; production templates set PRODUCTION and use `load_runtime_definition` | agent-harness + deployment templates | DT-26 |
| I-10 | HIGH and DESTRUCTIVE operations require HITL and State (`to_requirements` makes both REQUIRED; the registry fails closed if either is unavailable) | runtime-core (done) + Harness | DT-03 |

## 4. Contract changes (draft.6)

- `StepContext`: rejects non-executable definitions (G1); `capabilities` must be `ResolvedCapabilities`.
- `ExecutionState.definition_hash` required; `DefinitionHash` defined in `contracts.common` (re-exported by `config.artifact`).
- `SubjectKeyRing.retention_period()`; new `RevocableSubjectKeyRing`, `KeyRetentionPolicy`, `ProtectedKeyMaterial`, `revoke_subject_key`; `HmacSubjectBinder(keys, *, retention)`.
- `AuditEventType.SUBJECT_KEY_REVOKED = "subject_key.revoked"`; `contracts.hitl.MAX_APPROVAL_TIMEOUT_HOURS`.
- Legacy configuration hash and legacy audit/result values unchanged.
