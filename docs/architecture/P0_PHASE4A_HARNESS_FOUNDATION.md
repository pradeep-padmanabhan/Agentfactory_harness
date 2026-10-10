# Phase 4A — Agent Harness foundation and security integration

> Status: **IMPLEMENTED 2026-10-10, awaiting architecture review.** Not a production deployment approval.
> Branch `p0/phase4a-harness-foundation` from `p0/core-042-hardening` @ `fafa930`. Package `panasa-agent-harness 0.1.0` on Runtime Core `0.4.2` / contract `1.0.0-draft.6` (Runtime Core unchanged).
> Scope (approved): I-3, I-6, I-8, I-9; DT-26, DT-30, DT-31, DT-32. Out of scope: LangGraph adapter, execution loop, Factory save/build integration (DT-27).

## 1. Components

| Module | Requirement | Behaviour |
|---|---|---|
| `deployment` | I-9 | `RUNTIME_ENVIRONMENT` must be present and exactly `production`/`development`/`test` (no trimming, no case folding, no default). `PANASA_ALLOW_PIN_ONLY` is refused in production and must be `true`/`false` elsewhere. Retention variables (`SUBJECT_KEY_*_HOURS`) are integers; absent values take the Core defaults (the safe maximum). All problems reported by variable name, never by value |
| `signing` | I-3 | `TrustAnchor`: SubjectPublicKeyInfo PEM bound to one algorithm; Ed25519, or ECDSA on P-256 only. Private keys, other curves, RSA and malformed PEM refused. `AsymmetricSignatureVerifier` is the production-grade Core `SignatureVerifier`. Signature encodings: Ed25519 raw 64 bytes; ECDSA DER (`ECDSA-Sig-Value`, KMS-compatible). `load_trust_anchors` reads the customer's JSON trust document |
| `key_ring` | I-6, DT-30 | `SecretStoreKeyRing` (Core `RevocableSubjectKeyRing`) over a `SubjectKeySecretStore` adapter. Keys are served from a snapshot no older than the cache TTL (≤ 5 min); a stale snapshot serves no key; a failed refresh serves nothing. Store contents validated: ≥ 32-byte keys, unique versions, exactly one current version. `KeyVersionState`: current, retained, expired, revoked, unknown |
| `revocation` | G4, A42-2/3 | `revoke_subject_key_version`: durable store revocation first (failure changes nothing), then Core `revoke_subject_key` (local effect + `subject_key.revoked`) through `GuaranteedAuditSink` (primary → durable outbox + `audit_delivery_deferred` alert → `audit_delivery_failed` alert + error). The revocation always stays in force. Rotation and expiry emit no revocation event |
| `lifetimes` | DT-32 | `LifetimeGuard`: an approval lifetime not covered by the key-retention policy is refused (`PolicyBlockedError`), never silently shortened; a definition whose `HITLSettings.timeout_hours` is not covered does not start; a checkpoint at or past `updated_at + max_checkpoint_lifetime` never resumes |
| `isolation` | I-8, DT-31 | `ensure_boundary_safe(value, boundary)`: allow-list of plain JSON for model prompts, tool arguments and execution payloads. Refuses trusted runtime objects (`StepContext`, `SubjectBinder`, key rings, `SecurityContext`, `ResolvedCapabilities`, `VerifiedDefinition`, `VerifiedActivation`, verifiers, anything not plain JSON), subject-binding strings, reserved runtime keys, non-finite numbers, oversized or over-deep values. Returns a fresh plain copy |
| `runtime` | DT-26, I-10, P4-D8 | `start_harness(env, deps)` (§2). `HarnessRuntime`: immutable, not picklable or copyable; resolves capabilities for the deployment environment only (Core `to_requirements`: HIGH/DESTRUCTIVE → HITL and State REQUIRED); refuses a `ResolvedCapabilities` for another environment; `resume_definition` loads and re-verifies the paused run's ORIGINAL definition (signed activation re-checked) or fails with `CheckpointError`; `binding_key_state` classifies a resume binding (revoked vs expired vs unknown) for audit reasons |

## 2. Start-up sequence (fail closed)

1. Parse deployment configuration (§1 `deployment`).
2. PRODUCTION: the verifier must be the customer-anchored `AsymmetricSignatureVerifier` (any other verifier, including the HMAC test verifier claiming production grade, is refused) and an activation-record source must exist. The definition is loaded only through Core `load_runtime_definition`; Core verifies the signed record and audits every refusal (`agent.activation_refused`).
3. The definition's approval lifetime must be covered by the key-retention policy.
4. The key ring loads from the customer secret store; the Core `HmacSubjectBinder` refuses a ring whose retention is shorter than the policy minimum.

Every refusal raises `HarnessStartupError` with reason codes only.

## 3. Verification

| Check | Result |
|---|---|
| Runtime Core suite (unchanged) | 1208 passed |
| Harness suite | 102 passed (start-up 34, signing 15, key ring 20, isolation 10, resume/lifetimes 14, import boundary 3, deployment 6) |
| mypy strict / ruff check / ruff format | Clean in both packages |
| Core contract kits used | `key_ring_kit.run_key_ring_kit` against `SecretStoreKeyRing`; reference engine for pause/resume; production-grade capability resolution |
| Dependency scan | pip-audit 2.10.1, PyPI and OSV: 8 runtime distributions, **no known vulnerabilities** (`evidence/phase4a/pip-audit-*.json`) |
| Licences | cryptography Apache-2.0 OR BSD-3-Clause; cffi MIT-0; pycparser BSD-3-Clause; pydantic stack MIT / PSF-2.0 (`evidence/phase4a/licences-installed-metadata.json`) |
| Lock | `evidence/phase4a/harness-runtime-requirements.lock` (hash-pinned) |

Negative tests required by the approval: start-up misconfiguration (missing/invalid environment, pin-only flag in production, invalid retention, missing pin, missing trust anchors or activation source, non-customer verifier, unusable key store); expired, mismatched, untrusted, tampered and foreign-signed activations; revoked and expired keys; cross-user and cross-tenant resume; object leakage at every boundary.

## 4. Residual risks and limitations

1. **Revocation propagation across replicas** is bounded by the key-ring cache TTL (≤ 5 minutes): the revoking process is effective immediately; other processes on their next refresh.
2. **Availability trade-off:** if the secret store is unavailable when a snapshot expires, new runs and resumes fail closed until it recovers.
3. **Pin-only outside production** remains possible with the explicit `PANASA_ALLOW_PIN_ONLY=true` flag (never in production).
4. **Isolation is a boundary function.** The future execution loop must route every prompt, tool argument and checkpoint payload through it; DT-31's architecture test of the loop remains open.
5. **Guaranteed audit delivery** is applied to revocation only; other audit paths keep Core's best-effort `AuditSink` contract.

## 5. Runtime Core contract observations (no Core change made; for review)

| ID | Observation | Effect today | Suggested follow-up |
|---|---|---|---|
| C4A-1 | `SubjectKeyRing` is synchronous | Harness serves keys from a ≤ 5-minute snapshot (§4.1) | Accept, or add an async refresh hook in a later draft |
| C4A-2 | `Checkpoint` metadata has no `definition_hash` | The Harness needs the checkpoint payload's `ExecutionState` to pick the definition for resume | Add `definition_hash` to `Checkpoint` in a later draft |
| C4A-3 | No audit event type for resume refusals (key revoked/expired, checkpoint expired) | `binding_key_state` provides the reason; nothing is emitted yet | Add e.g. `run.resume_refused` when the execution loop is approved |
| C4A-4 | ECDSA signature encoding is not stated in the Core activation contract | Harness defines DER (KMS-compatible) | State the encoding in the Core docstring/spec |
| C4A-5 | `StepContext` activation-expiry check uses the wall clock (not injectable) | Correct in production; tests must use real-time clocks | Optional injectable clock |
| C4A-6 | `RuntimeConfig.from_env` treats a missing `RUNTIME_ENVIRONMENT` as PRODUCTION | Safe; the Harness is stricter (missing → refused) | None required |

## 6. Deferred tests

| ID | Status after Phase 4A |
|---|---|
| DT-24 | OPEN — runtime-side verifier implemented and tested; customer signer integration, KMS-backed signing and image-signature verification in the pipeline remain |
| DT-26 | Harness start-up tests done (`tests/security/test_startup.py`); remains open until the runtime API/image composes `start_harness` with real adapters |
| DT-28 | Partly covered: a paused v1 run resumes under v1 after v2 activation, or fails safely; real deployment adapters pending |
| DT-30 | Contract, ring and kit pass on an in-memory store; a real customer secret-store adapter remains |
| DT-31 | Boundary function and leakage tests done; architecture test of the execution loop remains |
| DT-32 | Lifetime guard done; HITL and State providers must apply the same lifetimes (with DT-05, DT-12) |
| DT-27 | Unchanged (Factory save/build integration not approved in this phase) |
