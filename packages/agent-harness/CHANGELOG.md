# Changelog — panasa-agent-harness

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
