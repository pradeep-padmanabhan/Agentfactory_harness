# Changelog — panasa-providers-aws

## 0.2.0 — Phase 4A.5-1 activation status and signing (2026-10-12)

Runtime Core `0.4.8`; Agent Harness `0.6.1`; adds `cryptography==50.0.0` (already a Harness
dependency) for public-key export.

Added
- `activation_store`: `DynamoDbActivationStatus` (runtime: `ActivationStatusProvider` and
  `ActivationRecordSource`; strongly consistent base-table `GetItem` only; validates tenant,
  agent, version, activation id, activation hash, definition hash, environment and generation;
  verifies the stored signature locally; per-process monotonic generations and no
  revoked→active; throttling/outage → `ActivationStoreUnavailableError`) and
  `DynamoDbActivationWriter` (approval system: single conditional transactions; monotonic
  agent generation; immutable content-addressed activation ids; irreversible revocation;
  supersede on re-approval; audited).
- `kms_signing`: `KmsActivationSigner` (customer KMS `ECDSA_SHA_256`, `RAW`, DER; explicit
  key-id map; audited) and `export_trust_anchor` (P-256 signing keys only).
- `iam`: separated signer / approval-writer / runtime-reader policies.
- Factory: real activation adapter when the activation table and trust anchors are set;
  production requires ECDSA P-256 anchors in a non-group/world-writable file.
- `_sdk`: 2 s timeouts, 2 attempts, error-code helpers.
- Tests: emulated-AWS (moto) activation, KMS, IAM, composition and end-to-end runtime
  suites; opt-in live AWS test-account suite (`PANASA_AWS_LIVE_TESTS=1`, not run in CI).

## 0.1.0 — Phase 4A.4-b skeleton (2026-10-12)

Runtime Core `0.4.7` / contract `1.0.0-draft.10`; Agent Harness `0.6.0`.

Added
- `settings.load_aws_settings`: deployment configuration validation, codes only.
- `factory.AwsProviderFactory`: `ProviderFactory` for `agent_harness.composition`; loads customer trust anchors; returns Phase 4A.5 placeholders declared not production-ready.
- `pending`: Protocol-shaped placeholders raising `ProviderNotImplementedError`.
- `_sdk`: the single, lazy AWS SDK import.
- Local test infrastructure: in-process emulation (moto) with the `emulation` marker; dependency-isolation tests.

Not included: any real AWS adapter (Phase 4A.5).
