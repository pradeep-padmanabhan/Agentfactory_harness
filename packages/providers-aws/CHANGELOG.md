# Changelog — panasa-providers-aws

## 0.1.0 — Phase 4A.4-b skeleton (2026-10-12)

Runtime Core `0.4.7` / contract `1.0.0-draft.10`; Agent Harness `0.6.0`.

Added
- `settings.load_aws_settings`: deployment configuration validation, codes only.
- `factory.AwsProviderFactory`: `ProviderFactory` for `agent_harness.composition`; loads customer trust anchors; returns Phase 4A.5 placeholders declared not production-ready.
- `pending`: Protocol-shaped placeholders raising `ProviderNotImplementedError`.
- `_sdk`: the single, lazy AWS SDK import.
- Local test infrastructure: in-process emulation (moto) with the `emulation` marker; dependency-isolation tests.

Not included: any real AWS adapter (Phase 4A.5).
