# Changelog — panasa-providers-local

## 0.3.0 — H-5 run identity (2026-10-14)

Changed
- `LocalRunner.run(message)` and `panasa-local run` no longer accept a run id; the Harness
  generates it (resume with the returned `run_id`).

## 0.2.0 — Phase 5 MG-B4 (2026-10-14)

Added
- Optional extra `bedrock` (`panasa-providers-aws==0.3.0`) for LOCAL_BEDROCK. It is not
  installed by default, so LOCAL_MOCK stays SDK-free.
- `panasa-local preflight [--probe]`: a read-only Bedrock account check. It makes no
  inference calls; `--probe` adds one CountTokens call.

## 0.1.0 — Phase 5 MG-B3 (2026-10-14)

Runtime Core `0.4.8`, Agent Harness `0.7.1`, model gateway `0.1.1`.

Added
- SQLite providers:
  - `StateProvider` (compare-and-set) and `CheckpointPayloadStore`;
  - `HITLProvider` (CS-1 latch, single-use claim, reviewer API);
  - `QuotaProvider` (atomic, idempotent, typed reconciliation);
  - `MemoryProvider` (subject and session isolation).
- JSONL audit, recovery and alerts.
- Rules guardrails (fail closed); local telemetry.
- Tenant-checked synthetic tools.
- Local subject-key file.
- `LocalProviderFactory`, which refuses production, non-local targets and AWS settings.
- `LocalTestEngineFactory` (not production-grade).
- `LocalRunner` and the `panasa-local` CLI: `init`, `run`, `reviews`, `approve`, `reject`, `resume`, `spend`, `audit`.
