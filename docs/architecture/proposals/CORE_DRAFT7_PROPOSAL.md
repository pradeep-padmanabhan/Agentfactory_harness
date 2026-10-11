# Runtime Core draft.7 — proposed contract changes (FOR SEPARATE REVIEW)

> Status: **APPROVED and APPLIED 2026-10-11** (commit `bd41914` on `p0/phase4a2-execution-loop`): `Checkpoint.definition_hash` required; missing or mismatched hash refused on resume. Runtime Core `0.4.3` / `1.0.0-draft.7`.
> Source decisions (2026-10-10): C4A-2 (approved subject to a separately reviewed, versioned change), C4A-3 (`run.resume_refused` approved as a safe audit event), C4A-4 (DER standardised).
> Patch: `CORE_DRAFT7.patch` (`git apply --check` passes on `p0/phase4a1-execution-prep`). Verified in an isolated copy of `packages/runtime-core`: ruff check/format clean, mypy strict clean, **1211 passed** (1208 existing + 3 new).

## 1. Changes

| # | Change | Files | Compatibility |
|---|---|---|---|
| 1 | `Checkpoint.definition_hash: DefinitionHash` (required) | `contracts/state.py` | Breaking within the draft series: every `StateProvider` must persist the field. Checkpoints written by 0.4.2 lack it and fail validation on load → resume fails safely (no step) |
| 2 | Reference engine writes `definition_hash` into checkpoint metadata and refuses a resume when the metadata hash differs from the payload's `ExecutionState.definition_hash` (`checkpoint_hash` check, before claim or step) | `testing/reference_engine.py`, `framework/engine.py` (semantics doc) | Engine kit unchanged; the LangGraph adapter must apply the same check |
| 3 | `AuditEventType.RUN_RESUME_REFUSED = "run.resume_refused"` | `contracts/audit.py`, legacy-parity approved-additions list | Additive. Attributes defined by the Harness: `reason_code`, `run_id`, `definition_version`, `key_state`, `key_version`; never the subject or its binding |
| 4 | `SignatureAlgorithm` docstring states encodings: Ed25519 raw 64 bytes; ECDSA P-256 DER `ECDSA-Sig-Value`; raw `r‖s` not accepted | `config/activation.py` | Documentation of existing behaviour (the Harness verifier already enforces it, with tests) |
| 5 | Package `0.4.3`, contract `1.0.0-draft.7`; `uv.lock` | `__init__.py`, `pyproject.toml`, version test | Contract label changes because 1 and 3 change public surface |
| 6 | New tests: required field, metadata hash written and checked (tampered metadata → `CheckpointError`, no step), new event type | `tests/security/test_draft7_checkpoint_hash.py` | — |

## 2. Why the Harness needs it

- C4A-2: the Harness must choose the ORIGINAL definition for a resume (P4-D8). Today it can only do so after reading the checkpoint payload; with the hash in metadata it can select and verify the definition from the metadata, and a payload/metadata mismatch is detected.
- C4A-3: the Harness already classifies every refusal and builds the event (`agent_harness.resume_refusal`); it needs the Core event type to emit it.

## 3. Migration

No production checkpoints exist yet (no production approval). Development checkpoints written by 0.4.2 become unreadable under draft.7 and their runs fail safely; discard them before upgrading. The Harness pins `panasa-agent-runtime-core==0.4.2` until the change set is approved; it then moves to `0.4.3` and passes `event_type=AuditEventType.RUN_RESUME_REFUSED`.

## 4. Decisions requested

| ID | Question | Recommendation |
|---|---|---|
| D7-Q1 | Approve the change set as patched | Approve |
| D7-Q2 | `Checkpoint.definition_hash` required (fail-safe for old checkpoints) vs optional | Required |
| D7-Q3 | Versioning | Package `0.4.3`, contract `1.0.0-draft.7` |
