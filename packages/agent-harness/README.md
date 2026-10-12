# Agent Harness

See `01_AGENT_HARNESS.md` and the shared architecture documents.

- Package version: `0.6.0` (Phase 4A.4-b composition) · Runtime Core `0.4.7` (contract `1.0.0-draft.10`)
- Python 3.12 · runtime dependencies: `panasa-agent-runtime-core`, `cryptography` (PyCA, approved 2026-10-10)
- Framework-neutral: no LangGraph, LiteLLM or cloud SDK (enforced by `tests/security/test_import_boundary.py`)
- Specifications: `../../docs/architecture/P0_PHASE4A_HARNESS_FOUNDATION.md`, `P0_PHASE4A1_EXECUTION_PREP.md`, `P0_PHASE4A2_EXECUTION_LOOP.md`, `P0_PHASE4A3_CAPABILITIES.md`

| Module | Purpose |
|---|---|
| `agent_harness.deployment` | Trusted deployment configuration (I-9): explicit `RUNTIME_ENVIRONMENT`, key-retention policy; never defaults to development/test |
| `agent_harness.signing` | Customer-anchored Ed25519 / ECDSA P-256 `SignatureVerifier` (I-3); public keys only |
| `agent_harness.key_ring` | Subject-key ring over the customer secret store (I-6, DT-30); rotation, retention, expiry and revocation states |
| `agent_harness.revocation` | Durable, audited revocation with outbox/alert delivery guarantee |
| `agent_harness.lifetimes` | Approval and checkpoint lifetimes bounded by key retention (DT-32) |
| `agent_harness.isolation` | Allow-list boundary for model prompts, tool arguments and execution payloads (I-8, DT-31) |
| `agent_harness.boundaries` | Enforced isolation at the model (`ModelRequest.build`), tool (`GuardedToolProvider`), step (`guard_step`) and persistence (`GuardedPayloadStore`) boundaries |
| `agent_harness.loop` | Framework-neutral execution-loop interfaces (`ModelGateway`, `ExecutionLoop`) |
| `agent_harness.execution` | `HarnessExecutionLoop`: model ⇄ tools graph on any Core engine; default-deny tools, HITL, safe errors, audited resume |
| `agent_harness.controls` | Guardrails (input / context / output), quota reservations and reconciliation, memory, RAG, advisory planning for one run |
| `agent_harness.composition` | Provider-neutral registration: `ProviderFactory` / `ProviderBundle` / `compose_harness` with production start-up refusal |
| `agent_harness.clock` | CS-1 clock-drift alarm (`ClockDriftMonitor`, `TimeReference`) |
| `agent_harness.invalidation` | Provider-neutral subject-key cache invalidation across replicas (RP-5) |
| `agent_harness.resume_refusal` | Resume-refusal reasons, classification and the `run.resume_refused` audit event builder |
| `agent_harness.runtime` | `start_harness` (fail-closed start-up, DT-26) and `HarnessRuntime` (step contexts, resume under the original definition) |

## Development

```powershell
uv sync
uv run pytest
uv run mypy
uv run ruff check src tests
uv run ruff format --check src tests
```
