# Panasa Agent Runtime Core

P0 package. See `../../docs/architecture/00_AGENT_RUNTIME_CORE.md` and
`../../docs/architecture/P0_PHASE1_PLAN.md`.

- Package version: `0.4.7` · Contract version: `1.0.0-draft.10`
- Python 3.12 · only runtime dependency: `pydantic`
- `panasa_runtime_core.contracts` — shared models and capability Protocols
- `panasa_runtime_core.errors` — common error codes, exceptions, default HTTP mapping
- `panasa_runtime_core.registry` — Capability Registry (registration, resolution, lifecycle)
- `panasa_runtime_core.telemetry` — always-available BasicTelemetryProvider (stdlib logging)
- `panasa_runtime_core.config` — Agent Definition, pinned artifacts, legacy projection,
  `VerifiedDefinition`, customer-signed activation verification
- `panasa_runtime_core.framework` — framework-neutral execution-engine contracts
  (no LangGraph; the adapter is a separate package, P4-D1)
- `panasa_runtime_core.testing` — test support only (P4-D7): provider and engine contract
  kits, the in-memory reference engine and providers, activation and subject-binding
  doubles, data builders. Never imported by runtime modules; no pytest dependency

## Development

```powershell
uv sync --python 3.12
uv run pytest
uv run mypy
uv run ruff check src tests
uv run ruff format --check src tests
```

Capability packages and the engine adapter prove conformance with
`panasa_runtime_core.testing.kits` and `panasa_runtime_core.testing.engine_kit`
(`engine_kit.ALL_CHECKS`).

Production start-up must use `config.load_runtime_definition` (signed activation is
mandatory in PRODUCTION; `StepContext` re-enforces it at execution) and a customer-keyed
`contracts.subject.HmacSubjectBinder` over a secret-store key ring that passes
`panasa_runtime_core.testing.key_ring_kit` and meets the `KeyRetentionPolicy`. Integration
requirements: `../../docs/architecture/P0_CORE_042_HARDENING.md`.
