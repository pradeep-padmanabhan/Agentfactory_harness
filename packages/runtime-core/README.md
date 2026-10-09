# Panasa Agent Runtime Core

P0 package. See `../../docs/architecture/00_AGENT_RUNTIME_CORE.md` and
`../../docs/architecture/P0_PHASE1_PLAN.md`.

- Package version: `0.4.0` · Contract version: `1.0.0-draft.4`
- Python 3.12 · only runtime dependency: `pydantic`
- `panasa_runtime_core.contracts` — shared models and capability Protocols
- `panasa_runtime_core.errors` — common error codes, exceptions, default HTTP mapping
- `panasa_runtime_core.registry` — Capability Registry (registration, resolution, lifecycle)
- `panasa_runtime_core.telemetry` — always-available BasicTelemetryProvider (stdlib logging)
- `panasa_runtime_core.config` — Agent Definition, pinned artifacts, legacy projection,
  `VerifiedDefinition`, customer-signed activation verification
- `panasa_runtime_core.framework` — framework-neutral execution-engine contracts
  (no LangGraph; the adapter is a separate package, P4-D1)

## Development

```powershell
uv sync --python 3.12
uv run pytest
uv run mypy
uv run ruff check src tests
uv run ruff format --check src tests
```

Capability packages can reuse the provider contract kits in `tests/contract/kits.py`
(to be published as a test-support module when the first capability package needs them).
