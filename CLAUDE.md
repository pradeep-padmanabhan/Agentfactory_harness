# Panasa Agent Factory — Claude Code Instructions

## Required reading

Before making architecture or Agent Runtime changes, read:

1. `docs/architecture/CLAUDE_COMMON.md`
2. `docs/architecture/00_AGENT_RUNTIME_CORE.md`
3. `docs/architecture/DECISIONS_AND_CONFLICTS.md`
4. `docs/architecture/FEATURE_PRESERVATION_MATRIX.md`

Use `docs/legacy/LEGACY_CLAUDE_FULL_UNMODIFIED.md` to verify original/existing behavior.
**Do not edit the legacy specification.**

The existing FastAPI implementation is snapshotted, read-only, under
`legacy-reference/agent-factory-api/` (provenance in `legacy-reference/README.md`).
It is the functional baseline: inventory relevant behavior there before
implementing or extracting a module. **Never modify it.**

## Fixed architecture decisions

- The Agent Harness is the central Agent Runtime execution engine.
- Capability modules are independently owned Python packages and integrate through Panasa Core contracts.
- Capability modules are composed into one modular Generic Agent Runtime image by default; do not create one microservice/container per capability without an approved reason.
- LangGraph is the selected execution framework and stays behind Panasa-owned boundaries.
- LiteLLM is the model-provider abstraction.
- Framework-specific objects must not leak into cross-module Panasa contracts.
- Customer-hosted deployment is the canonical enterprise model.
- Production infrastructure/config activation requires customer human approval.
- Customer model credentials and customer runtime data remain customer-controlled.
- Existing Agent Factory functionality must be preserved unless an approved decision explicitly changes it.

## Frontend and API compatibility

Runtime modularization is an internal architecture change.

- Do not redesign the existing React frontend because modules are being separated.
- Preserve existing FastAPI/control-plane API contracts wherever possible.
- Add/change UI or public API behavior only for an explicitly approved functional requirement.
- Record intentional compatibility changes in `docs/architecture/DECISIONS_AND_CONFLICTS.md`.

## Module development rule

When working in a package:

1. Read this file.
2. Read the common architecture documents above.
3. Read that package's local `CLAUDE.md`.
4. Read that package's module specification.
5. Work only within the package unless a cross-package change is genuinely required.
6. Communicate with other capabilities through Core contracts, not concrete implementations.
7. Add unit/contract/integration/security/performance/legacy-parity tests as applicable.
8. Do not silently change architecture decisions or legacy behavior.

## Current implementation priority

1. `packages/runtime-core`
2. `packages/agent-harness`
3. `packages/context-engine`
4. `runtime` integration/walking skeleton
5. Freeze Core Contract v1
6. Parallelize State, Guardrails, Tools, Memory, RAG, Planning, Recovery, HITL, Evaluation and Observability.

Before broad parallel implementation, prove the simple path:

`Runtime API -> Core -> Harness -> Context -> LangGraph -> LiteLLM -> Model -> Response`
