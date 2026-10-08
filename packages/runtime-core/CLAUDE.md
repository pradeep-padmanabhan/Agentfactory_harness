# Runtime Core — Claude Instructions

Read first:

- `../../CLAUDE.md`
- `../../docs/architecture/CLAUDE_COMMON.md`
- `../../docs/architecture/00_AGENT_RUNTIME_CORE.md`
- `../../docs/architecture/DECISIONS_AND_CONFLICTS.md`
- `../../docs/architecture/FEATURE_PRESERVATION_MATRIX.md`

## Scope

This package owns Panasa's stable runtime contracts and shared foundation:
Pydantic models, Agent Definition, SecurityContext, common errors, Capability Registry,
LangGraph adapter boundary, LiteLLM adapter boundary, health/readiness and base telemetry conventions.

It does not implement business capability logic for Memory, RAG, Tools, Planning,
Guardrails, Recovery, State, HITL, Evaluation or full Observability.

Do not change the React frontend because of Core modularization.
Do not make breaking public/control-plane API changes without an approved requirement.
