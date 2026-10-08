# Tool Runtime — Claude Instructions

Read first:

- `../../CLAUDE.md`
- `../../docs/architecture/CLAUDE_COMMON.md`
- `../../docs/architecture/00_AGENT_RUNTIME_CORE.md`
- `../../docs/architecture/DECISIONS_AND_CONFLICTS.md`
- `../../docs/architecture/FEATURE_PRESERVATION_MATRIX.md`
- `05_TOOL_RUNTIME.md`

## Scope

ToolProvider implementation for approved MCP/API/internal tools.

Implement only this module's responsibilities. Use Panasa Core contracts for cross-module communication.
Do not depend on another capability's concrete implementation.
Do not expose LangGraph-specific types through Panasa cross-module contracts.
Do not redesign the React frontend or break existing FastAPI/control-plane contracts because of runtime modularization.
Preserve existing functionality and add parity tests where legacy behavior is moved/refactored.
