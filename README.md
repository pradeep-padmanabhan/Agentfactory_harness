# Panasa Agent Factory — Claude Code Git Starter

This starter organizes the modular Agent Runtime for development with Claude Code.

## Start here

1. Put/merge your existing React application under `frontend/`.
2. Put/merge your existing FastAPI Agent Factory control plane under `control-plane/`.
3. Keep the common architecture documents under `docs/architecture/`.
4. Keep the original legacy specification under `docs/legacy/` and do not edit it.
5. Start Claude Code from the repository root.
6. Begin implementation in `packages/runtime-core`.
7. Build the Harness and Context package next.
8. Use `runtime/` only to compose packages and run integration/E2E tests.
9. Freeze Core Contract v1 before broad parallel module implementation.

## Claude Code

From the repository root:

```bash
claude
```

Suggested first instruction:

> Read CLAUDE.md and all required architecture documents. We are starting P0 Agent Runtime Core. Inspect the existing code first. Work only in packages/runtime-core. Produce an implementation plan and affected-file list before changing code. Do not modify the React frontend or unrelated existing functionality.

## Important

The folders in this starter are package/workspace boundaries. They do not imply separate runtime services.
