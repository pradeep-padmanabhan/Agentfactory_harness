# Start Here — Development Sequence

## Step 1 — Create Git repository
Commit this structure before implementation.

## Step 2 — Bring in existing applications
Merge the current React frontend into `frontend/` and the current FastAPI control plane into `control-plane/`.
Do not redesign either simply because the runtime is becoming modular.

## Step 3 — Start Claude Code at repository root
Run `claude` from this directory so shared architecture and all package boundaries are visible.

## Step 4 — P0 Core
Work only in `packages/runtime-core`:
1. shared Pydantic contracts
2. Agent Definition
3. SecurityContext
4. common errors
5. Capability Registry
6. LangGraph adapter boundary
7. LiteLLM adapter boundary
8. base telemetry conventions
9. health/readiness
10. tests

## Step 5 — Harness
Implement orchestration in `packages/agent-harness`. Do not place capability business logic in Harness.

## Step 6 — Context
Implement `ContextProvider` in `packages/context-engine`.

## Step 7 — Walking skeleton
Use `runtime/` to prove:
Runtime API -> Core -> Harness -> Context -> LangGraph -> LiteLLM -> Model -> Response.

## Step 8 — Freeze Core Contract v1
Review/version the contracts before broad parallel development.

## Step 9 — Parallel capability work
Recommended next wave: State, Guardrails and Tool Runtime; then Memory/RAG/Planning; then Recovery/HITL; mature Evaluation and Observability throughout.

## Step 10 — Preserve legacy behavior
Use the feature-preservation matrix and parity tests for every extracted/moved legacy behavior.
