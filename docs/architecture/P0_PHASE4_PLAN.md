# P0 Phase 4 — LangGraph adapter: implementation plan

> Status: **PROPOSED — awaiting approval. Not implemented. Phase 4 has not started.**
> Date: 2026-10-09
> Source of the phase definition: `P0_RUNTIME_CORE_ANALYSIS.md` §10, "Phase 4 — LangGraph adapter: graph build/execute/interrupt/resume behind Panasa types; no LangGraph types exported."
> Baseline: `p0/phase3-agent-definition` @ `8b63efc`.
> Proposed branch: `p0/phase4-langgraph-adapter`, from the Phase 3.1 branch once Phase 3.1 is approved and done; otherwise from `8b63efc`.
> Decisions required before implementation: P4-D1..P4-D6 (§7). D1, D3, D5 and D6 are approved in principle; D2 and D4 are pending.

## 1. Purpose and scope

Provide **one LangGraph adapter** behind framework-neutral Panasa contracts (`00_AGENT_RUNTIME_CORE.md` §9, CLAUDE_COMMON §1/§12.2). The adapter runs a Panasa-defined execution graph:
- steps;
- transitions;
- loop limits and timeout;
- cancellation;
- pause (interrupt) and resume through durable checkpoints.

No LangGraph type crosses a package boundary.

**In scope**
1. **Framework-neutral engine contracts** in runtime-core (`framework/`). Pydantic and Protocols only; contract draft.4, P4-D4.
2. **New package** `packages/langgraph-adapter` (P4-D1), implementing the engine contract with LangGraph. It contains:
   - graph construction from a Panasa `GraphSpec`;
   - execution with iteration and time budgets;
   - mapping of interrupt and resume;
   - a checkpoint saver that stores LangGraph checkpoints through Panasa contracts.
3. **Reference fakes and a contract kit** for the engine, so later packages (Harness) can test against either the fake or the LangGraph implementation.
4. **Security, regression and performance tests** for the adapter (§5).

**Out of scope**
- The Harness (agent-harness P1), the request lifecycle and capability orchestration.
- LiteLLM and any model call (runtime-core Phase 5). Steps in Phase 4 tests are Panasa test callables.
- Real durable State/HITL providers (state-engine, hitl modules). Phase 4 uses reference fakes.
- Streaming of model tokens (Phase 5).
- `/ready`, runtime API, cloud adapters.
- Any change to the old project, frontend or FastAPI routes.
- Phase 3.1 fixes and the draft.4 policy/signing types (separate approvals; see §6).

## 2. Design

### 2.1 Package placement (P4-D1)

| Option | Description | Assessment |
|---|---|---|
| **A (recommended)** | runtime-core keeps only framework-neutral engine contracts. New package `packages/langgraph-adapter` (`panasa-runtime-langgraph`) depends on runtime-core and LangGraph | Preserves the approved import boundary (`tests/security/test_import_boundary.py`: runtime-core never imports `langgraph`). Keeps runtime-core's single runtime dependency (pydantic). Matches the module model (independently versioned packages composed into one image) |
| B | `framework/langgraph_adapter.py` inside runtime-core, with LangGraph as an optional extra and lazy import | Matches the old `00` §5 tree, but weakens the import-boundary rule and mixes framework code into Core |

The `00` §5 tree and §9 note will be updated to match the approved option once P4-D1 is decided.

### 2.2 Engine contracts (runtime-core, draft.4, framework-neutral)

Indicative shapes; final names are subject to plan approval.

```
GraphSpec (CoreModel)
  name: Identifier
  entry: StepName
  steps: tuple[StepName, ...]                     # unique; must include entry
  transitions: tuple[Transition, ...]             # from_step -> allowed to_steps (closed set); END allowed

Transition (CoreModel)
  from_step: StepName
  to: tuple[StepName | Literal["END"], ...]       # a step may only route to a declared target

RunState (CoreModel)                              # what is checkpointed
  execution: ExecutionState                       # existing contract: run/tenant/agent/version/session/iteration/status
  data: FrozenJsonValue                           # plain JSON only; ids and payload references, never secrets

StepContext                                       # runtime-only, NEVER checkpointed or serialised (F-5)
  security_context: SecurityContext
  capabilities: ResolvedCapabilities              # Phase 2 token-guarded

StepResult (CoreModel)
  data: FrozenJsonValue                           # new data (replaces RunState.data)
  next: StepName | Literal["END"]                 # must be a declared transition target
  interrupt: InterruptRequest | None              # pause request (HITL)

InterruptRequest (CoreModel)
  kind: ReviewKind                                # existing enum
  review_id: ReviewId

ResumeInput (CoreModel)
  review_id: ReviewId
  status: ReviewStatus                            # existing closed enum (LD-2); only APPROVED continues the paused step

EngineOutcome (CoreModel)
  status: COMPLETED | INTERRUPTED | FAILED | CANCELLED
  state: RunState
  interrupt: InterruptRequest | None              # set iff INTERRUPTED
  error: ErrorInfo | None                         # set iff FAILED; safe message only

ExecutionStep (Protocol)
  async __call__(ctx: StepContext, state: RunState) -> StepResult

ExecutionEngine (Protocol)
  async run(spec, steps: Mapping[StepName, ExecutionStep], initial: RunState,
            ctx: StepContext, settings: ExecutionSettings) -> EngineOutcome
  async resume(spec, steps, run_id: RunId, resume: ResumeInput,
               ctx: StepContext, settings: ExecutionSettings) -> EngineOutcome
```

Rules:
- The engine decides nothing about business logic. Steps (later: Harness) decide routing within the declared transitions.
- An undeclared `next` is a `FAILED` outcome, not a silent end.
- `ResumeInput.status` other than `APPROVED` never re-runs the paused step's action. The engine returns the state to the caller with the decision; the Harness decides the denial response (DT-03 at Harness level).
- Resume needs a **freshly issued** `StepContext`. The checkpoint's tenant and agent must match `ctx.security_context`, otherwise `AUTHORIZATION_ERROR` (F-5, DT-18).

### 2.3 LangGraph mapping (adapter package)

These mappings must be verified against the pinned LangGraph version (P4-D2) before implementation.

| Panasa concept | LangGraph mechanism |
|---|---|
| `GraphSpec` steps/transitions | `StateGraph` nodes; conditional edges limited to the declared targets |
| `RunState` | Graph state as a plain JSON-compatible dict; converted to and from `RunState` at the boundary |
| `ExecutionSettings.max_iterations` | Adapter's own iteration counter (authoritative) plus a matching `recursion_limit` as a backstop |
| `ExecutionSettings.timeout_seconds` | `asyncio.timeout` around execution → `FAILED`/`TIMEOUT` |
| Cancellation | Task cancellation → `CANCELLED`; a checkpoint is written only at step boundaries |
| `InterruptRequest` | LangGraph interrupt inside the node wrapper; outcome `INTERRUPTED` |
| `ResumeInput` | Resume command carrying only the validated `ResumeInput` |
| Durable checkpoint | Custom checkpoint saver: LangGraph checkpoint → JSON → `CheckpointPayloadStore` (reference fake in Phase 4) → Panasa `Checkpoint` record (`payload_ref`) through `StateProvider`. `thread_id` = `run_id` |

**Serialization:** JSON only, no pickle fallback (P4-D3). `StepContext` is never part of the graph state.

### 2.4 Error mapping

| Condition | Outcome | ErrorCode |
|---|---|---|
| Iteration limit exceeded | `FAILED` | P4-D6: new `EXECUTION_LIMIT_EXCEEDED` (draft.4) or existing `INTERNAL_ERROR` |
| Timeout | `FAILED` | `TIMEOUT` |
| Undeclared transition, invalid `StepResult` | `FAILED` | `INTERNAL_ERROR` (safe message) |
| Checkpoint save/load failure | `FAILED` | `CHECKPOINT_ERROR` |
| Resume tenant/agent mismatch | refused (raise) | `AUTHORIZATION_ERROR` |
| Unknown `run_id` on resume | refused (raise) | `CHECKPOINT_ERROR` |
| Step raises `PanasaRuntimeError` | `FAILED` | the step's code |
| Step raises anything else | `FAILED` | `INTERNAL_ERROR`; exception text never in `ErrorInfo` |

Legacy has no execution loop: the legacy runtime makes one model call, at most one tool round, and one follow-up call (`services/agent-runtime/orchestrator.py`). So iteration limits are new behaviour, with no legacy parity to preserve. Parity of the wire format (`/chat`, `/approvals/{id}/resume`) stays with the Harness and runtime API (DT-13).

## 3. Files (proposed)

```
packages/runtime-core/                       (draft.4, framework-neutral only)
  src/panasa_runtime_core/framework/__init__.py      exports
  src/panasa_runtime_core/framework/engine.py         GraphSpec, Transition, RunState, StepResult,
                                                      InterruptRequest, ResumeInput, EngineOutcome,
                                                      ExecutionStep, ExecutionEngine, CheckpointPayloadStore
  tests/unit/framework/                              model validation
  tests/contract/kits.py                             + ExecutionEngine kit
  tests/contract/reference_fakes.py                  + in-memory ExecutionEngine, CheckpointPayloadStore
  CHANGELOG.md, README.md, __init__ (CONTRACT_VERSION draft.4)

packages/langgraph-adapter/                  (new; P4-D1 option A)
  pyproject.toml          deps: panasa-agent-runtime-core (path), langgraph (exact pin, P4-D2)
  uv.lock
  CLAUDE.md, README.md, CHANGELOG.md
  src/panasa_runtime_langgraph/
    __init__.py           exports only Panasa types + LangGraphExecutionEngine
    engine.py             ExecutionEngine implementation
    graph_builder.py      GraphSpec -> StateGraph
    checkpoint.py         checkpoint saver over StateProvider + CheckpointPayloadStore, JSON serde
    errors.py             error mapping (§2.4)
  tests/unit, tests/contract (runs the runtime-core kit), tests/security,
  tests/regression, tests/performance
```

No change to `packages/agent-harness`, other packages, the old project or the frontend.

## 4. Implementation steps

1. Add the framework-neutral contracts and fakes to runtime-core. Contract draft.4. Run the full existing suite: 905 tests must still pass, and the import boundary must be unchanged.
2. Create `packages/langgraph-adapter` with the pinned dependency. Check the licence and transitive dependencies, and run the dependency scan.
3. Implement graph build and run with budgets, cancellation and error mapping.
4. Implement the checkpoint saver and interrupt/resume, including tenant/agent checks on resume.
5. Run the engine contract kit against both the fake and the LangGraph engine.
6. Add security, regression and performance tests; run lint, type checks and the secret scan.
7. Report results. No push or merge.

## 5. Tests

| Category | Tests |
|---|---|
| Unit (contracts) | `GraphSpec` validation (unique steps, entry present, targets declared); `StepResult.next` must be a declared target; `EngineOutcome` invariants (interrupt iff INTERRUPTED, error iff FAILED); `RunState.data` JSON-only |
| Contract kit (fake + LangGraph) | linear run; conditional routing; END; undeclared transition → FAILED; iteration limit; timeout; cancellation; interrupt → INTERRUPTED with review id; resume APPROVED continues; resume REJECTED/TIMED_OUT does not re-run the step's action; double resume executes at most once; resume unknown run refused |
| Security | No `SecurityContext`, memory scope or secret-like value in any stored checkpoint payload; serializer refuses non-JSON (no pickle); cross-tenant and cross-agent resume refused (F-5, DT-18 at engine level); public API of `panasa_runtime_langgraph` exposes no LangGraph type (AST/introspection architecture test); runtime-core import boundary still excludes `langgraph` |
| Regression | LD-2 at engine level: only `APPROVED` continues; malformed resume input rejected at parse; exception text never in `ErrorInfo` |
| Performance | Adapter overhead per step and per checkpoint measured with no-op steps; report p50/p95; budget proposed after the first measurement (not a gate in Phase 4) |
| Fault injection | Checkpoint store failure on save and on load → `CHECKPOINT_ERROR`; step failure mid-graph leaves the last good checkpoint intact |

Deferred tests partially covered at engine level, staying OPEN until the Harness and real providers exist: DT-03, DT-18.

## 6. Prerequisites — what blocks what

### 6.1 Prerequisites for Phase 4 development

| Item | Why |
|---|---|
| Approval of this plan | Phase gate (V3-D6) |
| **P4-D1** adapter placement | Determines the package layout and keeps the import boundary |
| **P4-D2** LangGraph version pin + licence/dependency review | New third-party dependency (requires explicit approval) |
| **P4-D3** JSON-only checkpoint serialization | Security baseline for stored state |
| **P4-D4** engine contracts in draft.4 | Contract change (requires explicit approval) |
| **P4-D5** interrupt semantics (one pending interrupt per run) | Defines resume behaviour |
| **P4-D6** iteration-limit error code | Error-model change if a new code is chosen |

**Recommended but not blocking:** finish Phase 3.1 (P3-F1, F2, F8, F12) first, so Phase 4 branches from a corrected base. Phase 3.1 doesn't touch the files Phase 4 adds.

### 6.2 Not required for Phase 4 development

These block Harness tool execution, production deployment or legacy cut-over, and stay tracked:

| Item | Blocks |
|---|---|
| P3-F3, P3-F4 (draft.4), ToolPolicy extension (V3-D1) | Harness tool execution, Core v1 freeze |
| DT-23 wizard tool policies | Production use of wizard agents; cut-over |
| P3-F6 / signing, DT-24 | Production deployment |
| V3-D5 packaging | Production deployment |
| DT-15, DT-20 legacy registry adapter / deployed hashes | Legacy cut-over |
| DT-19 control-plane IaC alignment | Production deployment of wizard/Task Planner agents |
| DT-21 operational state | Production deployment; cut-over |
| LD-3 delegation policy (DT-06..09) | Cut-over; persistent memory |
| P3-F7 (LD-4), P3-F9 (LF-2) | Cut-over |
| V3-D4 production evaluation | Production operations |
| DT-01, DT-02 | runtime-core Phase 5 (LiteLLM) |

### 6.3 Gate summary

| Gate | Contents | Required before |
|---|---|---|
| **Phase 3.1** (package 0.3.1, contract unchanged) | P3-F1, P3-F2, P3-F8, P3-F12 | Recommended before Phase 4; mandatory before legacy cut-over |
| **draft.4** (contract `1.0.0-draft.4`) | Phase 4 engine contracts (P4-D4); P3-F3, P3-F4; ToolPolicy hardening; activation record and verifier Protocol | Engine contracts: Phase 4 development. ToolPolicy hardening, P3-F3, P3-F4: **mandatory before Harness tool execution**. Activation types: before production activation |
| **Phase 4** (LangGraph adapter) | §1–§5 of this plan | Approval of this plan and P4-D1..P4-D6 |
| **Production activation / deployment** | Customer-signed activation verification (**mandatory**, DT-24), image signatures, V3-D5 packaging, DT-19, DT-21 | First production activation of any agent on the new runtime |
| **Legacy cut-over** (per agent) | DT-15, DT-20, LD-3 (DT-06..09), P3-F7 (LD-4), P3-F9 (LF-2), DT-23 | Moving an existing legacy agent to the new runtime |

## 7. Decisions for approval

Status (2026-10-09, recorded in `DECISIONS_AND_CONFLICTS.md` → "Approvals recorded 2026-10-09"):
- **Approved in principle:** P4-D1, P4-D3, P4-D5, P4-D6.
- **Pending:** P4-D2 (needs the exact version plus licence/dependency review) and P4-D4 (needs the engine interface definitions, to be submitted for review in `proposals/CONTRACT_DRAFT4_PROPOSAL.md`).

This plan stays **PROPOSED** until both are resolved and the plan is approved.

| ID | Question | Recommendation |
|---|---|---|
| P4-D1 | Adapter placement | Option A: separate `packages/langgraph-adapter`; runtime-core keeps framework-neutral contracts only |
| P4-D2 | LangGraph dependency | Exact pin of the current stable release at approval time, verified licence (MIT expected) and transitive dependencies, installed only in the adapter package's own environment |
| P4-D3 | Checkpoint serialization | JSON only; no pickle fallback; a non-JSON value is a failure |
| P4-D4 | Contract version | Engine contracts join contract `1.0.0-draft.4` together with the Phase 3.1 type additions (P3-F3, P3-F4), ToolPolicy and activation-record types if those are approved at the same time; otherwise draft.4 = engine contracts only, and the others take draft.5 |
| P4-D5 | Interrupts | At most one pending interrupt per run; a second interrupt while pending is `FAILED`/`INTERNAL_ERROR` |
| P4-D6 | Iteration-limit error | Add `EXECUTION_LIMIT_EXCEEDED` (non-retryable, HTTP 500 mapping) to the error model in draft.4 rather than overloading `INTERNAL_ERROR`, so operators can distinguish runaway loops |

## 8. Acceptance criteria

1. All existing runtime-core tests pass unchanged (905 at baseline), plus the new ones.
2. `uv tree --no-dev` for runtime-core still shows only pydantic; the import-boundary test is unchanged.
3. The engine contract kit passes against the fake and the LangGraph engine.
4. No LangGraph type in any public signature of the adapter (architecture test).
5. Checkpoints contain no `SecurityContext`, memory scope or secret-like values; no pickle.
6. Resume across tenant or agent is refused; non-`APPROVED` resume never re-runs the paused action; double resume runs at most once.
7. mypy --strict, ruff and format clean; secret scan clean; the dependency scan of the adapter is reviewed.
8. Old project unchanged (`dc1c9b4`, same 17 status entries); no push or merge.

## 9. Rollback

Phase 4 only adds files: new contracts in runtime-core and a new package. Rollback means not merging the branch. No existing behaviour, definition hash or legacy hash changes, except that adding draft.4 types bumps `CONTRACT_VERSION`, which providers pin by exact match (Phase 2 rule) and which is reviewed with the plan.
