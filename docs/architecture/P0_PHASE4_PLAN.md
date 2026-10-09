# P0 Phase 4 — LangGraph engine adapter: implementation plan (rev. 2)

> Status: **APPROVED 2026-10-09 (rev. 2).** Only step 4.0 (dependency and security verification) may run. No adapter code until P4-D2 receives final approval.
> Date: 2026-10-09 · Baseline: Runtime Core `0.4.0`, contract `1.0.0-draft.4` (`p0/draft4-contracts` @ `f990ff8`).
> Rev. 2 replaces rev. 1. The engine contracts (P4-D4) are now implemented in runtime-core. Phase 4 implements an adapter to them; it adds no contract.
> Inputs: `P0_DRAFT4_REVIEW.md` (verification, findings R4-1..R4-5, P4-D2 evidence) and `proposals/CONTRACT_DRAFT4_PROPOSAL.md` rev. 3.
> Decision status (2026-10-09):
> - P4-D1, D3, D5, D6: approved in principle; D4: implemented.
> - **P4-D2: conditionally approved for evaluation**; final approval after legal review, a scan of the built environment, disabled external tracing and passing no-outbound-network tests.
> - P4-D7, P4-D8, P4-D9, P4-D10: **approved** (§7).
> - R4-1..R4-5: **open, mandatory before Agent Harness integration** (Runtime Core 0.4.1).

## 1. Scope

Phase 4 delivers **one package, `packages/langgraph-adapter`** (`panasa-runtime-langgraph`). It provides a `LangGraphExecutionEngine` that implements runtime-core's `panasa_runtime_core.framework.ExecutionEngine`, and it passes the existing **engine contract kit** (12 checks) unchanged.

**What exists already in runtime-core (reuse, never duplicate):**

| Contract | Role for the adapter |
|---|---|
| `ExecutionEngine` (`run`, `resume`) | The interface the adapter implements |
| `ExecutionStep` | Panasa step callables; each becomes one LangGraph node via a wrapper |
| `GraphSpec`, `Transition`, `END` | The only graph shape accepted; declared targets only |
| `RunState` | The only checkpointed state (JSON, ≤ 256 KiB, `sequence`, `pending`, `resume`, `subject_binding`) |
| `StepResult`, `InterruptRequest`, `ResumeInput` | Step output, one pause per run, typed resume decision |
| `EngineOutcome`, `EngineStatus` | Result of every call (invariants enforced by the model) |
| `StepContext` | Runtime-only context (security context, capabilities, `VerifiedDefinition`, subject binding); never checkpointed |
| `CheckpointPayloadStore` + `run_state_payload` / `run_state_from_payload` | Durable JSON payloads |
| `StateProvider.save(checkpoint, expected_sequence)` | Compare-and-set; the resume claim |
| `bindings_equal`, `SubjectBinding` | Subject check on resume |
| `ExecutionSettings`, `ErrorInfo`, `ErrorCode` (incl. `EXECUTION_LIMIT_EXCEEDED`) | Limits and safe error mapping |
| Engine kit (`tests/contract/engine_kit.py`) + reference engine | Normative semantics; the adapter must pass the same checks |

**Not in Phase 4 (later phases; §4):** the Harness (agent loop, tools, model, HITL, memory, guardrails, delegation, audit wiring), the LiteLLM adapter (runtime-core Phase 5), real State/HITL/Memory providers, the runtime API, cloud adapters, and the draft.4.1 hardening (R4-1..R4-5).

## 2. Engine adapter vs Harness

| | Engine adapter (Phase 4) | Harness (agent-harness, later) |
|---|---|---|
| Knows about | `GraphSpec`, steps, `RunState`, checkpoints, limits | Agents, tools, models, policies, users |
| Decides | Nothing about business logic; it only runs declared transitions | Which steps exist, what they do, routing inside declared targets |
| Calls | `ExecutionStep`, `CheckpointPayloadStore`, `StateProvider` | Capability providers via `ResolvedCapabilities`, the engine via `ExecutionEngine` |
| Security role | Enforces limits, CAS claim, identity/version/settings/subject binding on resume, JSON-only state, safe errors | Authentication → `SecurityContext`, verified activation, tool authorization, HITL decisions, guardrails, audit |
| LangGraph | The only package importing LangGraph | Never imports LangGraph (it uses the `ExecutionEngine` Protocol) |

## 3. Adapter design

- **LangGraph as in-call executor only (P4-D9):**
  - `StateGraph` over a minimal internal state;
  - `compile(checkpointer=None, cache=None, store=None)`;
  - no LangGraph `interrupt()`, no LangGraph checkpointers or serializers, no `RemoteGraph`, no caching.
  - Durability, pause and resume are owned by the Panasa contracts, exactly as in the reference engine. This removes LangGraph's permissive serializer from the trust boundary (`P0_DRAFT4_REVIEW.md` §5.2).
- **Node wrapper.** Each declared step is one node, and the wrapper:
  1. checks the iteration limit before invoking;
  2. invokes the Panasa `ExecutionStep`;
  3. validates `StepResult` and its target;
  4. advances `RunState` (iteration + 1, `resume` cleared);
  5. **persists with CAS** (`expected_sequence = sequence`);
  6. routes on — a pause routes to LangGraph `END` after persisting `pending`.
- **Entry on resume.** `START` has a conditional edge that reads `current_step`, so a resumed run continues at the stored step without replaying earlier nodes.
- **Limits and timeout.**
  - The Panasa iteration counter is authoritative; `recursion_limit = max_iterations + 2` is only a backstop.
  - `asyncio.timeout(settings.timeout_seconds)` wraps each `run`/`resume` call.
  - Cancellation re-raises after a shielded CANCELLED checkpoint.
- **Errors.** The mapping is identical to the reference engine; LangGraph exceptions (e.g. `GraphRecursionError`) map to `EXECUTION_LIMIT_EXCEEDED` / `INTERNAL_ERROR` without text.
- **Tracing off.** Execution runs inside `langsmith.run_helpers.tracing_context(enabled=False)`. Construction refuses (PRODUCTION) or warns (DEV/TEST) when a tracing environment variable is `true`.

## 4. Harness responsibilities (later phase; listed so Phase 4 does not absorb them)

| Concern | Harness behaviour | Core contracts used | Gate |
|---|---|---|---|
| Agent loading and verified activation | Start-up: `RuntimeConfig.from_env` → explicit `SignatureVerifier` → `ActivationRecordSource.load` → `verify_activation` → `load_active_definition` → `VerifiedDefinition`. **PRODUCTION refuses `activation is None`** (R4-3 guard). The registry is resolved from `to_requirements` | config.activation, sources, validation, registry | DT-22, DT-24 |
| Tool execution and authorization | Model-visible name → `exposed_operations` entry only; `is_executable_at(now)` (migration expiry); `needs_approval` → HITL pause; execute only with `APPROVED` + `approved_call_matches`; per-operation audit | config.agent_definition, contracts.tools/hitl | DT-03, DT-04, DT-10 |
| Model invocation | Through the LiteLLM adapter only (runtime-core Phase 5); the provider comes from the definition; fallback only if named | contracts (model adapter, Phase 5) | DT-01, DT-02 |
| HITL | A step returns `InterruptRequest`; the engine pauses; the runtime API's resume handler calls `HITLProvider.claim_resume`, then `engine.resume`; the next step decides on `ResumeInput.status` | contracts.hitl, framework | DT-03, DT-05, DT-18 |
| Memory | Memory scopes are rebuilt from the fresh `SecurityContext` on every call, never restored; persistent memory only with a subject | contracts.memory | DT-08, DT-09, LD-3 |
| Guardrails | Input/output guardrail steps; BLOCK/TRANSFORM outcomes; never grant tool permission | contracts.guardrails | — |
| Delegation | Sub-agent calls are ordinary steps creating a separate run with its own context; bounded by `max_delegation_depth`; the subject is delegated only per LD-3 | config (orchestration), contracts.security | DT-06, DT-07 |
| Audit and telemetry | Audit sink for every security event (incl. `agent.activation_refused`, `tool.migration_exception_used`); telemetry through the provider with allowlist redaction | contracts.audit/telemetry | DT-16 |
| Error handling | `EngineOutcome` → `AgentResponse` / legacy HTTP mapping (`default_http_status`); parity with legacy `/chat` and `/approvals/{id}/resume` | contracts.responses, errors | DT-13 |

## 5. Implementation steps (each independently testable; one commit each)

### Step 4.0 — Package scaffold and dependency gates (no engine code)

| Item | Content |
|---|---|
| Scope / files | `packages/langgraph-adapter/{pyproject.toml, uv.lock, CLAUDE.md, README.md, CHANGELOG.md}`, `src/panasa_runtime_langgraph/__init__.py`, `tests/security/` (socket guard, tracing-env, forbidden-imports tests), `tests/conftest.py` |
| Dependencies | P4-D2 conditional approval; P4-D7 (kit distribution); runtime-core 0.4.0 as a path dependency |
| Security controls | Exact pins (`langgraph==1.2.14`, `langgraph-checkpoint==4.2.0`), hashed lock; licence report from the lock; vulnerability scan of the locked environment (pip-audit or equivalent, run in an isolated environment); runtime-core lock unchanged |
| Contract tests | — |
| Regression tests | runtime-core suite (1082) unchanged; runtime-core `uv tree --no-dev` still pydantic-only; import-boundary test unchanged |
| Acceptance | Lock reviewed; licence report (MPL-2.0 items flagged for legal); zero known vulnerabilities or each one assessed; socket guard and forbidden-import tests pass on the empty package |
| Decisions | P4-D2 (final after this step), P4-D7, P4-D10 |

### Step 4.1 — Graph builder

| Item | Content |
|---|---|
| Scope / files | `graph_builder.py`: `GraphSpec` → `StateGraph`; one node per step; conditional edges limited to declared targets; `START` router on `current_step`; `compile(checkpointer=None, cache=None, store=None)` |
| Dependencies | 4.0 |
| Security controls | Undeclared target impossible to route; no checkpointer, cache or store (asserted) |
| Contract tests | — |
| Regression tests | Unit: every `GraphSpec` from the engine-kit graphs builds; the compiled graph has no checkpointer or cache; no LangGraph type in any public signature (introspection test) |
| Acceptance | Builder unit tests and forbidden-import AST test pass |
| Decisions | P4-D9 |

### Step 4.2 — `run()` with Panasa persistence

| Item | Content |
|---|---|
| Scope / files | `engine.py`: `LangGraphExecutionEngine.run`; node wrapper (limit check, step call, result validation, CAS save, pause routing); `errors.py` mapping |
| Dependencies | 4.1 |
| Security controls | CAS on every save; JSON-only `RunState`; safe errors; start checks identical to the reference engine (tenant/agent, binding, version, settings, sequence 0) |
| Contract tests | Engine kit: linear run, undeclared transition, iteration limit, errors are safe, checkpoint has no identity |
| Regression tests | Payloads decode only with `run_state_from_payload`; iteration equals executed steps |
| Acceptance | The five listed kit checks pass under the socket guard |
| Decisions | — |

### Step 4.3 — `resume()` (claim, identity, continuation)

| Item | Content |
|---|---|
| Scope / files | `engine.py`: `resume`; load → identity/version/settings/subject checks → CAS claim **before** any step → continue at `current_step` |
| Dependencies | 4.2 |
| Security controls | Claim-before-execute; `bindings_equal`; unknown/foreign run → `CheckpointError` (no existence leak) |
| Contract tests | Engine kit: pause consumes no iteration, typed decision, duplicate/wrong resume, concurrent single winner, identity bound |
| Regression tests | Re-run with an existing `run_id` refused |
| Acceptance | All 12 kit checks pass |
| Decisions | P4-D8 (approved): a paused run stays bound to its original definition and settings until its approved expiry; enforced by the existing version/settings checks |

### Step 4.4 — Timeout, cancellation and tracing hardening

| Item | Content |
|---|---|
| Scope / files | `engine.py` (timeout, shielded cancellation), `tracing.py` (`tracing_context(enabled=False)`, environment check) |
| Dependencies | 4.3 |
| Security controls | Tracing disabled even with tracing variables set to `true`; no outbound connection (socket guard over the full kit) |
| Contract tests | Engine kit: timeout, cancellation |
| Regression tests | Tracing-env test (`LANGSMITH_TRACING=true`, endpoint `127.0.0.1:9`): zero tracer callbacks, zero connection attempts; PRODUCTION refuses construction with tracing on |
| Acceptance | Full kit + security suite pass |
| Decisions | — |

### Step 4.5 — Performance baseline and report

| Item | Content |
|---|---|
| Scope / files | `tests/performance/` (no-op steps): per-step and per-checkpoint overhead, reference engine vs LangGraph engine |
| Dependencies | 4.4 |
| Security controls | — |
| Contract tests | — |
| Regression tests | — |
| Acceptance | p50/p95 reported; a budget proposed (not a gate in Phase 4) |
| Decisions | — |

## 6. Phase 4 prerequisites vs production gates

**Required to START Phase 4 development:**

| Item | Status |
|---|---|
| Approval of this plan (rev. 2) | Pending |
| P4-D2 **conditional** approval (pins as in §5.1 of the review) | Pending — final approval after step 4.0 evidence |
| P4-D7 kit distribution | Pending |
| P4-D9 in-call executor only | Pending (recommended) |
| P4-D10 dependency resolution policy | Pending |

**Not required for Phase 4; required later:**

| Item | Required before |
|---|---|
| R4-1 legacy operation grants (draft.4.1) | Legacy cut-over |
| R4-2 private issuer + architecture test | Harness |
| R4-3 production activation guard (draft.4.1) | Harness start-up; production |
| R4-4 `validate_tool_registry` (draft.4.1) | Factory definitions; Harness tool execution |
| R4-5 per-run subject binding (draft.4.1) | LD-3 key design; production |
| P4-D8 runtime support: original-version resources stay available for paused runs until expiry; resume fails safely otherwise (DT-28) | First production activation of a new version |
| DT-24 real signer/verifier, DT-12 real state CAS, DT-10 Tool Runtime, LD-3 | Production |
| DT-15/19/20/21/23 | Legacy cut-over / production |
| MPL-2.0 legal sign-off; image vulnerability scan | Production release |

## 7. Decisions for approval

| ID | Question | Recommendation |
|---|---|---|
| P4-D2 | LangGraph pins | **CONDITIONALLY APPROVED for evaluation.** Conditional approval of `langgraph==1.2.14`, `langgraph-checkpoint==4.2.0`; final after step 4.0 (licence report, environment vulnerability scan, network/tracing tests) and MPL-2.0 sign-off |
| P4-D7 | How the adapter runs the engine kit (currently in runtime-core `tests/`) | **APPROVED.** Publish the engine kit, reference engine and in-memory providers as a test-support module `panasa_runtime_core.testing` (a runtime-core change, approved separately; pydantic-only, no new dependencies). Interim alternative: the adapter's tests import runtime-core's `tests` package by path, which is fragile |
| P4-D8 | Pending HITL runs when a new definition version is activated | **APPROVED:** no automatic expiry. A paused run stays bound to its original definition version and execution settings until its approved expiry. Resume fails safely (no execution, audited) if a required approved resource of that version is unavailable |
| P4-D9 | LangGraph usage mode | **APPROVED.** In-call executor only; no LangGraph checkpointer, interrupt, cache, store or remote graph |
| P4-D10 | Dependency resolution for the integrated image | **APPROVED.** The adapter lock owns the LangGraph set; runtime-core keeps `pydantic>=2.10,<3`, and its test suite must pass on the version the adapter resolves (currently 2.14.0) |
| draft.4.1 | R4-1..R4-5 | **OPEN — mandatory before Agent Harness integration.** Plan: `P0_CORE_041_SECURITY_PLAN.md`; independent of Phase 4 |

## 8. Acceptance criteria (Phase 4 as a whole)

1. The adapter passes **all 12 engine-kit checks unchanged**, under the socket guard.
2. Runtime-core is unchanged: 1082 tests, pydantic-only tree, import boundary intact; no LangGraph import outside the adapter package.
3. No LangGraph checkpointer, serializer, cache, store, interrupt or remote graph in use (tests).
4. Tracing is disabled and no outbound connection occurs (tests).
5. mypy strict, ruff and format are clean; a licence report and vulnerability scan are attached.
6. Old project unchanged; no push or merge.

## 9. Rollback

Phase 4 adds a new package only. Rollback means not merging the branch; runtime-core and the contracts are untouched.
