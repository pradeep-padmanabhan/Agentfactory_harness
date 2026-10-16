# panasa-langgraph-adapter

LangGraph implementation of the Runtime Core `ExecutionEngine` contract (Phase 6, P4-D1/P4-D9).

**LangGraph schedules. Panasa owns everything else.**
- Every Panasa graph step is one LangGraph node, with edges limited to the declared transitions.
- The graph is compiled with no checkpointer, store, cache or retry policy.
- Each node runs the Harness step and checkpoints the `RunState` through Panasa's compare-and-set `StateProvider` and JSON-only `CheckpointPayloadStore` before the next node is scheduled.
- Pauses are Panasa `pending` reviews, never LangGraph `interrupt()`. Resume starts a new graph invocation from the Panasa checkpoint, after every engine binding check.
- The security context, capabilities and definition never enter LangGraph state or config.
- Authorization, guardrails, tool execution, quotas, HITL, lineage, delegation and audit stay in the Harness.

Status:
- `LangGraphEngineFactory.production_grade` is **False** until decision L5: both-engine suites green, adapter controls green, and a clean image scan.
- Local modes select the adapter with `PANASA_ENGINE=langgraph`; the local test engine stays the default.
- Orchestrator execution is **not** enabled; H-6 still refuses orchestrators.

## Dependencies

- Runtime: `panasa-agent-runtime-core`, `langgraph==1.2.15`, `langgraph-checkpoint==4.3.0`. Every transitive version is fixed by `constraint-dependencies` to the reviewed and audited set (`docs/architecture/P0_PHASE6_LANGGRAPH_REVIEW_AND_ADAPTER_DESIGN.md`).
- `certifi` and `orjson` contain MPL-2.0 code. **Legal confirmation is required before any distribution to customers (L1).**
- The Harness and the local providers are dev dependencies only, used to run their suites on this engine.

## Isolation

- Every invocation runs inside `langsmith.run_helpers.tracing_context(enabled=False)`.
- PRODUCTION refuses to run while `LANGSMITH_TRACING`, `LANGSMITH_TRACING_V2`, `LANGCHAIN_TRACING` or `LANGCHAIN_TRACING_V2` is `true`.
- Images should set `LANGGRAPH_STRICT_MSGPACK=true` as defence in depth (no LangGraph serializer is used).

## Tests

```bash
uv run pytest                                  # engine kit, controls, LOCAL_MOCK on LangGraph
# The complete Harness security suite on this engine (outbound network refused, invocations counted):
cd ../agent-harness
PYTHONPATH=../langgraph-adapter/test_support ../langgraph-adapter/.venv/Scripts/python -m pytest -p panasa_lg_guard
PANASA_LG_GUARD_TRACING=on ...                 # hostile tracing environment: production must refuse
```

## Windows note

One `langsmith` module path is about 80 characters long. With Windows long paths disabled, keep the environment's directory shallow; this repository's `.venv` stays under 260 characters.
