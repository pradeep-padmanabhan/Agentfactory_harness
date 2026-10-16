"""LangGraph implementation of the Core ``ExecutionEngine`` contract (Phase 6, P4-D9).

LangGraph SCHEDULES; Panasa OWNS everything else:

- Each ``GraphSpec`` step is one LangGraph node; edges are limited to the declared
  transitions. The graph is compiled with ``checkpointer=None, store=None, cache=None`` and
  no retry policy: LangGraph keeps no state between calls and never re-runs a step.
- A node runs the Harness step, validates the ``StepResult`` and checkpoints the new
  ``RunState`` through Panasa's compare-and-set ``StateProvider`` and JSON-only
  ``CheckpointPayloadStore`` BEFORE LangGraph schedules the next node. LangGraph's own state
  carries only the canonical JSON of that checkpointed ``RunState`` and the next step name;
  the ``StepContext`` (security context, capabilities, definition) is captured per call and
  never enters LangGraph state or config.
- Pauses never use ``interrupt()``: a step's ``InterruptRequest`` is checkpointed as
  ``pending`` and the graph ends. ``resume`` reloads the Panasa checkpoint, re-checks every
  binding (identity, version, hash, lineage metadata, settings, subject, single claim) and
  starts a NEW graph invocation at the checkpointed step.
- Iterations, timeout, cancellation and safe error codes follow the normative semantics in
  ``panasa_runtime_core.framework.engine`` (verified by the Core engine contract kit).
- Every invocation runs with LangSmith tracing disabled; PRODUCTION refuses to run while a
  tracing variable is enabled.
"""

import asyncio
import contextlib
from collections.abc import Awaitable, Callable, Hashable, Mapping
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Final, TypedDict

from langgraph.errors import GraphRecursionError
from langgraph.graph import END as GRAPH_END
from langgraph.graph import START, StateGraph
from panasa_runtime_core.config.integrity import hashes_equal
from panasa_runtime_core.contracts import (
    Checkpoint,
    CheckpointConflictError,
    ExecutionSettings,
    ExecutionStatus,
    StateProvider,
    utc_now,
)
from panasa_runtime_core.contracts.common import RunId
from panasa_runtime_core.contracts.responses import ErrorInfo
from panasa_runtime_core.errors import (
    AuthorizationError,
    CheckpointError,
    ConfigurationError,
    ExecutionLimitExceededError,
    InputValidationError,
    InternalError,
    PanasaRuntimeError,
    RuntimeTimeoutError,
)
from panasa_runtime_core.framework import (
    END,
    CheckpointPayloadStore,
    EngineOutcome,
    EngineStatus,
    ExecutionEngine,
    ExecutionStep,
    GraphSpec,
    ResumeInput,
    RunState,
    StepContext,
    StepResult,
    run_state_from_payload,
    run_state_payload,
)
from panasa_runtime_core.registry import RuntimeEnvironment
from pydantic import ValidationError

from panasa_langgraph_adapter.isolation import tracing_disabled, tracing_requested

CHECKPOINT_SCHEMA_VERSION: Final = 1
_NODE_PREFIX: Final = "step_"
_RECURSION_HEADROOM: Final = 2


class GraphState(TypedDict):
    """LangGraph's state: JSON text of the checkpointed ``RunState`` and the next step."""

    run: str
    next: str


NodeFunction = Callable[[GraphState], Awaitable[GraphState]]


def node_name(step: str) -> str:
    return f"{_NODE_PREFIX}{step}"


def compile_spec(spec: GraphSpec, node_factory: Callable[[str], NodeFunction]) -> Any:
    """Compile ``spec`` into a LangGraph graph with NO checkpointer, store, cache or retry.

    Entry routes to the run's current step (so resume starts where the checkpoint says);
    each node may route only to its declared targets or to the end."""
    graph: StateGraph[GraphState] = StateGraph(GraphState)
    for step in spec.steps:
        action: Any = node_factory(step)  # an async function of GraphState
        graph.add_node(node_name(step), action)  # no retry_policy, cache or error handler

    def route(state: GraphState) -> str:
        target = state["next"]
        return GRAPH_END if target == END else node_name(target)

    entry: dict[Hashable, str] = {node_name(s): node_name(s) for s in spec.steps}
    entry[GRAPH_END] = GRAPH_END
    graph.add_conditional_edges(START, route, entry)
    for step in spec.steps:
        targets: dict[Hashable, str] = {
            (GRAPH_END if t == END else node_name(t)): (GRAPH_END if t == END else node_name(t))
            for t in spec.allowed_targets(step)
        }
        targets[GRAPH_END] = GRAPH_END  # a failure, pause or completion always ends the call
        graph.add_conditional_edges(node_name(step), route, targets)
    return graph.compile(checkpointer=None, store=None, cache=None)


@dataclass
class _Call:
    """One ``run``/``resume`` call: the last checkpointed state and the outcome."""

    state: RunState
    outcome: EngineOutcome | None = None
    nodes_run: list[str] = field(default_factory=list)


@dataclass
class LangGraphEngine:
    state_provider: StateProvider
    payloads: CheckpointPayloadStore

    # --- persistence (Panasa contracts only) -------------------------------------------

    async def _save(self, ctx: StepContext, state: RunState, expected: int | None) -> RunState:
        if expected is not None:
            state = state.model_copy(update={"sequence": expected + 1})
        sc = ctx.security_context
        run_id = state.execution.run_id
        ref = await self.payloads.put(sc, run_id, state.sequence, run_state_payload(state))
        await self.state_provider.save(
            Checkpoint(
                run_id=run_id,
                tenant_id=state.execution.tenant_id,
                agent_id=state.execution.agent_id,
                agent_version=state.execution.agent_version,
                definition_hash=state.execution.definition_hash,
                schema_version=CHECKPOINT_SCHEMA_VERSION,
                created_at=utc_now(),
                payload_ref=ref,
                sequence=state.sequence,
                lineage=state.execution.lineage,
            ),
            expected,
        )
        return state

    @staticmethod
    def _with_status(state: RunState, status: ExecutionStatus) -> RunState:
        execution = state.execution.model_copy(update={"status": status, "updated_at": utc_now()})
        return state.model_copy(update={"execution": execution})

    async def _fail(
        self, ctx: StepContext, state: RunState, error: PanasaRuntimeError
    ) -> EngineOutcome:
        failed = self._with_status(state, ExecutionStatus.FAILED)
        try:
            failed = await self._save(ctx, failed, state.sequence)
        except (CheckpointConflictError, LookupError, OSError):
            error = CheckpointError()
        return EngineOutcome(
            status=EngineStatus.FAILED, state=failed, error=ErrorInfo.from_exception(error)
        )

    @staticmethod
    def _refuse_tracing_in_production(ctx: StepContext) -> None:
        if ctx.capabilities.report.environment is RuntimeEnvironment.PRODUCTION and (
            tracing_requested()
        ):
            raise ConfigurationError("LangSmith tracing must be disabled in production")

    # --- one scheduled step -----------------------------------------------------------

    def _node(
        self,
        spec: GraphSpec,
        steps: Mapping[str, ExecutionStep],
        ctx: StepContext,
        call: _Call,
        step_name: str,
    ) -> NodeFunction:
        async def node(graph_state: GraphState) -> GraphState:
            state = run_state_from_payload(graph_state["run"].encode("utf-8"))
            call.nodes_run.append(step_name)
            if state.current_step != step_name or call.outcome is not None:
                call.outcome = await self._fail(ctx, call.state, InternalError())
                return _ended(call)
            settings = state.execution.settings
            execution = state.execution
            if execution.iteration >= settings.max_iterations:
                call.outcome = await self._fail(ctx, state, ExecutionLimitExceededError())
                return _ended(call)
            step = steps.get(step_name)
            if step is None:
                call.outcome = await self._fail(ctx, state, InternalError())
                return _ended(call)
            try:
                result = await step(ctx, state)
            except PanasaRuntimeError as exc:
                call.outcome = await self._fail(ctx, state, exc)
                return _ended(call)
            except Exception:
                call.outcome = await self._fail(ctx, state, InternalError())
                return _ended(call)
            if not isinstance(result, StepResult) or result.next not in spec.allowed_targets(
                step_name
            ):
                call.outcome = await self._fail(ctx, state, InternalError())
                return _ended(call)
            status = ExecutionStatus.PAUSED if result.interrupt else ExecutionStatus.RUNNING
            advanced = state.model_copy(
                update={
                    "execution": execution.model_copy(
                        update={
                            "iteration": execution.iteration + 1,
                            "status": status,
                            "updated_at": utc_now(),
                        }
                    ),
                    "data": result.data,
                    "current_step": result.next,
                    "resume": None,
                    "pending": result.interrupt,
                }
            )
            try:
                saved = await self._save(ctx, advanced, state.sequence)
            except (CheckpointConflictError, LookupError, OSError):
                call.outcome = EngineOutcome(
                    status=EngineStatus.FAILED,
                    state=advanced,
                    error=ErrorInfo.from_exception(CheckpointError()),
                )
                return _ended(call)
            call.state = saved
            if result.interrupt is not None:
                call.outcome = EngineOutcome(
                    status=EngineStatus.INTERRUPTED, state=saved, interrupt=result.interrupt
                )
                return _ended(call)
            if result.next == END:
                completed = self._with_status(saved, ExecutionStatus.COMPLETED)
                try:
                    completed = await self._save(ctx, completed, saved.sequence)
                except (CheckpointConflictError, LookupError, OSError):
                    call.outcome = EngineOutcome(
                        status=EngineStatus.FAILED,
                        state=completed,
                        error=ErrorInfo.from_exception(CheckpointError()),
                    )
                    return _ended(call)
                call.state = completed
                call.outcome = EngineOutcome(status=EngineStatus.COMPLETED, state=completed)
                return _ended(call)
            return GraphState(run=run_state_payload(saved).decode("utf-8"), next=result.next)

        return node

    async def _drive(
        self,
        spec: GraphSpec,
        steps: Mapping[str, ExecutionStep],
        ctx: StepContext,
        state: RunState,
    ) -> EngineOutcome:
        settings = state.execution.settings
        call = _Call(state=state)
        if state.current_step == END:  # nothing left to schedule
            completed = await self._save(
                ctx, self._with_status(state, ExecutionStatus.COMPLETED), state.sequence
            )
            return EngineOutcome(status=EngineStatus.COMPLETED, state=completed)
        graph = compile_spec(spec, lambda name: self._node(spec, steps, ctx, call, name))
        try:
            async with asyncio.timeout(settings.timeout_seconds):
                with tracing_disabled():
                    await graph.ainvoke(
                        GraphState(
                            run=run_state_payload(state).decode("utf-8"), next=state.current_step
                        ),
                        {"recursion_limit": settings.max_iterations + _RECURSION_HEADROOM},
                    )
        except TimeoutError:
            return await self._fail(ctx, call.state, RuntimeTimeoutError())
        except asyncio.CancelledError:
            cancelled = self._with_status(call.state, ExecutionStatus.CANCELLED)
            with contextlib.suppress(Exception):  # best effort; the cancellation propagates
                await asyncio.shield(self._save(ctx, cancelled, call.state.sequence))
            raise
        except GraphRecursionError:
            return await self._fail(ctx, call.state, ExecutionLimitExceededError())
        except Exception:
            return await self._fail(ctx, call.state, InternalError())
        if call.outcome is None:
            return await self._fail(ctx, call.state, InternalError())
        return call.outcome

    # --- ExecutionEngine ---------------------------------------------------------------

    async def run(
        self,
        spec: GraphSpec,
        steps: Mapping[str, ExecutionStep],
        initial: RunState,
        ctx: StepContext,
        settings: ExecutionSettings,
    ) -> EngineOutcome:
        sc = ctx.security_context
        execution = initial.execution
        if (execution.tenant_id, execution.agent_id) != (sc.tenant_id, sc.agent_id):
            raise AuthorizationError()
        if initial.subject_binding is not None:
            raise InputValidationError()  # the engine owns the binding (R4-5)
        self._refuse_tracing_in_production(ctx)
        try:
            binding = ctx.subject_binder.bind(sc, execution.run_id)
        except Exception:
            raise AuthorizationError() from None  # no usable key: fail closed
        initial = initial.model_copy(update={"subject_binding": binding})
        if self._run_mismatches(spec, initial, ctx, settings):
            raise InputValidationError()
        try:
            state = await self._save(ctx, self._with_status(initial, ExecutionStatus.RUNNING), None)
        except CheckpointConflictError:
            raise CheckpointError() from None
        return await self._drive(spec, steps, ctx, state)

    @staticmethod
    def _run_mismatches(
        spec: GraphSpec, initial: RunState, ctx: StepContext, settings: ExecutionSettings
    ) -> list[str]:
        execution = initial.execution
        checks = {
            "version": execution.agent_version == str(ctx.definition.definition.version),
            "definition_hash": hashes_equal(
                execution.definition_hash, ctx.definition.definition_hash
            ),
            "settings": execution.settings == settings,
            "fresh": initial.sequence == 0 and initial.pending is None and initial.resume is None,
            "entry": initial.current_step in spec.steps,
        }
        return [name for name, ok in checks.items() if not ok]

    @staticmethod
    def _resume_mismatches(
        state: RunState,
        checkpoint: Checkpoint,
        run_id: RunId,
        ctx: StepContext,
        settings: ExecutionSettings,
    ) -> list[str]:
        execution = state.execution
        checks = {
            "sequence": state.sequence == checkpoint.sequence,
            "run_id": execution.run_id == run_id,
            "checkpoint_hash": hashes_equal(checkpoint.definition_hash, execution.definition_hash),
            "checkpoint_lineage": checkpoint.lineage == execution.lineage,
            "version": execution.agent_version == str(ctx.definition.definition.version),
            "definition_hash": hashes_equal(
                execution.definition_hash, ctx.definition.definition_hash
            ),
            "settings": execution.settings == settings,
        }
        return [name for name, ok in checks.items() if not ok]

    async def resume(
        self,
        spec: GraphSpec,
        steps: Mapping[str, ExecutionStep],
        run_id: RunId,
        resume: ResumeInput,
        ctx: StepContext,
        settings: ExecutionSettings,
    ) -> EngineOutcome:
        sc = ctx.security_context
        try:
            checkpoint = await self.state_provider.load(run_id, sc)
            state = run_state_from_payload(await self.payloads.get(sc, checkpoint.payload_ref))
        except (LookupError, ValidationError, ValueError):
            raise CheckpointError() from None
        if self._resume_mismatches(state, checkpoint, run_id, ctx, settings):
            raise CheckpointError()
        try:
            same_subject = ctx.subject_binder.matches(sc, run_id, state.subject_binding)
        except Exception:
            same_subject = False  # binder failure: fail closed
        if not same_subject:
            raise AuthorizationError()
        if state.execution.status is ExecutionStatus.CANCELLED:
            return EngineOutcome(status=EngineStatus.CANCELLED, state=state)
        if state.pending is None or state.pending.review_id != resume.review_id:
            raise CheckpointError()
        self._refuse_tracing_in_production(ctx)
        claimed = self._with_status(
            state.model_copy(update={"pending": None, "resume": resume}),
            ExecutionStatus.RUNNING,
        )
        try:
            claimed = await self._save(ctx, claimed, state.sequence)
        except CheckpointConflictError:
            raise CheckpointError() from None  # a concurrent resume already claimed it
        return await self._drive(spec, steps, ctx, claimed)

    async def recover(
        self,
        spec: GraphSpec,
        steps: Mapping[str, ExecutionStep],
        run_id: RunId,
        ctx: StepContext,
        settings: ExecutionSettings,
        *,
        stale_before: datetime,
    ) -> EngineOutcome:
        """draft.12: continue a crashed RUNNING run from its Panasa checkpoint (never from
        LangGraph state, which does not exist between calls). Same bindings as resume; the
        claim is a compare-and-set save, so exactly one recoverer proceeds."""
        sc = ctx.security_context
        try:
            checkpoint = await self.state_provider.load(run_id, sc)
            state = run_state_from_payload(await self.payloads.get(sc, checkpoint.payload_ref))
        except (LookupError, ValidationError, ValueError):
            raise CheckpointError() from None
        if self._resume_mismatches(state, checkpoint, run_id, ctx, settings):
            raise CheckpointError()
        try:
            same_subject = ctx.subject_binder.matches(sc, run_id, state.subject_binding)
        except Exception:
            same_subject = False
        if not same_subject:
            raise AuthorizationError()
        if (
            state.execution.status is not ExecutionStatus.RUNNING
            or state.pending is not None
            or checkpoint.created_at >= stale_before
        ):
            raise CheckpointError()
        self._refuse_tracing_in_production(ctx)
        claimed = self._with_status(state, ExecutionStatus.RUNNING)
        try:
            claimed = await self._save(ctx, claimed, state.sequence)
        except CheckpointConflictError:
            raise CheckpointError() from None  # another recoverer won
        return await self._drive(spec, steps, ctx, claimed)


def _ended(call: _Call) -> GraphState:
    return GraphState(run=run_state_payload(call.state).decode("utf-8"), next=END)


class LangGraphEngineFactory:
    """Harness ``EngineFactory``. NOT production-grade until the L5 gates pass (both-engine
    Harness suite, adapter controls, and a clean image scan)."""

    production_grade: Final = False

    def __call__(self, state: StateProvider, payloads: CheckpointPayloadStore) -> ExecutionEngine:
        return LangGraphEngine(state, payloads)


__all__ = [
    "CHECKPOINT_SCHEMA_VERSION",
    "GraphState",
    "LangGraphEngine",
    "LangGraphEngineFactory",
    "compile_spec",
    "node_name",
]
