"""Engine contract kit (draft.4 §6, P4-D4). Test-only.

Every ``check_engine_*`` takes ``make_engine(state_provider, payload_store)`` and raises
``ContractViolationError`` when the engine breaks a normative rule of
``panasa_runtime_core.framework.engine``. Proven against the reference engine and against
deliberately broken engines; the Phase 4 LangGraph adapter must pass the same checks.
"""

import asyncio
from collections.abc import Callable, Mapping
from typing import Any

from panasa_runtime_core.config import (
    DefinitionPin,
    InMemoryDefinitionSource,
    load_pinned_definition,
)
from panasa_runtime_core.contracts import (
    ExecutionSettings,
    ExecutionState,
    ReviewKind,
    ReviewStatus,
    SecurityContext,
    StateProvider,
    utc_now,
)
from panasa_runtime_core.errors import AuthorizationError, CheckpointError, ErrorCode
from panasa_runtime_core.framework import (
    END,
    CheckpointPayloadStore,
    EngineOutcome,
    EngineStatus,
    ExecutionEngine,
    ExecutionStep,
    GraphSpec,
    InterruptRequest,
    ResumeInput,
    RunState,
    StepContext,
    StepResult,
    Transition,
)
from panasa_runtime_core.registry import (
    CapabilityName,
    CapabilityRegistry,
    CapabilityRequirement,
    CapabilityRequirements,
    RequirementLevel,
    RuntimeEnvironment,
)
from tests.contract.kits import ContractViolationError
from tests.contract.reference_engine import InMemoryPayloadStore
from tests.contract.reference_fakes import InMemoryStateProvider
from tests.factories import make_ctx
from tests.unit.config.conftest import make_artifact

EngineFactory = Callable[[StateProvider, CheckpointPayloadStore], ExecutionEngine]
BINDING_A = "hmac-sha256:v1:" + "a" * 64
BINDING_B = "hmac-sha256:v1:" + "b" * 64
SETTINGS = ExecutionSettings(max_iterations=5, timeout_seconds=5.0)


class Harness:
    """Real stores, real guarded objects (no bypass of any token guard)."""

    def __init__(self, make_engine: EngineFactory) -> None:
        self.state_provider = InMemoryStateProvider()
        self.payloads = InMemoryPayloadStore()
        self.engine = make_engine(self.state_provider, self.payloads)
        self.calls: dict[str, int] = {}

    async def ctx(
        self,
        *,
        tenant_id: str = "tenant-a",
        agent_id: str = "agent-a",
        version: int = 1,
        binding: str | None = BINDING_A,
        security_context: SecurityContext | None = None,
    ) -> StepContext:
        artifact = make_artifact(tenant_id=tenant_id, agent_id=agent_id, version=version)
        source = InMemoryDefinitionSource()
        source.put(artifact)
        verified = await load_pinned_definition(
            source,
            DefinitionPin(
                tenant_id=tenant_id,
                agent_id=agent_id,
                version=version,
                definition_hash=artifact.definition_hash,
            ),
        )
        capabilities = CapabilityRegistry().resolve(
            CapabilityRequirements(
                requirements={
                    CapabilityName.TELEMETRY: CapabilityRequirement(level=RequirementLevel.OPTIONAL)
                },
                default_level=RequirementLevel.DISABLED,
            ),
            RuntimeEnvironment.TEST,
        )
        sc = security_context or make_ctx(tenant_id=tenant_id, agent_id=agent_id)
        return StepContext(sc, capabilities, verified, binding)

    def initial(
        self,
        run_id: str,
        *,
        entry: str = "first",
        binding: str | None = BINDING_A,
        settings: ExecutionSettings = SETTINGS,
        tenant_id: str = "tenant-a",
        agent_id: str = "agent-a",
    ) -> RunState:
        now = utc_now()
        return RunState(
            execution=ExecutionState(
                run_id=run_id,
                tenant_id=tenant_id,
                agent_id=agent_id,
                agent_version="1",
                session_id="session-1",
                settings=settings,
                started_at=now,
                updated_at=now,
            ),
            subject_binding=binding,
            current_step=entry,
        )

    def counting(self, name: str, result: Callable[[RunState], StepResult]) -> ExecutionStep:
        async def step(ctx: StepContext, state: RunState) -> StepResult:
            self.calls[name] = self.calls.get(name, 0) + 1
            return result(state)

        return step


def _linear(*names: str) -> GraphSpec:
    transitions = [
        Transition(from_step=a, to=(b,)) for a, b in zip(names, (*names[1:], END), strict=True)
    ]
    return GraphSpec(name="kit", entry=names[0], steps=names, transitions=tuple(transitions))


def _to(next_step: str, **data: Any) -> Callable[[RunState], StepResult]:
    return lambda state: StepResult(data={**dict(state.data), **data}, next=next_step)


def _expect(condition: bool, message: str) -> None:
    if not condition:
        raise ContractViolationError(message)


def _pause_graph(h: Harness) -> tuple[GraphSpec, Mapping[str, ExecutionStep]]:
    spec = _linear("first", "after_pause")

    def pausing(state: RunState) -> StepResult:
        return StepResult(
            data=dict(state.data),
            next="after_pause",
            interrupt=InterruptRequest(kind=ReviewKind.TOOL_APPROVAL, review_id="review-1"),
        )

    steps = {
        "first": h.counting("first", pausing),
        "after_pause": h.counting("after_pause", _to(END, done=True)),
    }
    return spec, steps


# --- checks ------------------------------------------------------------------------------


async def check_engine_linear_run_counts_iterations(make_engine: EngineFactory) -> None:
    h = Harness(make_engine)
    spec = _linear("first", "second")
    steps = {"first": h.counting("first", _to("second")), "second": h.counting("second", _to(END))}
    outcome = await h.engine.run(spec, steps, h.initial("run-linear"), await h.ctx(), SETTINGS)
    _expect(outcome.status is EngineStatus.COMPLETED, "linear graph must complete")
    _expect(outcome.state.execution.iteration == 2, "an iteration is one executed step")
    _expect(h.calls == {"first": 1, "second": 1}, "each step runs exactly once")


async def check_engine_rejects_undeclared_transition(make_engine: EngineFactory) -> None:
    h = Harness(make_engine)
    spec = _linear("first", "second")
    steps = {"first": h.counting("first", _to(END)), "second": h.counting("second", _to(END))}
    outcome = await h.engine.run(spec, steps, h.initial("run-undeclared"), await h.ctx(), SETTINGS)
    _expect(outcome.status is EngineStatus.FAILED, "undeclared transition must fail")
    _expect(
        outcome.error is not None and outcome.error.code is ErrorCode.INTERNAL_ERROR,
        "undeclared transition fails with INTERNAL_ERROR",
    )
    _expect("second" not in h.calls, "nothing runs after an undeclared transition")


async def check_engine_iteration_limit(make_engine: EngineFactory) -> None:
    h = Harness(make_engine)
    spec = GraphSpec(
        name="loop",
        entry="spin",
        steps=("spin",),
        transitions=(Transition(from_step="spin", to=("spin", END)),),
    )
    steps = {"spin": h.counting("spin", _to("spin"))}
    outcome = await h.engine.run(
        spec, steps, h.initial("run-loop", entry="spin"), await h.ctx(), SETTINGS
    )
    _expect(outcome.status is EngineStatus.FAILED, "a runaway loop must fail")
    _expect(
        outcome.error is not None and outcome.error.code is ErrorCode.EXECUTION_LIMIT_EXCEEDED,
        "the limit fails with EXECUTION_LIMIT_EXCEEDED",
    )
    _expect(h.calls["spin"] == SETTINGS.max_iterations, "exactly max_iterations steps run")


async def check_engine_pause_consumes_no_iteration(make_engine: EngineFactory) -> None:
    h = Harness(make_engine)
    spec, steps = _pause_graph(h)
    paused = await h.engine.run(spec, steps, h.initial("run-pause"), await h.ctx(), SETTINGS)
    _expect(paused.status is EngineStatus.INTERRUPTED, "an interrupt must pause the run")
    _expect(paused.interrupt is not None and paused.interrupt.review_id == "review-1", "review id")
    _expect(paused.state.execution.iteration == 1, "the interrupting step counted once")
    _expect("after_pause" not in h.calls, "nothing runs while paused")
    resumed = await h.engine.resume(
        spec,
        steps,
        "run-pause",
        ResumeInput(review_id="review-1", status=ReviewStatus.APPROVED),
        await h.ctx(),
        SETTINGS,
    )
    _expect(resumed.status is EngineStatus.COMPLETED, "an approved resume completes")
    _expect(resumed.state.execution.iteration == 2, "waiting and resuming add no iteration")
    _expect(h.calls == {"first": 1, "after_pause": 1}, "no step re-runs on resume")


async def check_engine_resume_passes_typed_decision(make_engine: EngineFactory) -> None:
    h = Harness(make_engine)
    spec = _linear("first", "decide")
    seen: list[ReviewStatus | None] = []

    async def decide(ctx: StepContext, state: RunState) -> StepResult:
        seen.append(state.resume.status if state.resume else None)
        return StepResult(data=dict(state.data), next=END)

    async def pausing(ctx: StepContext, state: RunState) -> StepResult:
        return StepResult(
            data={},
            next="decide",
            interrupt=InterruptRequest(kind=ReviewKind.TOOL_APPROVAL, review_id="review-9"),
        )

    steps = {"first": pausing, "decide": decide}
    await h.engine.run(spec, steps, h.initial("run-decide"), await h.ctx(), SETTINGS)
    await h.engine.resume(
        spec,
        steps,
        "run-decide",
        ResumeInput(review_id="review-9", status=ReviewStatus.REJECTED),
        await h.ctx(),
        SETTINGS,
    )
    _expect(seen == [ReviewStatus.REJECTED], "the next step receives the typed decision")


async def check_engine_duplicate_and_wrong_resume_refused(make_engine: EngineFactory) -> None:
    h = Harness(make_engine)
    spec, steps = _pause_graph(h)
    await h.engine.run(spec, steps, h.initial("run-dup"), await h.ctx(), SETTINGS)
    approved = ResumeInput(review_id="review-1", status=ReviewStatus.APPROVED)
    wrong = ResumeInput(review_id="review-other", status=ReviewStatus.APPROVED)
    try:
        await h.engine.resume(spec, steps, "run-dup", wrong, await h.ctx(), SETTINGS)
    except CheckpointError:
        pass
    else:
        raise ContractViolationError("a resume for another review must be refused")
    await h.engine.resume(spec, steps, "run-dup", approved, await h.ctx(), SETTINGS)
    try:
        await h.engine.resume(spec, steps, "run-dup", approved, await h.ctx(), SETTINGS)
    except CheckpointError:
        pass
    else:
        raise ContractViolationError("a duplicate resume must be refused")
    _expect(h.calls.get("after_pause") == 1, "the step after a pause runs at most once")


async def check_engine_concurrent_resumes_single_winner(make_engine: EngineFactory) -> None:
    h = Harness(make_engine)
    spec, steps = _pause_graph(h)
    await h.engine.run(spec, steps, h.initial("run-race"), await h.ctx(), SETTINGS)
    approved = ResumeInput(review_id="review-1", status=ReviewStatus.APPROVED)
    contexts = [await h.ctx() for _ in range(5)]
    results = await asyncio.gather(
        *(h.engine.resume(spec, steps, "run-race", approved, c, SETTINGS) for c in contexts),
        return_exceptions=True,
    )
    winners = [r for r in results if isinstance(r, EngineOutcome)]
    _expect(len(winners) == 1, "exactly one concurrent resume may win")
    _expect(
        all(isinstance(r, CheckpointError) for r in results if not isinstance(r, EngineOutcome)),
        "losing resumes are refused with CheckpointError",
    )
    _expect(h.calls.get("after_pause") == 1, "the step after a pause runs exactly once")


async def check_engine_resume_identity_bound(make_engine: EngineFactory) -> None:
    h = Harness(make_engine)
    spec, steps = _pause_graph(h)
    await h.engine.run(spec, steps, h.initial("run-identity"), await h.ctx(), SETTINGS)
    approved = ResumeInput(review_id="review-1", status=ReviewStatus.APPROVED)
    cases: list[tuple[StepContext, type[Exception], str]] = [
        (await h.ctx(tenant_id="tenant-b"), CheckpointError, "another tenant"),
        (await h.ctx(agent_id="agent-b"), CheckpointError, "another agent"),
        (await h.ctx(version=2), CheckpointError, "another definition version"),
        (await h.ctx(binding=BINDING_B), AuthorizationError, "another subject"),
        (await h.ctx(binding=None), AuthorizationError, "a missing subject"),
    ]
    for ctx, expected, label in cases:
        try:
            await h.engine.resume(spec, steps, "run-identity", approved, ctx, SETTINGS)
        except expected:
            continue
        except Exception as exc:
            raise ContractViolationError(
                f"resume by {label}: wrong error {type(exc).__name__}"
            ) from None
        raise ContractViolationError(f"resume by {label} must be refused")
    changed = SETTINGS.model_copy(update={"max_iterations": 50})
    try:
        await h.engine.resume(spec, steps, "run-identity", approved, await h.ctx(), changed)
    except CheckpointError:
        pass
    else:
        raise ContractViolationError("settings cannot change on resume")
    _expect("after_pause" not in h.calls, "no refused resume ran a step")


async def check_engine_errors_are_safe(make_engine: EngineFactory) -> None:
    h = Harness(make_engine)
    secret = "SENTINEL-step-internal-detail"

    async def boom(ctx: StepContext, state: RunState) -> StepResult:
        raise RuntimeError(secret)

    outcome = await h.engine.run(
        _linear("first"), {"first": boom}, h.initial("run-error"), await h.ctx(), SETTINGS
    )
    _expect(outcome.status is EngineStatus.FAILED, "a failing step fails the run")
    _expect(
        outcome.error is not None and outcome.error.code is ErrorCode.INTERNAL_ERROR,
        "a non-Panasa error becomes INTERNAL_ERROR",
    )
    _expect(secret not in outcome.model_dump_json(), "exception text never leaks")


async def check_engine_timeout(make_engine: EngineFactory) -> None:
    h = Harness(make_engine)

    async def slow(ctx: StepContext, state: RunState) -> StepResult:
        await asyncio.sleep(5)
        return StepResult(data={}, next=END)

    settings = ExecutionSettings(max_iterations=5, timeout_seconds=0.05)
    outcome = await h.engine.run(
        _linear("first"),
        {"first": slow},
        h.initial("run-timeout", settings=settings),
        await h.ctx(),
        settings,
    )
    _expect(
        outcome.error is not None and outcome.error.code is ErrorCode.TIMEOUT,
        "a timeout fails with TIMEOUT",
    )


async def check_engine_cancellation_propagates(make_engine: EngineFactory) -> None:
    h = Harness(make_engine)
    started = asyncio.Event()

    async def hang(ctx: StepContext, state: RunState) -> StepResult:
        started.set()
        await asyncio.sleep(5)
        return StepResult(data={}, next=END)

    task = asyncio.create_task(
        h.engine.run(
            _linear("first"), {"first": hang}, h.initial("run-cancel"), await h.ctx(), SETTINGS
        )
    )
    await started.wait()
    task.cancel()
    try:
        await task
    except asyncio.CancelledError:
        pass
    else:
        raise ContractViolationError("cancellation must propagate, never be swallowed")


async def check_engine_checkpoint_has_no_identity_or_secrets(make_engine: EngineFactory) -> None:
    h = Harness(make_engine)
    spec, steps = _pause_graph(h)
    sc = make_ctx(principal_id="principal-SENTINEL", subject_id="subject-SENTINEL")
    await h.engine.run(
        spec, steps, h.initial("run-secret"), await h.ctx(security_context=sc), SETTINGS
    )
    _expect(bool(h.payloads.raw()), "checkpoints are written")
    for payload in h.payloads.raw():
        text = payload.decode("utf-8")
        _expect("SENTINEL" not in text, "no principal or raw subject id in a checkpoint")
        _expect("security_context" not in text, "no SecurityContext in a checkpoint")


ALL_CHECKS = (
    check_engine_linear_run_counts_iterations,
    check_engine_rejects_undeclared_transition,
    check_engine_iteration_limit,
    check_engine_pause_consumes_no_iteration,
    check_engine_resume_passes_typed_decision,
    check_engine_duplicate_and_wrong_resume_refused,
    check_engine_concurrent_resumes_single_winner,
    check_engine_resume_identity_bound,
    check_engine_errors_are_safe,
    check_engine_timeout,
    check_engine_cancellation_propagates,
    check_engine_checkpoint_has_no_identity_or_secrets,
)
