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
    PauseKind,
    ReviewStatus,
    SecurityContext,
    StateProvider,
    utc_now,
)
from panasa_runtime_core.contracts.lineage import RunLineage, SpecialistPin
from panasa_runtime_core.contracts.subject import SubjectBinder
from panasa_runtime_core.errors import (
    AuthorizationError,
    CheckpointError,
    ErrorCode,
    InputValidationError,
)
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
from panasa_runtime_core.testing.builders import make_artifact, make_ctx
from panasa_runtime_core.testing.kits import ContractViolationError
from panasa_runtime_core.testing.reference_engine import InMemoryPayloadStore
from panasa_runtime_core.testing.reference_fakes import InMemoryStateProvider
from panasa_runtime_core.testing.subject import make_binder

EngineFactory = Callable[[StateProvider, CheckpointPayloadStore], ExecutionEngine]
BINDING_A = "hmac-sha256:v1:" + "a" * 64
BINDING_B = "hmac-sha256:v1:" + "b" * 64
SETTINGS = ExecutionSettings(max_iterations=5, timeout_seconds=5.0)


def _artifact(tenant_id: str, agent_id: str, version: int, system_prompt: str | None) -> Any:
    overrides: dict[str, Any] = {"tenant_id": tenant_id, "agent_id": agent_id, "version": version}
    if system_prompt is not None:
        overrides["prompt"] = {"system_prompt": system_prompt}
    return make_artifact(**overrides)


class Harness:
    """Real stores, real guarded objects (no bypass of any token guard)."""

    def __init__(self, make_engine: EngineFactory) -> None:
        self.state_provider = InMemoryStateProvider()
        self.payloads = InMemoryPayloadStore()
        self.engine = make_engine(self.state_provider, self.payloads)
        self.calls: dict[str, int] = {}
        self.binder, self.keys = make_binder()

    async def ctx(
        self,
        *,
        tenant_id: str = "tenant-a",
        agent_id: str = "agent-a",
        version: int = 1,
        subject_id: str | None = "user-1",
        security_context: SecurityContext | None = None,
        binder: SubjectBinder | None = None,
        system_prompt: str | None = None,
    ) -> StepContext:
        artifact = _artifact(tenant_id, agent_id, version, system_prompt)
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
        sc = security_context or make_ctx(
            tenant_id=tenant_id, agent_id=agent_id, subject_id=subject_id
        )
        return StepContext(sc, capabilities, verified, binder or self.binder)

    def initial(
        self,
        run_id: str,
        *,
        entry: str = "first",
        binding: str | None = None,
        settings: ExecutionSettings = SETTINGS,
        tenant_id: str = "tenant-a",
        agent_id: str = "agent-a",
        version: int = 1,
        definition_hash: str | None = None,
        lineage: RunLineage | None = None,
    ) -> RunState:
        now = utc_now()
        return RunState(
            execution=ExecutionState(
                run_id=run_id,
                tenant_id=tenant_id,
                agent_id=agent_id,
                agent_version=str(version),
                definition_hash=definition_hash
                or _artifact(tenant_id, agent_id, version, None).definition_hash,
                session_id="session-1",
                settings=settings,
                started_at=now,
                updated_at=now,
                lineage=lineage,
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
            interrupt=InterruptRequest(kind=PauseKind.TOOL_APPROVAL, review_id="review-1"),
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
            interrupt=InterruptRequest(kind=PauseKind.TOOL_APPROVAL, review_id="review-9"),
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


async def check_engine_checkpoint_metadata_hash_bound(make_engine: EngineFactory) -> None:
    """draft.7 (C4A-2): resume refuses a checkpoint whose METADATA definition hash differs
    from the payload's, before any claim or step."""
    h = Harness(make_engine)
    spec, steps = _pause_graph(h)
    ctx = await h.ctx()
    await h.engine.run(spec, steps, h.initial("run-meta"), ctx, SETTINGS)
    stored = await h.state_provider.load("run-meta", ctx.security_context)
    _expect(
        stored.definition_hash == ctx.definition.definition_hash,
        "checkpoint metadata must carry the run's definition hash",
    )
    h.state_provider.tamper(stored.model_copy(update={"definition_hash": "sha256:" + "f" * 64}))
    approved = ResumeInput(review_id="review-1", status=ReviewStatus.APPROVED)
    try:
        await h.engine.resume(spec, steps, "run-meta", approved, await h.ctx(), SETTINGS)
    except CheckpointError:
        pass
    else:
        raise ContractViolationError("a checkpoint with a mismatched metadata hash must be refused")
    _expect("after_pause" not in h.calls, "no step runs after a metadata hash mismatch")


async def check_engine_checkpoint_lineage_bound(make_engine: EngineFactory) -> None:
    """draft.11 (X11-3): checkpoint METADATA carries the run's lineage exactly, and a resume
    refuses a checkpoint whose metadata lineage differs from the payload's (forged or
    changed lineage), before any claim or step."""
    h = Harness(make_engine)
    spec, steps = _pause_graph(h)
    ctx = await h.ctx()
    parent = SpecialistPin(
        agent_id="orchestrator-a", version=1, definition_hash="sha256:" + "a" * 64
    )
    lineage = RunLineage.root("run-root").child(parent, "run-parent")
    await h.engine.run(spec, steps, h.initial("run-lineage", lineage=lineage), ctx, SETTINGS)
    stored = await h.state_provider.load("run-lineage", ctx.security_context)
    _expect(stored.lineage == lineage, "checkpoint metadata must carry the run's lineage")
    forged = RunLineage.root("run-other").child(parent, "run-other")
    approved = ResumeInput(review_id="review-1", status=ReviewStatus.APPROVED)
    for metadata in (forged, None):
        h.state_provider.tamper(stored.model_copy(update={"lineage": metadata}))
        try:
            await h.engine.resume(spec, steps, "run-lineage", approved, await h.ctx(), SETTINGS)
        except CheckpointError:
            pass
        else:
            raise ContractViolationError(
                "a checkpoint with changed lineage metadata must be refused"
            )
    _expect("after_pause" not in h.calls, "no step runs after a lineage mismatch")
    root = Harness(make_engine)
    root_spec, root_steps = _pause_graph(root)
    root_ctx = await root.ctx()
    await root.engine.run(root_spec, root_steps, root.initial("run-root"), root_ctx, SETTINGS)
    root_stored = await root.state_provider.load("run-root", root_ctx.security_context)
    _expect(root_stored.lineage is None, "a root run's checkpoint has no lineage metadata")


class _Crash(BaseException):
    """A process crash inside a step: not an ``Exception``, so no engine may convert it into
    a FAILED checkpoint; the run is left RUNNING at its last checkpoint."""


def _crashing_graph(h: Harness) -> tuple[GraphSpec, Mapping[str, ExecutionStep], list[str]]:
    spec = _linear("first", "second")
    crashes = ["crash"]

    def second(state: RunState) -> StepResult:
        if crashes:
            crashes.pop()
            raise _Crash()
        return StepResult(data={**dict(state.data), "done": True}, next=END)

    steps = {"first": h.counting("first", _to("second")), "second": h.counting("second", second)}
    return spec, steps, crashes


async def _crashed_run(h: Harness, run_id: str, **ctx_kw: Any) -> tuple[Any, Any]:
    spec, steps, _ = _crashing_graph(h)
    ctx = await h.ctx(**ctx_kw)
    try:
        await h.engine.run(spec, steps, h.initial(run_id), ctx, SETTINGS)
    except _Crash:
        pass
    else:
        raise ContractViolationError("a crash inside a step must propagate, not complete")
    return spec, steps


def _later() -> Any:
    from datetime import timedelta

    return utc_now() + timedelta(seconds=5)


async def check_engine_recover_continues_after_a_crash(make_engine: EngineFactory) -> None:
    """draft.12: a crashed RUNNING run continues from its last checkpoint; the steps that
    completed before the crash never run again; only the interrupted step is re-executed."""
    h = Harness(make_engine)
    spec, steps = await _crashed_run(h, "run-crash")
    stored = await h.state_provider.load("run-crash", (await h.ctx()).security_context)
    _expect(stored.sequence >= 1, "the completed step must have been checkpointed")
    outcome = await h.engine.recover(
        spec, steps, "run-crash", await h.ctx(), SETTINGS, stale_before=_later()
    )
    _expect(outcome.status is EngineStatus.COMPLETED, "a recovered run must complete")
    _expect(h.calls == {"first": 1, "second": 2}, "only the interrupted step runs again")
    _expect(outcome.state.data.get("done") is True, "the recovered step's result is kept")


async def check_engine_recover_refuses_fresh_paused_and_terminal_runs(
    make_engine: EngineFactory,
) -> None:
    from datetime import timedelta

    h = Harness(make_engine)
    spec, steps = await _crashed_run(h, "run-fresh")
    early = utc_now() - timedelta(minutes=5)
    for target, stale in (("run-fresh", early),):
        try:
            await h.engine.recover(spec, steps, target, await h.ctx(), SETTINGS, stale_before=stale)
        except CheckpointError:
            pass
        else:
            raise ContractViolationError("a run with a fresh checkpoint must not be recovered")
    pause_spec, pause_steps = _pause_graph(h)
    await h.engine.run(pause_spec, pause_steps, h.initial("run-paused"), await h.ctx(), SETTINGS)
    linear = _linear("first", "second")
    done_steps = {
        "first": h.counting("first", _to("second")),
        "second": h.counting("second", _to(END)),
    }
    await h.engine.run(linear, done_steps, h.initial("run-done"), await h.ctx(), SETTINGS)
    for target, graph, graph_steps in (
        ("run-paused", pause_spec, pause_steps),
        ("run-done", linear, done_steps),
        ("run-unknown", linear, done_steps),
    ):
        try:
            await h.engine.recover(
                graph, graph_steps, target, await h.ctx(), SETTINGS, stale_before=_later()
            )
        except CheckpointError:
            continue
        raise ContractViolationError(f"recover must refuse {target}")


async def check_engine_recover_single_winner(make_engine: EngineFactory) -> None:
    h = Harness(make_engine)
    spec, steps = await _crashed_run(h, "run-race")
    later = _later()
    contexts = [await h.ctx() for _ in range(4)]
    outcomes = await asyncio.gather(
        *(
            h.engine.recover(spec, steps, "run-race", ctx, SETTINGS, stale_before=later)
            for ctx in contexts
        ),
        return_exceptions=True,
    )
    winners = [o for o in outcomes if isinstance(o, EngineOutcome)]
    _expect(len(winners) == 1, "exactly one concurrent recover may proceed")
    _expect(
        all(isinstance(o, CheckpointError) for o in outcomes if not isinstance(o, EngineOutcome)),
        "losing recovers fail with CheckpointError",
    )
    _expect(h.calls.get("second") == 2, "the interrupted step is re-executed exactly once")


async def check_engine_recover_identity_bound(make_engine: EngineFactory) -> None:
    h = Harness(make_engine)
    spec, steps = await _crashed_run(h, "run-who")
    try:
        await h.engine.recover(
            spec,
            steps,
            "run-who",
            await h.ctx(subject_id="user-2"),
            SETTINGS,
            stale_before=_later(),
        )
    except AuthorizationError:
        pass
    else:
        raise ContractViolationError("recover by another subject must be refused")
    try:
        await h.engine.recover(
            spec, steps, "run-who", await h.ctx(version=2), SETTINGS, stale_before=_later()
        )
    except CheckpointError:
        pass
    else:
        raise ContractViolationError("recover under another definition version must be refused")
    _expect(h.calls.get("second") == 1, "no step runs after a refused recover")


async def check_engine_resume_identity_bound(make_engine: EngineFactory) -> None:
    h = Harness(make_engine)
    spec, steps = _pause_graph(h)
    await h.engine.run(spec, steps, h.initial("run-identity"), await h.ctx(), SETTINGS)
    approved = ResumeInput(review_id="review-1", status=ReviewStatus.APPROVED)
    cases: list[tuple[StepContext, type[Exception], str]] = [
        (await h.ctx(tenant_id="tenant-b"), CheckpointError, "another tenant"),
        (await h.ctx(agent_id="agent-b"), CheckpointError, "another agent"),
        (await h.ctx(version=2), CheckpointError, "another definition version"),
        (
            await h.ctx(system_prompt="Same version label, different artifact."),
            CheckpointError,
            "another definition hash under the same version",
        ),
        (await h.ctx(subject_id="user-2"), AuthorizationError, "another subject"),
        (await h.ctx(subject_id=None), AuthorizationError, "a missing subject"),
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
    secret = "SENTINEL-step-internal-detail"  # noqa: S105 - sentinel value proving it is never exposed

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


async def check_engine_run_identity_bound(make_engine: EngineFactory) -> None:
    """G3: ``run`` refuses an initial state that does not match the context's tenant,
    agent, definition version, definition hash or the requested settings."""
    h = Harness(make_engine)
    spec, steps = _pause_graph(h)
    other_settings = SETTINGS.model_copy(update={"max_iterations": 3})
    cases: list[tuple[RunState, ExecutionSettings, type[Exception], str]] = [
        (h.initial("run-t", tenant_id="tenant-b"), SETTINGS, AuthorizationError, "tenant"),
        (h.initial("run-a", agent_id="agent-b"), SETTINGS, AuthorizationError, "agent"),
        (h.initial("run-v", version=2), SETTINGS, InputValidationError, "version"),
        (
            h.initial("run-h", definition_hash="sha256:" + "0" * 64),
            SETTINGS,
            InputValidationError,
            "definition hash",
        ),
        (h.initial("run-s"), other_settings, InputValidationError, "settings"),
    ]
    for initial, settings, expected, label in cases:
        try:
            await h.engine.run(spec, steps, initial, await h.ctx(), settings)
        except expected:
            continue
        except Exception as exc:
            raise ContractViolationError(
                f"run with another {label}: wrong error {type(exc).__name__}"
            ) from None
        raise ContractViolationError(f"run with another {label} must be refused")
    _expect(not h.calls, "no refused run executed a step")


async def check_engine_subject_binding_is_per_run(make_engine: EngineFactory) -> None:
    """R4-5: the engine owns the binding, and two runs of one subject are unlinkable."""
    h = Harness(make_engine)
    spec, steps = _pause_graph(h)
    try:
        await h.engine.run(
            spec, steps, h.initial("run-prefilled", binding=BINDING_A), await h.ctx(), SETTINGS
        )
    except InputValidationError:
        pass
    else:
        raise ContractViolationError("a caller-supplied subject binding must be refused")
    _expect(not h.calls, "nothing runs when the binding is refused")
    ctx = await h.ctx()
    first = await h.engine.run(spec, steps, h.initial("run-one"), ctx, SETTINGS)
    second = await h.engine.run(spec, steps, h.initial("run-two"), ctx, SETTINGS)
    a, b = first.state.subject_binding, second.state.subject_binding
    _expect(a is not None and b is not None, "a run with a subject stores a binding")
    _expect(a != b, "two runs of the same subject must not share a binding")
    sc = ctx.security_context
    _expect(h.binder.matches(sc, "run-one", a), "the binding matches its own run")
    _expect(not h.binder.matches(sc, "run-two", a), "a binding never matches another run")
    for payload in h.payloads.raw():
        _expect("user-1" not in payload.decode("utf-8"), "no raw subject id is checkpointed")
    anonymous = await h.engine.run(
        spec, steps, h.initial("run-anon"), await h.ctx(subject_id=None), SETTINGS
    )
    _expect(anonymous.state.subject_binding is None, "no subject means no binding")


async def check_engine_subject_key_rotation(make_engine: EngineFactory) -> None:
    """R4-5: a run paused before a rotation resumes while its key version is retained;
    once that version is retired, resume fails closed and runs nothing."""
    approved = ResumeInput(review_id="review-1", status=ReviewStatus.APPROVED)
    h = Harness(make_engine)
    spec, steps = _pause_graph(h)
    await h.engine.run(spec, steps, h.initial("run-rotate"), await h.ctx(), SETTINGS)
    h.keys.rotate()
    resumed = await h.engine.resume(spec, steps, "run-rotate", approved, await h.ctx(), SETTINGS)
    _expect(resumed.status is EngineStatus.COMPLETED, "a retained key version still resumes")

    h = Harness(make_engine)
    spec, steps = _pause_graph(h)
    await h.engine.run(spec, steps, h.initial("run-retired"), await h.ctx(), SETTINGS)
    h.keys.rotate()
    h.keys.retire(1)
    try:
        await h.engine.resume(spec, steps, "run-retired", approved, await h.ctx(), SETTINGS)
    except AuthorizationError:
        pass
    else:
        raise ContractViolationError("resume under a retired key version must be refused")
    _expect("after_pause" not in h.calls, "a refused resume runs no step")

    h = Harness(make_engine)
    spec, steps = _pause_graph(h)
    h.keys.retire(1)
    try:
        await h.engine.run(spec, steps, h.initial("run-nokey"), await h.ctx(), SETTINGS)
    except AuthorizationError:
        pass
    else:
        raise ContractViolationError("a run without a usable binding key must be refused")
    _expect(not h.calls, "nothing runs without a usable binding key")


ALL_CHECKS = (
    check_engine_linear_run_counts_iterations,
    check_engine_rejects_undeclared_transition,
    check_engine_iteration_limit,
    check_engine_pause_consumes_no_iteration,
    check_engine_resume_passes_typed_decision,
    check_engine_duplicate_and_wrong_resume_refused,
    check_engine_concurrent_resumes_single_winner,
    check_engine_resume_identity_bound,
    check_engine_checkpoint_metadata_hash_bound,
    check_engine_checkpoint_lineage_bound,
    check_engine_recover_continues_after_a_crash,
    check_engine_recover_refuses_fresh_paused_and_terminal_runs,
    check_engine_recover_single_winner,
    check_engine_recover_identity_bound,
    check_engine_run_identity_bound,
    check_engine_subject_binding_is_per_run,
    check_engine_subject_key_rotation,
    check_engine_errors_are_safe,
    check_engine_timeout,
    check_engine_cancellation_propagates,
    check_engine_checkpoint_has_no_identity_or_secrets,
)
