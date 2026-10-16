"""DT-32 and Phase 4A security requirements 6, 7, 9, 10: paused runs stay bound to their
original definition and subject; approval and checkpoint lifetimes respect key retention;
revoked keys, expired activations, cross-user and cross-tenant resumes fail closed.

Uses the Core reference engine only to drive pause/resume (no Harness execution loop)."""

from collections.abc import Mapping
from datetime import timedelta
from typing import Any

import pytest
from panasa_runtime_core.contracts import (
    ExecutionSettings,
    ExecutionState,
    ReviewKind,
    ReviewStatus,
    utc_now,
)
from panasa_runtime_core.errors import AuthorizationError, CheckpointError, PolicyBlockedError
from panasa_runtime_core.framework import (
    END,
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
    CapabilityResolutionError,
    RuntimeEnvironment,
)
from panasa_runtime_core.testing.builders import make_ctx, policy, tool_binding
from panasa_runtime_core.testing.reference_engine import InMemoryPayloadStore
from panasa_runtime_core.testing.reference_fakes import InMemoryStateProvider

from agent_harness.key_ring import KeyVersionState
from agent_harness.revocation import GuaranteedAuditSink, revoke_subject_key_version
from agent_harness.runtime import HarnessRuntime, start_harness
from tests.helpers import Clock, RecordingAudit, World, environment, make_artifact, registry
from tests.loop_fixtures import engine_type

SETTINGS = ExecutionSettings(max_iterations=5, timeout_seconds=5.0)
APPROVED = ResumeInput(review_id="review-1", status=ReviewStatus.APPROVED)
V1 = make_artifact(version=1)
V2 = make_artifact(version=2, prompt={"system_prompt": "Version two."})


class Run:
    """A pausing two-step graph on the reference engine, with step counters."""

    def __init__(self) -> None:
        self.engine = engine_type()(InMemoryStateProvider(), InMemoryPayloadStore())
        self.calls: dict[str, int] = {}
        self.overrides: dict[str, ExecutionStep] = {}
        self.spec = GraphSpec(
            name="phase4a",
            entry="first",
            steps=("first", "after_pause"),
            transitions=(
                Transition(from_step="first", to=("after_pause",)),
                Transition(from_step="after_pause", to=(END,)),
            ),
        )

    def _count(self, name: str, result: StepResult) -> ExecutionStep:
        async def step(ctx: StepContext, state: RunState) -> StepResult:
            self.calls[name] = self.calls.get(name, 0) + 1
            return result

        return step

    @property
    def steps(self) -> Mapping[str, ExecutionStep]:
        pause = InterruptRequest(kind=ReviewKind.TOOL_APPROVAL, review_id="review-1")
        return {
            "first": self._count("first", StepResult(data={}, next="after_pause", interrupt=pause)),
            "after_pause": self._count("after_pause", StepResult(data={"done": True}, next=END)),
            **self.overrides,
        }

    async def start(self, runtime: HarnessRuntime, run_id: str = "run-1", **ctx: Any) -> RunState:
        now = utc_now()
        initial = RunState(
            execution=ExecutionState(
                run_id=run_id,
                tenant_id=runtime.definition.definition.tenant_id,
                agent_id=runtime.definition.definition.agent_id,
                agent_version=str(runtime.definition.definition.version),
                definition_hash=runtime.definition.definition_hash,
                session_id="session-1",
                settings=SETTINGS,
                started_at=now,
                updated_at=now,
            ),
            subject_binding=None,
            current_step="first",
        )
        context = await runtime.step_context(
            make_ctx(**ctx), runtime.resolve_capabilities(registry())
        )
        outcome = await self.engine.run(self.spec, self.steps, initial, context, SETTINGS)
        return outcome.state

    async def resume(
        self, runtime: HarnessRuntime, paused: RunState, run_id: str = "run-1", **ctx: Any
    ) -> RunState:
        definition = await runtime.resume_definition(paused.execution)
        capabilities = runtime.resolve_capabilities(registry(), definition)
        context = await runtime.resume_step_context(make_ctx(**ctx), capabilities, paused.execution)
        outcome = await self.engine.resume(
            self.spec, self.steps, run_id, APPROVED, context, SETTINGS
        )
        return outcome.state


def _world(*artifacts: Any) -> World:
    world = World(*(artifacts or (V1,)), clock=Clock(utc_now()))
    for artifact in world.artifacts:
        world.activate(artifact, approved_at=utc_now() - timedelta(hours=1))
    return world


async def _start(world: World, artifact: Any = V1, **env: str) -> HarnessRuntime:
    return await start_harness(environment(artifact, **env), world.deps())


async def test_same_subject_resumes_and_completes() -> None:
    world = _world()
    runtime, run = await _start(world), Run()
    paused = await run.start(runtime)
    done = await run.resume(runtime, paused)
    assert done.execution.status.value == "completed" and run.calls["after_pause"] == 1


async def test_cross_user_resume_refused_before_any_step() -> None:
    world = _world()
    runtime, run = await _start(world), Run()
    paused = await run.start(runtime)
    for other in ({"subject_id": "user-2"}, {"subject_id": None}):
        with pytest.raises(AuthorizationError):
            await run.resume(runtime, paused, **other)
    assert "after_pause" not in run.calls


async def test_cross_tenant_context_refused() -> None:
    world = _world()
    runtime, run = await _start(world), Run()
    paused = await run.start(runtime)
    with pytest.raises(AuthorizationError):
        await run.resume(runtime, paused, tenant_id="tenant-b")
    assert "after_pause" not in run.calls


async def test_revoked_key_blocks_resume_and_is_distinguishable() -> None:
    world = _world()
    runtime, run = await _start(world), Run()
    paused = await run.start(runtime)
    world.store.rotate()
    await runtime._ring.refresh()
    assert runtime.binding_key_state(paused.subject_binding) is KeyVersionState.RETAINED
    await revoke_subject_key_version(
        runtime._ring,
        world.store,
        1,
        audit=GuaranteedAuditSink(RecordingAudit(), _Outbox(), _Alerts()),
        tenant_id="tenant-a",
        agent_id="agent-a",
        revoked_by="customer-admin",
        reason_code="key_compromised",
        now=world.clock(),
    )
    assert runtime.binding_key_state(paused.subject_binding) is KeyVersionState.REVOKED
    with pytest.raises(AuthorizationError):
        await run.resume(runtime, paused)
    assert "after_pause" not in run.calls


async def test_rotation_keeps_paused_run_resumable() -> None:
    world = _world()
    runtime, run = await _start(world), Run()
    paused = await run.start(runtime)
    world.store.rotate()
    world.clock.now += timedelta(hours=700)  # still inside approval + checkpoint lifetime
    await run.resume(runtime, paused)
    assert run.calls["after_pause"] == 1


async def test_checkpoint_past_its_lifetime_never_resumes() -> None:
    world = _world()
    runtime, run = await _start(world), Run()
    paused = await run.start(runtime)
    world.clock.now = runtime.lifetimes.checkpoint_expires_at(paused.execution.updated_at)
    with pytest.raises(CheckpointError):
        await run.resume(runtime, paused)
    assert "after_pause" not in run.calls


async def test_key_retention_outlives_every_resumable_checkpoint() -> None:
    world = _world()
    runtime = await _start(world)
    policy_ = runtime.lifetimes.policy
    assert policy_.minimum_retention > policy_.max_checkpoint_lifetime
    assert policy_.minimum_retention > policy_.max_approval_lifetime + policy_.max_resume_window


async def test_paused_run_resumes_under_its_original_version_after_activation_of_v2() -> None:
    world = _world(V1, V2)
    run = Run()
    paused = await run.start(await _start(world, V1))
    runtime_v2 = await _start(world, V2)
    assert runtime_v2.definition.definition.version == 2
    done = await run.resume(runtime_v2, paused)
    assert done.execution.definition_hash == V1.definition_hash
    assert done.execution.agent_version == "1" and run.calls["after_pause"] == 1


async def test_original_version_with_expired_activation_fails_safely() -> None:
    world = World(V1, V2, clock=Clock(utc_now()))
    world.activate(
        V1, approved_at=utc_now() - timedelta(hours=1), not_after=utc_now() + timedelta(days=1)
    )
    world.activate(V2, approved_at=utc_now() - timedelta(hours=1))
    run = Run()
    paused = await run.start(await _start(world, V1))
    runtime_v2 = await _start(world, V2)
    world.clock.now += timedelta(days=2)
    with pytest.raises(CheckpointError):
        await run.resume(runtime_v2, paused)
    assert "after_pause" not in run.calls


async def test_unknown_original_version_fails_safely() -> None:
    world = _world(V1, V2)
    run = Run()
    paused = await run.start(await _start(world, V1))
    runtime_v2 = await _start(world, V2)
    del world.activations.records[1]
    with pytest.raises(CheckpointError):
        await run.resume(runtime_v2, paused)


async def test_approval_lifetime_must_be_covered() -> None:
    world = _world()
    runtime = await _start(world, SUBJECT_KEY_MAX_APPROVAL_HOURS="48")
    assert runtime.lifetimes.approval_timeout_hours(48) == 48
    for requested in (49, 720, 0):
        with pytest.raises(PolicyBlockedError):
            runtime.lifetimes.approval_timeout_hours(requested)


async def test_capabilities_for_another_environment_refused() -> None:
    world = _world()
    runtime = await _start(world)
    from panasa_runtime_core.config import to_requirements

    test_caps = registry().resolve(
        to_requirements(runtime.definition.definition), RuntimeEnvironment.TEST
    )
    with pytest.raises(AuthorizationError):
        await runtime.step_context(make_ctx(), test_caps)


@pytest.mark.parametrize("missing", [CapabilityName.HITL, CapabilityName.STATE])
async def test_high_risk_tools_require_hitl_and_state(missing: CapabilityName) -> None:
    artifact = make_artifact(
        capabilities={"tools": {"bindings": [tool_binding()], "policies": [policy(risk="HIGH")]}}
    )
    world = _world(artifact)
    runtime = await _start(world, artifact)
    runtime.resolve_capabilities(registry())  # all providers present: resolves
    with pytest.raises(CapabilityResolutionError):
        runtime.resolve_capabilities(registry(without=(missing,)))


class _Outbox:
    async def enqueue(self, event: Any) -> None:
        return None


class _Alerts:
    async def raise_alert(self, code: str, attributes: dict[str, str | int]) -> None:
        return None
