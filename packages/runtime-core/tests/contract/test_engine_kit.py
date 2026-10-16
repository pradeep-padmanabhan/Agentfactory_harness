"""Run the engine contract kit against the reference engine, and prove the kit catches
engines that break the normative semantics (draft.4 §6)."""

from collections.abc import Callable, Coroutine, Mapping
from typing import Any

import pytest

from panasa_runtime_core.contracts import StateProvider
from panasa_runtime_core.framework import (
    CheckpointPayloadStore,
    EngineOutcome,
    ExecutionEngine,
    ExecutionStep,
    GraphSpec,
    ResumeInput,
    RunState,
    StepContext,
)
from panasa_runtime_core.testing import engine_kit
from panasa_runtime_core.testing.kits import ContractViolationError
from panasa_runtime_core.testing.reference_engine import ReferenceEngine

Check = Callable[[engine_kit.EngineFactory], Coroutine[Any, Any, None]]


def reference(state: StateProvider, payloads: CheckpointPayloadStore) -> ExecutionEngine:
    return ReferenceEngine(state, payloads)


@pytest.mark.parametrize("check", engine_kit.ALL_CHECKS, ids=lambda c: c.__name__)
async def test_reference_engine_passes(check: Check) -> None:
    await check(reference)


class _NoClaimEngine(ReferenceEngine):
    """Broken: runs the next step before claiming the resume (duplicate execution)."""

    async def resume(
        self,
        spec: GraphSpec,
        steps: Mapping[str, ExecutionStep],
        run_id: str,
        resume: ResumeInput,
        ctx: StepContext,
        settings: Any,
    ) -> EngineOutcome:
        checkpoint = await self.state_provider.load(run_id, ctx.security_context)
        from panasa_runtime_core.framework import run_state_from_payload

        state = run_state_from_payload(
            await self.payloads.get(ctx.security_context, checkpoint.payload_ref)
        )
        claimed = state.model_copy(update={"pending": None, "resume": resume})
        return await self._drive(spec, steps, ctx, claimed)


class _AlwaysMatches:
    def bind(self, security_context: Any, run_id: str) -> str | None:
        return None

    def matches(self, security_context: Any, run_id: str, stored: str | None) -> bool:
        return True


class _NoSubjectCheckEngine(ReferenceEngine):
    """Broken: ignores the subject binding on resume."""

    async def resume(
        self, spec: Any, steps: Any, run_id: Any, resume: Any, ctx: StepContext, settings: Any
    ) -> EngineOutcome:
        patched = StepContext(
            ctx.security_context, ctx.capabilities, ctx.definition, _AlwaysMatches()
        )
        return await super().resume(spec, steps, run_id, resume, patched, settings)


class _SharedBindingEngine(ReferenceEngine):
    """Broken: binds the subject without the run id, so a subject's runs are linkable."""

    async def run(
        self, spec: Any, steps: Any, initial: RunState, ctx: StepContext, settings: Any
    ) -> EngineOutcome:
        binder = ctx.subject_binder

        class _RunAgnostic:
            def bind(self, sc: Any, run_id: str) -> str | None:
                return binder.bind(sc, "fixed")

            def matches(self, sc: Any, run_id: str, stored: str | None) -> bool:
                return binder.matches(sc, "fixed", stored)

        patched = StepContext(
            ctx.security_context, ctx.capabilities, ctx.definition, _RunAgnostic()
        )
        return await super().run(spec, steps, initial, patched, settings)


def _skipping(*checks: str) -> type[ReferenceEngine]:
    """Broken: an engine that silently skips the named run/resume binding checks.

    The definition hash covers the version, so skipping only the version check is still
    safe (proved below); an engine that skips both is caught."""

    class _Skipping(ReferenceEngine):
        def _run_mismatches(self, *args: Any) -> list[str]:
            return [m for m in super()._run_mismatches(*args) if m not in checks]

        def _resume_mismatches(self, *args: Any) -> list[str]:
            return [m for m in super()._resume_mismatches(*args) if m not in checks]

    _Skipping.__name__ = "_Skips_" + "_".join(checks)
    return _Skipping


class _LeakyStateEngine(ReferenceEngine):
    """Broken: copies the principal id into the checkpointed data."""

    async def _save(self, ctx: StepContext, state: RunState, expected: int | None) -> RunState:
        leaked = state.model_copy(
            update={"data": {**dict(state.data), "who": ctx.security_context.principal_id}}
        )
        return await super()._save(ctx, leaked, expected)


@pytest.mark.parametrize(
    ("engine", "check", "match"),
    [
        (
            _NoClaimEngine,
            engine_kit.check_engine_duplicate_and_wrong_resume_refused,
            "another review|duplicate",
        ),
        (_NoClaimEngine, engine_kit.check_engine_concurrent_resumes_single_winner, "exactly one"),
        (_NoSubjectCheckEngine, engine_kit.check_engine_resume_identity_bound, "subject"),
        (
            _SharedBindingEngine,
            engine_kit.check_engine_subject_binding_is_per_run,
            "must not share|another run",
        ),
        (
            _skipping("version", "definition_hash"),
            engine_kit.check_engine_resume_identity_bound,
            "another definition version",
        ),
        (
            _skipping("definition_hash"),
            engine_kit.check_engine_resume_identity_bound,
            "another definition hash",
        ),
        (
            _skipping("settings"),
            engine_kit.check_engine_resume_identity_bound,
            "settings cannot change",
        ),
        (
            _skipping("version", "definition_hash"),
            engine_kit.check_engine_run_identity_bound,
            "another version",
        ),
        (
            _skipping("definition_hash"),
            engine_kit.check_engine_run_identity_bound,
            "another definition hash",
        ),
        (_skipping("settings"), engine_kit.check_engine_run_identity_bound, "another settings"),
        (
            _skipping("checkpoint_hash"),
            engine_kit.check_engine_checkpoint_metadata_hash_bound,
            "mismatched metadata hash",
        ),
        (
            _LeakyStateEngine,
            engine_kit.check_engine_checkpoint_has_no_identity_or_secrets,
            "principal",
        ),
    ],
    ids=[
        "no-claim-duplicate",
        "no-claim-concurrent",
        "no-subject-check",
        "linkable-binding",
        "resume-skips-version-and-hash",
        "resume-skips-definition-hash",
        "resume-skips-settings",
        "run-skips-version-and-hash",
        "run-skips-definition-hash",
        "run-skips-settings",
        "resume-skips-checkpoint-hash",
        "leaky-checkpoint",
    ],
)
async def test_kit_catches_broken_engines(
    engine: type[ReferenceEngine], check: Check, match: str
) -> None:
    def make(state: StateProvider, payloads: CheckpointPayloadStore) -> ExecutionEngine:
        return engine(state, payloads)

    with pytest.raises(ContractViolationError, match=match):
        await check(make)


@pytest.mark.parametrize(
    "check",
    [engine_kit.check_engine_resume_identity_bound, engine_kit.check_engine_run_identity_bound],
)
async def test_hash_check_alone_still_refuses_another_version(check: Check) -> None:
    """Defence in depth: a version label change always changes the definition hash."""

    def make(state: StateProvider, payloads: CheckpointPayloadStore) -> ExecutionEngine:
        return _skipping("version")(state, payloads)

    await check(make)


# --- draft.12 recover: the kit catches broken recoverers ------------------------------------


class _RecoverEngine(ReferenceEngine):
    """Broken recoverers. ``skip`` removes one normative recover check."""

    skip: frozenset[str] = frozenset()

    async def recover(
        self,
        spec: GraphSpec,
        steps: Mapping[str, ExecutionStep],
        run_id: str,
        ctx: StepContext,
        settings: Any,
        *,
        stale_before: Any,
    ) -> EngineOutcome:
        from panasa_runtime_core.contracts import ExecutionStatus
        from panasa_runtime_core.errors import AuthorizationError, CheckpointError
        from panasa_runtime_core.framework import run_state_from_payload

        sc = ctx.security_context
        checkpoint = await self.state_provider.load(run_id, sc)
        state = run_state_from_payload(await self.payloads.get(sc, checkpoint.payload_ref))
        if "identity" not in self.skip:
            if self._resume_mismatches(state, checkpoint, run_id, ctx, settings):
                raise CheckpointError()
            if not ctx.subject_binder.matches(sc, run_id, state.subject_binding):
                raise AuthorizationError()
        if "staleness" not in self.skip and (
            state.execution.status is not ExecutionStatus.RUNNING
            or state.pending is not None
            or checkpoint.created_at >= stale_before
        ):
            raise CheckpointError()
        if "claim" in self.skip:
            return await self._drive(spec, steps, ctx, state)
        claimed = await self._save(ctx, state, state.sequence)
        return await self._drive(spec, steps, ctx, claimed)


def _broken_recover(*skip: str) -> type[ReferenceEngine]:
    return type("_Broken", (_RecoverEngine,), {"skip": frozenset(skip)})


async def test_the_unbroken_recover_variant_passes() -> None:
    def make(state: StateProvider, payloads: CheckpointPayloadStore) -> ExecutionEngine:
        return _broken_recover()(state, payloads)

    await engine_kit.check_engine_recover_continues_after_a_crash(make)


@pytest.mark.parametrize(
    ("skip", "check", "match"),
    [
        (
            "staleness",
            engine_kit.check_engine_recover_refuses_fresh_paused_and_terminal_runs,
            "fresh checkpoint",
        ),
        ("claim", engine_kit.check_engine_recover_single_winner, "exactly one"),
        ("identity", engine_kit.check_engine_recover_identity_bound, "another subject"),
    ],
    ids=["no-staleness-check", "no-compare-and-set-claim", "no-identity-check"],
)
async def test_kit_catches_broken_recoverers(skip: str, check: Check, match: str) -> None:
    def make(state: StateProvider, payloads: CheckpointPayloadStore) -> ExecutionEngine:
        return _broken_recover(skip)(state, payloads)

    with pytest.raises(ContractViolationError, match=match):
        await check(make)
