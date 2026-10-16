"""In-memory reference ``ExecutionEngine`` (test-only; draft.4 §6).

It implements the normative semantics in ``panasa_runtime_core.framework.engine`` and is
what the engine contract kit is proven against. The Phase 4 LangGraph adapter must pass
the same kit. No LangGraph.
"""

import asyncio
import contextlib
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import datetime

from pydantic import ValidationError

from panasa_runtime_core.config.integrity import hashes_equal
from panasa_runtime_core.contracts import (
    Checkpoint,
    CheckpointConflictError,
    ExecutionSettings,
    ExecutionStatus,
    SecurityContext,
    StateProvider,
    utc_now,
)
from panasa_runtime_core.contracts.common import RunId
from panasa_runtime_core.contracts.responses import ErrorInfo
from panasa_runtime_core.errors import (
    AuthorizationError,
    CheckpointError,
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
    ExecutionStep,
    GraphSpec,
    ResumeInput,
    RunState,
    StepContext,
    StepResult,
    run_state_from_payload,
    run_state_payload,
)

CHECKPOINT_SCHEMA_VERSION = 1


class InMemoryPayloadStore:
    """Payloads owned by (tenant, agent); other tenants/agents are refused."""

    def __init__(self) -> None:
        self._payloads: dict[str, tuple[str, str, bytes]] = {}

    async def put(
        self, security_context: SecurityContext, run_id: RunId, sequence: int, payload: bytes
    ) -> str:
        ref = f"payloads/{run_id}/{sequence}"
        self._payloads[ref] = (security_context.tenant_id, security_context.agent_id, payload)
        return ref

    async def get(self, security_context: SecurityContext, payload_ref: str) -> bytes:
        item = self._payloads.get(payload_ref)
        owner = (security_context.tenant_id, security_context.agent_id)
        if item is None or item[:2] != owner:
            raise LookupError("unknown payload")
        return item[2]

    def raw(self) -> list[bytes]:
        """Test hook: every stored payload."""
        return [p for _, _, p in self._payloads.values()]


@dataclass
class ReferenceEngine:
    state_provider: StateProvider
    payloads: CheckpointPayloadStore

    # --- persistence ----------------------------------------------------------------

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

    # --- execution loop ------------------------------------------------------------------

    async def _drive(
        self,
        spec: GraphSpec,
        steps: Mapping[str, ExecutionStep],
        ctx: StepContext,
        state: RunState,
    ) -> EngineOutcome:
        settings = state.execution.settings
        try:
            async with asyncio.timeout(settings.timeout_seconds):
                while state.current_step != END:
                    execution = state.execution
                    if execution.iteration >= settings.max_iterations:
                        return await self._fail(ctx, state, ExecutionLimitExceededError())
                    step = steps.get(state.current_step)
                    if step is None:
                        return await self._fail(ctx, state, InternalError())
                    try:
                        result = await step(ctx, state)
                    except PanasaRuntimeError as exc:
                        return await self._fail(ctx, state, exc)
                    except Exception:
                        return await self._fail(ctx, state, InternalError())
                    if not isinstance(result, StepResult) or result.next not in (
                        spec.allowed_targets(state.current_step)
                    ):
                        return await self._fail(ctx, state, InternalError())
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
                        state = await self._save(ctx, advanced, state.sequence)
                    except (CheckpointConflictError, LookupError, OSError):
                        return EngineOutcome(
                            status=EngineStatus.FAILED,
                            state=advanced,
                            error=ErrorInfo.from_exception(CheckpointError()),
                        )
                    if result.interrupt is not None:
                        return EngineOutcome(
                            status=EngineStatus.INTERRUPTED,
                            state=state,
                            interrupt=result.interrupt,
                        )
                completed = self._with_status(state, ExecutionStatus.COMPLETED)
                completed = await self._save(ctx, completed, state.sequence)
                return EngineOutcome(status=EngineStatus.COMPLETED, state=completed)
        except TimeoutError:
            return await self._fail(ctx, state, RuntimeTimeoutError())
        except asyncio.CancelledError:
            cancelled = self._with_status(state, ExecutionStatus.CANCELLED)
            with contextlib.suppress(Exception):  # best effort; the cancellation propagates
                await asyncio.shield(self._save(ctx, cancelled, state.sequence))
            raise

    # --- ExecutionEngine -------------------------------------------------------------------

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

    def _run_mismatches(
        self, spec: GraphSpec, initial: RunState, ctx: StepContext, settings: ExecutionSettings
    ) -> list[str]:
        """Every run-start check, by name (all must pass before the first checkpoint)."""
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

    def _resume_mismatches(
        self,
        state: RunState,
        checkpoint: Checkpoint,
        run_id: RunId,
        ctx: StepContext,
        settings: ExecutionSettings,
    ) -> list[str]:
        """Every resume binding check, by name (all must pass before any claim or step)."""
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
        execution = state.execution
        try:
            same_subject = ctx.subject_binder.matches(sc, run_id, state.subject_binding)
        except Exception:
            same_subject = False  # binder failure: fail closed
        if not same_subject:
            raise AuthorizationError()
        if execution.status is ExecutionStatus.CANCELLED:
            return EngineOutcome(status=EngineStatus.CANCELLED, state=state)
        if state.pending is None or state.pending.review_id != resume.review_id:
            raise CheckpointError()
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
        claimed = self._with_status(state, ExecutionStatus.RUNNING)
        try:
            claimed = await self._save(ctx, claimed, state.sequence)
        except CheckpointConflictError:
            raise CheckpointError() from None  # another recoverer won
        return await self._drive(spec, steps, ctx, claimed)
