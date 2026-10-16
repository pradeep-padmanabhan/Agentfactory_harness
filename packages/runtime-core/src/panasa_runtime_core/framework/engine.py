"""Framework-neutral execution-engine contracts (draft.4 §6, P4-D4).

Types and Protocols only: no LangGraph import here or anywhere in runtime-core (the
import-boundary test enforces it). The LangGraph adapter (Phase 4, separate package) and
the in-memory reference engine used by the contract kit both implement ``ExecutionEngine``.

Semantics (normative; the engine contract kit checks them):

- An ITERATION is one executed step invocation. ``ExecutionState.iteration`` counts across
  the whole run, including after resumes, and is checkpointed. The limit is checked BEFORE
  a step is invoked; exceeding it fails with ``EXECUTION_LIMIT_EXCEEDED``. A pause consumes
  no iteration and no step.
- A step may request ONE pause (``interrupt``). The engine checkpoints the state with
  ``pending`` set and the next step to run, and returns ``INTERRUPTED`` immediately; it
  never waits for a human (P4-D5).
- ``resume`` re-loads the checkpoint with a FRESHLY issued ``SecurityContext`` (F-5),
  requires the same tenant, agent, definition version AND definition hash (G3; the
  checkpoint metadata hash must equal the payload's, draft.7), execution
  settings and subject binding (D4-Q3), requires ``review_id == pending.review_id``, and
  persists its claim with compare-and-set BEFORE running any step, so a duplicate or
  concurrent resume never runs a step twice (D4-Q2). The engine passes the typed
  ``ReviewStatus`` to the next step through ``RunState.resume``; it never interprets it.
- ``StepContext`` (security context, capabilities, verified definition) is NEVER part of
  ``RunState`` and refuses serialisation. It is the trusted execution boundary for
  activation (G1): it is refused unless the definition is executable in the environment
  the Capability Registry resolved (signed activation mandatory in PRODUCTION).
  ``RunState.data`` is JSON only and size-capped.
- Step errors: a ``PanasaRuntimeError`` keeps its code; anything else becomes
  ``INTERNAL_ERROR`` with no exception text. Timeouts (per ``run``/``resume`` call,
  excluding paused time) fail with ``TIMEOUT``; checkpoint failures with
  ``CHECKPOINT_ERROR``. ``asyncio.CancelledError`` is never swallowed: the run is marked
  CANCELLED at the last good checkpoint and the cancellation is re-raised.
- draft.12 ``recover`` continues a run whose last call ended WITHOUT a terminal checkpoint
  (the process crashed mid-step): only a RUNNING run with no pending pause whose last
  checkpoint was written before ``stale_before`` (the caller's lease: longer than one call
  can live), after every ``resume`` binding check. The claim is a compare-and-set save
  (single winner); the step that was running is executed again from its checkpointed input,
  so callers expose recovery only for graphs whose steps are idempotent across a crash.
"""

import json
from collections.abc import Mapping
from datetime import datetime
from enum import StrEnum
from typing import Annotated, Any, Final, Literal, NoReturn, Protocol, Self, runtime_checkable

from pydantic import Field, NonNegativeInt, StringConstraints, model_validator

from panasa_runtime_core.config.errors import ActivationVerificationError
from panasa_runtime_core.config.integrity import hashes_equal
from panasa_runtime_core.config.verified import VerifiedDefinition
from panasa_runtime_core.contracts.common import (
    CoreModel,
    FrozenJsonObject,
    Identifier,
    RunId,
    utc_now,
)
from panasa_runtime_core.contracts.execution import ExecutionSettings, ExecutionState
from panasa_runtime_core.contracts.hitl import PauseKind, ReviewStatus
from panasa_runtime_core.contracts.responses import ErrorInfo
from panasa_runtime_core.contracts.security import SecurityContext, ensure_agent_run_principal
from panasa_runtime_core.contracts.subject import SubjectBinder, SubjectBinding
from panasa_runtime_core.errors import AuthorizationError
from panasa_runtime_core.registry.descriptors import RuntimeEnvironment
from panasa_runtime_core.registry.resolution import ResolvedCapabilities

StepName = Annotated[str, StringConstraints(pattern=r"^[a-z][a-z0-9_]{0,63}$")]
END: Final = "END"
"""Terminal target. Upper-case, so it can never collide with a ``StepName``."""
StepTarget = StepName | Literal["END"]

MAX_STATE_DATA_BYTES: Final = 262_144
"""Cap on the canonical JSON of ``RunState.data`` (P4-D3: JSON only, size-capped)."""

ReviewIdField = Identifier


def _canonical_size(value: Any) -> int:
    return len(
        json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()
    )


class Transition(CoreModel):
    from_step: StepName
    to: tuple[StepTarget, ...] = Field(min_length=1, max_length=16)


class GraphSpec(CoreModel):
    name: Identifier
    entry: StepName
    steps: tuple[StepName, ...] = Field(min_length=1, max_length=64)
    transitions: tuple[Transition, ...]

    @model_validator(mode="after")
    def _well_formed(self) -> Self:
        steps = set(self.steps)
        if len(steps) != len(self.steps):
            raise ValueError("step names must be unique")
        if self.entry not in steps:
            raise ValueError("entry must be a declared step")
        sources = [t.from_step for t in self.transitions]
        if sorted(sources) != sorted(self.steps):
            raise ValueError("every step needs exactly one transition")
        for transition in self.transitions:
            for target in transition.to:
                if target != END and target not in steps:
                    raise ValueError("transition to an undeclared step")
        targets = {t.from_step: t.to for t in self.transitions}
        seen: set[str] = set()
        frontier = [self.entry]
        while frontier:
            step = frontier.pop()
            if step in seen:
                continue
            seen.add(step)
            frontier.extend(t for t in targets[step] if t != END)
        if not any(END in targets[s] for s in seen):
            raise ValueError("END must be reachable from the entry step")
        return self

    def allowed_targets(self, step: str) -> tuple[str, ...]:
        for transition in self.transitions:
            if transition.from_step == step:
                return transition.to
        return ()


class InterruptRequest(CoreModel):
    kind: PauseKind
    """draft.11: ``PauseKind`` (superset of ``ReviewKind`` values; old checkpoints parse).
    For ``WAITING_ON_SPECIALISTS`` the id field holds the specialist-wait id."""
    review_id: ReviewIdField


class ResumeInput(CoreModel):
    review_id: ReviewIdField
    status: ReviewStatus
    """Closed enum (LD-2). Only the next step decides what a status means; only APPROVED
    combined with ``approved_call_matches`` may lead to tool execution (DT-03, DT-04)."""


class RunState(CoreModel):
    """The ONLY state an engine checkpoints. Never contains a ``SecurityContext``.

    ``subject_binding`` is owned by the engine (R4-5): ``run`` requires it to be None and
    sets it from ``ctx.subject_binder.bind(security_context, run_id)``; ``resume`` accepts
    only a context for which ``ctx.subject_binder.matches(...)`` holds. The binding is
    per run, so it never links two runs of the same subject."""

    execution: ExecutionState
    subject_binding: SubjectBinding | None
    current_step: StepTarget
    sequence: NonNegativeInt = 0
    data: FrozenJsonObject = Field(default_factory=dict)
    pending: InterruptRequest | None = None
    resume: ResumeInput | None = None

    @model_validator(mode="after")
    def _bounded_data(self) -> Self:
        if _canonical_size(self.model_dump(mode="json")["data"]) > MAX_STATE_DATA_BYTES:
            raise ValueError("RunState.data exceeds the size cap")
        if self.pending is not None and self.resume is not None:
            raise ValueError("a run cannot be pending and resuming at once")
        return self


class StepResult(CoreModel):
    data: FrozenJsonObject
    next: StepTarget
    interrupt: InterruptRequest | None = None

    @model_validator(mode="after")
    def _bounded_data(self) -> Self:
        if _canonical_size(self.model_dump(mode="json")["data"]) > MAX_STATE_DATA_BYTES:
            raise ValueError("StepResult.data exceeds the size cap")
        if self.interrupt is not None and self.next == END:
            raise ValueError("an interrupt needs a step to continue with")
        return self


class EngineStatus(StrEnum):
    COMPLETED = "completed"
    INTERRUPTED = "interrupted"
    FAILED = "failed"
    CANCELLED = "cancelled"


class EngineOutcome(CoreModel):
    status: EngineStatus
    state: RunState
    interrupt: InterruptRequest | None = None
    error: ErrorInfo | None = None

    @model_validator(mode="after")
    def _consistent(self) -> Self:
        if (self.status is EngineStatus.INTERRUPTED) != (self.interrupt is not None):
            raise ValueError("interrupt is set if and only if the run is INTERRUPTED")
        if (self.status is EngineStatus.FAILED) != (self.error is not None):
            raise ValueError("error is set if and only if the run FAILED")
        return self


class StepContext:
    """Runtime-only context for a step. Never part of ``RunState``, never serialised,
    copied or pickled (F-5). Built per ``run``/``resume`` call from a fresh
    ``SecurityContext``. Carries the runtime's ``SubjectBinder`` (never a key and never a
    precomputed binding): the engine binds at run start and matches on resume (R4-5).
    """

    __slots__ = ("_capabilities", "_definition", "_security_context", "_subject_binder")
    _security_context: SecurityContext
    _capabilities: ResolvedCapabilities
    _definition: VerifiedDefinition
    _subject_binder: SubjectBinder

    def __init__(
        self,
        security_context: SecurityContext,
        capabilities: ResolvedCapabilities,
        definition: VerifiedDefinition,
        subject_binder: SubjectBinder,
    ) -> None:
        if not isinstance(definition, VerifiedDefinition):
            raise TypeError("StepContext requires a VerifiedDefinition")
        if not isinstance(capabilities, ResolvedCapabilities):
            raise TypeError("StepContext requires ResolvedCapabilities")
        if not isinstance(subject_binder, SubjectBinder):
            raise TypeError("StepContext requires a SubjectBinder")
        ensure_agent_run_principal(security_context)  # draft.10 (X10-5): never an operator
        d = definition.definition
        if (security_context.tenant_id, security_context.agent_id) != (d.tenant_id, d.agent_id):
            raise AuthorizationError()
        reasons = _execution_refusals(definition, capabilities.report.environment)
        if reasons:
            raise ActivationVerificationError(reasons)
        object.__setattr__(self, "_security_context", security_context)
        object.__setattr__(self, "_capabilities", capabilities)
        object.__setattr__(self, "_definition", definition)
        object.__setattr__(self, "_subject_binder", subject_binder)

    def __setattr__(self, name: str, value: Any) -> NoReturn:
        raise AttributeError("StepContext is immutable")

    def __delattr__(self, name: str) -> NoReturn:
        raise AttributeError("StepContext is immutable")

    def __reduce__(self) -> NoReturn:
        raise TypeError("StepContext cannot be pickled or checkpointed (F-5)")

    def __copy__(self) -> NoReturn:
        raise TypeError("StepContext cannot be copied")

    def __deepcopy__(self, memo: dict[int, Any]) -> NoReturn:
        raise TypeError("StepContext cannot be copied")

    @property
    def security_context(self) -> SecurityContext:
        return self._security_context

    @property
    def capabilities(self) -> ResolvedCapabilities:
        return self._capabilities

    @property
    def definition(self) -> VerifiedDefinition:
        return self._definition

    @property
    def subject_binder(self) -> SubjectBinder:
        return self._subject_binder

    def __repr__(self) -> str:
        return "StepContext(<runtime-only>)"


def _execution_refusals(
    definition: VerifiedDefinition, environment: RuntimeEnvironment
) -> list[str]:
    """G1: may this definition execute in ``environment``?

    ``environment`` comes from the registry-issued ``ResolvedCapabilities`` (the same
    resolution that enforces production-grade providers), never from a ``StepContext``
    argument, and is cross-checked against the customer-SIGNED activation record whenever
    one exists. Re-evaluated on every ``run``/``resume`` call, so an activation that
    expired while a run was paused stops it from resuming.
    """
    activation = definition.activation
    if activation is None:
        return ["activation_required"] if environment is RuntimeEnvironment.PRODUCTION else []
    record = activation.record
    d = definition.definition
    reasons: list[str] = []
    if record.environment is not environment:
        reasons.append("environment_mismatch")
    if (record.tenant_id, record.agent_id, record.version) != (
        d.tenant_id,
        d.agent_id,
        d.version,
    ) or not hashes_equal(record.definition_hash, definition.definition_hash):
        reasons.append("activation_definition_mismatch")
    if record.not_after is not None and utc_now() >= record.not_after:
        reasons.append("activation_expired")
    return reasons


@runtime_checkable
class ExecutionStep(Protocol):
    async def __call__(self, ctx: StepContext, state: RunState) -> StepResult: ...


@runtime_checkable
class CheckpointPayloadStore(Protocol):
    """Customer-controlled store for checkpoint payloads (canonical JSON of ``RunState``).
    Must refuse a payload belonging to another tenant or agent (raise ``LookupError``)."""

    async def put(
        self, security_context: SecurityContext, run_id: RunId, sequence: int, payload: bytes
    ) -> str: ...

    async def get(self, security_context: SecurityContext, payload_ref: str) -> bytes: ...


@runtime_checkable
class ExecutionEngine(Protocol):
    async def run(
        self,
        spec: GraphSpec,
        steps: Mapping[str, ExecutionStep],
        initial: RunState,
        ctx: StepContext,
        settings: ExecutionSettings,
    ) -> EngineOutcome: ...

    async def resume(
        self,
        spec: GraphSpec,
        steps: Mapping[str, ExecutionStep],
        run_id: RunId,
        resume: ResumeInput,
        ctx: StepContext,
        settings: ExecutionSettings,
    ) -> EngineOutcome:
        """Raises ``CheckpointError`` for an unknown run, another tenant/agent's run, a
        duplicate or wrong-review resume, or a changed definition version or settings;
        raises ``AuthorizationError`` for a different subject (D4-Q3)."""
        ...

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
        """draft.12: continue a crashed run (see the module rules). Raises
        ``CheckpointError`` for an unknown run, a binding mismatch, a run that is paused,
        terminal or not yet stale, or a lost claim race; ``AuthorizationError`` for a
        different subject."""
        ...


def run_state_payload(state: RunState) -> bytes:
    """Canonical JSON bytes of a ``RunState`` (P4-D3: JSON only, never pickle)."""
    return json.dumps(
        state.model_dump(mode="json"),
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    ).encode("utf-8")


def run_state_from_payload(payload: bytes) -> RunState:
    """Inverse of ``run_state_payload``; anything that is not valid JSON of a
    ``RunState`` is refused."""
    return RunState.model_validate_json(payload)
