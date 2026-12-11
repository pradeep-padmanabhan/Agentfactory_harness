"""Framework-neutral execution loop (Phase 4A.2).

A two-step graph (``model`` ⇄ ``tools``) on any Core ``ExecutionEngine``:

- ``model``: builds a ``ModelRequest`` (isolation filter) from the system prompt, the
  conversation and the tools the definition EXPOSES (default-deny, per operation); calls the
  ``ModelGateway``. No tool calls → end turn. Tool calls → ``tools``.
- ``tools``: each call is authorised against the definition at execution time. Unexposed or
  inactive operations are denied (``tool.denied``). Operations needing approval (HIGH /
  DESTRUCTIVE / flagged) pause for HITL; after resume they run only when the HITL decision is
  APPROVED **and** ``approved_call_matches`` the exact call (LD-2, F-6). Everything else runs
  through ``GuardedToolProvider``.

Every step is wrapped by ``guard_step``; checkpoints go through ``GuardedPayloadStore``.
Iterations are bounded by ``ExecutionSettings`` (enforced by the engine). Errors become
safe codes (Core error model); no content reaches audit or telemetry.

Resume: the decision is read from the HITL provider, never trusted from the caller. Before
the review is claimed (single use), the run's checkpoint is loaded, its ORIGINAL definition
is re-verified (draft.7 metadata hash), the subject binding is checked and the review id
must match the paused review — so a refused caller can never burn a legitimate user's
resume. The engine's compare-and-set claim is the second guard against duplicate or
concurrent resumes. Every refusal is classified and audited as ``run.resume_refused``.
"""

import contextlib
import hmac
import uuid
from collections.abc import Awaitable, Callable, Mapping
from contextvars import ContextVar
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Any, Final, Literal

from panasa_runtime_core.config import VerifiedDefinition, exposed_operations
from panasa_runtime_core.config.agent_definition import (
    BusinessDedupePolicy,
    ExposedOperation,
    ToolBinding,
)
from panasa_runtime_core.contracts import (
    AuditEvent,
    AuditEventType,
    AuditResult,
    AuditSink,
    Checkpoint,
    CheckpointConflictError,
    Citation,
    ContentTrust,
    ExecutionSettings,
    ExecutionState,
    HITLProvider,
    HITLRequest,
    QuotaOutcome,
    ReviewKind,
    ReviewStatus,
    SecurityContext,
    StateProvider,
    ToolCall,
    ToolDefinition,
    ToolOutcome,
    ToolResult,
    UsageRecord,
    approved_call_matches,
    assemble_model_context,
    ensure_agent_run_principal,
)
from panasa_runtime_core.contracts.checkpoint_integrity import CheckpointIntegrityError
from panasa_runtime_core.contracts.common import ReviewId, RunId, utc_now
from panasa_runtime_core.contracts.delegation import (
    DELEGATION_SCOPE,
    EnvelopeSlice,
    derive_initiator_authority,
    effective_deadline,
    is_recovery_principal,
    recovered_initiator_context,
)
from panasa_runtime_core.contracts.execution import ExecutionStatus
from panasa_runtime_core.contracts.hitl import (
    CheckpointCommitment,
    CheckpointCommitmentError,
    CheckpointCommitmentProvider,
    DecisionEvidenceInvalidError,
)
from panasa_runtime_core.contracts.rag import CitationVerifier
from panasa_runtime_core.contracts.security import PrincipalType
from panasa_runtime_core.contracts.state import RunFinalizer
from panasa_runtime_core.contracts.tool_idempotency import (
    BusinessOperationGuard,
    DuplicateApprovalRequest,
    tool_arguments_digest,
)
from panasa_runtime_core.errors import (
    AuthorizationError,
    BudgetExceededError,
    CheckpointError,
    ConfigurationError,
    DependencyUnavailableError,
    ExecutionLimitExceededError,
    InternalError,
    ModelError,
    PanasaRuntimeError,
    RateLimitError,
    ToolError,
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
    run_state_from_payload,
    run_state_payload,
)
from panasa_runtime_core.registry import (
    CapabilityName,
    CapabilityRegistry,
    ResolvedCapabilities,
    RuntimeEnvironment,
)
from panasa_runtime_core.telemetry.redaction import redact_attributes

from agent_harness.arguments import ArgumentCheck, check_tool_arguments
from agent_harness.audit_integrity import (
    AUDIT_INCOMPLETE,
    AUDIT_UNAVAILABLE,
    MandatoryAuditIncompleteError,
    audit_scope,
    correlated,
    mandatory_audit_incomplete,
    require_audit_complete,
    write_audit,
)
from agent_harness.boundaries import (
    GuardedPayloadStore,
    GuardedToolProvider,
    ModelRequest,
    account_pauses,
    guard_step,
    paused_seconds,
)
from agent_harness.business_dedupe import (
    BUSINESS_REFERENCE_DATA_KEY,
    resolve_business_reference,
)
from agent_harness.checkpoint_integrity import CheckpointIntegrityGuard
from agent_harness.controls import (
    INSUFFICIENT_EVIDENCE_TEXT,
    MAX_CONTEXT_CHARS,
    REFUSAL_TEXT,
    QuotaSafety,
    ReconciliationRecovery,
    RecoveryAlerts,
    RunControls,
    limits_of,
    render_context,
    segments_from_data,
    segments_to_data,
    tool_result_text,
    tool_turns_of,
)
from agent_harness.decision_enforcement import DecisionEnforcementProbe, enforcement_problems
from agent_harness.delegated_run import (
    DELEGATION_DATA_KEY,
    DelegatedRunGrant,
    authority_from_data,
    envelope_from_data,
    permits,
    service_principal,
    tree_ref_from_data,
)
from agent_harness.errors import ActivationRefusedError, RunInterruptedError
from agent_harness.isolation import Boundary, ensure_boundary_safe
from agent_harness.loop import (
    CostEstimatingGateway,
    LoopRequest,
    LoopResult,
    LoopStatus,
    ModelBillingUncertainError,
    ModelGateway,
    ModelReplyRejectedError,
    RunUsage,
)
from agent_harness.resume_refusal import (
    KEY_STATE_REASONS,
    ResumeForbiddenError,
    ResumeRefusal,
    ResumeRefusalReason,
    ResumeRefusedError,
    build_resume_refused_event,
    classify_resume_refusal,
)
from agent_harness.run_identity import RUN_REF_PATTERN, new_run_id
from agent_harness.runtime import HarnessRuntime
from agent_harness.standard_recovery import (
    TOOL_NOT_EXECUTED,
    Classification,
    CurrentAuthorizationSource,
    RecoveryCase,
    RecoveryGrant,
    RecoveryIdentityStore,
    call_ids_to_read,
    classify,
    effective_authority,
    identity_defects,
    recovery_event_id,
    revalidation_refusal,
    scope_digest,
    verify_original,
)
from agent_harness.tool_execution import ToolCallExecutor, ToolCallPlan
from agent_harness.tool_journal import ToolAttemptReader, ToolJournal

EngineFactory = Callable[[StateProvider, CheckpointPayloadStore], ExecutionEngine]
"""H-3: in PRODUCTION the factory must declare ``production_grade = True`` (the approved
engine adapter). Reference/local test engines never do, so they cannot start there."""

GRAPH: Final = GraphSpec(
    name="panasa.harness.loop.v2",
    entry="prepare",
    steps=("prepare", "model", "tools"),
    transitions=(
        Transition(from_step="prepare", to=("model", END)),
        Transition(from_step="model", to=("tools", END)),
        Transition(from_step="tools", to=("model", "tools")),
    ),
)
DEFAULT_APPROVAL_TIMEOUT_HOURS: Final = 24
_PRINCIPAL_RUNTIME: Final = "agent-runtime"


# --- D16F F7.1 (F71-D8): execution-phase-aware failures ------------------------------------


@dataclass
class _RunPhase:
    """What ONE start/resume request of a run has done so far (never persisted)."""

    run_id: str | None = None
    side_effects_possible: bool = False
    """True once the run crossed its first side-effect boundary in this request: a tool call
    started (its write-ahead journal entry written), a HITL review or a delegation was
    created, or a resume claimed its review."""
    admitted: bool = False
    """D16F F7 closure: True once the run is known to have a durable identity (the engine
    saved its first checkpoint and entered a step, or this request loaded the run's existing
    checkpoint). An admitted run's interruption is mandatory audit even when no external
    operation started; only a request refused before admission is recorded best effort."""
    audit: AuditSink | None = None


_PHASE: ContextVar[_RunPhase | None] = ContextVar("agent_harness_run_phase", default=None)
_CHAIN_DEPTH: Final = 8
INTERRUPTED_STORE: Final = "store_unavailable"
INTERRUPTED_DEPENDENCY: Final = "dependency_unavailable"
INTERRUPTED_INTERNAL: Final = "internal_error"
RESPONSE_WITHHELD: Final = "response_withheld"
FINAL_CHECKPOINT_SCHEMA_VERSION: Final = 1
"""D16F F7.2: the finalisation checkpoint uses the same checkpoint schema as both engines
(the LangGraph adapter and the reference engine write schema 1)."""
FINALIZED_DATA_KEY: Final = "finalized"
TOOL_ATTEMPTS_DATA_KEY: Final = "tool_attempts"
"""D16F F7.2 (P0-2): per call id, the exact attempt that produced the call's definite
outcome (operation id, attempt number, owner-token digest, outcome). Saved in the run's
checkpoint with the step; never part of the model context; no content."""
ABANDONED: Final = "run_abandoned"
REVIEW_EXPIRED: Final = "review_expired"
"""D16F F7 closure: a run paused on a human review whose review read ``TIMED_OUT``
(monotonic expiry) and that nobody resumed is settled ``failed`` by the terminal sweep."""
SPECIALIST_WAIT_EXPIRED: Final = "specialist_wait_expired"
"""D16F F7 closure: an orchestrator run waiting on specialists whose wait expired and that
nobody resumed is settled ``failed`` by the terminal sweep."""
FINALIZATION_INCOMPLETE: Final = "finalization_incomplete"
"""D16F F7.2: present in the run data of a run whose final state and mandatory audit were
committed together (the response may only leave after this commit)."""


def _current_run_id() -> str | None:
    phase = _PHASE.get()
    return phase.run_id if phase is not None else None


def final_event_id(run_id: str, sequence: int) -> str:
    """D16F F7.2: the run's final audit event id, deterministic per run and engine sequence,
    so the Harness and the terminal-state sweep can never record two final events for the
    same final state (the database deduplicates by event id)."""
    return f"agent-invoked-final-{run_id}-{sequence}"


def _cross_side_effect_boundary() -> None:
    """Mark the current request's run as past its side-effect boundary (idempotent)."""
    phase = _PHASE.get()
    if phase is not None:
        phase.side_effects_possible = True


def _mark_admitted() -> None:
    """Mark the current request's run as admitted: its durable checkpoint exists (idempotent)."""
    phase = _PHASE.get()
    if phase is not None:
        phase.admitted = True


def _admitting(step: ExecutionStep) -> ExecutionStep:
    """A step marks admission when entered: both engines save the run's first checkpoint
    before entering any step, so a running step proves the run's durable identity."""

    async def admitting(ctx: StepContext, state: RunState) -> StepResult:
        _mark_admitted()
        return await step(ctx, state)

    return admitting


def _caused_by_os_error(error: BaseException) -> bool:
    seen: BaseException | None = error
    for _ in range(_CHAIN_DEPTH):  # a wrapped store failure is the cause or the context
        if seen is None:
            return False
        if isinstance(seen, OSError):
            return True
        seen = seen.__cause__ or seen.__context__
    return False


def _interruption(error: BaseException, phase: _RunPhase) -> RunInterruptedError | None:
    """The typed interruption for a failure escaping a start/resume request, or None when
    the failure keeps its own (already classified) meaning.

    Before the boundary only store/connection failures (``OSError``, or a dependency
    refusal caused by one) are wrapped: nothing of the run executed, so they are safe to
    retry. After the boundary every unclassified failure and every dependency refusal is
    wrapped: side effects may exist and a retry is never safe."""
    if isinstance(error, RunInterruptedError) or not isinstance(error, Exception):
        return None
    if isinstance(error, MandatoryAuditIncompleteError):
        # P2-R1 D-F02-2: the side-effect gate refused; nothing further was started.
        return RunInterruptedError(
            phase.run_id,
            side_effects_possible=phase.side_effects_possible,
            cause_code=AUDIT_INCOMPLETE,
        )
    if phase.side_effects_possible:
        if isinstance(error, DependencyUnavailableError):
            code = INTERRUPTED_DEPENDENCY
        elif isinstance(error, PanasaRuntimeError):
            return None
        elif isinstance(error, OSError):
            code = INTERRUPTED_STORE
        else:
            code = INTERRUPTED_INTERNAL
    elif isinstance(error, OSError):
        code = INTERRUPTED_STORE
    elif isinstance(error, DependencyUnavailableError) and _caused_by_os_error(error):
        code = INTERRUPTED_DEPENDENCY
    else:
        return None
    return RunInterruptedError(
        phase.run_id, side_effects_possible=phase.side_effects_possible, cause_code=code
    )


def _crossing(step: ExecutionStep) -> ExecutionStep:
    """A step that conservatively marks the boundary when entered (steps of a subclass
    that this module does not instrument, e.g. orchestrator delegation steps)."""

    async def crossing(ctx: StepContext, state: RunState) -> StepResult:
        _cross_side_effect_boundary()
        return await step(ctx, state)

    return crossing


def _tool_executed(data: Mapping[str, Any]) -> bool:
    """Whether any tool call of the run may have executed (any recorded tool result other
    than a denial or a definite ``tool_not_executed``)."""
    for message in _messages(data):
        if not isinstance(message, Mapping) or message.get("role") != "tool":
            continue
        outcome = message.get("outcome")
        if outcome == ToolOutcome.DENIED.value:
            continue
        if outcome == ToolOutcome.ERROR.value and message.get("content") == TOOL_NOT_EXECUTED:
            continue
        return True
    return False


def _model_options(
    definition: VerifiedDefinition,
    run_ref: str,
    max_tokens: int,
    pin: Any,
    tree_ref: str | None = None,
) -> dict[str, Any]:
    """H-2: the definition's model selection travels with every request; the gateway never
    picks a model on its own. ``model_pin`` (correction 3) is present after the first call.
    ``run_ref`` (H-5) is the run's internal spend-ledger reference, bound to tenant, agent
    and run; it is for the gateway's local ledger only and never reaches a provider.
    ``tree_ref`` (G-O1) is the ROOT run's reference for the gateway's whole-tree cap."""
    model = definition.definition.model
    options: dict[str, Any] = {
        "run_ref": run_ref,
        "provider": model.provider.value,
        "model_id": model.model_id,
        "temperature": model.temperature,
        "top_p": model.top_p,
        "max_tokens": max_tokens,
        "stop_sequences": list(model.stop_sequences),
    }
    if model.fallback_model is not None:
        options["fallback_model"] = model.fallback_model
    if model.request_timeout_ms is not None:
        options["request_timeout_ms"] = model.request_timeout_ms
    if model.retry_count is not None:
        options["retry_count"] = model.retry_count
    if isinstance(pin, str):
        options["model_pin"] = pin
    if tree_ref is not None:
        options["tree_ref"] = tree_ref
    return options


def _tree_ref(data: Mapping[str, Any]) -> str | None:
    try:
        return tree_ref_from_data(data)
    except ValueError:
        raise InternalError() from None  # never run a tree call uncapped


STAGE_DATA_KEY: Final = "stage_ms"


def _timed(result: StepResult, state: RunState, controls: RunControls) -> StepResult:
    """Step 6.10: add this step's stage timings to the run's running totals (numbers only,
    checkpointed with the run so resumes keep counting)."""
    if not controls.stage_ms:
        return result
    totals = dict(_stage_ms(state.data))
    for stage, ms in controls.stage_ms.items():
        totals[stage] = round(totals.get(stage, 0.0) + ms, 3)
    return StepResult(
        data={**dict(result.data), STAGE_DATA_KEY: totals},
        next=result.next,
        interrupt=result.interrupt,
    )


def _stage_ms(data: Mapping[str, Any]) -> dict[str, float]:
    stored = data.get(STAGE_DATA_KEY)
    if not isinstance(stored, Mapping):
        return {}
    return {
        str(k): float(v)
        for k, v in stored.items()
        if isinstance(k, str) and isinstance(v, int | float) and not isinstance(v, bool)
    }


def _evidence_status(data: Mapping[str, Any]) -> str | None:
    value = data.get("evidence_status")
    return value if isinstance(value, str) else None


def _usage_of(stored: Any) -> RunUsage:
    """The run's accumulated usage from its state (absent = nothing used yet)."""
    if not isinstance(stored, Mapping):
        return RunUsage()
    try:
        return RunUsage.model_validate(dict(stored))
    except ValueError:
        raise InternalError() from None


def _add_usage(
    stored: Any, input_tokens: int, output_tokens: int, cost_usd: float | None
) -> dict[str, Any]:
    usage = _usage_of(stored)
    cost = None if usage.cost_usd is None or cost_usd is None else usage.cost_usd + cost_usd
    return {
        "input_tokens": usage.input_tokens + input_tokens,
        "output_tokens": usage.output_tokens + output_tokens,
        "cost_usd": cost,
        "steps": usage.steps,
    }


def _call_json(call: ToolCall) -> dict[str, Any]:
    return {"call_id": call.call_id, "tool_name": call.tool_name, "arguments": dict(call.arguments)}


def _messages(data: Mapping[str, Any]) -> list[Any]:
    messages = data.get("messages", [])
    if not isinstance(messages, list | tuple):
        raise InternalError()
    return list(messages)


def _pending(data: Mapping[str, Any]) -> list[ToolCall]:
    pending = data.get("pending", [])
    if not isinstance(pending, list | tuple) or not all(isinstance(c, Mapping) for c in pending):
        raise InternalError()
    return [_call_from(c) for c in pending]


def _first_user(messages: list[Any]) -> str:
    for message in messages:
        if isinstance(message, Mapping) and message.get("role") == "user":
            content = message.get("content")
            if isinstance(content, str):
                return content
    raise InternalError()


DUPLICATE_PURPOSE: Final = "duplicate"
DUPLICATE_REASON: Final = "duplicate_business_operation"


def _caller_reference(data: Mapping[str, Any]) -> str | None:
    value = data.get(BUSINESS_REFERENCE_DATA_KEY)
    return value if isinstance(value, str) and value else None


def _scope_agent(policy: BusinessDedupePolicy, sc: SecurityContext) -> str:
    return sc.agent_id if policy.scope == "agent" else ""


def _call_from(data: Mapping[str, Any]) -> ToolCall:
    return ToolCall.model_validate(
        {"call_id": data["call_id"], "tool_name": data["tool_name"], "arguments": data["arguments"]}
    )


STANDARD_RECOVERY_MARGIN: Final = timedelta(seconds=30)
"""The same margin as orchestrator recovery (``orchestration.RECOVERY_MARGIN``)."""


class HarnessExecutionLoop:
    """``agent_harness.loop.ExecutionLoop`` implementation (framework-neutral)."""

    def __init__(
        self,
        *,
        runtime: HarnessRuntime,
        registry: CapabilityRegistry,
        engine_factory: EngineFactory,
        payload_store: CheckpointPayloadStore,
        model: ModelGateway,
        settings: ExecutionSettings,
        reconciliation_recovery: ReconciliationRecovery | None = None,
        alerts: RecoveryAlerts | None = None,
        tool_journal: ToolJournal | None = None,
        recovery_identities: "RecoveryIdentityStore | None" = None,
        current_authorization: "CurrentAuthorizationSource | None" = None,
        business_guard: BusinessOperationGuard | None = None,
        decision_enforcement: DecisionEnforcementProbe | None = None,
    ) -> None:
        if not isinstance(runtime, HarnessRuntime):
            raise TypeError("HarnessExecutionLoop requires a HarnessRuntime")
        if runtime.environment is RuntimeEnvironment.PRODUCTION and (
            reconciliation_recovery is None or alerts is None or tool_journal is None
        ):
            # A43-4: production needs durable reconciliation recovery and alerting; the
            # D16-C recovery review adds the write-ahead tool journal.
            raise ConfigurationError(
                "reconciliation recovery, alerts and the tool journal are required"
            )
        if runtime.environment is RuntimeEnvironment.PRODUCTION:
            # H-3 / correction 8: no reference or local test engine, and no local test
            # model gateway (LOCAL_MOCK / LOCAL_BEDROCK), can serve production traffic.
            if getattr(engine_factory, "production_grade", False) is not True:
                raise ConfigurationError("a production-grade execution engine is required")
            if getattr(model, "local_test_only", False) is not False:
                raise ConfigurationError("a local test model gateway cannot run in production")
        self._recovery = reconciliation_recovery
        self._alerts = alerts
        self._journal = tool_journal
        self._decision_enforcement = decision_enforcement
        self._identities: RecoveryIdentityStore | None = recovery_identities
        self._current_authorization: CurrentAuthorizationSource | None = current_authorization
        self._replay: dict[tuple[str, str], ToolResult] = {}
        """F-3T: recorded results replayed (never executed) while recovering a run."""
        self._recovering: dict[str, RecoveryGrant] = {}
        """F3T-D3: the effective authority of each run while it is being recovered."""
        self._business = business_guard
        self._quota_safety = QuotaSafety()
        self._reservation_usd = runtime.model_call_reservation_usd
        self._runtime = runtime
        self._registry = registry
        self._engine_factory = engine_factory
        self._integrity = CheckpointIntegrityGuard(
            runtime.checkpoint_sealer, refresh=runtime.ensure_key_ring_fresh
        )
        """P2-R1 D-F03-1: every checkpoint is sealed on save and every payload verified on
        read, for the Harness and for the engine it builds (``_state``, ``_payloads``)."""
        self._payloads = GuardedPayloadStore(payload_store, self._integrity)
        self._model = model
        self._settings = settings
        self._graph: GraphSpec = GRAPH
        self._attempt_evidence: dict[tuple[str, str], dict[str, str | int | None]] = {}
        """D16F F7.2: definite-outcome evidence of a tool call, moved into the run data by
        the tools step (keyed by run and call id; popped at once)."""

    # --- public API ---------------------------------------------------------------------

    @property
    def settings(self) -> ExecutionSettings:
        """The execution settings every run of this loop uses (read-only)."""
        return self._settings

    async def start(self, request: LoopRequest, security_context: SecurityContext) -> LoopResult:
        ensure_agent_run_principal(security_context)  # X10-5: before any provider is touched
        if DELEGATION_SCOPE in security_context.scopes:
            # draft.11: a delegated context runs ONLY through ``start_delegated`` (with its
            # verified grant and narrowed authority), never as a normal caller.
            raise AuthorizationError()
        return await self._start(request, security_context, None)

    async def start_delegated(
        self, request: LoopRequest, grant: DelegatedRunGrant, security_context: SecurityContext
    ) -> LoopResult:
        """draft.11: a run on behalf of a VERIFIED delegation (``DelegationReceiver``). The
        lineage comes only from the grant; the effective authority is stored in the run
        state and narrows the definition's tools at every step, across pause and resume."""
        if not isinstance(grant, DelegatedRunGrant):
            raise TypeError("start_delegated requires a DelegatedRunGrant")
        ensure_agent_run_principal(security_context)
        active = self._runtime.definition
        own = (
            active.definition.agent_id,
            active.definition.version,
            active.definition_hash,
        )
        audience = grant.audience
        if (
            DELEGATION_SCOPE not in security_context.scopes
            or security_context.principal_type is not PrincipalType.SERVICE
            or security_context.principal_id != grant.service_principal
            or (audience.agent_id, audience.version, audience.definition_hash) != own
        ):
            raise AuthorizationError()
        return await self._start(request, security_context, grant)

    async def _start(
        self,
        request: LoopRequest,
        security_context: SecurityContext,
        grant: DelegatedRunGrant | None,
    ) -> LoopResult:
        return await self._interruptible(
            security_context, None, lambda: self._start_run(request, security_context, grant)
        )

    async def _interruptible(
        self,
        sc: SecurityContext,
        run_id: str | None,
        request: Callable[[], Awaitable[LoopResult]],
    ) -> LoopResult:
        """D16F F7.1 (F71-D8): run one start/resume request, tracking whether the run
        crossed its side-effect boundary, and turn an escaping store/dependency failure
        into ``RunInterruptedError`` (codes only, audited best effort). Nothing is retried
        here: an interrupted run recovers through the durable tool journal and the
        reconciliation/recovery sweeps, never through an automatic replay."""
        phase = _RunPhase(run_id=run_id)
        token = _PHASE.set(phase)
        try:
            with audit_scope():  # D16F F7.2: correlation id + mandatory-audit accounting
                try:
                    return await request()
                except Exception as error:
                    interrupted = _interruption(error, phase)
                    if interrupted is None:
                        raise
                    await self._audit_interruption(
                        sc, interrupted, phase.audit, admitted=phase.admitted
                    )
                    raise interrupted from error
        finally:
            _PHASE.reset(token)

    async def _audit_interruption(
        self,
        sc: SecurityContext,
        interrupted: RunInterruptedError,
        audit: AuditSink | None,
        *,
        admitted: bool = False,
    ) -> None:
        """Mandatory (D16F F7.2) through the run's own audit sink; never raises. When the
        store itself is unavailable the event cannot be committed: that is counted and
        alerted, and the run stays visible to operators through its durable checkpoint
        (``run_states``). No guaranteed fallback is claimed (F71-D8, F72-D2)."""
        if interrupted.run_id is None:
            return  # no run was created: nothing to attribute
        if audit is None:
            # D16F F7 closure: entry points other than start/resume (specialist resume,
            # cancellation, recovery) bind no sink to the phase; use the runtime's own.
            with contextlib.suppress(Exception):
                active = self._runtime.resolve_resume_capabilities(self._registry)
                if active.is_bound(CapabilityName.AUDIT):
                    audit = active.audit
        # Mandatory for every ADMITTED run (durable checkpoint exists), with or without
        # external side effects; one critical-reserve attempt, never a timeout retry, so the
        # refusal stays bounded by the critical acquire timeout. Only a request refused
        # before admission (its first checkpoint was never saved) is recorded best effort.
        await write_audit(
            audit,
            self._event(
                sc,
                AuditEventType.AGENT_INVOKED,
                "agent.run",
                f"run:{interrupted.run_id}",
                AuditResult.ERROR,
                {
                    "run_id": interrupted.run_id,
                    "status": "interrupted",
                    "reason_code": interrupted.cause_code,
                    "side_effects_possible": str(interrupted.side_effects_possible).lower(),
                },
            ),
            alert=self._raise_alert,
            best_effort=not (admitted or interrupted.side_effects_possible),
        )

    def _run_steps(self, capabilities: ResolvedCapabilities) -> Mapping[str, ExecutionStep]:
        """This loop's steps mark the boundary precisely (tool journal, HITL review). A
        subclass with its own steps (orchestrator delegations) is marked conservatively:
        entering any of its steps crosses the boundary."""
        steps = {name: _admitting(step) for name, step in self._steps(capabilities).items()}
        if type(self)._steps is HarnessExecutionLoop._steps:
            return steps
        return {name: _crossing(step) for name, step in steps.items()}

    async def _start_run(
        self,
        request: LoopRequest,
        security_context: SecurityContext,
        grant: DelegatedRunGrant | None,
    ) -> LoopResult:
        runtime = self._runtime
        capabilities = runtime.resolve_capabilities(self._registry)
        phase = _PHASE.get()
        if phase is not None and capabilities.is_bound(CapabilityName.AUDIT):
            phase.audit = capabilities.audit
        ctx = await runtime.step_context(security_context, capabilities)
        definition = ctx.definition
        message = ensure_boundary_safe(request.message, boundary=Boundary.MODEL_PROMPT)
        run_id = new_run_id()  # H-5: generated here, never chosen by the caller
        if phase is not None:
            phase.run_id = run_id
        run_ref = runtime.ledger_run_ref(
            definition.definition.tenant_id, definition.definition.agent_id, run_id
        )
        await self._entry_checks(capabilities, security_context, definition, run_id)
        # Execution timestamps use Core's clock, as the engine does for every later save;
        # the injectable deployment clock is for policy decisions only (C4A-5 deferred).
        now = utc_now()
        initial = RunState(
            execution=ExecutionState(
                run_id=run_id,
                tenant_id=definition.definition.tenant_id,
                agent_id=definition.definition.agent_id,
                agent_version=str(definition.definition.version),
                definition_hash=definition.definition_hash,
                session_id=request.session_id,
                settings=self._settings,
                started_at=now,
                updated_at=now,
                lineage=grant.lineage if grant is not None else None,
            ),
            subject_binding=None,
            current_step="prepare",
            data=self._initial_data(
                {
                    "messages": [{"role": "user", "content": message}],
                    "context_segments": [],
                    "pending": [],
                    "run_ref": run_ref,  # persisted: stable across resume, restart, rotation
                    **(
                        {BUSINESS_REFERENCE_DATA_KEY: request.business_reference}
                        if request.business_reference is not None
                        else {}
                    ),
                    **({DELEGATION_DATA_KEY: grant.run_data()} if grant is not None else {}),
                },
                security_context,
                definition,
            ),
        )
        if self._identities is not None and grant is None:
            await self._record_identity(security_context, run_id, definition)
        engine = self._engine(capabilities)
        steps = self._run_steps(capabilities)
        with self._span(capabilities, "agent.run", run_id, definition):
            outcome = await engine.run(self._graph, steps, initial, ctx, self._settings)
        return await self._finish(capabilities, outcome, security_context, definition)

    async def _record_identity(
        self, sc: SecurityContext, run_id: RunId, definition: VerifiedDefinition
    ) -> None:
        """F3T-D2: who started this run, apart from the checkpoint. Never blocks the run: if
        it cannot be recorded, the run simply can never be recovered automatically."""
        store = self._identities
        if store is None:
            return
        with contextlib.suppress(Exception):
            await store.record(
                sc,
                run_id,
                initiator=derive_initiator_authority(
                    sc, definition.definition.identity.high_risk_initiator_scopes
                ),
                agent_version=int(definition.definition.version),
                definition_hash=definition.definition_hash,
                original_scopes=sc.scopes,
                scope_digest=scope_digest(sc.scopes),
            )

    async def resume(
        self, run_id: RunId, review_id: ReviewId, security_context: SecurityContext
    ) -> LoopResult:
        return await self._interruptible(
            security_context,
            run_id,
            lambda: self._resume(run_id, review_id, security_context),
        )

    async def _resume(
        self, run_id: RunId, review_id: ReviewId, security_context: SecurityContext
    ) -> LoopResult:
        ensure_agent_run_principal(security_context)  # X10-5: no checkpoint read, no claim
        runtime = self._runtime
        active = runtime.resolve_resume_capabilities(self._registry)
        phase = _PHASE.get()
        if phase is not None and active.is_bound(CapabilityName.AUDIT):
            phase.audit = active.audit
        checkpoint: Checkpoint | None = None
        stored_binding: str | None = None
        try:
            try:
                checkpoint = await self._state(active).load(run_id, security_context)
            except (LookupError, ValueError):
                raise ResumeRefusedError(ResumeRefusalReason.CHECKPOINT_NOT_FOUND) from None
            _mark_admitted()  # the run's durable checkpoint exists
            definition = await runtime.resume_definition(checkpoint)
            capabilities = runtime.resolve_capabilities(self._registry, definition)
            ctx = await runtime.resume_step_context(security_context, capabilities, checkpoint)
            try:
                state = run_state_from_payload(
                    await self._verified_payload(security_context, checkpoint)
                )
            except (LookupError, ValueError):
                raise ResumeRefusedError(ResumeRefusalReason.CHECKPOINT_MISMATCH) from None
            stored_binding = state.subject_binding
            self._check_delegation_on_resume(checkpoint, state, security_context)
            if state.pending is None or state.pending.review_id != review_id:
                raise ResumeRefusedError(ResumeRefusalReason.CHECKPOINT_MISMATCH)
            if not state.pending.kind.is_human_review:
                # A runtime-owned specialist wait is never a human review (D11-1).
                raise ResumeRefusedError(ResumeRefusalReason.REVIEW_NOT_FOUND)
            if not ctx.subject_binder.matches(security_context, run_id, stored_binding):
                raise AuthorizationError()  # classified below by key-version state
            # Legacy parity: a resume is metered like /chat (rate limit and budget), before
            # the single-use claim so a refused resume never consumes it.
            await self._entry_checks(capabilities, security_context, definition, run_id)
            hitl = capabilities.hitl
            await self._require_enforced_decisions()
            await self._check_commitment(hitl, review_id, security_context, checkpoint)
            try:
                decision = await hitl.get_decision(review_id, security_context)
            except LookupError:
                raise ResumeRefusedError(ResumeRefusalReason.REVIEW_NOT_FOUND) from None
            if decision.status is ReviewStatus.PENDING:
                raise ResumeRefusedError(ResumeRefusalReason.REVIEW_PENDING)
            # P2-R1 D-F02-2: never consume the single-use claim (and so never continue the
            # approved action) after an unconfirmed mandatory event in this request.
            require_audit_complete()
            try:
                claimed = await hitl.claim_resume(review_id, security_context)
            except DecisionEvidenceInvalidError:
                # P2-R1 D-F25-2: the provider verified the stored operator-signed decision
                # in the claim transaction and refused it; the claim was not taken.
                raise ResumeRefusedError(ResumeRefusalReason.DECISION_EVIDENCE_INVALID) from None
            except CheckpointCommitmentError:
                # P2-R1 SEC-F03 Gap 2: the store re-checked the stored checkpoint against the
                # review's commitment inside the claim and refused; the claim was not taken.
                raise ResumeRefusedError(
                    ResumeRefusalReason.CHECKPOINT_COMMITMENT_MISMATCH
                ) from None
            if not claimed:
                raise ResumeRefusedError(ResumeRefusalReason.ALREADY_RESUMED)
            # F71-D8: the single-use claim is consumed and the approved action continues; a
            # retry of this request can never be safe from here on.
            _cross_side_effect_boundary()
            engine = self._engine(capabilities)
            with self._span(capabilities, "agent.run", run_id, definition):
                outcome = await engine.resume(
                    self._graph,
                    self._run_steps(capabilities),
                    run_id,
                    ResumeInput(review_id=review_id, status=decision.status),
                    ctx,
                    self._settings,
                )
        except (CheckpointError, AuthorizationError) as error:
            await self._refused(active, security_context, run_id, checkpoint, stored_binding, error)
            raise
        return await self._finish(capabilities, outcome, security_context, definition)

    async def _check_commitment(
        self,
        hitl: object,
        review_id: ReviewId,
        sc: SecurityContext,
        checkpoint: Checkpoint,
    ) -> None:
        """P2-R1 SEC-F03 Gap 2: before the single-use claim, the checkpoint this resume
        loaded (and verified) must be exactly the one the review's commitment names. The
        commitment is read from the HITL store, which recorded it at the pause through a
        path the runtime's own credential cannot alter; a store that enforces commitments
        and holds none for the review is a refusal. Stores without the capability (and
        stores that do not enforce it and hold none) are unaffected."""
        if not isinstance(hitl, CheckpointCommitmentProvider):
            return
        try:
            state = await hitl.commitment_state(review_id, sc)
        except LookupError:
            raise ResumeRefusedError(ResumeRefusalReason.REVIEW_NOT_FOUND) from None
        commitment = state.commitment
        if commitment is None:
            if state.enforced:
                raise ResumeRefusedError(ResumeRefusalReason.CHECKPOINT_COMMITMENT_MISMATCH)
            return
        presented = checkpoint.payload_digest
        if (
            commitment.run_id != checkpoint.run_id
            or commitment.sequence != checkpoint.sequence
            or presented is None
            or not hmac.compare_digest(commitment.payload_digest, presented)
        ):
            raise ResumeRefusedError(ResumeRefusalReason.CHECKPOINT_COMMITMENT_MISMATCH)

    async def _commit_pause(
        self,
        capabilities: ResolvedCapabilities,
        outcome: EngineOutcome,
        sc: SecurityContext,
    ) -> bool:
        """P2-R1 SEC-F03 Gap 2: a human-review pause is bound to the checkpoint this process
        just saved for it. ``False`` when the commitment could not be recorded: the pause is
        then not released as resumable (a store that enforces commitments would refuse its
        claim anyway). Specialist waits and stores without the capability are unaffected:
        ordinary checkpoints never involve the commitment store."""
        interrupt = outcome.interrupt
        if (
            interrupt is None
            or not interrupt.kind.is_human_review
            or not capabilities.is_bound(CapabilityName.HITL)
        ):
            return True
        hitl = capabilities.hitl
        if not isinstance(hitl, CheckpointCommitmentProvider):
            return True
        run_id = outcome.state.execution.run_id
        saved = self._integrity.saved(sc, run_id)
        if (
            saved is None
            or saved.payload_digest is None
            or saved.sequence != outcome.state.sequence
        ):
            return False  # never commit to a checkpoint this process did not save
        commitment = CheckpointCommitment(
            run_id=run_id, sequence=saved.sequence, payload_digest=saved.payload_digest
        )
        try:
            await hitl.commit_checkpoint(interrupt.review_id, sc, commitment)
        except Exception:
            return False
        return True

    async def _require_enforced_decisions(self) -> None:
        """P2-R1 D-F25-1: in PRODUCTION, re-read the tenant's decision enforcement before
        every resume, so a downgrade after start-up is refused (fail closed; no probe, or a
        probe failure, is a refusal)."""
        if self._runtime.environment is not RuntimeEnvironment.PRODUCTION:
            return
        probe = self._decision_enforcement
        tenant = self._runtime.definition.definition.tenant_id
        if probe is None or await enforcement_problems(probe, tenant):
            raise ResumeRefusedError(ResumeRefusalReason.DECISION_AUTHORITY_NOT_ENFORCED)

    # --- F-3T: automatic recovery of a crashed STANDARD run ------------------------------

    async def recover(
        self,
        run_id: RunId,
        security_context: SecurityContext,
        *,
        stale_before: datetime | None = None,
    ) -> LoopResult:
        """D16F F7.2 (P0-3): recovery runs inside the same interruption handling as start and
        resume (side-effect boundary at the recovery claim; never retry-safe after it).

        B6 (2026-11-29): ``stale_before`` is the caller's authoritative lease cutoff (one per
        sweep pass), so the candidate listing, this claim and the terminal-state sweep of the
        same pass all decide on the SAME instant. ``None`` keeps the loop's own clock."""
        return await self._interruptible(
            security_context,
            run_id,
            lambda: self._recover(run_id, security_context, stale_before=stale_before),
        )

    async def _recover(
        self,
        run_id: RunId,
        security_context: SecurityContext,
        *,
        stale_before: datetime | None = None,
    ) -> LoopResult:
        """Continue a crashed standard run, ONLY in cases A and C of the F-3T policy, as its
        checkpointed initiator, when the caller is the runtime's RECOVERY principal
        (``run:recover`` only). Claimed exactly once (the engine's compare-and-set) and only
        after the lease. Cases B and D raise ``ResumeRefusedError(NOT_RECOVERABLE)`` and stay
        with reconciliation, exactly as before. Composed only behind the runtime's
        default-off ``PANASA_RECOVER_STANDARD_RUNS``. Overridden by the orchestrator loop."""
        if security_context.principal_type is not PrincipalType.OPERATOR:
            raise AuthorizationError()  # only the recovery principal recovers standard runs
        recovered_by = security_context.principal_id
        runtime = self._runtime
        active = runtime.resolve_resume_capabilities(self._registry)
        d = runtime.definition.definition
        if not is_recovery_principal(security_context, d.tenant_id, d.agent_id):
            await self._refused(active, security_context, run_id, None, None, AuthorizationError())
            raise AuthorizationError()
        try:
            checkpoint = await self._state(active).load(run_id, security_context)
            _mark_admitted()  # the run's durable checkpoint exists
            state = run_state_from_payload(
                await self._verified_payload(security_context, checkpoint)
            )
        except (LookupError, ValueError):
            raise ResumeRefusedError(ResumeRefusalReason.CHECKPOINT_NOT_FOUND) from None
        except ResumeRefusedError as error:  # P2-R1 D-F03-1: integrity refusal, audited
            await self._refused(active, security_context, run_id, None, None, error)
            raise
        if (state.execution.tenant_id, state.execution.agent_id) != (d.tenant_id, d.agent_id):
            raise AuthorizationError()
        audit = active.audit if active.is_bound(CapabilityName.AUDIT) else None
        # 0. Never a terminal run, and never across a version change (the agent's active
        #    definition is no longer the one the run started under).
        early: str | None = None
        if state.execution.status is not ExecutionStatus.RUNNING:
            early = "run_not_running"
        elif state.execution.agent_version != str(d.version):
            early = "agent_version_changed"
        if early is not None:
            await self._recovery_audit(
                audit,
                security_context,
                run_id,
                state.sequence,
                Classification(RecoveryCase.UNKNOWN, early, {}),
                recovered_by,
                "refused",
            )
            raise ResumeRefusedError(ResumeRefusalReason.NOT_RECOVERABLE)
        # 1. Classify from durable evidence only, read with the recovery principal's tenant
        #    scope (journal rows are keyed by tenant and agent, never by subject).
        attempts = None
        reader = self._journal if isinstance(self._journal, ToolAttemptReader) else None
        wanted = call_ids_to_read(state)
        if wanted and reader is not None:
            try:
                attempts = await reader.read_attempts(security_context, run_id, wanted)
            except Exception:
                attempts = None  # unreadable: classified as unknown (fail closed)
        classification = classify(state, attempts)
        if not classification.continuable:
            await self._recovery_audit(
                audit,
                security_context,
                run_id,
                state.sequence,
                classification,
                recovered_by,
                "refused",
            )
            raise ResumeRefusedError(ResumeRefusalReason.NOT_RECOVERABLE)
        # 2. The ORIGINAL initiator, from its short-lived identity record (F3T-D2), then
        #    revalidated: bound to this run exactly, and still active and authorised now.
        refusal: str | None = None
        identity = None
        if self._identities is None:
            refusal = "identity_store_unavailable"
        else:
            try:
                identity = await self._identities.read(security_context, run_id)
            except Exception:
                identity = None
            if identity is None:
                refusal = "identity_missing_or_expired"
            else:
                refusal = identity_defects(identity, state)
        high_risk = d.identity.high_risk_initiator_scopes
        effective = None
        if refusal is None and identity is not None:
            # the ORIGINAL authorisation must be independently reconstructed and verified
            refusal = verify_original(identity, high_risk)
        if refusal is None and identity is not None:
            source = self._current_authorization
            current = None
            if source is not None:
                try:
                    current = await source.current(
                        security_context, identity.initiator, agent_version=identity.agent_version
                    )
                except Exception:
                    current = None
            if source is None:
                refusal = "current_authorization_unverifiable"
            elif current is None or not current.active:
                refusal = "principal_inactive"
            elif not current.may_invoke:
                refusal = "permission_removed"
            else:
                effective = effective_authority(identity.original_scopes, current, high_risk)
        if refusal is not None or identity is None:
            await self._recovery_audit(
                audit,
                security_context,
                run_id,
                state.sequence,
                Classification(classification.case, refusal or "identity_unavailable", {}),
                recovered_by,
                "refused",
            )
            raise ResumeRefusedError(ResumeRefusalReason.NOT_RECOVERABLE)
        if effective is None:  # explicit (still enforced under python -O)
            raise AssertionError("effective recovery permissions missing")
        # Effective recovery permissions = original ∩ current (F3T-D3): the Core rebuilds the
        # context with exactly that intersection (never a delegation or operator scope), so a
        # recovered run can never exceed either authorisation. The delegable risk is lowered
        # to the intersection's.
        initiator = identity.initiator.model_copy(update={"max_risk": effective.max_risk})
        initiator_context = recovered_initiator_context(
            security_context,
            initiator,
            tenant_id=d.tenant_id,
            agent_id=d.agent_id,
            now=runtime.now(),
            scopes=sorted(effective.scopes),
        )
        try:
            checkpoint = await self._state(active).load(run_id, initiator_context)
            definition = await runtime.resume_definition(checkpoint)
            capabilities = runtime.resolve_capabilities(self._registry, definition)
            ctx = await runtime.resume_step_context(initiator_context, capabilities, checkpoint)
            self._check_delegation_on_resume(checkpoint, state, initiator_context)
            if not ctx.subject_binder.matches(initiator_context, run_id, state.subject_binding):
                raise AuthorizationError()
            await self._entry_checks(capabilities, initiator_context, definition, run_id)
            if stale_before is None:
                stale_before = runtime.now() - (
                    timedelta(seconds=self._settings.timeout_seconds) + STANDARD_RECOVERY_MARGIN
                )
            # "attempted" BEFORE the claim: a crash from here on leaves this event (same id
            # on every retry), and a completed recovery always has its "attempted" first.
            await self._recovery_audit(
                capabilities.audit if capabilities.is_bound(CapabilityName.AUDIT) else None,
                initiator_context,
                run_id,
                state.sequence,
                classification,
                recovered_by,
                "attempted",
            )
            for call_id, result in classification.replay.items():
                self._replay[(run_id, call_id)] = result
            self._recovering[run_id] = RecoveryGrant(
                recovery=security_context,
                initiator=identity.initiator,
                agent_version=identity.agent_version,
                effective_scopes=frozenset(initiator_context.scopes),
            )
            try:
                # F7.2: the recovery claim takes ownership of the run's continuation
                _cross_side_effect_boundary()
                with self._span(capabilities, "agent.run", run_id, definition):
                    outcome = await self._engine(capabilities).recover(
                        self._graph,
                        self._steps(capabilities),
                        run_id,
                        ctx,
                        self._settings,
                        stale_before=stale_before,
                    )
            except CheckpointError:
                raise ResumeRefusedError(ResumeRefusalReason.NOT_RECOVERABLE) from None
            finally:
                self._recovering.pop(run_id, None)
                for call_id in classification.replay:
                    self._replay.pop((run_id, call_id), None)
        except (CheckpointError, AuthorizationError) as error:
            await self._refused(active, initiator_context, run_id, checkpoint, None, error)
            raise
        await self._recovery_audit(
            capabilities.audit if capabilities.is_bound(CapabilityName.AUDIT) else None,
            initiator_context,
            run_id,
            state.sequence,
            classification,
            recovered_by,
            "completed",
            version=str(definition.definition.version),
            effective_scopes=len(effective.scopes),
            effective_max_risk=effective.max_risk,
            run_status=outcome.status.value,
            run_error=outcome.error.code.value if outcome.error is not None else None,
        )
        return await self._finish(capabilities, outcome, initiator_context, definition)

    # --- D16F F7.2 (P0-2): terminal-state reconciliation and journal evidence -----------

    async def _recovery_state(
        self, run_id: RunId, security_context: SecurityContext
    ) -> tuple[Any, Checkpoint, RunState] | None:
        """The run's latest durable state, read by the runtime's RECOVERY principal only."""
        d = self._runtime.definition.definition
        if not is_recovery_principal(security_context, d.tenant_id, d.agent_id):
            raise AuthorizationError()
        active = self._runtime.resolve_resume_capabilities(self._registry)
        try:
            checkpoint = await self._state(active).load(run_id, security_context)
            state = run_state_from_payload(
                await self._verified_payload(security_context, checkpoint)
            )
        except (LookupError, ValueError):
            return None
        except ResumeRefusedError as error:
            # P2-R1 D-F03-1: an unverifiable payload is never settled from or read as
            # evidence; refused (audited) and left for reconciliation.
            await self._refused(active, security_context, run_id, None, None, error)
            return None
        if (state.execution.tenant_id, state.execution.agent_id) != (d.tenant_id, d.agent_id):
            raise AuthorizationError()
        return active, checkpoint, state

    async def attempt_evidence(
        self, run_id: RunId, call_id: str, security_context: SecurityContext
    ) -> dict[str, Any] | None:
        """The saved execution evidence of one tool call of a run (``None`` if the run's
        checkpoint holds none). RECOVERY principal only; ids and codes only."""
        found = await self._recovery_state(run_id, security_context)
        if found is None:
            return None
        recorded = found[2].data.get(TOOL_ATTEMPTS_DATA_KEY)
        evidence = recorded.get(call_id) if isinstance(recorded, Mapping) else None
        return dict(evidence) if isinstance(evidence, Mapping) else None

    async def settle_run(
        self, run_id: RunId, security_context: SecurityContext, *, stale_before: datetime
    ) -> str | None:
        """Terminal-state reconciliation (D16F F7.2, P0-2), RECOVERY principal only. A run
        whose latest checkpoint is older than ``stale_before`` (one engine call's timeout
        plus the recovery margin: its process is gone) and that was never finalised gets ONE
        terminal state, committed with its mandatory final audit event (``RunFinalizer``):

        - ended (completed, failed or cancelled) but never finalised: the response was never
          released: ``interrupted`` / ``finalization_incomplete``;
        - ``RUNNING`` and not paused (no recovery continued it): ``failed`` /
          ``run_abandoned``. Open tool attempts stay with reconciliation; nothing executes.

        - paused (D16F F7 closure) and its pause EXPIRED (``_expired_pause``: a human review
          read ``TIMED_OUT``, which is monotonic, or a specialist wait expired) and nobody
          resumed it: ``failed`` / ``review_expired`` or ``specialist_wait_expired``. The
          pause is cleared, so a late approval or resume can never reactivate the run.

        A paused run whose pause has not expired is left alone. Concurrent sweeps, resumes
        and recoveries are serialised by the checkpoint compare-and-set: exactly one writer
        finalises, with one deterministic final event. Returns the settlement code, or
        ``None`` when nothing was settled (fresh, finalised, paused and unexpired, or another
        writer won the compare-and-set)."""
        found = await self._recovery_state(run_id, security_context)
        if found is None:
            return None
        active, checkpoint, state = found
        store = self._state(active)
        if not isinstance(store, RunFinalizer) or FINALIZED_DATA_KEY in state.data:
            return None
        if checkpoint.created_at >= stale_before:
            return None
        status = state.execution.status
        if status in (ExecutionStatus.COMPLETED, ExecutionStatus.FAILED, ExecutionStatus.CANCELLED):
            code, final_status = FINALIZATION_INCOMPLETE, "interrupted"
        elif status is ExecutionStatus.RUNNING and state.pending is None:
            code, final_status = ABANDONED, LoopStatus.FAILED.value
        elif state.pending is not None:
            expired = await self._expired_pause(checkpoint, state, security_context)
            if expired is None:
                return None  # paused and not expired: it ends through resume or cancellation
            code, final_status = expired, LoopStatus.FAILED.value
        else:
            return None
        event = self._event(
            security_context,
            AuditEventType.AGENT_INVOKED,
            "agent.run",
            f"run:{run_id}",
            AuditResult.ERROR,
            {
                "run_id": run_id,
                "status": final_status,
                "reason_code": code,
                "iteration": state.execution.iteration,
                "definition_version": state.execution.agent_version,
                "settled_by": "terminal_sweep",
                **({"pause_kind": state.pending.kind.value} if state.pending is not None else {}),
            },
            # A paused run already recorded its pause under ``final_event_id(run, sequence)``
            # (``_finish``); the expiry settlement is keyed on the FINAL checkpoint's sequence,
            # still deterministic (concurrent sweeps share it) and never deduplicated away.
            event_id=final_event_id(
                run_id, state.sequence + 1 if state.pending is not None else state.sequence
            ),
        )
        execution = state.execution.model_copy(
            update={"status": ExecutionStatus.FAILED, "updated_at": utc_now()}
        )
        final = state.model_copy(
            update={
                "sequence": state.sequence + 1,
                "execution": execution,
                "pending": None,  # an expired pause can never be resumed afterwards
                "data": {
                    **state.data,
                    FINALIZED_DATA_KEY: {"event_id": event.event_id, "status": final_status},
                },
            }
        )
        final_checkpoint = checkpoint.model_copy(
            update={
                "sequence": final.sequence,
                "created_at": utc_now(),
                "payload_ref": f"payloads/{run_id}/{final.sequence}/final",
            }
        )
        try:
            await store.finalize(
                final_checkpoint,
                state.sequence,
                [correlated(event)],
                payload=run_state_payload(final),
            )
        except CheckpointConflictError:
            return None  # another writer (a recovery, a late finalisation) won
        return code

    async def _expired_pause(
        self, checkpoint: Checkpoint, state: RunState, security_context: SecurityContext
    ) -> str | None:
        """D16F F7 closure: the settlement code for a paused run whose HUMAN REVIEW expired,
        else ``None``. Expiry is read through the HITL provider (``TIMED_OUT`` is monotonic:
        a decision arriving later changes nothing). The review's single-use resume claim is
        then taken, so no late resume can continue the run; the checkpoint compare-and-set
        still decides if a resume claimed it first. Read-only otherwise; nothing executes."""
        pending = state.pending
        if pending is None or not pending.kind.is_human_review:
            return None
        try:
            definition = await self._runtime.resume_definition(checkpoint)
            capabilities = self._runtime.resolve_capabilities(self._registry, definition)
        except PanasaRuntimeError:
            return None  # the run's version cannot be resolved here: leave it visible
        if not capabilities.is_bound(CapabilityName.HITL):
            return None
        try:
            decision = await capabilities.hitl.get_decision(pending.review_id, security_context)
        except LookupError:
            return None
        if decision.status is not ReviewStatus.TIMED_OUT:
            return None  # pending, or decided in time: the caller resumes it
        try:
            await capabilities.hitl.claim_resume(pending.review_id, security_context)
        except CheckpointCommitmentError:
            return None  # the store refused the stored state: leave it visible
        return REVIEW_EXPIRED

    async def _recovery_audit(
        self,
        audit: AuditSink | None,
        sc: SecurityContext,
        run_id: RunId,
        sequence: int,
        classification: Classification,
        recovered_by: str,
        phase: str,
        *,
        version: str | None = None,
        effective_scopes: int | None = None,
        effective_max_risk: str | None = None,
        run_status: str | None = None,
        run_error: str | None = None,
    ) -> None:
        """``run.recovered`` (F3T-A1): ``attempted`` (PENDING, before the claim), ``completed``
        or ``refused`` (DENIED). The event id is DETERMINISTIC per run, checkpoint sequence and
        phase (immutable identity; a retried emission is deduplicated). Codes only: no
        credential, prompt or tool payload.

        ``completed`` means the recovery procedure ran to its end; it carries how the RECOVERED
        RUN ended (``run_status``, and ``run_error`` when it failed) and is SUCCESS only when the
        run did not fail: a run that failed closed (e.g. its authorisation was revoked during
        execution, F3T-D3) is recorded as ERROR, never as a successful recovery (P5,
        2026-11-13)."""
        result = {
            "attempted": AuditResult.PENDING,
            "completed": AuditResult.SUCCESS,
            "refused": AuditResult.DENIED,
        }[phase]
        if phase == "completed" and run_status == "failed":
            result = AuditResult.ERROR
        attributes: dict[str, str | int] = {
            "run_id": run_id,
            "recovery_phase": phase,
            "recovery_case": classification.case.value,
            "reason_code": classification.reason,
            "replayed_calls": len(classification.replay),
            "checkpoint_sequence": sequence,
            "recovered_by": recovered_by,
        }
        if version is not None:
            attributes["definition_version"] = version
        if effective_scopes is not None and effective_max_risk is not None:
            attributes["effective_scope_count"] = effective_scopes  # a count, never the scopes
            attributes["effective_max_risk"] = effective_max_risk
        if run_status is not None:
            attributes["run_status"] = run_status
        if run_error is not None:
            attributes["run_error"] = run_error
        event = self._event(
            sc, AuditEventType.RUN_RECOVERED, "run.recover", f"run:{run_id}", result, attributes
        ).model_copy(
            update={
                "event_id": recovery_event_id(sc.tenant_id, sc.agent_id, run_id, sequence, phase)
            }
        )
        await self._write(audit, event)

    @staticmethod
    def _check_delegation_on_resume(
        checkpoint: Checkpoint, state: RunState, security_context: SecurityContext
    ) -> None:
        """draft.11: lineage cannot be forged or changed on resume. The checkpoint METADATA
        lineage must equal the run's own; a delegated run resumes only under its verified
        delegating parent's context; a normal run never under a delegated one."""
        lineage = state.execution.lineage
        if checkpoint.lineage != lineage:
            raise ResumeForbiddenError(ResumeRefusalReason.DELEGATION_MISMATCH)
        try:
            authority = authority_from_data(state.data)
        except ValueError:
            raise ResumeRefusedError(ResumeRefusalReason.CHECKPOINT_MISMATCH) from None
        delegated_context = DELEGATION_SCOPE in security_context.scopes
        if lineage is None and authority is None:
            if delegated_context:
                raise ResumeForbiddenError(ResumeRefusalReason.DELEGATION_MISMATCH)
            return
        if (
            lineage is None
            or authority is None
            or lineage.parent is None
            or not delegated_context
            or security_context.principal_type is not PrincipalType.SERVICE
            or security_context.principal_id != service_principal(lineage.parent)
        ):
            raise ResumeForbiddenError(ResumeRefusalReason.DELEGATION_MISMATCH)

    def _permitted(
        self, definition: VerifiedDefinition, data: Mapping[str, Any]
    ) -> dict[str, ExposedOperation]:
        """The definition's exposed operations, narrowed by a delegated run's stored
        authority (draft.11). Malformed delegation data fails the step closed."""
        exposed = self._exposed(definition)
        try:
            authority = authority_from_data(data)
        except ValueError:
            raise InternalError() from None
        if authority is None:
            return exposed
        return {name: op for name, op in exposed.items() if permits(authority, op)}

    @staticmethod
    def _envelope(state: RunState) -> EnvelopeSlice | None:
        try:
            return envelope_from_data(state.data)
        except ValueError:
            raise InternalError() from None

    def _check_envelope(
        self, envelope: EnvelopeSlice, state: RunState, max_tokens: int, *, tokens: bool = True
    ) -> int:
        """draft.12: a delegated run stays inside its run-tree slice: deadline, steps,
        tokens and cost, checked before every model call and tool step. Returns the output
        token bound for the next call. An unknown cost under a cost limit fails closed."""
        deadline = effective_deadline(
            envelope.deadline, envelope.hard_deadline, paused_seconds(state.data)
        )
        if self._runtime.now() >= deadline:  # draft.13: active time only, hard-bounded
            raise ExecutionLimitExceededError()
        if state.execution.iteration >= envelope.steps:
            raise ExecutionLimitExceededError()
        usage = _usage_of(state.data.get("usage"))
        if envelope.cost_usd is not None and (
            usage.cost_usd is None or usage.cost_usd >= envelope.cost_usd
        ):
            raise ExecutionLimitExceededError()
        if tokens and envelope.tokens is not None:
            remaining = envelope.tokens - usage.input_tokens - usage.output_tokens
            if remaining <= 0:
                raise ExecutionLimitExceededError()
            return min(max_tokens, remaining)
        return max_tokens

    def _initial_data(
        self,
        data: dict[str, Any],
        security_context: SecurityContext,
        definition: VerifiedDefinition,
    ) -> dict[str, Any]:
        """Hook: the orchestrator loop adds its Harness-owned orchestration state.

        A standard run's checkpoint deliberately carries NO initiator identity (only the
        HMAC subject binding); F-3T recovery obtains it from an ``InitiatorSource``."""
        return data

    # --- graph steps --------------------------------------------------------------------

    def _engine(self, capabilities: ResolvedCapabilities) -> ExecutionEngine:
        return self._engine_factory(self._state(capabilities), self._payloads)

    async def _verified_payload(self, sc: SecurityContext, checkpoint: Checkpoint) -> bytes:
        """The checkpoint's payload, verified against its keyed MAC before anyone parses it
        (P2-R1 D-F03-1). A failure refuses with ``checkpoint_integrity_failed`` or, for a
        checkpoint written before P2-R1, ``checkpoint_integrity_unverified_legacy``."""
        try:
            return await self._payloads.get(sc, checkpoint.payload_ref)
        except CheckpointIntegrityError as error:
            version = checkpoint.payload_key_version
            if version is not None:
                # the MAC key shares the subject ring: a revoked/expired/unknown version is
                # refused with the same key-state classification as the subject binding
                reason = KEY_STATE_REASONS.get(self._runtime.key_version_state(version))
                if reason is not None:
                    raise ResumeForbiddenError(reason, key_version=version) from None
            raise ResumeRefusedError(ResumeRefusalReason(error.reason.value)) from None

    def _state(self, capabilities: ResolvedCapabilities) -> StateProvider:
        """The capability's state provider behind the checkpoint-integrity guard (P2-R1
        D-F03-1). Every checkpoint read or write of this loop goes through it."""
        return self._integrity.state(capabilities.state)

    def _steps(self, capabilities: ResolvedCapabilities) -> Mapping[str, ExecutionStep]:
        tools = (
            GuardedToolProvider(capabilities.tools)
            if capabilities.is_bound(CapabilityName.TOOLS)
            else None
        )
        hitl = capabilities.hitl if capabilities.is_bound(CapabilityName.HITL) else None
        audit = capabilities.audit if capabilities.is_bound(CapabilityName.AUDIT) else None

        async def prepare_step(ctx: StepContext, state: RunState) -> StepResult:
            controls = self._controls(capabilities, ctx, state)
            return _timed(await self._prepare_step(ctx, state, controls), state, controls)

        async def model_step(ctx: StepContext, state: RunState) -> StepResult:
            controls = self._controls(capabilities, ctx, state)
            return _timed(await self._model_step(ctx, state, controls), state, controls)

        async def tools_step(ctx: StepContext, state: RunState) -> StepResult:
            controls = self._controls(capabilities, ctx, state)
            with controls.timed("tools"):
                result = await self._tools_step(ctx, state, tools, hitl, audit, controls)
            return _timed(result, state, controls)

        now = self._runtime.now
        return {
            "prepare": account_pauses(guard_step(prepare_step), now),
            "model": account_pauses(guard_step(model_step), now),
            "tools": account_pauses(guard_step(tools_step), now),
        }

    def _controls(
        self, capabilities: ResolvedCapabilities, ctx: StepContext, state: RunState
    ) -> RunControls:
        sc = ctx.security_context
        audit = capabilities.audit if capabilities.is_bound(CapabilityName.AUDIT) else None

        async def write(
            event_type: AuditEventType,
            action: str,
            result: AuditResult,
            attributes: dict[str, str | int],
        ) -> None:
            await self._write(
                audit,
                self._event(
                    sc, event_type, action, f"run:{state.execution.run_id}", result, attributes
                ),
            )

        return RunControls(
            capabilities,
            sc,
            ctx.definition,
            state.execution.run_id,
            state.execution.session_id,
            write,
            self._reservation_usd,
            metric=lambda name, value, attrs: self._safe_metric(capabilities, name, value, attrs),
            recovery=self._recovery,
            alerts=self._alerts,
            quota_safety=self._quota_safety,
        )

    def _safe_metric(
        self, capabilities: ResolvedCapabilities, name: str, value: float, attrs: dict[str, str]
    ) -> None:
        if not capabilities.is_bound(CapabilityName.TELEMETRY):
            return
        attributes, _ = redact_attributes(attrs)
        with contextlib.suppress(Exception):
            capabilities.telemetry.record_metric(name, value, attributes)

    async def _entry_checks(
        self,
        capabilities: ResolvedCapabilities,
        sc: SecurityContext,
        definition: VerifiedDefinition,
        run_id: str,
    ) -> None:
        """Before any capability or model work: guardrail exception (audited) and the
        rate-limit / budget gate (legacy /chat and /approvals parity)."""
        audit = capabilities.audit if capabilities.is_bound(CapabilityName.AUDIT) else None
        exception = self._runtime.guardrail_exception_in_use(definition)  # may refuse
        if exception is not None:
            await self._write(
                audit,
                self._event(
                    sc,
                    AuditEventType.GUARDRAIL_EXCEPTION_USED,
                    "agent.run",
                    f"run:{run_id}",
                    AuditResult.ALLOWED,
                    {"run_id": run_id, "exception_id": exception.exception_id},
                ),
            )
        if not capabilities.is_bound(CapabilityName.QUOTA):
            return
        if self._quota_safety.tripped:  # quarantined provider: no new runs or resumes
            await self._write(
                audit,
                self._event(
                    sc,
                    AuditEventType.BUDGET_EXCEEDED,
                    "agent.run",
                    f"run:{run_id}",
                    AuditResult.DENIED,
                    {"run_id": run_id, "reason_code": "quota_contract_violation"},
                ),
            )
            raise BudgetExceededError()
        try:
            decision = await capabilities.quota.check(sc, limits_of(definition))
        except Exception:
            raise DependencyUnavailableError() from None
        if decision.outcome is QuotaOutcome.RATE_LIMITED:
            await self._write(
                audit,
                self._event(
                    sc,
                    AuditEventType.RATE_LIMIT_EXCEEDED,
                    "agent.run",
                    f"run:{run_id}",
                    AuditResult.DENIED,
                    {"run_id": run_id, "reason_code": decision.reason_code or "rate_limited"},
                ),
            )
            raise RateLimitError()
        if decision.outcome is QuotaOutcome.BUDGET_EXCEEDED:
            await self._write(
                audit,
                self._event(
                    sc,
                    AuditEventType.BUDGET_EXCEEDED,
                    "agent.run",
                    f"run:{run_id}",
                    AuditResult.DENIED,
                    {"run_id": run_id, "reason_code": decision.reason_code or "budget_exceeded"},
                ),
            )
            raise BudgetExceededError()
        if decision.failed_open:
            self._metric(capabilities, "quota.rate_limit.failed_open", 1.0, None)

    async def _prepare_step(
        self, ctx: StepContext, state: RunState, controls: RunControls
    ) -> StepResult:
        """Input guardrail → memory → RAG → context guardrail → advisory plan."""
        data: dict[str, Any] = dict(state.data)
        messages = _messages(data)
        user = messages[-1] if messages else None
        if not isinstance(user, Mapping) or not isinstance(user.get("content"), str):
            raise InternalError()
        with controls.timed("input_controls"):
            guarded = await controls.guard_input(user["content"])
        if guarded.blocked:
            data["final"] = REFUSAL_TEXT
            data["blocked"] = "input"
            return StepResult(data=data, next=END)  # no model, tool, memory or RAG call
        message = guarded.text
        messages[-1] = {"role": "user", "content": message}
        with controls.timed("retrieval"):
            evidence = await controls.retrieve_evidence(message)
        with controls.timed("memory"):
            recalled = await controls.recall(message)
        segments = [*recalled, *evidence.segments]
        kept = []
        with controls.timed("context_controls"):
            for segment in segments:
                checked = await controls.guard_context(
                    segment.content, segment.trust, segment.source_ref
                )
                if not checked.blocked:
                    kept.append(segment.model_copy(update={"content": checked.text}))
                else:
                    controls.metric("context.items_blocked", 1.0, reason_code="guardrail_blocked")
        exposed = tuple(
            name
            for name, op in self._permitted(ctx.definition, state.data).items()
            if op.is_executable_at(self._runtime.now())
        )
        plan = await controls.plan(message, exposed)
        if plan is not None:
            # D9-1: planner output stays UNTRUSTED_PLAN through the guardrail and the context.
            checked = await controls.guard_context(plan.content, plan.trust, plan.source_ref)
            if checked.blocked:
                controls.metric("context.items_blocked", 1.0, reason_code="guardrail_blocked")
            else:
                kept.append(plan.model_copy(update={"content": checked.text}))
        data["messages"] = messages
        # Mandatory content (system prompt, user turn) is never dropped: if it alone exceeds
        # the total limit, ContextOverflowError fails the run safely (no compaction).
        with controls.timed("context_assembly"):
            assembled = assemble_model_context(
                system_prompt=ctx.definition.definition.prompt.system_prompt,
                user_message=message,
                optional=kept,
                max_untrusted_chars=MAX_CONTEXT_CHARS,
                max_context_chars=self._runtime.model_context_max_chars,
            )
        controls.report_dropped(assembled.dropped)
        data["context_segments"] = segments_to_data(assembled.segments)
        rag = ctx.definition.definition.capabilities.rag
        if rag is not None:
            # draft.15: cite exactly the retrieved chunks that are IN the model context
            # (passed the context guardrail and were not dropped); memory is never evidence.
            supplied = [
                s.source_ref
                for s in assembled.segments
                if s.trust is ContentTrust.UNTRUSTED_RETRIEVED and s.source_ref is not None
            ]
            data["citations"] = [
                evidence.provenance[ref] for ref in supplied if ref in evidence.provenance
            ]
            status = evidence.status or "insufficient_evidence"
            if not supplied and status == "evidence":
                status = "insufficient_evidence"  # every chunk was blocked or dropped
            data["evidence_status"] = status
            if rag.require_evidence and not supplied:
                data["final"] = INSUFFICIENT_EVIDENCE_TEXT
                data["citations"] = []
                return StepResult(data=data, next=END)  # no model call without evidence
        return StepResult(data=data, next="model")

    @staticmethod
    def _exposed(definition: VerifiedDefinition) -> dict[str, ExposedOperation]:
        return {
            op.model_visible_name: op
            for op in exposed_operations(definition.definition.capabilities.tools)
        }

    async def _model_step(
        self, ctx: StepContext, state: RunState, controls: RunControls
    ) -> StepResult:
        definition = ctx.definition
        now = self._runtime.now()
        tools = definition.definition.capabilities.tools
        bindings = {b.tool_name: b for b in tools.bindings} if tools is not None else {}
        specs = [
            ToolDefinition(
                name=name,
                description=bindings[op.tool_name].description,
                # Exposed operations always have a validated schema (SEC-F01); the
                # ``or`` only satisfies the type checker and is never reached.
                input_schema=bindings[op.tool_name].input_schema or {},
            )
            for name, op in self._permitted(definition, state.data).items()
            if op.is_executable_at(now)
        ]
        conversation = _messages(state.data)
        data = dict(state.data)
        system_prompt = definition.definition.prompt.system_prompt
        if "context_segments" in state.data:
            # D9-3: tool calls and results must pair up before anything reaches the model.
            turns = tool_turns_of(conversation)
            assembled = assemble_model_context(
                system_prompt=system_prompt,
                user_message=_first_user(conversation),
                optional=segments_from_data(state.data["context_segments"]),
                tool_history=turns,
                max_untrusted_chars=MAX_CONTEXT_CHARS,
                max_context_chars=self._runtime.model_context_max_chars,
            )
            if assembled.dropped:  # the history grew: drop (and report) once, keep dropped
                controls.report_dropped(assembled.dropped)
                data["context_segments"] = segments_to_data(assembled.segments)
            context: list[Any] = render_context(assembled)
        else:  # checkpoint written before draft.9 (rendered context, already capped)
            legacy = state.data.get("context", [])
            context = list(legacy) if isinstance(legacy, list | tuple) else []
        # The system prompt is the ONLY trusted instruction: it travels alone in the system
        # role; context, plan and tool content stay labelled untrusted user/tool turns (R65).
        messages = [{"role": "system", "content": system_prompt}, *context, *conversation]
        pin = state.data.get("model_pin")
        run_ref = state.data.get("run_ref")
        if not isinstance(run_ref, str) or not RUN_REF_PATTERN.fullmatch(run_ref):
            # A checkpoint written before H-5: bind it now (persisted with this step).
            run_ref = self._runtime.ledger_run_ref(
                state.execution.tenant_id, state.execution.agent_id, state.execution.run_id
            )
            data["run_ref"] = run_ref
        # A43-3: every model call carries the definition's output-token bound (H-2: and the
        # definition's model selection and the run's route pin).
        envelope = self._envelope(state)
        max_tokens = controls.max_output_tokens
        if envelope is not None:
            max_tokens = self._check_envelope(envelope, state, max_tokens)
        request = ModelRequest.build(
            messages,
            tools=specs,
            options=_model_options(definition, run_ref, max_tokens, pin, _tree_ref(state.data)),
        )
        estimate = await self._estimate(request, controls)
        reservation = await controls.reserve(estimate)  # fails closed before any model call
        try:
            with controls.timed("model"):
                reply = await self._model.complete(request)
        except ModelBillingUncertainError:
            await controls.hold_uncertain(reservation)  # never released automatically
            raise
        except ModelReplyRejectedError as rejected:
            await controls.reconcile(reservation, rejected.usage)  # billed: count it once
            controls.metric("model.reply.rejected", 1.0, reason_code="model_reply_invalid")
            raise
        except PanasaRuntimeError:
            await controls.release(reservation)
            raise
        except Exception:
            await controls.release(reservation)
            raise ModelError() from None
        await controls.reconcile(
            reservation,
            UsageRecord(
                input_tokens=reply.input_tokens,
                output_tokens=reply.output_tokens,
                cost_usd=reply.cost_usd,
            ),
        )
        data["usage"] = _add_usage(
            state.data.get("usage"), reply.input_tokens, reply.output_tokens, reply.cost_usd
        )
        if reply.cost_usd is not None and reply.cost_usd > max(
            self._reservation_usd, estimate or 0.0
        ):
            controls.metric("quota.reservation.insufficient", 1.0, reason_code="cost_above_hold")
        if reply.route_pin is not None:
            if isinstance(pin, str) and reply.route_pin != pin:
                # Correction 3: a run never changes model, profile, region or prices midway.
                controls.metric("model.route_pin.mismatch", 1.0, reason_code="model_pin_mismatch")
                raise ModelError()
            data["model_pin"] = reply.route_pin
        if len({c.call_id for c in reply.tool_calls}) != len(reply.tool_calls):
            # D9-3: duplicate call ids cannot be paired with results; usage is accounted.
            controls.metric("model.tool_calls.malformed", 1.0, reason_code="duplicate_call_id")
            raise ModelError()
        if reply.output_tokens > max_tokens:
            # The gateway did not honour the bound: usage is already accounted; stop.
            controls.metric("model.token_bound.exceeded", 1.0, reason_code="max_tokens")
            raise ModelError()
        assistant: dict[str, Any] = {"role": "assistant", "content": reply.text or ""}
        if reply.tool_calls:
            assistant["tool_calls"] = [_call_json(c) for c in reply.tool_calls]
        data["messages"] = [*_messages(state.data), assistant]
        if not reply.tool_calls:
            with controls.timed("output_controls"):
                guarded = await controls.guard_output(reply.text or "")
            data["pending"] = []
            if guarded.blocked:
                data["final"] = REFUSAL_TEXT  # legacy parity; nothing remembered
                data["blocked"] = "output"
                return StepResult(data=data, next=END)
            data["final"] = guarded.text
            user_turns = [
                m
                for m in _messages(state.data)
                if isinstance(m, Mapping) and m.get("role") == "user"
            ]
            first_user = user_turns[0].get("content", "") if user_turns else ""
            await controls.remember(str(first_user), guarded.text)  # after approval only
            return StepResult(data=data, next=END)
        data["pending"] = [_call_json(c) for c in reply.tool_calls]
        return StepResult(data=data, next="tools")

    async def _estimate(self, request: ModelRequest, controls: RunControls) -> float | None:
        """H-4: a cost-estimating gateway prices the worst case before the call. Unknown
        cost (``None``, a non-number or an error) refuses the call before any hold."""
        if not isinstance(self._model, CostEstimatingGateway):
            return None
        try:
            estimate = await self._model.estimate_max_cost(request)
        except PanasaRuntimeError:
            raise
        except Exception:
            estimate = None
        if isinstance(estimate, bool) or not isinstance(estimate, int | float) or estimate < 0:
            controls.metric("model.cost.unknown", 1.0, reason_code="cost_estimate_unknown")
            raise ModelError()
        return float(estimate)

    def _argument_check(self, definition: VerifiedDefinition, call: ToolCall) -> ArgumentCheck:
        """Correction 7: proposed arguments must match the binding's ``input_schema``
        before HITL or execution (fail closed on an unsupported schema)."""
        op = self._exposed(definition).get(call.tool_name)
        tools = definition.definition.capabilities.tools
        if op is None or tools is None:
            return ArgumentCheck.INVALID
        bindings = {b.tool_name: b for b in tools.bindings}
        binding = bindings.get(op.tool_name)
        if binding is None:
            return ArgumentCheck.INVALID
        return check_tool_arguments(
            call.arguments,
            binding.input_schema,
            unrestricted_allowed=binding.unrestricted_arguments is not None,
        )

    async def _tools_step(
        self,
        ctx: StepContext,
        state: RunState,
        tools: GuardedToolProvider | None,
        hitl: HITLProvider | None,
        audit: AuditSink | None,
        controls: RunControls,
    ) -> StepResult:
        envelope = self._envelope(state)
        if envelope is not None:
            self._check_envelope(envelope, state, controls.max_output_tokens, tokens=False)
        sc = ctx.security_context
        exposed = self._permitted(ctx.definition, state.data)
        now = self._runtime.now()
        data = dict(state.data)
        messages = _messages(data)
        pending = _pending(data)
        awaiting = data.get("awaiting")
        while pending:
            call = pending[0]
            op = exposed.get(call.tool_name)
            replayed = self._replay.pop((state.execution.run_id, call.call_id), None)
            duplicate_resumed = (
                state.resume is not None
                and isinstance(awaiting, Mapping)
                and awaiting.get("purpose") == DUPLICATE_PURPOSE
                and awaiting.get("review_id") == state.resume.review_id
                and awaiting.get("call_id") == call.call_id
            )
            if replayed is not None:
                # F-3T: the journal durably recorded this call's definite outcome before the
                # crash (not executed, or a definite rejection): give the model that result;
                # never execute it again.
                result = replayed
            elif op is None or not op.is_executable_at(now) or tools is None:
                result = ToolResult(
                    call_id=call.call_id,
                    outcome=ToolOutcome.DENIED,
                    reason_code="tool_not_permitted",
                )
                await self._audit_tool(
                    audit, sc, AuditEventType.TOOL_DENIED, call, AuditResult.DENIED
                )
            elif (check := self._argument_check(ctx.definition, call)) is not ArgumentCheck.VALID:
                result = ToolResult(
                    call_id=call.call_id, outcome=ToolOutcome.DENIED, reason_code=check.value
                )
                controls.metric("tool.arguments.invalid", 1.0, reason_code=check.value)
                await self._audit_tool(
                    audit, sc, AuditEventType.TOOL_DENIED, call, AuditResult.DENIED
                )
            elif duplicate_resumed and hitl is not None:
                result = await self._resume_duplicate(ctx, state, tools, hitl, audit, call, op)
                awaiting = None
                data.pop("awaiting", None)
            elif op.needs_approval:
                if hitl is None:
                    raise ToolError()  # Core resolution makes HITL REQUIRED; never bypass
                resumed_here = (
                    state.resume is not None
                    and isinstance(awaiting, Mapping)
                    and awaiting.get("review_id") == state.resume.review_id
                    and awaiting.get("call_id") == call.call_id
                )
                if not resumed_here:
                    _cross_side_effect_boundary()  # F71-D8: a review is about to exist
                    review = await hitl.request_review(
                        HITLRequest(
                            security_context=sc,
                            run_id=state.execution.run_id,
                            kind=ReviewKind.TOOL_APPROVAL,
                            trigger_code="tool_requires_approval",
                            tool_call=call,
                            timeout_hours=self._approval_hours(ctx.definition),
                        )
                    )
                    await self._audit_tool(
                        audit,
                        sc,
                        AuditEventType.HUMAN_APPROVAL_REQUESTED,
                        call,
                        AuditResult.PENDING,
                    )
                    # P2-R1 D-F02-2: an approval request that could not be audited never
                    # becomes a resumable pause (the run is interrupted instead; a later
                    # decision on the orphaned review finds no paused checkpoint to resume).
                    require_audit_complete()
                    data["messages"] = messages
                    data["pending"] = [_call_json(c) for c in pending]
                    data["awaiting"] = {"review_id": review.review_id, "call_id": call.call_id}
                    return StepResult(
                        data=data,
                        next="tools",
                        interrupt=InterruptRequest(
                            kind=ReviewKind.TOOL_APPROVAL, review_id=review.review_id
                        ),
                    )
                resume = state.resume
                if resume is None:
                    raise InternalError()
                decision = await hitl.get_decision(resume.review_id, sc)
                if resume.status is ReviewStatus.APPROVED and approved_call_matches(decision, call):
                    await self._audit_tool(
                        audit, sc, AuditEventType.HUMAN_APPROVAL_GRANTED, call, AuditResult.ALLOWED
                    )
                    outcome = await self._execute_checked(
                        ctx, state, tools, hitl, audit, call, op, data, messages, pending
                    )
                    if isinstance(outcome, StepResult):
                        return outcome  # a business duplicate now needs its own approval
                    result = outcome
                else:
                    event = (
                        AuditEventType.HUMAN_APPROVAL_TIMEOUT
                        if decision.status is ReviewStatus.TIMED_OUT
                        else AuditEventType.HUMAN_APPROVAL_REJECTED
                    )
                    await self._audit_tool(audit, sc, event, call, AuditResult.DENIED)
                    result = ToolResult(
                        call_id=call.call_id,
                        outcome=ToolOutcome.DENIED,
                        reason_code="approval_denied",
                    )
                awaiting = None
                data.pop("awaiting", None)
            else:
                outcome = await self._execute_checked(
                    ctx, state, tools, hitl, audit, call, op, data, messages, pending
                )
                if isinstance(outcome, StepResult):
                    return outcome
                result = outcome
            content: Any = (
                result.content
                if result.outcome is ToolOutcome.SUCCESS
                else result.reason_code or result.outcome.value
            )
            if result.outcome is ToolOutcome.SUCCESS:
                # Every tool result is untrusted model input: context guardrail first (R65).
                checked = await controls.guard_context(
                    tool_result_text(result.content), ContentTrust.UNTRUSTED_TOOL, call.tool_name
                )
                if checked.blocked:
                    content = "blocked_by_guardrail"
                elif checked.text != tool_result_text(result.content):
                    content = checked.text
            messages.append(
                {
                    "role": "tool",
                    "tool_call_id": result.call_id,
                    "outcome": result.outcome.value,
                    "content": content,
                }
            )
            evidence = self._attempt_evidence.pop((state.execution.run_id, result.call_id), None)
            if evidence is not None:  # F7.2: saved with this step's checkpoint
                previous = data.get(TOOL_ATTEMPTS_DATA_KEY)
                recorded: dict[str, Any] = dict(previous) if isinstance(previous, Mapping) else {}
                recorded[result.call_id] = dict(evidence)
                data[TOOL_ATTEMPTS_DATA_KEY] = recorded
            pending = pending[1:]
        data["messages"] = messages
        data["pending"] = []
        data.pop("awaiting", None)
        return StepResult(data=data, next="model")

    async def _execute_checked(
        self,
        ctx: StepContext,
        state: RunState,
        tools: GuardedToolProvider,
        hitl: HITLProvider | None,
        audit: AuditSink | None,
        call: ToolCall,
        op: ExposedOperation,
        data: dict[str, Any],
        messages: list[dict[str, Any]],
        pending: list[ToolCall],
    ) -> ToolResult | StepResult:
        """RV-1 (approved 2026-10-12): the authoritative activation status is read
        immediately before EVERY tool call. Revoked, unknown, mismatched or unavailable
        status denies the call (audited) and fails the run closed — no further model or tool
        work happens under a revoked activation.

        draft.16: a business duplicate (plan §6) is claimed before the write-ahead journal;
        a duplicate is denied or paused for its own approval. The call then runs through
        ``ToolCallExecutor`` (classification, journal ownership, retries).

        P2-R1 D-F02-2: before anything else (activation read, business claim, write-ahead
        journal attempt), refuse when a mandatory event of this request is unconfirmed (e.g.
        ``human.approval.granted`` failed to commit): no journal attempt, no execution."""
        require_audit_complete()
        await self._verify_before_tool(ctx, audit, call, op, state.execution.run_id)
        sc = ctx.security_context
        policy = op.business_dedupe
        reference: str | None = None
        if policy is not None:
            guard = self._business
            if guard is None:
                raise ToolError()  # start-up refuses this; never bypassed
            reference = resolve_business_reference(policy, sc, call, _caller_reference(state.data))
            if reference is None:
                await self._audit_tool(
                    audit, sc, AuditEventType.TOOL_DENIED, call, AuditResult.DENIED
                )
                return ToolResult(
                    call_id=call.call_id,
                    outcome=ToolOutcome.DENIED,
                    reason_code="business_reference_missing",
                )
            try:
                claim = await guard.claim(
                    sc,
                    reference=reference,
                    scope_agent=_scope_agent(policy, sc),
                    operation_class=policy.operation_class,
                    run_id=state.execution.run_id,
                    call_id=call.call_id,
                    window_s=policy.window_s,
                )
            except Exception:
                await self._audit_tool(
                    audit, sc, AuditEventType.TOOL_DENIED, call, AuditResult.DENIED
                )
                raise ToolError() from None  # not executed (fail closed)
            if claim != "claimed":
                await self._audit_tool(
                    audit,
                    sc,
                    AuditEventType.TOOL_DENIED,
                    call,
                    AuditResult.DENIED,
                    {"reason": DUPLICATE_REASON},
                )
                if policy.on_duplicate == "deny" or hitl is None:
                    return ToolResult(
                        call_id=call.call_id,
                        outcome=ToolOutcome.DENIED,
                        reason_code=DUPLICATE_REASON,
                    )
                _cross_side_effect_boundary()  # F71-D8: a review is about to exist
                review = await hitl.request_review(
                    HITLRequest(
                        security_context=sc,
                        run_id=state.execution.run_id,
                        kind=ReviewKind.TOOL_APPROVAL,
                        trigger_code=DUPLICATE_REASON,
                        tool_call=call,
                        timeout_hours=self._approval_hours(ctx.definition),
                    )
                )
                await self._audit_tool(
                    audit, sc, AuditEventType.HUMAN_APPROVAL_REQUESTED, call, AuditResult.PENDING
                )
                require_audit_complete()  # P2-R1 D-F02-2: see the approval pause above
                data["messages"] = messages
                data["pending"] = [_call_json(c) for c in pending]
                data["awaiting"] = {
                    "review_id": review.review_id,
                    "call_id": call.call_id,
                    "purpose": DUPLICATE_PURPOSE,
                }
                return StepResult(
                    data=data,
                    next="tools",
                    interrupt=InterruptRequest(
                        kind=ReviewKind.TOOL_APPROVAL, review_id=review.review_id
                    ),
                )
        return await self._run_tool(ctx, state, tools, audit, call, op, reference)

    async def _resume_duplicate(
        self,
        ctx: StepContext,
        state: RunState,
        tools: GuardedToolProvider,
        hitl: HITLProvider,
        audit: AuditSink | None,
        call: ToolCall,
        op: ExposedOperation,
    ) -> ToolResult:
        """plan §6.1: a durable duplicate approval, bound to tenant, provider, operation,
        business reference and argument digest, revalidated and consumed ONCE in the same
        transaction that claims the reference, immediately before execution."""
        sc = ctx.security_context
        resume = state.resume
        if resume is None:
            raise InternalError()
        decision = await hitl.get_decision(resume.review_id, sc)
        if not (resume.status is ReviewStatus.APPROVED and approved_call_matches(decision, call)):
            event = (
                AuditEventType.HUMAN_APPROVAL_TIMEOUT
                if decision.status is ReviewStatus.TIMED_OUT
                else AuditEventType.HUMAN_APPROVAL_REJECTED
            )
            await self._audit_tool(audit, sc, event, call, AuditResult.DENIED)
            return ToolResult(
                call_id=call.call_id, outcome=ToolOutcome.DENIED, reason_code="approval_denied"
            )
        await self._audit_tool(
            audit, sc, AuditEventType.HUMAN_APPROVAL_GRANTED, call, AuditResult.ALLOWED
        )
        require_audit_complete()  # P2-R1 D-F02-2: before consuming the duplicate approval
        await self._verify_before_tool(ctx, audit, call, op, state.execution.run_id)
        policy, guard = op.business_dedupe, self._business
        reference = (
            None
            if policy is None
            else resolve_business_reference(policy, sc, call, _caller_reference(state.data))
        )
        consumed = False
        if policy is not None and guard is not None and reference is not None and op.provider:
            request = DuplicateApprovalRequest(
                review_id=resume.review_id,
                run_id=state.execution.run_id,
                call=call,
                provider=op.provider,
                operation=op.operation,
                business_reference=reference,
                arguments_digest=tool_arguments_digest(call.tool_name, call.arguments),
                scope_agent=_scope_agent(policy, sc),
                operation_class=policy.operation_class,
                window_s=policy.window_s,
            )
            try:
                consumed = await guard.consume_duplicate_approval(sc, request)
            except Exception:
                consumed = False
        if not consumed:
            await self._audit_tool(
                audit,
                sc,
                AuditEventType.TOOL_DENIED,
                call,
                AuditResult.DENIED,
                {"reason": "duplicate_approval_invalid"},
            )
            return ToolResult(
                call_id=call.call_id,
                outcome=ToolOutcome.DENIED,
                reason_code="duplicate_approval_invalid",
            )
        return await self._run_tool(ctx, state, tools, audit, call, op, reference)

    async def _verify_before_tool(
        self,
        ctx: StepContext,
        audit: AuditSink | None,
        call: ToolCall,
        op: ExposedOperation,
        run_id: str,
    ) -> None:
        try:
            await self._runtime.verify_activation_now(ctx.definition)
        except ActivationRefusedError:
            await self._audit_tool(
                audit, ctx.security_context, AuditEventType.TOOL_DENIED, call, AuditResult.DENIED
            )
            raise
        await self._revalidate_recovered(ctx, audit, call, op, run_id)

    async def _revalidate_recovered(
        self,
        ctx: StepContext,
        audit: AuditSink | None,
        call: ToolCall,
        op: ExposedOperation,
        run_id: str,
    ) -> None:
        """F3T-D3: in a RECOVERED run, the initiator's current authorisation is read again
        immediately before EVERY external operation (a strict superset of the privileged
        ones: HIGH and DESTRUCTIVE operations reach this point only after their approval, and
        every lower-risk operation is an external effect too). An unavailable source, a
        revoked principal or permission, or a narrowed authorisation denies the call
        (audited, before it is journalled or sent) and fails the run closed: nothing executes
        on authority the initiator no longer holds. Runs that are not being recovered are
        unaffected."""
        grant = self._recovering.get(run_id)
        if grant is None:
            return
        current = None
        source = self._current_authorization
        if source is not None:
            try:
                current = await source.current(
                    grant.recovery, grant.initiator, agent_version=grant.agent_version
                )
            except Exception:
                current = None
        refusal = (
            "current_authorization_unverifiable"
            if source is None
            else revalidation_refusal(grant, current)
        )
        if refusal is None:
            return
        await self._audit_tool(
            audit,
            ctx.security_context,
            AuditEventType.TOOL_DENIED,
            call,
            AuditResult.DENIED,
            {"reason_code": f"recovery_{refusal}"},
        )
        raise AuthorizationError()

    async def _run_tool(
        self,
        ctx: StepContext,
        state: RunState,
        tools: GuardedToolProvider,
        audit: AuditSink | None,
        call: ToolCall,
        op: ExposedOperation,
        reference: str | None,
    ) -> ToolResult:
        sc = ctx.security_context
        binding = self._binding(ctx.definition, op)
        executor = ToolCallExecutor(
            journal=self._journal,
            audit=lambda event, c, outcome, attrs: self._audit_tool(
                audit, sc, event, c, outcome, attrs
            ),
            alert=self._raise_alert,
            now=self._runtime.now,
            verify=lambda: self._verify_before_tool(ctx, audit, call, op, state.execution.run_id),
            started=_cross_side_effect_boundary,  # F71-D8: journal written, about to send
        )
        plan = ToolCallPlan(
            security_context=sc,
            run_id=state.execution.run_id,
            call=call,
            op=op,
            timeout_seconds=binding.timeout_ms / 1000.0 if binding is not None else 10.0,
            retry_count=binding.retry_count if binding is not None else 0,
            deadline=self._tool_deadline(state),
        )
        try:
            result = await executor.execute(tools, plan)
        except ToolError:
            if reference is not None:
                await self._settle(sc, state, call, executor.business_state_after_stop)
            raise
        if executor.evidence is not None:
            self._attempt_evidence[(state.execution.run_id, call.call_id)] = executor.evidence
        if reference is not None:
            await self._settle(
                sc,
                state,
                call,
                "executed" if result.outcome is ToolOutcome.SUCCESS else "not_executed",
            )
        return result

    async def _settle(
        self,
        sc: SecurityContext,
        state: RunState,
        call: ToolCall,
        outcome: Literal["executed", "not_executed", "unknown"],
    ) -> None:
        guard = self._business
        if guard is None:
            return
        try:
            await guard.settle(
                sc, run_id=state.execution.run_id, call_id=call.call_id, state=outcome
            )
        except Exception:
            # A claim left "claimed" keeps blocking duplicates (safe side); alerted.
            await self._raise_alert(
                "business_operation_not_settled",
                {"run_id": state.execution.run_id, "call_id": call.call_id},
            )

    @staticmethod
    def _binding(definition: VerifiedDefinition, op: ExposedOperation) -> ToolBinding | None:
        tools = definition.definition.capabilities.tools
        if tools is None:
            return None
        return next((b for b in tools.bindings if b.tool_name == op.tool_name), None)

    def _tool_deadline(self, state: RunState) -> datetime:
        """Retries stop at the run deadline (active time; paused time excluded) and, for a
        delegated run, at its envelope deadline."""
        deadline = state.execution.started_at + timedelta(
            seconds=self._settings.timeout_seconds + paused_seconds(state.data)
        )
        envelope = self._envelope(state)
        if envelope is not None:
            deadline = min(
                deadline,
                effective_deadline(
                    envelope.deadline, envelope.hard_deadline, paused_seconds(state.data)
                ),
            )
        return deadline

    async def _raise_alert(self, code: str, attributes: dict[str, str | int]) -> None:
        if self._alerts is None:
            return
        with contextlib.suppress(Exception):  # best effort; the run already fails closed
            await self._alerts.raise_alert(code, attributes)

    def _approval_hours(self, definition: VerifiedDefinition) -> int:
        hitl = definition.definition.capabilities.hitl
        requested = hitl.timeout_hours if hitl is not None else DEFAULT_APPROVAL_TIMEOUT_HOURS
        return self._runtime.lifetimes.approval_timeout_hours(requested)

    # --- audit and telemetry (codes and ids only) ---------------------------------------

    async def _write(self, audit: AuditSink | None, event: AuditEvent) -> bool:
        """D16F F7.2: mandatory execution events through ``write_required`` (a failure is
        counted on the request and alerted, and blocks the release of a successful
        response); informational events best effort, exactly as before. Never raises."""
        return await write_audit(audit, event, alert=self._raise_alert)

    def _event(
        self,
        sc: SecurityContext,
        event_type: AuditEventType,
        action: str,
        resource: str,
        result: AuditResult,
        attributes: dict[str, str | int],
        *,
        event_id: str | None = None,
    ) -> AuditEvent:
        return AuditEvent(
            event_id=event_id or f"{event_type.value.replace('.', '-')}-{uuid.uuid4().hex}",
            timestamp=self._runtime.now(),
            tenant_id=sc.tenant_id,
            agent_id=sc.agent_id,
            event_type=event_type,
            principal_id=sc.principal_id,
            action=action,
            resource=resource,
            result=result,
            attributes=attributes,
        )

    async def _audit_tool(
        self,
        audit: AuditSink | None,
        sc: SecurityContext,
        event_type: AuditEventType,
        call: ToolCall,
        result: AuditResult,
        extra: Mapping[str, str | int] | None = None,
    ) -> None:
        await self._write(
            audit,
            self._event(
                sc,
                event_type,
                "tool.execute",
                f"tool:{call.tool_name}",
                result,
                {
                    "tool_name": call.tool_name,
                    "call_id": call.call_id,
                    # D16F F7.2 (P1-6): attributable to its run and tool call in the
                    # operator view; the correlation id is the event's ``request_id``
                    "tool_call_id": call.call_id,
                    **({"run_id": run_ref} if (run_ref := _current_run_id()) else {}),
                    **(extra or {}),
                },
            ),
        )

    async def _citations(
        self,
        capabilities: ResolvedCapabilities,
        sc: SecurityContext,
        definition: VerifiedDefinition,
        data: Mapping[str, Any],
    ) -> tuple[Citation, ...]:
        """draft.15: the cited evidence, RE-CHECKED against the caller's permissions now (a
        document deleted or revoked during the run is not cited). A provider that cannot
        verify gets no citations (fail closed)."""
        rag = definition.definition.capabilities.rag
        stored = data.get("citations")
        if rag is None or not isinstance(stored, list) or not stored:
            return ()
        provider = capabilities.rag if capabilities.is_bound(CapabilityName.RAG) else None
        if not isinstance(provider, CitationVerifier):
            return ()
        refs = tuple(str(c.get("chunk_ref")) for c in stored if isinstance(c, Mapping))
        try:
            allowed = await provider.authorised_refs(rag.knowledge_base, refs, sc)
        except Exception:
            return ()
        out: list[Citation] = []
        for item in stored:
            if not isinstance(item, Mapping) or item.get("chunk_ref") not in allowed:
                continue
            try:
                out.append(Citation(citation_id=f"c{len(out) + 1}", **dict(item)))
            except ValueError:
                continue
        return tuple(out)

    async def _finish(
        self,
        capabilities: ResolvedCapabilities,
        outcome: EngineOutcome,
        sc: SecurityContext,
        definition: VerifiedDefinition,
    ) -> LoopResult:
        """The single exit of every entry point (start, resume, recover, specialist resume,
        cancel). D16F F7.2 (P0-1, F72-D5): a result leaves the Harness only after

        1. the final authorisation check (F71-D9 release check, completed runs), and
        2. the CONFIRMED commit of the run's final execution state together with its
           mandatory audit event, in ONE transaction where the state store offers it
           (``RunFinalizer``); a paused run's event is written through the mandatory path.

        If the commit cannot be confirmed, or a mandatory event of this request was not
        committed, no successful response is released: ``RunInterruptedError`` (never
        retry-safe after the side-effect boundary). An unfinalised terminal run is visible to
        operators and settled by the terminal-state sweep, never silently lost."""
        state = outcome.state
        run_id = state.execution.run_id
        if self._identities is not None and outcome.status is not EngineStatus.INTERRUPTED:
            with contextlib.suppress(Exception):  # terminal: never recoverable again
                await self._identities.retire(sc, run_id)
        usage = _usage_of(state.data.get("usage")).model_copy(
            update={"steps": state.execution.iteration}
        )
        cancelled = state.data.get("cancelled") is True
        withheld: ActivationRefusedError | None = None
        if outcome.status is EngineStatus.COMPLETED and not cancelled:
            withheld = await self._release_refusal(definition)
        if outcome.status is EngineStatus.COMPLETED:
            status = LoopStatus.CANCELLED if cancelled else LoopStatus.COMPLETED
            result = LoopResult(
                run_id=run_id,
                status=status,
                response=state.data.get("final"),
                usage=usage,
                citations=await self._citations(capabilities, sc, definition, state.data),
                evidence_status=_evidence_status(state.data),
                stage_ms=_stage_ms(state.data),
            )
        elif outcome.status is EngineStatus.INTERRUPTED and outcome.interrupt is not None:
            if not await self._commit_pause(capabilities, outcome, sc):
                phase = _PHASE.get()
                raise RunInterruptedError(
                    run_id,
                    side_effects_possible=(phase is not None and phase.side_effects_possible)
                    or _tool_executed(state.data),
                    cause_code=ResumeRefusalReason.CHECKPOINT_COMMITMENT_MISMATCH.value,
                )
            result = LoopResult(
                run_id=run_id,
                status=LoopStatus.PENDING_REVIEW,
                review_id=outcome.interrupt.review_id,
                usage=usage,
            )
        elif outcome.status is EngineStatus.CANCELLED:
            result = LoopResult(run_id=run_id, status=LoopStatus.CANCELLED, usage=usage)
        else:
            code = (
                outcome.error.code.value.lower() if outcome.error is not None else "internal_error"
            )
            result = LoopResult(
                run_id=run_id, status=LoopStatus.FAILED, error_code=code, usage=usage
            )
        phase = _PHASE.get()
        side_effects = (phase is not None and phase.side_effects_possible) or _tool_executed(
            state.data
        )
        incomplete = mandatory_audit_incomplete()
        attributes: dict[str, str | int] = {
            "run_id": run_id,
            "status": result.status.value,
            "iteration": state.execution.iteration,
            "definition_version": str(definition.definition.version),
        }
        failed = result.status is LoopStatus.FAILED
        if withheld is not None:
            failed = True
            attributes.update(
                status=LoopStatus.FAILED.value,
                reason_code=RESPONSE_WITHHELD,
                side_effects_possible=str(side_effects).lower(),
            )
        elif incomplete:
            failed = True
            attributes.update(
                status="interrupted",
                reason_code=AUDIT_INCOMPLETE,
                side_effects_possible=str(side_effects).lower(),
            )
        event = self._event(
            sc,
            AuditEventType.AGENT_INVOKED,
            "agent.run",
            f"run:{run_id}",
            AuditResult.ERROR if failed else AuditResult.SUCCESS,
            attributes,
            event_id=final_event_id(run_id, state.sequence),
        )
        committed = await self._commit_final(
            capabilities, outcome, event, failed=withheld is not None or incomplete
        )
        self._metric(capabilities, "agent.run.iterations", float(state.execution.iteration), result)
        if not committed:
            raise RunInterruptedError(
                run_id, side_effects_possible=side_effects, cause_code=AUDIT_UNAVAILABLE
            )
        if withheld is not None:
            if side_effects:
                raise RunInterruptedError(
                    run_id, side_effects_possible=True, cause_code=RESPONSE_WITHHELD
                ) from withheld
            raise withheld
        if incomplete:
            raise RunInterruptedError(
                run_id, side_effects_possible=side_effects, cause_code=AUDIT_INCOMPLETE
            )
        return result

    async def _commit_final(
        self,
        capabilities: ResolvedCapabilities,
        outcome: EngineOutcome,
        event: AuditEvent,
        *,
        failed: bool,
    ) -> bool:
        """``True`` only when the run's final event is confirmed committed (and, for a
        terminal run on a ``RunFinalizer`` store, the final checkpoint with it).

        A terminal run (completed, failed, cancelled) gets a FINALISATION checkpoint: the
        engine's last state plus ``finalized`` (and status ``failed`` when the response is
        withheld or its audit is incomplete), saved by compare-and-set on the engine's last
        sequence together with the event and the payload, in one transaction. Another writer
        having moved the run on (``CheckpointConflictError``, e.g. a concurrent cancel)
        falls back to the mandatory audit path. Without a finaliser the mandatory path is
        used; a sink offering neither keeps today's best-effort write (local test fakes)."""
        audit = capabilities.audit if capabilities.is_bound(CapabilityName.AUDIT) else None
        state_store = self._state(capabilities)
        terminal = outcome.status in (
            EngineStatus.COMPLETED,
            EngineStatus.FAILED,
            EngineStatus.CANCELLED,
        )
        if terminal and isinstance(state_store, RunFinalizer):
            state = outcome.state
            execution = state.execution
            if failed:
                execution = execution.model_copy(update={"status": ExecutionStatus.FAILED})
            execution = execution.model_copy(update={"updated_at": utc_now()})
            final = state.model_copy(
                update={
                    "sequence": state.sequence + 1,
                    "execution": execution,
                    "data": {
                        **state.data,
                        FINALIZED_DATA_KEY: {
                            "event_id": event.event_id,
                            "status": str(event.attributes.get("status", "")),
                        },
                    },
                }
            )
            checkpoint = Checkpoint(
                run_id=execution.run_id,
                tenant_id=execution.tenant_id,
                agent_id=execution.agent_id,
                agent_version=execution.agent_version,
                definition_hash=execution.definition_hash,
                schema_version=FINAL_CHECKPOINT_SCHEMA_VERSION,
                created_at=utc_now(),
                payload_ref=f"payloads/{execution.run_id}/{final.sequence}/final",
                sequence=final.sequence,
                lineage=execution.lineage,
            )
            try:
                await state_store.finalize(
                    checkpoint,
                    state.sequence,
                    [correlated(event)],
                    payload=run_state_payload(final),
                )
                return True
            except CheckpointConflictError:
                pass  # moved on by another writer: the event still has to be recorded
            except Exception:
                await self._raise_alert(
                    "run_finalization_failed",
                    {"run_id": execution.run_id, "reason": AUDIT_UNAVAILABLE},
                )
                return False
        return await self._write(audit, event)

    async def _release_refusal(
        self, definition: VerifiedDefinition
    ) -> ActivationRefusedError | None:
        """D16F F7.1 (F71-D9): the authoritative activation status is read once more after
        the final model step, before a completed response leaves the Harness. A refusal
        withholds the response; ``_finish`` records the run as failed (``response_withheld``,
        in the same commit as its final state, F7.2) and then surfaces the refusal:
        ``ActivationRefusedError`` when nothing of the run can have had an external effect,
        otherwise ``RunInterruptedError`` (never retry-safe).

        A tool operation that already ran (or was in flight) is NOT cancelled or reversed;
        its result is in the durable tool journal. Streaming is out of scope (none exists);
        a future stream must re-check before each chunk."""
        try:
            await self._runtime.verify_activation_now(definition)
        except ActivationRefusedError as refused:
            return refused
        return None

    async def _refused(
        self,
        capabilities: ResolvedCapabilities,
        sc: SecurityContext,
        run_id: RunId,
        checkpoint: Checkpoint | None,
        stored_binding: str | None,
        error: BaseException,
    ) -> None:
        key_state = self._runtime.binding_key_state(stored_binding)
        mac_version = getattr(error, "key_version", None)
        if stored_binding is None and isinstance(mac_version, int):
            key_state = self._runtime.key_version_state(mac_version)  # P2-R1 D-F03-1
        reason = classify_resume_refusal(error, key_state)
        if isinstance(error, ResumeRefusedError | ResumeForbiddenError):
            key_state = key_state if reason.value.startswith("subject_key") else None
        key_version: int | None = None
        if key_state is not None and stored_binding is not None:
            with contextlib.suppress(ValueError, IndexError):
                key_version = int(stored_binding.split(":")[1][1:])
        elif key_state is not None and isinstance(mac_version, int):
            key_version = mac_version
        refusal = ResumeRefusal(
            run_id=run_id,
            reason=reason,
            definition_version=checkpoint.agent_version if checkpoint is not None else "unknown",
            key_state=key_state,
            key_version=key_version,
        )
        audit = capabilities.audit if capabilities.is_bound(CapabilityName.AUDIT) else None
        await self._write(audit, build_resume_refused_event(refusal, sc, now=self._runtime.now()))

    @contextlib.contextmanager
    def _span(
        self,
        capabilities: ResolvedCapabilities,
        name: str,
        run_id: str,
        definition: VerifiedDefinition,
    ) -> Any:
        if not capabilities.is_bound(CapabilityName.TELEMETRY):
            yield None
            return
        attributes, _ = redact_attributes(
            {"run_id": run_id, "agent_version": str(definition.definition.version)}
        )
        with capabilities.telemetry.start_span(name, attributes) as span:
            yield span

    def _metric(
        self, capabilities: ResolvedCapabilities, name: str, value: float, result: LoopResult | None
    ) -> None:
        if not capabilities.is_bound(CapabilityName.TELEMETRY):
            return
        attributes, _ = redact_attributes(
            {}
            if result is None
            else {
                "run_id": result.run_id,
                "status": result.status.value,
                "error_code": result.error_code,
            }
        )
        with contextlib.suppress(Exception):
            capabilities.telemetry.record_metric(name, value, attributes)


__all__ = ["GRAPH", "EngineFactory", "HarnessExecutionLoop"]
