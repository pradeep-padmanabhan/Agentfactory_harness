"""F-3T: classification of a CRASHED STANDARD run (policy
``docs/architecture/D16C_F3T_STANDARD_RUN_RECOVERY_POLICY.md``; implementation approved
2026-11-12, behind the runtime's default-off ``PANASA_RECOVER_STANDARD_RUNS``).

Pure: it judges the run's last checkpoint and the DURABLE tool-journal rows of the in-flight
step. Nothing in memory, no adapter call. Ambiguity is case D.

* **A, before any external side effect:** the crash was in ``prepare`` or ``model``, or in
  ``tools`` where NO pending call has a journal row, or where the rows that exist are a PREFIX
  of finished ``not_executed`` attempts.
* **C, confirmed failed side effect:** like A, but the prefix holds at least one finished
  ``failed`` attempt (a definite, evidence-backed rejection: no effect).
* **B, confirmed successful side effect:** a pending call's attempt FINISHED with success but
  the step was never checkpointed. Never re-executed; reconciliation as before.
* **D, unknown:** a ``started`` or ``unknown`` attempt (S6/S7), rows that are not a prefix,
  a HITL claim in flight (``resume`` or ``awaiting``), a delegated child run, any other step,
  or a journal that cannot be read. Never resent; reconciliation as before.

Only A and C are continued. For C (and ``not_executed`` prefixes) the recorded result is
REPLAYED to the model, never re-executed: a definite rejection is not transient (S14)."""

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from enum import StrEnum
from typing import Any, Final, Protocol, runtime_checkable

from panasa_runtime_core.contracts.common import RunId
from panasa_runtime_core.contracts.delegation import InitiatorAuthority
from panasa_runtime_core.contracts.security import SecurityContext
from panasa_runtime_core.contracts.tools import ToolOutcome, ToolResult
from panasa_runtime_core.framework.engine import RunState

from agent_harness.tool_journal import AttemptView

TOOL_REJECTED: Final = "tool_rejected"
TOOL_NOT_EXECUTED: Final = "tool_not_executed"
RECOVERABLE_STEPS: Final = frozenset({"prepare", "model"})


@runtime_checkable
class InitiatorSource(Protocol):
    """F-3T: where a crashed standard run's ORIGINAL initiator authority comes from, so the
    recovery principal continues it as exactly that caller (the subject binding is verified
    again before any step). OPEN DECISION F3T-D2: a standard checkpoint deliberately holds no
    initiator identity (an enforced privacy property), so no production source exists yet.
    Without one, every standard run stays with reconciliation (fail closed)."""

    async def initiator(
        self, recovery: SecurityContext, run_id: RunId
    ) -> InitiatorAuthority | None: ...


class RecoveryCase(StrEnum):
    BEFORE_SIDE_EFFECT = "A"
    CONFIRMED_SUCCESS = "B"
    CONFIRMED_FAILURE = "C"
    UNKNOWN = "D"


@dataclass(frozen=True, slots=True)
class Classification:
    case: RecoveryCase
    reason: str
    """A fixed code, for the audit event."""
    replay: Mapping[str, ToolResult]
    """call_id -> the recorded result to give the model instead of executing (A/C only)."""

    @property
    def continuable(self) -> bool:
        return self.case in (RecoveryCase.BEFORE_SIDE_EFFECT, RecoveryCase.CONFIRMED_FAILURE)


def _unknown(reason: str) -> Classification:
    return Classification(RecoveryCase.UNKNOWN, reason, {})


def pending_call_ids(state: RunState) -> list[str]:
    pending = state.data.get("pending")
    if not isinstance(pending, list):
        return []
    return [str(c.get("call_id")) for c in pending if isinstance(c, Mapping)]


def classify(state: RunState, attempts: Mapping[str, AttemptView] | None) -> Classification:
    """``attempts``: the journal rows for the pending call ids (absent id: no row), or None
    when no journal is available (then only a crash outside ``tools`` is classifiable)."""
    data: Mapping[str, Any] = state.data
    if state.resume is not None or "awaiting" in data:
        return _unknown("hitl_claim_in_flight")  # approved_resume_interrupted stays reconciled
    if state.execution.lineage is not None:
        return _unknown("delegated_run")
    if state.current_step in RECOVERABLE_STEPS:
        return Classification(RecoveryCase.BEFORE_SIDE_EFFECT, "crash_outside_tools", {})
    if state.current_step != "tools":
        return _unknown("unrecognised_step")
    calls = pending_call_ids(state)
    if not calls:
        return _unknown("tools_step_without_pending_calls")
    if attempts is None:
        return _unknown("journal_unavailable")
    replay: dict[str, ToolResult] = {}
    rejected = False
    seen_gap = False
    for call_id in calls:
        row = attempts.get(call_id)
        if row is None:
            seen_gap = True
            continue
        if seen_gap:
            return _unknown("journal_rows_not_a_prefix")  # calls run strictly in order
        if row.state != "finished":
            return _unknown(f"attempt_{row.state}")
        if row.failure_class == "failed":
            rejected = True
            replay[call_id] = ToolResult(
                call_id=call_id, outcome=ToolOutcome.ERROR, reason_code=TOOL_REJECTED
            )
        elif row.failure_class == "not_executed":
            outcome = (
                ToolOutcome.DENIED if row.outcome == ToolOutcome.DENIED.value else ToolOutcome.ERROR
            )
            replay[call_id] = ToolResult(
                call_id=call_id, outcome=outcome, reason_code=TOOL_NOT_EXECUTED
            )
        elif row.outcome == ToolOutcome.SUCCESS.value:
            return Classification(RecoveryCase.CONFIRMED_SUCCESS, "finished_not_checkpointed", {})
        else:
            return _unknown("finished_without_definite_class")
    if rejected:
        return Classification(RecoveryCase.CONFIRMED_FAILURE, "definite_rejection", replay)
    reason = "no_attempt_started" if not replay else "attempts_not_executed"
    return Classification(RecoveryCase.BEFORE_SIDE_EFFECT, reason, replay)


def call_ids_to_read(state: RunState) -> Sequence[str]:
    return pending_call_ids(state) if state.current_step == "tools" else []


__all__ = [
    "TOOL_NOT_EXECUTED",
    "TOOL_REJECTED",
    "Classification",
    "InitiatorSource",
    "RecoveryCase",
    "call_ids_to_read",
    "classify",
    "pending_call_ids",
]
