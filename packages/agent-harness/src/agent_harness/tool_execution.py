"""One tool call, end to end: write-ahead journal, failure classification and the
idempotent retry policy (draft.16; D16-C tool idempotency plan revision 3, §3.2-§3.6, §5).

Rules this module enforces (exactly-once external execution is NOT claimed):

- **Classification (D2, F-1).** Every failure is ``NOT_EXECUTED``, ``FAILED`` or ``UNKNOWN``
  (``classify_tool_failure``); anything unclassified is ``UNKNOWN``. A definite failure is
  returned to the model as a structured error. An ``UNKNOWN`` outcome is never returned to
  the model: the attempt becomes ``unknown`` with a reconciliation item (one transaction),
  an alert is raised and the run stops (``ToolError``).
- **Write ahead.** Nothing is sent before the journal has CONFIRMED that this process owns
  the attempt and that this attempt number is current. A journal that cannot be written
  means the call is not executed.
- **Retries (D3).** Only for an operation whose approved capability is current and matches
  the adapter (otherwise it is treated as ``NONE``). The same operation id and key every
  time; at most ``min(retry_count, 5)`` retries; full-jitter backoff 0.5-8 s; never after
  80 % of the external retention window or past the run deadline.
- **Takeover (N8 condition, D-2).** Lease expiry proves nothing about an earlier request. A
  new owner resends only under an approved ``takeover_resend`` guarantee, only after its
  stale-request bound has passed (measured again on fresh database time), and only through
  the SAME pre-send checks as a normal retry: the durable attempt count against the retry
  limit, the run deadline, key consistency, the current capability, the 80 % window and
  activation. Otherwise it sends nothing, marks the attempt unknown and stops.
- **Pre-send checks (``_send_refusal``)** run on fresh database time (a lease renewal)
  immediately before an attempt is recorded as sent, for every retry and every takeover
  resend.
- **Capability expiry (N2 condition).** Expiry or revocation stops new attempts and
  retries; an attempt already sent keeps its journal state and is reconciled if uncertain.
- **Lookups** run only in the reconciliation sweep (plan §5.6), never inside a run.
"""

import asyncio
import contextlib
import random
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Final, Literal, NoReturn

from panasa_runtime_core.config.agent_definition import (
    ExposedOperation,
    ToolIdempotencyCapability,
)
from panasa_runtime_core.contracts import (
    AuditEventType,
    AuditResult,
    SecurityContext,
    ToolCall,
    ToolOutcome,
    ToolResult,
)
from panasa_runtime_core.contracts.tool_idempotency import (
    TOOL_NOT_EXECUTED,
    TOOL_OUTCOME_UNKNOWN,
    TOOL_REJECTED,
    AttemptLease,
    LookupResult,
    OperationJournal,
    ToolFailureClass,
    ToolIdempotency,
    ToolOperation,
    classify_tool_failure,
    tool_idempotency_key,
    tool_operation_id,
)
from panasa_runtime_core.errors import PanasaRuntimeError, ToolError

from agent_harness.boundaries import GuardedToolProvider
from agent_harness.errors import ActivationRefusedError, RuntimeObjectLeakError
from agent_harness.tool_journal import ToolJournal

LEASE_MARGIN_SECONDS: Final = 30.0
"""N8: lease = per-attempt timeout + 30 s (database time)."""
MAX_RETRIES: Final = 5
BACKOFF_BASE_SECONDS: Final = 0.5
BACKOFF_CAP_SECONDS: Final = 8.0
WINDOW_FRACTION: Final = 0.8
MAX_TAKEOVER_WAIT_SECONDS: Final = 60.0
"""A takeover never waits longer than this for the stale-request bound inside a run."""

ALERT_CAPABILITY_UNAVAILABLE: Final = "tool_idempotency_capability_unavailable"
ALERT_OWNERSHIP_LOST: Final = "tool_attempt_ownership_lost"
ALERT_NOT_FINISHED: Final = "tool_attempt_not_finished"
ALERT_TAKEOVER_NO_RESEND: Final = "tool_takeover_without_resend"

TAKEOVER_NO_GUARANTEE: Final = "takeover_without_resend"
TAKEOVER_BOUND_TOO_FAR: Final = "takeover_bound_too_far"
TAKEOVER_RETRY_POLICY: Final = "takeover_retry_policy"
TAKEOVER_BOUND_NOT_PASSED: Final = "takeover_bound_not_passed"
SEND_KEY_MISMATCH: Final = "idempotency_key_mismatch"
SEND_RETENTION_WINDOW: Final = "retention_window_exceeded"
SEND_DEADLINE: Final = "run_deadline"
SEND_ACTIVATION_REFUSED: Final = "activation_refused"

AuditFn = Callable[[AuditEventType, ToolCall, AuditResult, dict[str, str | int]], Awaitable[None]]
AlertFn = Callable[[str, dict[str, str | int]], Awaitable[None]]


@dataclass(frozen=True, slots=True)
class ToolCallPlan:
    """Everything one tool call needs, resolved from the VERIFIED definition."""

    security_context: SecurityContext
    run_id: str
    call: ToolCall
    op: ExposedOperation
    timeout_seconds: float
    retry_count: int
    deadline: datetime | None


@dataclass
class _Attempts:
    lease: AttemptLease
    operation: ToolOperation
    retries: int = 0
    uncertain: bool = False


def _backoff(retry: int, draw: Callable[[], float]) -> float:
    cap = min(BACKOFF_CAP_SECONDS, BACKOFF_BASE_SECONDS * float(2 ** max(0, retry - 1)))
    return float(draw() * cap)  # full jitter


class ToolCallExecutor:
    def __init__(
        self,
        *,
        journal: ToolJournal | OperationJournal | None,
        audit: AuditFn,
        alert: AlertFn,
        now: Callable[[], datetime],
        sleep: Callable[[float], Awaitable[None]] = asyncio.sleep,
        draw: Callable[[], float] = random.random,
        verify: Callable[[], Awaitable[None]] | None = None,
        started: Callable[[], None] | None = None,
    ) -> None:
        self._verify = verify
        self._started = started
        """D16F F7.1 (F71-D8): told before every send, i.e. once the write-ahead journal
        entry is written (with a journal) and the provider may be reached: the run has
        crossed its side-effect boundary."""
        self._journal = journal
        self._audit = audit
        self._alert = alert
        self._now = now
        self._sleep = sleep
        self._draw = draw
        self.business_state_after_stop: Literal["not_executed", "unknown"] = "unknown"
        """How the call's business claim is settled when the run stops: ``not_executed``
        only when the journal refused before anything could have been sent."""

    # --- public --------------------------------------------------------------------------

    async def execute(self, tools: GuardedToolProvider, plan: ToolCallPlan) -> ToolResult:
        """A definite result (success, ``DENIED``, ``tool_not_executed``, ``tool_rejected``)
        or ``ToolError`` (the run stops: ownership not confirmed or outcome unknown)."""
        effective = await self._effective_idempotency(tools, plan)
        journal = self._journal
        if isinstance(journal, OperationJournal):
            return await self._with_operation_journal(journal, tools, plan, effective)
        return await self._with_legacy_journal(journal, tools, plan)

    # --- capability ----------------------------------------------------------------------

    def capability_usable(
        self,
        tools: GuardedToolProvider,
        capability: ToolIdempotencyCapability | None,
        key: str,
    ) -> bool:
        if capability is None or not capability.is_current(self._now()):
            return False
        identity = tools.operation_adapter_identity()
        return (
            identity is not None
            and identity.adapter_id == capability.adapter_id
            and identity.adapter_version in capability.adapter_versions
            and capability.accepts_key(key)
        )

    async def _effective_idempotency(
        self, tools: GuardedToolProvider, plan: ToolCallPlan
    ) -> ToolIdempotency:
        if plan.op.idempotency is ToolIdempotency.NONE:
            return ToolIdempotency.NONE
        key = tool_idempotency_key(self._operation_id(plan))
        if self.capability_usable(tools, plan.op.idempotency_capability, key):
            return plan.op.idempotency
        await self._alert(ALERT_CAPABILITY_UNAVAILABLE, self._attrs(plan))
        return ToolIdempotency.NONE  # never less safe than NONE (N2)

    # --- the operation journal path (T1-T5) ----------------------------------------------

    def _operation_id(self, plan: ToolCallPlan) -> str:
        sc = plan.security_context
        return tool_operation_id(sc.tenant_id, sc.agent_id, plan.run_id, plan.call)

    def _operation(self, plan: ToolCallPlan, effective: ToolIdempotency) -> ToolOperation:
        op_id = self._operation_id(plan)
        capability = plan.op.idempotency_capability
        keyed = effective is not ToolIdempotency.NONE and capability is not None
        return ToolOperation(
            operation_id=op_id,
            idempotency_key=tool_idempotency_key(op_id),
            idempotency=effective,
            attempt=1,
            capability_id=capability.capability_id if keyed and capability else None,
            capability_version=capability.version if keyed and capability else None,
        )

    async def _with_operation_journal(
        self,
        journal: OperationJournal,
        tools: GuardedToolProvider,
        plan: ToolCallPlan,
        effective: ToolIdempotency,
    ) -> ToolResult:
        operation = self._operation(plan, effective)
        lease_seconds = plan.timeout_seconds + LEASE_MARGIN_SECONDS
        sc, call = plan.security_context, plan.call
        try:
            lease = await journal.begin_operation(sc, plan.run_id, call, operation, lease_seconds)
        except Exception:
            # A journal that cannot be written means the tool is NOT executed (fail closed).
            self.business_state_after_stop = "not_executed"
            await self._audit(AuditEventType.TOOL_DENIED, call, AuditResult.DENIED, {})
            raise ToolError() from None
        if lease is not None:
            return await self._attempt_loop(
                journal, tools, plan, _Attempts(lease, operation), effective
            )
        if effective is not ToolIdempotency.NONE:
            with contextlib.suppress(Exception):
                lease = await journal.takeover(sc, plan.run_id, call, operation, lease_seconds)
        if lease is None:
            # An earlier attempt exists (its outcome may already have happened) and this
            # process cannot own it: never executed again; a human reconciles it.
            await self._audit(AuditEventType.TOOL_FAILED, call, AuditResult.ERROR, {})
            await self._alert(TOOL_OUTCOME_UNKNOWN, self._attrs(plan))
            raise ToolError()
        return await self._after_takeover(journal, tools, plan, operation, lease, effective)

    async def _after_takeover(
        self,
        journal: OperationJournal,
        tools: GuardedToolProvider,
        plan: ToolCallPlan,
        operation: ToolOperation,
        lease: AttemptLease,
        effective: ToolIdempotency,
    ) -> ToolResult:
        """N8 condition: the earlier owner's request may still be in flight. A resend is a
        retry: the attempts already recorded count against the retry limit (D-2)."""
        guarantee = plan.op.idempotency_capability
        resend = None if guarantee is None else guarantee.takeover_resend
        state = _Attempts(lease, operation, retries=lease.attempt - 1, uncertain=True)
        if resend is None or lease.last_attempt_at is None:
            await self._no_resend(journal, plan, state, TAKEOVER_NO_GUARANTEE)
        since = (lease.db_now - lease.last_attempt_at).total_seconds()
        wait = max(0.0, resend.stale_request_bound_s - since)
        if wait > MAX_TAKEOVER_WAIT_SECONDS:
            await self._no_resend(journal, plan, state, TAKEOVER_BOUND_TOO_FAR)
        if not await self._may_retry(tools, plan, state, effective, wait=wait):
            await self._no_resend(journal, plan, state, TAKEOVER_RETRY_POLICY)
        await self._wait_holding_lease(journal, plan, state, wait)
        # Fresh database time: the stale bound is measured again, then the same pre-send
        # checks as every retry (key, capability, window, deadline, activation).
        last = state.lease.last_attempt_at
        if last is None or (
            (state.lease.db_now - last).total_seconds() < resend.stale_request_bound_s
        ):
            await self._no_resend(journal, plan, state, TAKEOVER_BOUND_NOT_PASSED)
        refusal = await self._send_refusal(tools, plan, state, effective)
        if refusal is not None:
            await self._no_resend(journal, plan, state, refusal)
        if not await self._record(journal, plan, state, state.lease.attempt + 1):
            await self._ownership_lost(plan)
        return await self._attempt_loop(journal, tools, plan, state, effective)

    async def _wait_holding_lease(
        self, journal: OperationJournal, plan: ToolCallPlan, state: _Attempts, wait: float
    ) -> None:
        """Sleep ``wait`` seconds without losing the lease (T2 refuses an expired lease,
        D-3): renew at least every ``LEASE_MARGIN_SECONDS / 2``, and once at the end for
        fresh database time."""
        remaining = wait
        while True:
            chunk = min(remaining, LEASE_MARGIN_SECONDS / 2)
            await self._sleep(chunk)
            remaining -= chunk
            if not await self._record(journal, plan, state, state.lease.attempt):
                await self._ownership_lost(plan)
            if remaining <= 0:
                return

    async def _no_resend(
        self, journal: OperationJournal, plan: ToolCallPlan, state: _Attempts, reason: str
    ) -> NoReturn:
        """Takeover without a resend: nothing is sent; the attempt becomes unknown."""
        await self._alert(ALERT_TAKEOVER_NO_RESEND, {**self._attrs(plan), "reason": reason})
        await self._unknown(journal, plan, state.lease, state.operation, reason)

    async def _attempt_loop(
        self,
        journal: OperationJournal,
        tools: GuardedToolProvider,
        plan: ToolCallPlan,
        state: _Attempts,
        effective: ToolIdempotency,
    ) -> ToolResult:
        call = plan.call
        while True:
            operation = state.operation.model_copy(update={"attempt": state.lease.attempt})
            result, error = await self._send(tools, plan, operation, effective)
            extra: dict[str, str | int] = {
                "operation_id": operation.operation_id,
                "attempt": operation.attempt,
                "idempotency": effective.value,
            }
            if result is not None and result.outcome is ToolOutcome.SUCCESS:
                await self._finish(journal, plan, state.lease, ToolOutcome.SUCCESS, None)
                await self._audit(AuditEventType.TOOL_INVOKED, call, AuditResult.SUCCESS, extra)
                return result
            failure = classify_tool_failure(result=result, error=error)
            extra["failure_class"] = failure.value
            await self._audit(AuditEventType.TOOL_FAILED, call, AuditResult.ERROR, extra)
            if failure is ToolFailureClass.FAILED:
                await self._finish(journal, plan, state.lease, ToolOutcome.ERROR, failure)
                return ToolResult(
                    call_id=call.call_id, outcome=ToolOutcome.ERROR, reason_code=TOOL_REJECTED
                )
            state.uncertain = state.uncertain or failure is ToolFailureClass.UNKNOWN
            if await self._may_retry(tools, plan, state, effective):
                state.retries += 1
                await self._sleep(_backoff(state.retries, self._draw))
                # Fresh DATABASE time (a lease renewal) right before deciding: the window
                # rule is measured on it, then RV-1 activation is re-checked (revocation
                # reaches a running agent through its activation status).
                if not await self._record(journal, plan, state, state.lease.attempt):
                    await self._ownership_lost(plan)
                if await self._send_refusal(tools, plan, state, effective) is None:
                    if not await self._record(journal, plan, state, state.lease.attempt + 1):
                        await self._ownership_lost(plan)
                    continue
            if failure is ToolFailureClass.NOT_EXECUTED and not state.uncertain:
                if result is not None and result.outcome is ToolOutcome.DENIED:
                    await self._finish(journal, plan, state.lease, ToolOutcome.DENIED, failure)
                    return result
                await self._finish(journal, plan, state.lease, ToolOutcome.ERROR, failure)
                return ToolResult(
                    call_id=call.call_id, outcome=ToolOutcome.ERROR, reason_code=TOOL_NOT_EXECUTED
                )
            await self._unknown(journal, plan, state.lease, operation, TOOL_OUTCOME_UNKNOWN)

    async def _may_retry(
        self,
        tools: GuardedToolProvider,
        plan: ToolCallPlan,
        state: _Attempts,
        effective: ToolIdempotency,
        *,
        wait: float | None = None,
    ) -> bool:
        """Before waiting for the next attempt: retry limit (durable attempt count),
        current capability, and whether the wait (``wait``, or the backoff upper bound) and
        one more attempt still fit before the run deadline."""
        if effective is ToolIdempotency.NONE:
            return False
        if state.retries >= min(plan.retry_count, MAX_RETRIES):
            return False
        capability = plan.op.idempotency_capability
        if not self.capability_usable(tools, capability, state.operation.idempotency_key):
            await self._alert(ALERT_CAPABILITY_UNAVAILABLE, self._attrs(plan))
            return False  # N2: expiry or revocation stops retries; nothing is cancelled
        if capability is None:
            return False
        upper = _backoff(state.retries + 1, lambda: 1.0) if wait is None else wait
        return self._before_deadline(plan, upper + plan.timeout_seconds)

    async def _send_refusal(
        self,
        tools: GuardedToolProvider,
        plan: ToolCallPlan,
        state: _Attempts,
        effective: ToolIdempotency,
    ) -> str | None:
        """The checks made on FRESH database time immediately before an attempt is
        recorded as sent (every retry and every takeover resend). ``None``: send."""
        operation = state.operation
        if operation.idempotency_key != tool_idempotency_key(operation.operation_id):
            return SEND_KEY_MISMATCH
        if not self.capability_usable(
            tools, plan.op.idempotency_capability, operation.idempotency_key
        ):
            await self._alert(ALERT_CAPABILITY_UNAVAILABLE, self._attrs(plan))
            return ALERT_CAPABILITY_UNAVAILABLE
        if not self._inside_window(plan, state, effective):
            return SEND_RETENTION_WINDOW
        if not self._before_deadline(plan, plan.timeout_seconds):
            return SEND_DEADLINE
        if not await self._activation_ok():
            return SEND_ACTIVATION_REFUSED
        return None

    @staticmethod
    def _inside_window(plan: ToolCallPlan, state: _Attempts, effective: ToolIdempotency) -> bool:
        """KEYED: no attempt after 80 % of the external retention window, measured in
        database time from the first attempt (D3)."""
        capability = plan.op.idempotency_capability
        if effective is not ToolIdempotency.KEYED:
            return True
        if capability is None:
            return False
        elapsed = (state.lease.db_now - state.lease.first_attempt_at).total_seconds()
        return elapsed < WINDOW_FRACTION * capability.retention_window_s

    async def _activation_ok(self) -> bool:
        if self._verify is None:
            return True
        try:
            await self._verify()
        except ActivationRefusedError:
            return False
        return True

    def _before_deadline(self, plan: ToolCallPlan, seconds: float) -> bool:
        if plan.deadline is None:
            return True
        return self._now() + timedelta(seconds=seconds) < plan.deadline

    async def _record(
        self, journal: OperationJournal, plan: ToolCallPlan, state: _Attempts, attempt: int
    ) -> bool:
        """T2: ``attempt == lease.attempt`` renews the lease (fresh database time);
        ``lease.attempt + 1`` records the next attempt as sent BEFORE it is sent."""
        try:
            lease = await journal.record_attempt(
                plan.security_context,
                plan.run_id,
                plan.call.call_id,
                state.lease,
                attempt,
                plan.timeout_seconds + LEASE_MARGIN_SECONDS,
            )
        except Exception:
            lease = None
        if lease is None:
            return False
        state.lease = lease
        return True

    async def _send(
        self,
        tools: GuardedToolProvider,
        plan: ToolCallPlan,
        operation: ToolOperation,
        effective: ToolIdempotency,
    ) -> tuple[ToolResult | None, BaseException | None]:
        call, sc = plan.call, plan.security_context
        if self._started is not None:
            self._started()
        try:
            if effective is ToolIdempotency.NONE:
                result = await tools.execute(call, sc)
            else:
                result = await asyncio.wait_for(
                    tools.execute_operation(call, sc, operation), plan.timeout_seconds
                )
        except (PanasaRuntimeError, RuntimeObjectLeakError):
            raise  # a leak attempt fails the run; never downgraded to a tool outcome
        except Exception as error:
            return None, error
        if result.call_id != call.call_id:
            raise ToolError()  # provider must echo the call id (LD-1); outcome unknown
        return result, None

    async def _finish(
        self,
        journal: OperationJournal,
        plan: ToolCallPlan,
        lease: AttemptLease,
        outcome: ToolOutcome,
        failure: ToolFailureClass | None,
    ) -> None:
        try:
            await journal.finish_operation(
                plan.security_context, plan.run_id, plan.call.call_id, lease, outcome, failure
            )
        except Exception:
            # The attempt stays "started": the sweep reports it as unknown (safe side).
            await self._alert(ALERT_NOT_FINISHED, self._attrs(plan))

    async def _unknown(
        self,
        journal: OperationJournal,
        plan: ToolCallPlan,
        lease: AttemptLease,
        operation: ToolOperation,
        reason: str,
    ) -> NoReturn:
        """T5, alert, stop the run."""
        try:
            confirmed = await journal.mark_unknown(
                plan.security_context, plan.run_id, plan.call.call_id, lease, reason
            )
        except Exception:
            confirmed = False
        if not confirmed:
            # The attempt stays "started": the sweep opens the item after the lease.
            await self._alert(ALERT_NOT_FINISHED, self._attrs(plan))
        attributes = {**self._attrs(plan), "operation_id": operation.operation_id}
        await self._alert(TOOL_OUTCOME_UNKNOWN, attributes)
        raise ToolError()

    async def _ownership_lost(self, plan: ToolCallPlan) -> NoReturn:
        """Another owner holds the attempt (or ownership could not be confirmed): send
        nothing, mark nothing (it is not ours), stop."""
        await self._alert(ALERT_OWNERSHIP_LOST, self._attrs(plan))
        await self._audit(AuditEventType.TOOL_FAILED, plan.call, AuditResult.ERROR, {})
        raise ToolError()

    # --- the legacy journal path (ToolJournal begin/finish, or none outside production) --

    async def _with_legacy_journal(
        self, journal: ToolJournal | None, tools: GuardedToolProvider, plan: ToolCallPlan
    ) -> ToolResult:
        sc, call = plan.security_context, plan.call
        if journal is not None:
            try:
                owned = await journal.begin(sc, plan.run_id, call, self._now())
            except Exception:
                self.business_state_after_stop = "not_executed"
                await self._audit(AuditEventType.TOOL_DENIED, call, AuditResult.DENIED, {})
                raise ToolError() from None
            if not owned:
                await self._audit(AuditEventType.TOOL_FAILED, call, AuditResult.ERROR, {})
                await self._alert(TOOL_OUTCOME_UNKNOWN, self._attrs(plan))
                raise ToolError()
        none = ToolIdempotency.NONE
        result, error = await self._send(tools, plan, self._operation(plan, none), none)
        if result is not None and result.outcome is ToolOutcome.SUCCESS:
            await self._legacy_finish(journal, plan, ToolOutcome.SUCCESS)
            await self._audit(AuditEventType.TOOL_INVOKED, call, AuditResult.SUCCESS, {})
            return result
        failure = classify_tool_failure(result=result, error=error)
        await self._audit(
            AuditEventType.TOOL_FAILED, call, AuditResult.ERROR, {"failure_class": failure.value}
        )
        if failure is ToolFailureClass.UNKNOWN:
            # F-1: never returned to the model as a definite error. With a journal the
            # attempt stays "started" and the sweep opens its reconciliation item.
            await self._alert(TOOL_OUTCOME_UNKNOWN, self._attrs(plan))
            raise ToolError()
        if result is not None and result.outcome is ToolOutcome.DENIED:
            await self._legacy_finish(journal, plan, ToolOutcome.DENIED)
            return result
        await self._legacy_finish(journal, plan, ToolOutcome.ERROR)
        code = TOOL_REJECTED if failure is ToolFailureClass.FAILED else TOOL_NOT_EXECUTED
        return ToolResult(call_id=call.call_id, outcome=ToolOutcome.ERROR, reason_code=code)

    async def _legacy_finish(
        self, journal: ToolJournal | None, plan: ToolCallPlan, outcome: ToolOutcome
    ) -> None:
        if journal is None:
            return
        try:
            await journal.finish(
                plan.security_context, plan.run_id, plan.call.call_id, outcome, self._now()
            )
        except Exception:
            await self._alert(ALERT_NOT_FINISHED, self._attrs(plan))

    @staticmethod
    def _attrs(plan: ToolCallPlan) -> dict[str, str | int]:
        return {
            "run_id": plan.run_id,
            "call_id": plan.call.call_id,
            "tool_name": plan.call.tool_name,
        }


LOOKUP_NOT_YET_AUTHORITATIVE: Final = "not_yet_authoritative"


def honoured_lookup(
    capability: ToolIdempotencyCapability,
    result: LookupResult | None,
    since_last_attempt_seconds: float,
) -> tuple[Literal["executed", "not_executed", "unknown"], str]:
    """plan §5.6 (D4 as conditionally approved): which lookup answer may be RECORDED as
    definite. Only a side-effect-free lookup that the capability declares authoritative for
    that answer counts; ``not_executed`` additionally needs strong consistency or the
    documented visibility delay to have passed. Everything else is ``unknown``. Recording
    never closes the item (N1) and never continues a run."""
    lookup = capability.lookup
    if lookup is None or not lookup.side_effect_free or result is None:
        return "unknown", "lookup_unavailable"
    if not result.authoritative or result.status == "unknown":
        return "unknown", result.evidence_code
    if result.status not in lookup.authoritative_for:
        return "unknown", "not_authoritative_for_answer"
    if (
        result.status == "not_executed"
        and lookup.consistency == "eventual"
        and since_last_attempt_seconds < lookup.max_visibility_delay_s
    ):
        return "unknown", LOOKUP_NOT_YET_AUTHORITATIVE
    return result.status, result.evidence_code


__all__ = [
    "ALERT_CAPABILITY_UNAVAILABLE",
    "ALERT_NOT_FINISHED",
    "ALERT_OWNERSHIP_LOST",
    "ALERT_TAKEOVER_NO_RESEND",
    "BACKOFF_BASE_SECONDS",
    "BACKOFF_CAP_SECONDS",
    "LEASE_MARGIN_SECONDS",
    "LOOKUP_NOT_YET_AUTHORITATIVE",
    "MAX_RETRIES",
    "WINDOW_FRACTION",
    "ToolCallExecutor",
    "ToolCallPlan",
    "honoured_lookup",
]
