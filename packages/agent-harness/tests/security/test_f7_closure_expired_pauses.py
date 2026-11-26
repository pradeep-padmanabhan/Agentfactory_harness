"""D16F F7 closure: expired paused executions are settled by the existing terminal sweep.

``HarnessExecutionLoop.settle_run`` (RECOVERY principal) gives a paused run whose pause
EXPIRED one durable final state committed with its mandatory final audit event, through the
same atomic finaliser, compare-and-set and deterministic final event id as the F7.2
settlements. No scheduler or service is added: the runtime's terminal sweep calls it."""

from __future__ import annotations

import asyncio
from datetime import timedelta
from typing import Any

import pytest
from panasa_runtime_core.contracts import ReviewStatus, utc_now
from panasa_runtime_core.contracts.security import OperatorScope, PrincipalType, SecurityContext
from panasa_runtime_core.framework import run_state_from_payload
from panasa_runtime_core.testing.builders import make_ctx
from panasa_runtime_core.testing.reference_fakes import InMemoryHITLProvider

from agent_harness.execution import (
    FINALIZED_DATA_KEY,
    REVIEW_EXPIRED,
    SPECIALIST_WAIT_EXPIRED,
    final_event_id,
)
from agent_harness.loop import LoopStatus
from agent_harness.resume_refusal import ResumeRefusedError
from tests.delegation_fixtures import HIGH_SCOPE
from tests.helpers import Clock
from tests.loop_fixtures import Deployment, deployment
from tests.orchestration_fixtures import Orchestra
from tests.security.test_orchestrator_graph import _paused
from tests.security.test_run_interruption import HIGH, JWT

FAR_FUTURE = timedelta(days=3650)


def _recovery(tenant_id: str, agent_id: str) -> SecurityContext:
    return SecurityContext.issue(
        tenant_id=tenant_id,
        agent_id=agent_id,
        principal_id=f"recovery:{agent_id}",
        principal_type=PrincipalType.OPERATOR,
        authenticated_at=utc_now(),
        scopes=(OperatorScope.RUN_RECOVER.value,),
    )


def _finalizing(state: Any, payloads: Any) -> list[list[Any]]:
    """Give an in-memory state the ``RunFinalizer`` capability: compare-and-set first (a
    conflict commits nothing), then the payload and the events, as one step."""
    committed: list[list[Any]] = []

    async def finalize(
        checkpoint: Any, expected_sequence: int, events: Any, payload: bytes | None = None
    ) -> None:
        await state.save(checkpoint, expected_sequence)
        payloads._payloads[checkpoint.payload_ref] = (
            checkpoint.tenant_id,
            checkpoint.agent_id,
            payload,
        )
        committed.append(list(events))

    state.finalize = finalize
    return committed


async def _paused_standard() -> tuple[Deployment, Clock, Any, list[list[Any]], SecurityContext]:
    clock = Clock(utc_now())
    d = await deployment(HIGH, "done", clock=clock, hitl=InMemoryHITLProvider(clock=clock))
    committed = _finalizing(d.state, d.payloads)
    paused = await d.loop.start(d.request(), make_ctx(**JWT))  # type: ignore[union-attr]
    assert paused.status is LoopStatus.PENDING_REVIEW and paused.review_id is not None
    definition = d.runtime.definition.definition  # type: ignore[union-attr]
    return d, clock, paused, committed, _recovery(definition.tenant_id, definition.agent_id)


async def _state(d: Any, run_id: str, ctx: SecurityContext) -> Any:
    checkpoint = await d.state.load(run_id, ctx)
    return run_state_from_payload(await d.payloads.get(ctx, checkpoint.payload_ref))


async def _settle(loop: Any, run_id: str, recovery: SecurityContext, stale: Any) -> str | None:
    result: str | None = await loop.settle_run(run_id, recovery, stale_before=stale)
    return result


def _stale(clock: Clock) -> Any:
    return clock() + FAR_FUTURE  # every checkpoint is older than its lease here


# --- standard human review -------------------------------------------------------------


async def test_an_expired_review_is_settled_failed_with_its_mandatory_final_event() -> None:
    d, clock, paused, committed, recovery = await _paused_standard()
    clock.now += timedelta(hours=25)  # past the 24 h approval timeout
    journal_before = dict(d.journal.attempts)
    code = await _settle(d.loop, paused.run_id, recovery, _stale(clock))
    assert code == REVIEW_EXPIRED
    state = await _state(d, paused.run_id, recovery)
    assert state.execution.status.value == "failed" and state.pending is None
    assert state.data[FINALIZED_DATA_KEY]["status"] == "failed"
    [events] = committed
    [event] = events
    assert event.event_id == final_event_id(
        paused.run_id, state.sequence
    )  # never the pause's own id
    assert event.attributes["reason_code"] == REVIEW_EXPIRED
    earlier = [e.event_id for e in d.audit.events if e is not event]
    assert event.event_id not in earlier  # a store deduplicating by id keeps the settlement
    assert event.attributes["pause_kind"] == "tool_approval"
    assert d.tools.calls == []  # nothing executed
    assert dict(d.journal.attempts) == journal_before  # reconciliation state untouched


async def test_a_pending_review_that_has_not_expired_is_left_paused() -> None:
    d, clock, paused, committed, recovery = await _paused_standard()
    assert await _settle(d.loop, paused.run_id, recovery, _stale(clock)) is None  # type: ignore[union-attr]
    await d.hitl.decide(paused.review_id, ReviewStatus.APPROVED)  # decided in time
    assert await _settle(d.loop, paused.run_id, recovery, _stale(clock)) is None  # type: ignore[union-attr]
    assert committed == []
    done = await d.loop.resume(paused.run_id, paused.review_id, make_ctx(**JWT))  # type: ignore[union-attr]
    assert done.status is LoopStatus.COMPLETED  # the in-time approval proceeds normally


async def test_a_late_approval_never_reactivates_an_expired_run() -> None:
    d, clock, paused, _, recovery = await _paused_standard()
    clock.now += timedelta(hours=25)
    assert await _settle(d.loop, paused.run_id, recovery, _stale(clock)) == REVIEW_EXPIRED  # type: ignore[union-attr]
    await d.hitl.decide(paused.review_id, ReviewStatus.APPROVED)  # after expiry: ignored
    with pytest.raises(ResumeRefusedError):
        await d.loop.resume(paused.run_id, paused.review_id, make_ctx(**JWT))  # type: ignore[union-attr]
    assert d.tools.calls == []
    state = await _state(d, paused.run_id, recovery)
    assert state.execution.status.value == "failed"


async def test_an_approval_not_resumed_before_expiry_is_settled_as_expired() -> None:
    """Approved in time, but nobody resumed before the deadline: the unclaimed approval
    expires (CS-1) and is settled; a resume afterwards is refused."""
    d, clock, paused, _, recovery = await _paused_standard()
    await d.hitl.decide(paused.review_id, ReviewStatus.APPROVED)
    clock.now += timedelta(hours=25)
    assert await _settle(d.loop, paused.run_id, recovery, _stale(clock)) == REVIEW_EXPIRED  # type: ignore[union-attr]
    with pytest.raises(ResumeRefusedError):
        await d.loop.resume(paused.run_id, paused.review_id, make_ctx(**JWT))  # type: ignore[union-attr]
    assert d.tools.calls == []


async def test_concurrent_sweeps_finalize_an_expired_run_exactly_once() -> None:
    d, clock, paused, committed, recovery = await _paused_standard()
    clock.now += timedelta(hours=25)
    codes = await asyncio.gather(
        *(_settle(d.loop, paused.run_id, recovery, _stale(clock)) for _ in range(4))
    )
    assert sorted(codes, key=str) == [None, None, None, REVIEW_EXPIRED]
    assert len(committed) == 1
    # a restarted recovery worker finds the run final and settles nothing
    assert await _settle(d.loop, paused.run_id, recovery, _stale(clock)) is None  # type: ignore[union-attr]


async def test_a_sweep_that_died_after_claiming_is_completed_by_the_next_sweep() -> None:
    d, clock, paused, committed, recovery = await _paused_standard()
    clock.now += timedelta(hours=25)
    real = d.state.finalize

    async def crash(*_: Any, **__: Any) -> None:
        raise ConnectionError("process ended")

    d.state.finalize = crash
    with pytest.raises(ConnectionError):
        await _settle(d.loop, paused.run_id, recovery, _stale(clock))
    d.state.finalize = real  # the review's resume claim was taken; nothing was committed
    assert committed == []
    assert await _settle(d.loop, paused.run_id, recovery, _stale(clock)) == REVIEW_EXPIRED  # type: ignore[union-attr]
    assert len(committed) == 1


async def test_a_resume_racing_the_expiry_sweep_yields_one_final_state() -> None:
    """The review expired; a late resume and the sweep run at once. Exactly one writer
    wins the compare-and-set; the expired decision never executes the tool."""
    d, clock, paused, committed, recovery = await _paused_standard()
    clock.now += timedelta(hours=25)
    results = await asyncio.gather(
        d.loop.resume(paused.run_id, paused.review_id, make_ctx(**JWT)),  # type: ignore[union-attr]
        _settle(d.loop, paused.run_id, recovery, _stale(clock)),  # type: ignore[union-attr]
        return_exceptions=True,
    )
    assert d.tools.calls == []
    state = await _state(d, paused.run_id, recovery)
    assert state.pending is None and state.execution.status.value in ("failed", "completed")
    finals = [e for events in committed for e in events]
    assert len(finals) == 1  # exactly one final state and one final event, whoever won
    if results[1] == REVIEW_EXPIRED:  # the sweep won: the resume was refused
        assert isinstance(results[0], Exception)
        assert finals[0].attributes["reason_code"] == REVIEW_EXPIRED
    else:  # the resume won and ended the run itself (TIMED_OUT never executes the tool)
        assert results[1] is None and not isinstance(results[0], Exception)
        assert "reason_code" not in finals[0].attributes
    assert await _settle(d.loop, paused.run_id, recovery, _stale(clock)) is None  # type: ignore[union-attr]


# --- orchestrator: waiting on specialists ------------------------------------------------


async def test_an_expired_specialist_wait_is_settled_and_never_resumed() -> None:
    o = Orchestra()
    paused, _, tools = await _paused(o)
    assert paused.status is LoopStatus.PENDING_REVIEW  # waiting on specialists
    committed = _finalizing(o.state, o.payloads)
    d = o.loop._runtime.definition.definition  # type: ignore[union-attr]
    recovery = _recovery(d.tenant_id, d.agent_id)
    far = o.loop._runtime.now() + FAR_FUTURE  # type: ignore[union-attr]
    assert await _settle(o.loop, paused.run_id, recovery, far) is None  # the wait is still open
    o.advance(3600 * 26)  # past the wait's deadline (the specialist's 24 h approval window)
    far = o.loop._runtime.now() + FAR_FUTURE  # type: ignore[union-attr]
    code = await o.loop.settle_run(  # type: ignore[union-attr]
        paused.run_id,
        recovery,
        stale_before=o.loop._runtime.now() + FAR_FUTURE,  # type: ignore[union-attr]
    )
    assert code == SPECIALIST_WAIT_EXPIRED
    [events] = committed
    assert events[0].attributes["pause_kind"] == "waiting_on_specialists"
    with pytest.raises(ResumeRefusedError):
        await o.loop.resume_specialists(paused.run_id, o.ctx(HIGH_SCOPE))  # type: ignore[union-attr]
    assert tools.calls == []  # the specialist's approval-gated tool never ran
    assert await _settle(o.loop, paused.run_id, recovery, far) is None  # exactly once
