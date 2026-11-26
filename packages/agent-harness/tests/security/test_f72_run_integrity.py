"""D16F F7.2 run integrity in the Harness (P0-1, P0-3, P0-4, P1-6).

- A result leaves the Harness only after the final authorisation check AND the confirmed
  commit of the run's final state with its mandatory audit event (``RunFinalizer``, one
  transaction) or, without a finaliser, the confirmed mandatory audit write. Otherwise:
  ``RunInterruptedError`` (never retry-safe after the side-effect boundary), F72-D5.
- A mandatory event of the request that could not be committed blocks a successful
  response (``audit_incomplete``).
- Orchestrator specialist resume and cancellation run inside the interruption handling.
- ``may_resend`` is the single resend rule; a fenced worker never uses its result.
- Tool audit events are attributable (run id, tool call id) and correlated (request id).

The real-database atomicity of ``finalize`` is proven in ``providers-postgres``
(``test_f72_reserve_and_finalize``); here the Harness's use of it is checked."""

import asyncio
from typing import Any

import pytest
from panasa_runtime_core.contracts import AuditEvent, ReviewStatus
from panasa_runtime_core.contracts.audit import AuditUnavailableError, RequiredAuditSink
from panasa_runtime_core.contracts.state import CheckpointConflictError, RunFinalizer
from panasa_runtime_core.contracts.tool_idempotency import ToolFailureClass
from panasa_runtime_core.errors import DependencyUnavailableError
from panasa_runtime_core.framework import run_state_from_payload
from panasa_runtime_core.testing.builders import make_ctx

from agent_harness import tool_execution
from agent_harness.audit_integrity import (
    MANDATORY_AUDIT_FAILURES,
    audit_scope,
    valid_correlation_id,
)
from agent_harness.errors import ActivationRefusedError, RunInterruptedError
from agent_harness.execution import FINALIZED_DATA_KEY, final_event_id
from agent_harness.loop import LoopStatus, ModelReply
from agent_harness.resume_refusal import ResumeRefusedError
from agent_harness.tool_execution import may_resend
from tests.delegation_fixtures import HIGH_SCOPE
from tests.loop_fixtures import Deployment, deployment, tool_call
from tests.orchestration_fixtures import Orchestra
from tests.security.test_orchestrator_graph import _paused
from tests.security.test_run_interruption import HIGH, JWT, _failing_quota, _with_status

LOOKUP = ModelReply(tool_calls=(tool_call("lookup", "c1"),))


class RequiredSink:
    """An audit sink offering the mandatory path; fails for the chosen event types."""

    def __init__(self, fail: set[str] | None = None) -> None:
        self.events: list[AuditEvent] = []
        self.required: list[AuditEvent] = []
        self.fail = fail or set()

    async def write(self, event: AuditEvent) -> None:
        self.events.append(event)

    async def write_required(self, event: AuditEvent) -> None:
        if event.event_type.value in self.fail:
            raise AuditUnavailableError()
        self.required.append(event)
        self.events.append(event)

    def types(self) -> list[str]:
        return [e.event_type.value for e in self.events]


class FinalizingState:
    """The deployment's in-memory state with the ``RunFinalizer`` capability: the final
    checkpoint and its events are applied together or not at all (here: one call)."""

    def __init__(self, inner: Any, sink: RequiredSink, payloads: Any) -> None:
        self.inner = inner
        self.sink = sink
        self.payloads = payloads
        self.finalized: list[tuple[Any, int, list[AuditEvent], bytes | None]] = []
        self.fail: BaseException | None = None

    async def save(self, checkpoint: Any, expected_sequence: int | None) -> None:
        await self.inner.save(checkpoint, expected_sequence)

    async def load(self, run_id: str, security_context: Any) -> Any:
        return await self.inner.load(run_id, security_context)

    async def finalize(
        self,
        checkpoint: Any,
        expected_sequence: int,
        events: Any,
        payload: bytes | None = None,
    ) -> None:
        if self.fail is not None:
            raise self.fail
        await self.inner.save(checkpoint, expected_sequence)  # CAS first: conflict -> nothing
        self.finalized.append((checkpoint, expected_sequence, list(events), payload))
        self.sink.events.extend(events)


def _with(d: Deployment, *, fail: set[str] | None = None, finalizer: bool = False) -> Any:
    sink = RequiredSink(fail)
    d.audit = sink  # type: ignore[assignment]
    state: Any = None
    if finalizer:
        state = FinalizingState(d.state, sink, d.payloads)
        d.state = state  # type: ignore[assignment]
    assert d.runtime is not None
    d.loop = d.make_loop(d.runtime)
    return sink, state


def _invoked(sink: RequiredSink) -> list[dict[str, Any]]:
    return [dict(e.attributes) for e in sink.events if e.event_type.value == "agent.invoked"]


def test_the_doubles_offer_the_new_capabilities() -> None:
    assert isinstance(RequiredSink(), RequiredAuditSink)
    assert isinstance(FinalizingState(None, RequiredSink(), None), RunFinalizer)


# --- P0-1: no unaudited success ----------------------------------------------------------


async def test_a_completed_run_is_released_only_after_its_final_event_is_committed() -> None:
    d = await deployment(LOOKUP, "done")
    sink, _ = _with(d)
    result = await d.loop.start(d.request(), make_ctx())  # type: ignore[union-attr]
    assert result.status is LoopStatus.COMPLETED
    final = [e for e in sink.required if e.event_type.value == "agent.invoked"]
    assert len(final) == 1 and final[0].attributes["status"] == "completed"
    assert final[0].event_id.startswith(f"agent-invoked-final-{result.run_id}-")


async def test_an_uncommitted_final_event_never_releases_the_response_after_a_tool() -> None:
    d = await deployment(LOOKUP, "done")
    _with(d, fail={"agent.invoked"})
    before = MANDATORY_AUDIT_FAILURES.mandatory_failed
    with pytest.raises(RunInterruptedError) as raised:
        await d.loop.start(d.request(), make_ctx())  # type: ignore[union-attr]
    error = raised.value
    assert error.side_effects_possible is True and error.retryable is False
    assert error.cause_code == "audit_unavailable" and error.run_id is not None
    assert [c.tool_name for c in d.tools.calls] == ["lookup"]  # executed once, never again
    assert MANDATORY_AUDIT_FAILURES.mandatory_failed > before
    assert "audit_delivery_failed" in [code for code, _ in d.alerts.alerts]


async def test_an_uncommitted_final_event_before_any_side_effect_is_retry_safe() -> None:
    d = await deployment("done")
    _with(d, fail={"agent.invoked"})
    with pytest.raises(RunInterruptedError) as raised:
        await d.loop.start(d.request(), make_ctx())  # type: ignore[union-attr]
    assert raised.value.side_effects_possible is False and raised.value.retryable is True


async def test_a_lost_mandatory_tool_event_blocks_the_success_and_is_recorded() -> None:
    """The final commit succeeds but records ``audit_incomplete``; the response is not
    released (F72-D5)."""
    d = await deployment(LOOKUP, "done")
    sink, _ = _with(d, fail={"tool.invoked"})
    with pytest.raises(RunInterruptedError) as raised:
        await d.loop.start(d.request(), make_ctx())  # type: ignore[union-attr]
    assert raised.value.cause_code == "audit_incomplete"
    assert raised.value.side_effects_possible is True
    [final] = [a for a in _invoked(sink) if a.get("reason_code") == "audit_incomplete"]
    assert final["status"] == "interrupted"


# --- P0-1: atomic final state + audit through a RunFinalizer ------------------------------


async def test_the_final_state_and_event_are_committed_together() -> None:
    d = await deployment(LOOKUP, "done")
    sink, state = _with(d, finalizer=True)
    result = await d.loop.start(d.request(), make_ctx())  # type: ignore[union-attr]
    assert result.status is LoopStatus.COMPLETED
    [(checkpoint, expected, events, payload)] = state.finalized
    assert checkpoint.sequence == expected + 1
    assert [e.event_id for e in events] == [final_event_id(result.run_id, expected)]
    assert payload is not None
    final = run_state_from_payload(payload)
    assert final.data[FINALIZED_DATA_KEY]["status"] == "completed"
    assert final.sequence == checkpoint.sequence
    assert not [e for e in sink.required if e.event_type.value == "agent.invoked"]


async def test_a_finalizer_store_failure_never_releases_the_response() -> None:
    d = await deployment(LOOKUP, "done")
    _, state = _with(d, finalizer=True)
    state.fail = ConnectionError("connection_budget_exhausted")
    with pytest.raises(RunInterruptedError) as raised:
        await d.loop.start(d.request(), make_ctx())  # type: ignore[union-attr]
    assert raised.value.cause_code == "audit_unavailable"
    assert raised.value.retryable is False
    assert "run_finalization_failed" in [code for code, _ in d.alerts.alerts]


async def test_a_finalize_conflict_falls_back_to_the_mandatory_audit_path() -> None:
    d = await deployment(LOOKUP, "done")
    sink, state = _with(d, finalizer=True)
    state.fail = CheckpointConflictError()
    result = await d.loop.start(d.request(), make_ctx())  # type: ignore[union-attr]
    assert result.status is LoopStatus.COMPLETED
    assert [
        e.attributes["status"] for e in sink.required if e.event_type.value == "agent.invoked"
    ] == ["completed"]


async def test_a_withheld_response_is_finalized_as_failed() -> None:
    """F71-D9 + F7.2: the withheld run's final state (status failed) and its
    ``response_withheld`` event are committed together; the response never leaves."""
    d = await deployment()
    sink = RequiredSink()
    d.audit = sink  # type: ignore[assignment]
    state = FinalizingState(d.state, sink, d.payloads)
    d.state = state  # type: ignore[assignment]
    loop, status = await _with_status(d)

    def final(_: Any) -> ModelReply:
        status.revoked = True
        return ModelReply(text="secret answer")

    d.model.replies = [final]
    with pytest.raises(ActivationRefusedError):
        await loop.start(d.request(), make_ctx())
    [(_, _, events, payload)] = state.finalized
    assert events[0].attributes["reason_code"] == "response_withheld"
    assert events[0].attributes["status"] == "failed"
    assert payload is not None
    final_state = run_state_from_payload(payload)
    assert final_state.execution.status.value == "failed"
    assert final_state.data[FINALIZED_DATA_KEY]["status"] == "failed"
    assert "secret answer" not in str([e.model_dump() for e in sink.events])


# --- P1-6: attribution and correlation ----------------------------------------------------


async def test_tool_events_carry_run_and_tool_call_ids_and_one_correlation_id() -> None:
    d = await deployment(LOOKUP, "done")
    sink, _ = _with(d)
    with audit_scope("cor-test-0001-abcdef"):
        result = await d.loop.start(d.request(), make_ctx())  # type: ignore[union-attr]
    [invoked] = [e for e in sink.events if e.event_type.value == "tool.invoked"]
    assert invoked.attributes["run_id"] == result.run_id
    assert invoked.attributes["tool_call_id"] == "c1"
    assert {e.request_id for e in sink.events} == {"cor-test-0001-abcdef"}
    assert {e.tenant_id for e in sink.events} == {"tenant-a"}


async def test_a_request_without_a_correlation_id_gets_a_generated_one() -> None:
    d = await deployment("done")
    sink, _ = _with(d)
    await d.loop.start(d.request(), make_ctx())  # type: ignore[union-attr]
    ids = {e.request_id for e in sink.events}
    assert len(ids) == 1 and next(iter(ids)).startswith("cor-")  # type: ignore[union-attr]


@pytest.mark.parametrize(
    ("value", "valid"),
    [
        ("cor-12345678", True),
        ("A.b_c-1234", True),
        ("short", False),
        ("x" * 65, False),
        ("has space here", False),
        ("ünïcödé-1234", False),
        ("value\nwith-newline", False),
        (None, False),
    ],
)
def test_correlation_ids_are_validated(value: str | None, valid: bool) -> None:
    chosen = valid_correlation_id(value)
    assert (chosen is not None) is valid
    assert chosen is None or chosen == value  # never altered, only accepted or refused


# --- P0-4: the single resend rule ---------------------------------------------------------


@pytest.mark.parametrize("failure", list(ToolFailureClass))
@pytest.mark.parametrize("uncertain", [False, True])
def test_may_resend_only_after_a_definite_not_executed(
    failure: ToolFailureClass, uncertain: bool
) -> None:
    expected = failure is ToolFailureClass.NOT_EXECUTED and not uncertain
    assert may_resend(failure, uncertain) is expected


async def test_a_fenced_worker_never_uses_its_result(monkeypatch: pytest.MonkeyPatch) -> None:
    """Its lease renewal is refused while the request is in flight (taken over or fenced by
    the sweep): the request is not cancelled, but its result is never used, nothing is
    finished by it and the run stops."""
    from tests.security.test_tool_idempotency import keyed

    monkeypatch.setattr(tool_execution, "LEASE_MARGIN_SECONDS", 0.02)
    d = await keyed(["ok"])

    class SlowTools(type(d.tools)):  # type: ignore[misc]
        async def execute_operation(self, call: Any, sc: Any, operation: Any) -> Any:
            await asyncio.sleep(0.1)  # several renewal periods
            return await super().execute_operation(call, sc, operation)

    journal = d.journal
    original = journal.record_attempt

    async def refuse_renewal(
        sc: Any, run_id: str, call_id: str, lease: Any, attempt: int, s: float
    ) -> Any:
        if attempt == lease.attempt:
            return None  # fenced: the renewal is refused
        return await original(sc, run_id, call_id, lease, attempt, s)

    journal.record_attempt = refuse_renewal  # type: ignore[method-assign]
    d.tools = SlowTools(d.system)
    d.loop = d.make_loop(d.runtime)
    result = await d.loop.start(d.request(), make_ctx())
    assert result.status is LoopStatus.FAILED
    assert len(d.system.received) == 1  # sent once, never again
    assert tool_execution.ALERT_OWNERSHIP_LOST in [c for c, _ in d.alerts.alerts]
    assert len(d.model.requests) == 1  # the fenced result never reached the model
    assert "finished:success" not in list(d.journal.attempts.values())


# --- P0-3: orchestrator resume and cancellation are interruption-aware ---------------------


async def test_specialist_resume_failing_before_the_boundary_is_retry_safe() -> None:
    o = Orchestra()
    paused, child, _ = await _paused(o)
    await o.specialists["payer"].hitl.decide(child["child_review_id"], ReviewStatus.APPROVED)
    assert o.waits is not None
    original = o.waits.get_wait

    async def down(*_: Any, **__: Any) -> Any:
        raise ConnectionError("connection_budget_exhausted")

    o.waits.get_wait = down  # type: ignore[method-assign]
    with pytest.raises(RunInterruptedError) as raised:
        await o.loop.resume_specialists(paused.run_id, o.ctx(HIGH_SCOPE))  # type: ignore[union-attr]
    assert raised.value.side_effects_possible is False and raised.value.retryable is True
    o.waits.get_wait = original  # type: ignore[method-assign]
    done = await o.loop.resume_specialists(paused.run_id, o.ctx(HIGH_SCOPE))  # type: ignore[union-attr]
    assert done.status is LoopStatus.COMPLETED  # the safe retry succeeds, exactly once


async def test_specialist_resume_failing_after_the_claim_is_never_retry_safe() -> None:
    o = Orchestra()
    paused, child, tools = await _paused(o)
    await o.specialists["payer"].hitl.decide(child["child_review_id"], ReviewStatus.APPROVED)
    assert o.waits is not None
    original = o.waits.claim_wait

    async def claim_then_fail(*args: Any, **kwargs: Any) -> Any:
        assert await original(*args, **kwargs)
        raise ConnectionError("connection_budget_exhausted")  # claim consumed, then lost

    o.waits.claim_wait = claim_then_fail  # type: ignore[method-assign]
    with pytest.raises(RunInterruptedError) as raised:
        await o.loop.resume_specialists(paused.run_id, o.ctx(HIGH_SCOPE))  # type: ignore[union-attr]
    assert raised.value.side_effects_possible is True and raised.value.retryable is False
    assert raised.value.run_id == paused.run_id
    assert [c.tool_name for c in tools.calls] == ["wire_transfer"]  # the specialist ran once
    o.waits.claim_wait = original  # type: ignore[method-assign]
    with pytest.raises(ResumeRefusedError):  # the consumed claim is never taken twice
        await o.loop.resume_specialists(paused.run_id, o.ctx(HIGH_SCOPE))  # type: ignore[union-attr]
    assert len(tools.calls) == 1  # never executed again


async def test_a_dependency_refusal_after_the_status_poll_is_an_interruption() -> None:
    """F7.1 R-3b: a dependency refusal after the specialist STATUS request (which may resume
    the specialist) is never reported as retry-safe backpressure."""
    o = Orchestra()
    paused, child, _ = await _paused(o)
    await o.specialists["payer"].hitl.decide(child["child_review_id"], ReviewStatus.APPROVED)
    assert o.waits is not None

    async def refuse(*_: Any, **__: Any) -> Any:
        raise DependencyUnavailableError()

    o.waits.settle_wait = refuse  # type: ignore[method-assign]
    with pytest.raises(RunInterruptedError) as raised:
        await o.loop.resume_specialists(paused.run_id, o.ctx(HIGH_SCOPE))  # type: ignore[union-attr]
    assert raised.value.retryable is False
    assert raised.value.cause_code == "dependency_unavailable"


async def test_cancellation_failing_after_a_specialist_cancel_is_never_retry_safe() -> None:
    o = Orchestra()
    paused, _, _ = await _paused(o)
    assert o.waits is not None

    async def down(*_: Any, **__: Any) -> Any:
        raise ConnectionError("connection_budget_exhausted")

    o.waits.cancel_wait = down  # type: ignore[method-assign]
    with pytest.raises(RunInterruptedError) as raised:
        await o.loop.cancel(paused.run_id, o.ctx(HIGH_SCOPE))  # type: ignore[union-attr]
    assert raised.value.side_effects_possible is True and raised.value.retryable is False


# --- F72-D2: the outbox path can trigger behind a confirming primary ------------------------


async def test_the_outbox_receives_an_event_the_primary_could_not_confirm() -> None:
    """F7.1 defect: the primary's best-effort ``write`` never raises, so the fallback could
    never trigger. Behind a ``RequiredAuditSink`` the unconfirmed event reaches the outbox and
    an alert names the deferral; nothing is claimed beyond that (F72-D2)."""
    from panasa_runtime_core.contracts import AuditEventType, AuditResult, utc_now

    from agent_harness.revocation import GuaranteedAuditSink

    class Outbox:
        def __init__(self) -> None:
            self.queued: list[Any] = []

        async def enqueue(self, event: Any) -> None:
            self.queued.append(event)

    class Alerts:
        def __init__(self) -> None:
            self.codes: list[str] = []

        async def raise_alert(self, code: str, attributes: dict[str, str | int]) -> None:
            self.codes.append(code)

    primary, outbox, alerts = RequiredSink(fail={"subject_key.revoked"}), Outbox(), Alerts()
    event = AuditEvent(
        event_id="evt-revoked-1",
        timestamp=utc_now(),
        tenant_id="tenant-a",
        agent_id="agent-a",
        event_type=AuditEventType.SUBJECT_KEY_REVOKED,
        principal_id="operator-1",
        action="subject_key.revoke",
        resource="subject_key:v1",
        result=AuditResult.SUCCESS,
    )
    await GuaranteedAuditSink(primary, outbox, alerts).write(event)
    assert [e.event_id for e in outbox.queued] == ["evt-revoked-1"]
    assert alerts.codes == ["audit_delivery_deferred"]


# --- durable run identity before any external side effect --------------------------------


async def test_no_tool_is_sent_before_the_run_identity_is_durable() -> None:
    """The engine saves the run's first checkpoint (its durable identity: run, tenant, agent,
    definition, subject binding) before any step runs. If that save fails, nothing was sent
    and the refusal is retry-safe."""
    d = await deployment(LOOKUP, "done")
    original = d.state.save

    async def first_save_fails(checkpoint: Any, expected: int | None) -> None:
        if expected is None:
            raise ConnectionError("connection_budget_exhausted")
        await original(checkpoint, expected)

    d.state.save = first_save_fails  # type: ignore[method-assign]
    with pytest.raises(RunInterruptedError) as raised:
        await d.loop.start(d.request(), make_ctx())  # type: ignore[union-attr]
    assert raised.value.side_effects_possible is False and raised.value.retryable is True
    assert d.tools.calls == [] and d.journal.attempts == {}


async def test_a_refusal_before_the_boundary_is_recorded_best_effort() -> None:
    """Nothing of the run executed: the interruption event never waits on the critical
    reserve (it is written through the best-effort path); after the boundary it is mandatory."""
    d = await deployment(LOOKUP, "done")
    sink, _ = _with(d)

    async def down(*_: Any, **__: Any) -> Any:
        raise ConnectionError("connection_budget_exhausted")

    d.quota.check = down  # type: ignore[method-assign]
    with pytest.raises(RunInterruptedError) as raised:
        await d.loop.start(d.request(), make_ctx())  # type: ignore[union-attr]
    assert raised.value.side_effects_possible is False
    interrupted = [a for a in _invoked(sink) if a.get("status") == "interrupted"]
    assert len(interrupted) == 1
    assert not [e for e in sink.required if e.attributes.get("status") == "interrupted"]


# --- D16F F7 closure: mandatory audit for every ADMITTED run --------------------------------


def _required_interruptions(events: list[AuditEvent]) -> list[dict[str, Any]]:
    return [dict(e.attributes) for e in events if e.attributes.get("status") == "interrupted"]


async def test_an_admitted_run_failing_before_any_external_operation_is_mandatory_audit() -> None:
    """A resume loaded the run's durable checkpoint (admitted) and failed before its claim:
    still retry-safe, nothing executed, but the interruption goes through the MANDATORY path:
    absence of side effects never downgrades an admitted run's audit."""
    d = await deployment(HIGH, "done")
    sink, _ = _with(d)
    paused = await d.loop.start(d.request(), make_ctx(**JWT))  # type: ignore[union-attr]
    assert paused.status is LoopStatus.PENDING_REVIEW and paused.review_id is not None
    await d.hitl.decide(paused.review_id, ReviewStatus.APPROVED)
    healthy = d.quota.check
    _failing_quota(d)
    with pytest.raises(RunInterruptedError) as raised:
        await d.loop.resume(paused.run_id, paused.review_id, make_ctx(**JWT))  # type: ignore[union-attr]
    assert raised.value.side_effects_possible is False and raised.value.retryable is True
    required = _required_interruptions(sink.required)
    assert len(required) == 1 and required[0]["run_id"] == paused.run_id
    assert d.tools.calls == []
    d.quota.check = healthy  # type: ignore[method-assign]
    done = await d.loop.resume(paused.run_id, paused.review_id, make_ctx(**JWT))  # type: ignore[union-attr]
    assert done.status is LoopStatus.COMPLETED  # the claim was kept; the safe retry succeeds


async def test_a_request_refused_before_admission_stays_best_effort() -> None:
    """The first checkpoint was never saved: no durable run exists, so the refusal is recorded
    best effort and never waits on the critical reserve."""
    d = await deployment(LOOKUP, "done")
    sink, _ = _with(d)
    original = d.state.save

    async def first_save_fails(checkpoint: Any, expected: int | None) -> None:
        if expected is None:
            raise ConnectionError("connection_budget_exhausted")
        await original(checkpoint, expected)

    d.state.save = first_save_fails  # type: ignore[method-assign]
    with pytest.raises(RunInterruptedError):
        await d.loop.start(d.request(), make_ctx())  # type: ignore[union-attr]
    assert len(_required_interruptions(sink.events)) == 1
    assert _required_interruptions(sink.required) == []


async def test_an_admitted_specialist_resume_failing_before_the_boundary_is_mandatory() -> None:
    """Orchestrator: the specialist resume loaded the run's durable checkpoint (admitted) and
    failed before its boundary: retry-safe, and the interruption is mandatory audit."""
    o = Orchestra()
    paused, child, _ = await _paused(o)
    await o.specialists["payer"].hitl.decide(child["child_review_id"], ReviewStatus.APPROVED)
    required: list[AuditEvent] = []

    async def write_required(event: AuditEvent) -> None:
        required.append(event)
        await o.audit.write(event)

    o.audit.write_required = write_required  # type: ignore[attr-defined]
    assert o.waits is not None

    async def down(*_: Any, **__: Any) -> Any:
        raise ConnectionError("connection_budget_exhausted")

    o.waits.get_wait = down  # type: ignore[method-assign]
    with pytest.raises(RunInterruptedError) as raised:
        await o.loop.resume_specialists(paused.run_id, o.ctx(HIGH_SCOPE))  # type: ignore[union-attr]
    assert raised.value.retryable is True
    assert len(_required_interruptions(required)) == 1
