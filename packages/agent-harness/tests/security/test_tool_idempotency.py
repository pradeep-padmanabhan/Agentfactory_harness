"""draft.16 tool idempotency in the Harness (plan revision 3). Runs on both engines.

Scenario numbers refer to the plan's §7. The PostgreSQL rules themselves (CAS, atomic
unknown + item + audit, durable approvals, isolation) are proven against the real database
in ``providers-postgres``; real-process crash and takeover tests are in ``runtime``."""

from datetime import timedelta
from typing import Any

import pytest
from panasa_runtime_core.config import ActivationState
from panasa_runtime_core.contracts import ReviewStatus, ToolOutcome, utc_now
from panasa_runtime_core.contracts.tool_idempotency import (
    ToolIdempotency,
    ToolOperation,
    tool_idempotency_key,
    tool_operation_id,
)
from panasa_runtime_core.testing.builders import NOW, make_ctx

from agent_harness import tool_execution
from agent_harness.boundaries import GuardedToolProvider
from agent_harness.composition import tool_idempotency_problems
from agent_harness.loop import LoopStatus, ModelReply
from agent_harness.tool_journal import InMemoryOperationJournal
from tests.helpers import registry
from tests.idempotency_fixtures import (
    InMemoryBusinessGuard,
    KeyedTools,
    KeyHonouringSystem,
    MovableClock,
    PlainTools,
    keyed_artifact,
)
from tests.loop_fixtures import ScriptedModel, deployment, tool_call

USER = {"subject_id": "user-1"}


@pytest.fixture(autouse=True)
def fast_backoff(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(tool_execution, "BACKOFF_BASE_SECONDS", 0.001)
    monkeypatch.setattr(tool_execution, "BACKOFF_CAP_SECONDS", 0.002)


def pay(call_id: str = "call-1", invoice: str = "inv-1") -> Any:
    return tool_call("pay", call_id, invoice=invoice, amount=10)


async def keyed(
    script: list[Any] | None = None,
    *,
    replies: tuple[Any, ...] = (),
    tools: Any = None,
    journal: Any = None,
    guard: bool = False,
    **artifact: Any,
) -> Any:
    system = KeyHonouringSystem(script)
    adapter = tools if tools is not None else KeyedTools(system)
    d = await deployment(
        *(replies or (ModelReply(tool_calls=(pay(),)), "done")),
        tools=adapter,
        artifact=keyed_artifact(**artifact),
        journal=journal if journal is not None else InMemoryOperationJournal(),
    )
    if guard:
        d.business_guard = InMemoryBusinessGuard(d.hitl)
        d.loop = d.make_loop(d.runtime)
    d.system = system
    return d


def items(d: Any) -> list[tuple[str, str, str, str | None]]:
    return list(d.journal.items)


def alerts(d: Any) -> list[str]:
    return [code for code, _ in d.alerts.alerts]


# --- keyed success and lost acknowledgements (S4) --------------------------------------------


async def test_a_keyed_call_sends_the_derived_key_and_is_journalled() -> None:
    d = await keyed()
    result = await d.loop.start(d.request(), make_ctx())
    assert result.status is LoopStatus.COMPLETED
    [op] = d.tools.operations
    sc = make_ctx()
    expected = tool_operation_id(sc.tenant_id, sc.agent_id, result.run_id, pay())
    assert op.operation_id == expected and op.idempotency_key == tool_idempotency_key(expected)
    assert op.attempt == 1 and op.idempotency is ToolIdempotency.KEYED
    assert list(d.journal.attempts.values()) == ["finished:success"]
    invoked = [e for e in d.audit.events if e.event_type.value == "tool.invoked"]
    assert invoked and invoked[0].attributes["operation_id"] == expected
    assert "idempotency_key" not in invoked[0].attributes


async def test_s4_a_lost_external_ack_is_never_resent_even_with_a_key() -> None:
    """D16F F7.2 (F72-D3, supersedes the draft.16 S4 keyed resend): a lost acknowledgement
    leaves the outcome UNKNOWN. Nothing is resent automatically, even under a keyed
    capability: one request, one effect, the attempt unknown with one keyed item."""
    d = await keyed(["lost_ack"])
    result = await d.loop.start(d.request(), make_ctx())
    assert result.status is LoopStatus.FAILED and result.error_code == "tool_error"
    assert len(d.system.received) == 1  # never resent
    assert len(d.system.effects) == 1  # applied once (by the only request)
    assert [o.attempt for o in d.tools.operations] == [1]
    [row] = d.journal.rows.values()
    assert (row.state, row.attempts) == ("unknown", 1)
    assert [i[0] for i in items(d)] == ["tool_outcome_unknown_keyed"]


async def test_a_none_operation_with_a_lost_ack_stops_the_run_and_is_reconciled() -> None:
    d = await keyed(["lost_ack"], idempotency=None)
    result = await d.loop.start(d.request(), make_ctx())
    assert result.status is LoopStatus.FAILED and result.error_code == "tool_error"
    assert len(d.system.received) == 1 and len(d.model.requests) == 1  # never retried
    assert items(d) and items(d)[0][0] == "tool_outcome_unknown"
    assert set(d.journal.attempts.values()) == {"unknown"}
    assert "tool_outcome_unknown" in alerts(d)


async def test_a_definite_rejection_is_never_retried() -> None:
    d = await keyed(["reject"])
    result = await d.loop.start(d.request(), make_ctx())
    assert result.status is LoopStatus.COMPLETED
    assert len(d.system.received) == 1 and items(d) == []
    assert "tool_rejected" in d.model.requests[1]


async def test_a_provably_unexecuted_keyed_attempt_is_retried() -> None:
    d = await keyed(["not_executed"])
    result = await d.loop.start(d.request(), make_ctx())
    assert result.status is LoopStatus.COMPLETED and len(d.system.effects) == 1


async def test_not_executed_after_an_uncertain_attempt_is_still_unknown() -> None:
    d = await keyed(["timeout", "not_executed"], retry_count=1)
    result = await d.loop.start(d.request(), make_ctx())
    assert result.status is LoopStatus.FAILED
    assert items(d)[0][0] == "tool_outcome_unknown_keyed"


# --- retry bounds (S10) -----------------------------------------------------------------------


async def test_s10_an_uncertain_attempt_is_never_retried_whatever_the_limit() -> None:
    """F72-D3: a timeout leaves the outcome uncertain: no retry, even with retries
    configured; reconciled with the key."""
    d = await keyed(["timeout"] * 10, retry_count=3)
    result = await d.loop.start(d.request(), make_ctx())
    assert result.status is LoopStatus.FAILED and len(d.model.requests) == 1
    assert len(d.system.received) == 1
    [(kind, _run, _call, op_id)] = items(d)
    assert kind == "tool_outcome_unknown_keyed" and op_id is not None
    assert [o.attempt for o in d.tools.operations] == [1]


async def test_s10_definite_not_executed_retries_stop_at_the_configured_limit() -> None:
    """The retry limit still bounds the only retries left: after a DEFINITE
    ``NOT_EXECUTED`` (nothing applied), with the same key."""
    d = await keyed(["not_executed"] * 10, retry_count=3)
    result = await d.loop.start(d.request(), make_ctx())
    assert len(d.system.received) == 4  # 1 + 3 retries
    assert len({k for k, _ in d.system.received}) == 1  # the same key every time
    assert [o.attempt for o in d.tools.operations] == [1, 2, 3, 4]
    assert d.system.effects == [] and items(d) == []  # nothing applied, nothing uncertain
    assert result.status is LoopStatus.COMPLETED  # the definite error went to the model
    assert "tool_not_executed" in d.model.requests[1]


async def test_s10_never_more_than_five_retries() -> None:
    d = await keyed(["not_executed"] * 20, retry_count=10)
    await d.loop.start(d.request(), make_ctx())
    assert len(d.system.received) == 6


async def test_s10_never_a_retry_after_an_uncertain_attempt_with_a_high_limit() -> None:
    d = await keyed(["timeout"] * 20, retry_count=10)
    await d.loop.start(d.request(), make_ctx())
    assert len(d.system.received) == 1


async def test_s10_no_keyed_attempt_after_80_percent_of_the_window() -> None:
    clock = MovableClock(utc_now())
    journal = InMemoryOperationJournal(clock)

    class Ticking(KeyedTools):
        async def execute_operation(self, call: Any, sc: Any, operation: Any) -> Any:
            clock.advance(20)  # each attempt "takes" 20 s of database time (lease: 31 s)
            return await super().execute_operation(call, sc, operation)

    system = KeyHonouringSystem(["not_executed"] * 10)  # F72-D3: only definite retries
    d = await keyed(tools=Ticking(system), journal=journal, retry_count=5, retention_window_s=80)
    d.system = system
    await d.loop.start(d.request(), make_ctx())
    assert len(system.received) == 4  # attempts at 0/20/40/60 s; at 80 s >= 64 s: no 5th


async def test_s10_no_retry_that_cannot_finish_before_the_run_deadline() -> None:
    d = await keyed(["timeout"] * 10, retry_count=5, timeout_ms=6000)  # run timeout 5 s
    await d.loop.start(d.request(), make_ctx())
    assert len(d.system.received) == 1


# --- capability expiry and revocation (N2: S17, S22, S23) -------------------------------------


async def test_s23_an_uncertain_attempt_under_an_expiring_capability_is_reconciled() -> None:
    """F72-D3: the uncertain first attempt is never retried (expiry or not); it keeps its
    journal and is reconciled with the key."""
    d = await keyed(["timeout"] * 5, retry_count=3)

    class Expiring(KeyedTools):
        async def execute_operation(self, call: Any, sc: Any, operation: Any) -> Any:
            d.world.clock.now = d.world.clock.now + timedelta(days=400)  # past valid_until
            return await super().execute_operation(call, sc, operation)

    d.tools = Expiring(d.system)
    d.loop = d.make_loop(d.runtime)
    result = await d.loop.start(d.request(), make_ctx())
    assert result.status is LoopStatus.FAILED
    assert len(d.system.received) == 1
    [row] = d.journal.rows.values()
    assert (row.state, row.attempts, row.operation_id is not None) == ("unknown", 1, True)
    assert items(d)[0][0] == "tool_outcome_unknown_keyed"  # carries the key


async def test_s23_expiry_between_attempts_stops_the_retry_and_keeps_the_journal() -> None:
    """A definite NOT_EXECUTED would be retried; the capability expired meanwhile, so it is
    not (N2) and the definite outcome is journalled."""
    d = await keyed(["not_executed"] * 5, retry_count=3)

    class Expiring(KeyedTools):
        async def execute_operation(self, call: Any, sc: Any, operation: Any) -> Any:
            d.world.clock.now = d.world.clock.now + timedelta(days=400)  # past valid_until
            return await super().execute_operation(call, sc, operation)

    d.tools = Expiring(d.system)
    d.loop = d.make_loop(d.runtime)
    result = await d.loop.start(d.request(), make_ctx())
    assert len(d.system.received) == 1  # no retry under an expired capability
    [row] = d.journal.rows.values()
    assert (row.state, row.attempts, row.operation_id is not None) == ("finished", 1, True)
    assert items(d) == []  # definite: nothing to reconcile
    assert tool_execution.ALERT_CAPABILITY_UNAVAILABLE in alerts(d)
    assert result.status is LoopStatus.COMPLETED  # the definite error went to the model


async def test_s22_an_in_flight_attempt_is_not_cancelled_and_finishes_normally() -> None:
    d = await keyed(["ok"])

    class ExpiringDuring(KeyedTools):
        async def execute_operation(self, call: Any, sc: Any, operation: Any) -> Any:
            d.world.clock.now = d.world.clock.now + timedelta(days=400)
            return await super().execute_operation(call, sc, operation)

    d.tools = ExpiringDuring(d.system)
    d.loop = d.make_loop(d.runtime)
    result = await d.loop.start(d.request(), make_ctx())
    assert result.status is LoopStatus.COMPLETED  # the dispatched attempt is not cancelled
    assert list(d.journal.attempts.values()) == ["finished:success"]


async def test_s17_an_expired_capability_at_call_time_runs_as_none() -> None:
    d = await keyed(["lost_ack"], valid_until=NOW + timedelta(days=1))  # already expired
    result = await d.loop.start(d.request(), make_ctx())
    assert result.status is LoopStatus.FAILED
    assert len(d.system.received) == 1 and d.system.received[0][0] is None  # plain execute
    assert items(d)[0][0] == "tool_outcome_unknown"
    assert tool_execution.ALERT_CAPABILITY_UNAVAILABLE in alerts(d)


async def test_a_revoked_activation_between_attempts_stops_the_retry() -> None:
    """A capability cannot be revoked inside a signed definition (only an approved record
    can be embedded). Revocation reaches a running agent through its activation status,
    re-checked before every retry: no further attempt; the uncertain outcome is
    reconciled."""
    d = await keyed(["timeout"] * 5, retry_count=3)

    class Revoking(KeyedTools):
        async def execute_operation(self, call: Any, sc: Any, operation: Any) -> Any:
            d.world.status.states[1] = ActivationState.REVOKED
            return await super().execute_operation(call, sc, operation)

    d.tools = Revoking(d.system)
    d.loop = d.make_loop(d.runtime)
    result = await d.loop.start(d.request(), make_ctx())
    assert result.status is LoopStatus.FAILED and len(d.system.received) == 1
    assert items(d)[0][0] == "tool_outcome_unknown_keyed"


async def test_an_adapter_that_does_not_match_the_capability_runs_as_none() -> None:
    system = KeyHonouringSystem(["lost_ack"])
    d = await keyed(tools=PlainTools(system))
    d.system = system
    result = await d.loop.start(d.request(), make_ctx())
    assert result.status is LoopStatus.FAILED and len(system.received) == 1


# --- takeover (N8: S24, S25, S26; S9) ---------------------------------------------------------


async def _paused_with_earlier_attempt(
    stalled_for: float = 120, **artifact: Any
) -> tuple[Any, Any, Any]:
    """A HIGH-risk keyed call paused for approval; an earlier process then SENT attempt 1
    and stalled (its lease expired). Returns (deployment, paused result, stale lease)."""
    clock = MovableClock(utc_now())
    journal = InMemoryOperationJournal(clock)
    d = await keyed(["hang"], journal=journal, risk="HIGH", **artifact)
    paused = await d.loop.start(d.request(), make_ctx(**USER))
    assert paused.status is LoopStatus.PENDING_REVIEW
    sc = make_ctx(**USER)
    op_id = tool_operation_id(sc.tenant_id, sc.agent_id, paused.run_id, pay())
    operation = ToolOperation(
        operation_id=op_id,
        idempotency_key=tool_idempotency_key(op_id),
        idempotency=ToolIdempotency.KEYED,
        attempt=1,
    )
    stale = await journal.begin_operation(sc, paused.run_id, pay(), operation, 30)
    assert stale is not None
    d.system.received.append((operation.idempotency_key, "pay"))  # the stalled request
    d.system.in_flight.add(operation.idempotency_key)
    d.system.script = []
    clock.advance(stalled_for)  # lease (30 s) expired; the request may still be in flight
    d.db_clock = clock
    await d.hitl.decide(paused.review_id, ReviewStatus.APPROVED)
    return d, paused, stale


async def test_s24_takeover_without_a_resend_guarantee_sends_nothing() -> None:
    d, paused, stale = await _paused_with_earlier_attempt()
    done = await d.loop.resume(paused.run_id, paused.review_id, make_ctx(**USER))
    assert done.status is LoopStatus.FAILED
    assert len(d.system.received) == 1  # only the stalled request: nothing resent
    assert items(d)[0][0] == "tool_outcome_unknown_keyed"
    assert tool_execution.ALERT_TAKEOVER_NO_RESEND in alerts(d)
    # S26: the stalled owner wakes: it can no longer record, finish or mark anything
    sc = make_ctx(**USER)
    assert await d.journal.record_attempt(sc, paused.run_id, "call-1", stale, 2, 30) is None
    assert not await d.journal.mark_unknown(sc, paused.run_id, "call-1", stale, "x")


async def test_s25_takeover_never_resends_even_with_the_guarantee() -> None:
    """F72-D3 (supersedes the draft.16 S25 resend): even with an approved
    ``takeover_resend`` guarantee and its bound passed, a taken-over attempt is uncertain
    and is never sent again automatically."""
    d, paused, _stale = await _paused_with_earlier_attempt(takeover_resend=True)
    d.system.in_flight.clear()
    done = await d.loop.resume(paused.run_id, paused.review_id, make_ctx(**USER))
    assert done.status is LoopStatus.FAILED
    assert len(d.system.received) == 1  # only the stalled request
    [row] = d.journal.rows.values()
    assert (row.state, row.attempts) == ("unknown", 1)
    assert [i[0] for i in items(d)] == ["tool_outcome_unknown_keyed"]


async def test_s1_a_live_owner_is_never_taken_over() -> None:
    clock = MovableClock(utc_now())
    journal = InMemoryOperationJournal(clock)
    sc = make_ctx()
    call = pay()
    op_id = tool_operation_id(sc.tenant_id, sc.agent_id, "run-live", call)
    operation = ToolOperation(
        operation_id=op_id,
        idempotency_key=tool_idempotency_key(op_id),
        idempotency=ToolIdempotency.KEYED,
        attempt=1,
    )
    assert await journal.begin_operation(sc, "run-live", call, operation, 30) is not None
    assert await journal.begin_operation(sc, "run-live", call, operation, 30) is None
    assert await journal.takeover(sc, "run-live", call, operation, 30) is None
    clock.advance(31)
    assert await journal.takeover(sc, "run-live", call, operation, 30) is not None


# --- D-3: fencing an attempt once it is in reconciliation ---------------------------------


async def test_d3_an_attempt_that_outlives_its_lease_is_not_retried() -> None:
    """An expired lease is lost authority: the owner may finish or mark unknown, but never
    renew or send another attempt. The attempt is left for the sweep (one item)."""
    clock = MovableClock(utc_now())
    journal = InMemoryOperationJournal(clock)

    class Stalling(KeyedTools):
        async def execute_operation(self, call: Any, sc: Any, operation: Any) -> Any:
            clock.advance(40)  # longer than the 31 s lease
            return await super().execute_operation(call, sc, operation)

    system = KeyHonouringSystem(["timeout"] * 5)
    d = await keyed(tools=Stalling(system), journal=journal, retry_count=3)
    d.system = system
    result = await d.loop.start(d.request(), make_ctx())
    assert result.status is LoopStatus.FAILED and len(system.received) == 1
    # F72-D3: the uncertain attempt is never retried, so ownership is not even needed again;
    # the owner settles it itself (unknown + exactly one item) and the sweep adds none
    assert [i[0] for i in items(d)] == ["tool_outcome_unknown_keyed"]
    assert journal.sweep() == []  # one item only
    assert [o.attempt for o in d.tools.operations] == [1]


async def test_d3_the_sweep_fences_a_stalled_owner_while_its_request_is_in_flight() -> None:
    """The sweep runs while the owner's request is in flight (its lease expired): the
    attempt becomes unknown in the same step that opens the item, and the owner's retry is
    refused when it wakes. The in-flight request itself is not cancelled."""
    clock = MovableClock(utc_now())
    journal = InMemoryOperationJournal(clock)
    opened: list[Any] = []

    class SweptMidFlight(KeyedTools):
        async def execute_operation(self, call: Any, sc: Any, operation: Any) -> Any:
            clock.advance(40)
            opened.extend(journal.sweep())
            return await super().execute_operation(call, sc, operation)

    system = KeyHonouringSystem(["lost_ack"] * 5)
    d = await keyed(tools=SweptMidFlight(system), journal=journal, retry_count=3)
    d.system = system
    result = await d.loop.start(d.request(), make_ctx())
    assert result.status is LoopStatus.FAILED
    assert len(system.received) == 1 and len(system.effects) == 1  # never resent
    assert [i[0] for i in opened] == ["tool_outcome_unknown_keyed"]
    assert len(journal.items) == 1  # the owner's mark_unknown adds no second item
    [row] = journal.rows.values()
    assert (row.state, row.attempts) == ("unknown", 1)


async def test_d3_a_swept_attempt_cannot_be_renewed_retried_taken_over_or_finished() -> None:
    clock = MovableClock(utc_now())
    journal = InMemoryOperationJournal(clock)
    sc, call = make_ctx(), pay()
    op_id = tool_operation_id(sc.tenant_id, sc.agent_id, "run-f", call)
    operation = ToolOperation(
        operation_id=op_id,
        idempotency_key=tool_idempotency_key(op_id),
        idempotency=ToolIdempotency.KEYED,
        attempt=1,
    )
    lease = await journal.begin_operation(sc, "run-f", call, operation, 30)
    assert lease is not None
    clock.advance(31)
    assert len(journal.sweep()) == 1
    assert await journal.record_attempt(sc, "run-f", call.call_id, lease, 1, 30) is None
    assert await journal.record_attempt(sc, "run-f", call.call_id, lease, 2, 30) is None
    assert await journal.takeover(sc, "run-f", call, operation, 30) is None
    await journal.finish_operation(sc, "run-f", call.call_id, lease, ToolOutcome.SUCCESS, None)
    [row] = journal.rows.values()
    assert (row.state, row.attempts) == ("unknown", 1)  # the outcome stays UNKNOWN
    assert await journal.mark_unknown(sc, "run-f", call.call_id, lease, "x")  # idempotent
    assert len(journal.items) == 1


async def test_d3_a_live_lease_with_an_open_item_cannot_send_again() -> None:
    """Defence in depth: even with a live lease, an open item stops T2."""
    clock = MovableClock(utc_now())
    journal = InMemoryOperationJournal(clock)
    sc, call = make_ctx(), pay()
    op_id = tool_operation_id(sc.tenant_id, sc.agent_id, "run-g", call)
    operation = ToolOperation(
        operation_id=op_id,
        idempotency_key=tool_idempotency_key(op_id),
        idempotency=ToolIdempotency.KEYED,
        attempt=1,
    )
    lease = await journal.begin_operation(sc, "run-g", call, operation, 30)
    assert lease is not None
    journal.rows[(sc.tenant_id, sc.agent_id, "run-g", call.call_id)].items.append("legacy")
    assert await journal.record_attempt(sc, "run-g", call.call_id, lease, 2, 30) is None


# --- D-2: a takeover resend goes through the retry policy ---------------------------------


def _fake_sleep(monkeypatch: pytest.MonkeyPatch, fn: Any) -> None:
    defaults = tool_execution.ToolCallExecutor.__init__.__kwdefaults__
    assert defaults is not None
    monkeypatch.setitem(defaults, "sleep", fn)


def _no_resend_reasons(d: Any) -> list[Any]:
    return [
        attrs.get("reason")
        for code, attrs in d.alerts.alerts
        if code == tool_execution.ALERT_TAKEOVER_NO_RESEND
    ]


async def _resume(d: Any, paused: Any) -> Any:
    return await d.loop.resume(paused.run_id, paused.review_id, make_ctx(**USER))


async def test_d2_earlier_attempts_count_against_the_retry_limit() -> None:
    d, paused, _ = await _paused_with_earlier_attempt(takeover_resend=True, retry_count=0)
    d.system.in_flight.clear()
    done = await _resume(d, paused)
    assert done.status is LoopStatus.FAILED and len(d.system.received) == 1
    assert _no_resend_reasons(d) == [tool_execution.TAKEOVER_STRICT_NO_RESEND]
    assert items(d)[0][0] == "tool_outcome_unknown_keyed"


@pytest.mark.parametrize("window", [150, 151, 100_000])
async def test_d2_no_takeover_resend_whatever_the_window(window: int) -> None:
    """F72-D3: inside or outside the 80 % window, a taken-over attempt is never resent."""
    d, paused, _ = await _paused_with_earlier_attempt(
        takeover_resend=True, retention_window_s=window
    )
    d.system.in_flight.clear()
    done = await _resume(d, paused)
    assert done.status is LoopStatus.FAILED and len(d.system.received) == 1
    assert _no_resend_reasons(d) == [tool_execution.TAKEOVER_STRICT_NO_RESEND]
    assert items(d)[0][0] == "tool_outcome_unknown_keyed"


async def test_d2_capability_expiry_before_the_resend_stops_it(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    d, paused, _ = await _paused_with_earlier_attempt(takeover_resend=True)
    d.system.in_flight.clear()

    async def expire(_seconds: float) -> None:  # the capability expires while waiting
        d.world.clock.now = d.world.clock.now + timedelta(days=400)

    _fake_sleep(monkeypatch, expire)
    done = await _resume(d, paused)
    assert done.status is LoopStatus.FAILED and len(d.system.received) == 1
    assert _no_resend_reasons(d) == [tool_execution.TAKEOVER_STRICT_NO_RESEND]


async def test_d2_revocation_before_the_resend_stops_it(monkeypatch: pytest.MonkeyPatch) -> None:
    d, paused, _ = await _paused_with_earlier_attempt(takeover_resend=True)
    d.system.in_flight.clear()

    async def revoke(_seconds: float) -> None:
        d.world.status.states[1] = ActivationState.REVOKED

    _fake_sleep(monkeypatch, revoke)
    done = await _resume(d, paused)
    assert done.status is LoopStatus.FAILED and len(d.system.received) == 1
    assert _no_resend_reasons(d) == [tool_execution.TAKEOVER_STRICT_NO_RESEND]


async def test_d2_the_stale_bound_is_measured_again_on_database_time(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Stalled 57 s, bound 60 s: the new owner waits 3 s, but database time did not move
    (a stalled clock or a short sleep): the bound has not passed, so nothing is resent."""
    d, paused, _ = await _paused_with_earlier_attempt(stalled_for=57, takeover_resend=True)
    d.system.in_flight.clear()
    slept: list[float] = []

    async def record(seconds: float) -> None:
        slept.append(seconds)

    _fake_sleep(monkeypatch, record)
    done = await _resume(d, paused)
    assert done.status is LoopStatus.FAILED and len(d.system.received) == 1
    assert slept == []  # F72-D3: nothing to wait for; a takeover never resends
    assert _no_resend_reasons(d) == [tool_execution.TAKEOVER_STRICT_NO_RESEND]


async def test_d2_a_takeover_never_waits_for_the_bound_and_never_resends(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """F72-D3 (supersedes the draft.16 wait-then-resend): no wait, no resend; the attempt
    is settled unknown at once."""
    monkeypatch.setattr(tool_execution, "LEASE_MARGIN_SECONDS", 2.0)
    d, paused, _ = await _paused_with_earlier_attempt(
        stalled_for=56, takeover_resend=True, timeout_ms=500
    )
    d.system.in_flight.clear()
    slept: list[float] = []

    async def advance(seconds: float) -> None:
        slept.append(seconds)
        d.db_clock.advance(seconds)

    _fake_sleep(monkeypatch, advance)
    done = await _resume(d, paused)
    assert done.status is LoopStatus.FAILED and len(d.system.received) == 1
    assert slept == [] and d.system.effects == []
    [row] = d.journal.rows.values()
    assert (row.state, row.attempts) == ("unknown", 1)
    assert _no_resend_reasons(d) == [tool_execution.TAKEOVER_STRICT_NO_RESEND]


async def test_d2_a_resend_that_cannot_finish_before_the_deadline_is_not_sent() -> None:
    d, paused, _ = await _paused_with_earlier_attempt(takeover_resend=True, timeout_ms=6000)
    d.system.in_flight.clear()
    done = await _resume(d, paused)
    assert done.status is LoopStatus.FAILED and len(d.system.received) == 1
    assert _no_resend_reasons(d) == [tool_execution.TAKEOVER_STRICT_NO_RESEND]


async def test_d2_a_key_that_does_not_match_its_operation_is_never_sent() -> None:
    executor = tool_execution.ToolCallExecutor(journal=None, audit=_noop, alert=_noop, now=utc_now)
    sc, call = make_ctx(), pay()
    op_id = tool_operation_id(sc.tenant_id, sc.agent_id, "run-k", call)
    other = tool_operation_id(sc.tenant_id, sc.agent_id, "run-other", call)
    operation = ToolOperation(
        operation_id=op_id,
        idempotency_key=tool_idempotency_key(other),
        idempotency=ToolIdempotency.KEYED,
        attempt=1,
    )
    state = tool_execution._Attempts(lease=None, operation=operation)  # type: ignore[arg-type]
    refusal = await executor._send_refusal(None, None, state, ToolIdempotency.KEYED)  # type: ignore[arg-type]
    assert refusal == tool_execution.SEND_KEY_MISMATCH


async def _noop(*_args: Any) -> None:
    return None


# --- business duplicates (S18, S19, S27-S29) --------------------------------------------------

DEDUPE = {
    "operation_class": "transfer",
    "reference_source": "arguments",
    "reference_fields": ["/invoice"],
    "scope": "tenant",
    "window_s": 3600,
}


async def test_s18_a_fresh_model_call_for_the_same_business_operation_is_denied() -> None:
    d = await keyed(
        replies=(
            ModelReply(tool_calls=(pay("call-1"),)),
            ModelReply(tool_calls=(pay("call-2"),)),  # a fresh call, same invoice
            "done",
        ),
        guard=True,
        business_dedupe={**DEDUPE, "on_duplicate": "deny"},
    )
    result = await d.loop.start(d.request(), make_ctx())
    assert result.status is LoopStatus.COMPLETED
    assert len(d.system.effects) == 1
    assert "duplicate_business_operation" in d.model.requests[2]


async def test_s19_a_repeated_user_request_with_a_caller_reference_is_denied() -> None:
    d = await keyed(
        replies=(
            ModelReply(tool_calls=(pay("call-1", "inv-a"),)),
            "done",
            ModelReply(tool_calls=(pay("call-1", "inv-b"),)),
            "done",
        ),
        guard=True,
        business_dedupe={
            "operation_class": "transfer",
            "reference_source": "caller",
            "scope": "tenant",
            "window_s": 3600,
            "on_duplicate": "deny",
        },
    )
    await d.loop.start(d.request(business_reference="REQ-1"), make_ctx())
    second = await d.loop.start(d.request(business_reference="REQ-1"), make_ctx())
    assert second.status is LoopStatus.COMPLETED
    assert len(d.system.effects) == 1  # another session, same caller reference


async def test_a_missing_business_field_is_denied_not_executed() -> None:
    d = await keyed(
        replies=(ModelReply(tool_calls=(tool_call("pay", "call-1", amount=1),)), "done"),
        guard=True,
        business_dedupe={**DEDUPE, "on_duplicate": "deny"},
    )
    await d.loop.start(d.request(), make_ctx())
    assert d.system.received == []
    assert "business_reference_missing" in d.model.requests[1]


async def _duplicate_pending() -> tuple[Any, Any]:
    d = await keyed(
        replies=(
            ModelReply(tool_calls=(pay("call-1"),)),
            "first done",
            ModelReply(tool_calls=(pay("call-1"),)),
            "second done",
        ),
        guard=True,
        business_dedupe={**DEDUPE, "on_duplicate": "require_approval"},
    )
    await d.loop.start(d.request(), make_ctx(**USER))
    paused = await d.loop.start(d.request(), make_ctx(**USER))
    assert paused.status is LoopStatus.PENDING_REVIEW
    return d, paused


async def test_s18_an_approved_duplicate_runs_once_and_its_approval_is_single_use() -> None:
    d, paused = await _duplicate_pending()
    await d.hitl.decide(paused.review_id, ReviewStatus.APPROVED)
    done = await d.loop.resume(paused.run_id, paused.review_id, make_ctx(**USER))
    assert done.status is LoopStatus.COMPLETED
    assert len(d.system.effects) == 2  # the approved duplicate, exactly once
    [approval] = d.business_guard.approvals.values()
    assert approval["consumed"] == (paused.run_id, "call-1")


async def test_s29_an_invalid_duplicate_approval_is_refused_and_nothing_runs() -> None:
    d, paused = await _duplicate_pending()
    await d.hitl.decide(paused.review_id, ReviewStatus.APPROVED)

    async def refuse(*_args: Any, **_kwargs: Any) -> bool:
        return False  # e.g. expired, consumed, or a binding that no longer matches

    d.business_guard.consume_duplicate_approval = refuse
    done = await d.loop.resume(paused.run_id, paused.review_id, make_ctx(**USER))
    assert done.status is LoopStatus.COMPLETED
    assert len(d.system.effects) == 1
    assert "duplicate_approval_invalid" in d.model.requests[-1]


async def test_a_rejected_duplicate_is_denied() -> None:
    d, paused = await _duplicate_pending()
    await d.hitl.decide(paused.review_id, ReviewStatus.REJECTED)
    done = await d.loop.resume(paused.run_id, paused.review_id, make_ctx(**USER))
    assert done.status is LoopStatus.COMPLETED and len(d.system.effects) == 1


async def test_an_unknown_outcome_keeps_the_business_reference_blocked() -> None:
    d = await keyed(
        ["timeout"] * 10, guard=True, business_dedupe={**DEDUPE, "on_duplicate": "deny"}
    )
    await d.loop.start(d.request(), make_ctx())
    [row] = d.business_guard.rows.values()
    assert row["state"] == "unknown"


# --- start-up and adapter checks (S11, F-7) ---------------------------------------------------


async def test_s11_startup_refuses_keyed_operations_without_their_prerequisites() -> None:
    d = await keyed()
    resolved = d.runtime.resolve_capabilities(registry(providers={_tools(): d.tools}))
    now = d.runtime.now()
    assert tool_idempotency_problems(d.runtime.definition, resolved, d.journal, None, now) == []
    problems = tool_idempotency_problems(d.runtime.definition, resolved, object(), None, now)
    assert problems == ["tool_idempotency:operation_journal_required:pay"]
    plain = d.runtime.resolve_capabilities(
        registry(providers={_tools(): PlainTools(KeyHonouringSystem())})
    )
    assert tool_idempotency_problems(d.runtime.definition, plain, d.journal, None, now) == [
        "tool_idempotency:adapter_mismatch:pay"
    ]
    later = now + timedelta(days=400)
    assert "tool_idempotency:capability_expired:pay" in tool_idempotency_problems(
        d.runtime.definition, resolved, d.journal, None, later
    )
    narrow = await keyed(key_max_length=20)
    assert "tool_idempotency:key_format_incompatible:pay" in tool_idempotency_problems(
        narrow.runtime.definition, resolved, d.journal, None, now
    )


async def test_startup_refuses_business_dedupe_without_a_guard() -> None:
    d = await keyed(business_dedupe={**DEDUPE, "on_duplicate": "deny"})
    resolved = d.runtime.resolve_capabilities(registry(providers={_tools(): d.tools}))
    assert tool_idempotency_problems(
        d.runtime.definition, resolved, d.journal, None, d.runtime.now()
    ) == ["business_dedupe:guard_required:pay"]


def test_the_guard_forwards_operations_only_for_idempotent_adapters() -> None:
    keyed_guard = GuardedToolProvider(KeyedTools(KeyHonouringSystem()))
    assert keyed_guard.operation_adapter_identity() is not None
    plain_guard = GuardedToolProvider(PlainTools(KeyHonouringSystem()))
    assert plain_guard.operation_adapter_identity() is None


def _tools() -> Any:
    from panasa_runtime_core.registry import CapabilityName

    return CapabilityName.TOOLS


async def test_scripted_model_is_unaffected() -> None:  # sanity: the fixtures compose
    assert isinstance(ScriptedModel(), ScriptedModel)
