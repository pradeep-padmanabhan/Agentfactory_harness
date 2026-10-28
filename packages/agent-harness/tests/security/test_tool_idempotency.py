"""draft.16 tool idempotency in the Harness (plan revision 3). Runs on both engines.

Scenario numbers refer to the plan's §7. The PostgreSQL rules themselves (CAS, atomic
unknown + item + audit, durable approvals, isolation) are proven against the real database
in ``providers-postgres``; real-process crash and takeover tests are in ``runtime``."""

from datetime import timedelta
from typing import Any

import pytest
from panasa_runtime_core.config import ActivationState
from panasa_runtime_core.contracts import ReviewStatus, utc_now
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


async def test_s4_a_lost_external_ack_is_retried_with_the_same_key_and_applied_once() -> None:
    d = await keyed(["lost_ack"])
    result = await d.loop.start(d.request(), make_ctx())
    assert result.status is LoopStatus.COMPLETED
    keys = [k for k, _ in d.system.received]
    assert len(keys) == 2 and keys[0] == keys[1]  # the same key, never a new operation
    assert len(d.system.effects) == 1  # applied once
    assert [o.attempt for o in d.tools.operations] == [1, 2]
    [row] = d.journal.rows.values()
    assert (row.state, row.attempts) == ("finished", 2)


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


async def test_s10_retries_stop_at_the_configured_limit_and_reconcile_with_the_key() -> None:
    d = await keyed(["timeout"] * 10, retry_count=3)
    result = await d.loop.start(d.request(), make_ctx())
    assert result.status is LoopStatus.FAILED and len(d.model.requests) == 1
    assert len(d.system.received) == 4  # 1 + 3 retries
    [(kind, _run, _call, op_id)] = items(d)
    assert kind == "tool_outcome_unknown_keyed" and op_id is not None
    assert [o.attempt for o in d.tools.operations] == [1, 2, 3, 4]


async def test_s10_never_more_than_five_retries() -> None:
    d = await keyed(["timeout"] * 20, retry_count=10)
    await d.loop.start(d.request(), make_ctx())
    assert len(d.system.received) == 6


async def test_s10_no_keyed_attempt_after_80_percent_of_the_window() -> None:
    clock = MovableClock(utc_now())
    journal = InMemoryOperationJournal(clock)

    class Ticking(KeyedTools):
        async def execute_operation(self, call: Any, sc: Any, operation: Any) -> Any:
            clock.advance(50)  # each attempt "takes" 50 s of database time
            return await super().execute_operation(call, sc, operation)

    system = KeyHonouringSystem(["timeout"] * 10)
    d = await keyed(tools=Ticking(system), journal=journal, retry_count=5, retention_window_s=200)
    d.system = system
    await d.loop.start(d.request(), make_ctx())
    assert len(system.received) == 4  # 150 s elapsed + next attempt would pass 160 s


async def test_s10_no_retry_that_cannot_finish_before_the_run_deadline() -> None:
    d = await keyed(["timeout"] * 10, retry_count=5, timeout_ms=6000)  # run timeout 5 s
    await d.loop.start(d.request(), make_ctx())
    assert len(d.system.received) == 1


# --- capability expiry and revocation (N2: S17, S22, S23) -------------------------------------


async def test_s23_expiry_between_attempts_stops_the_retry_and_keeps_the_journal() -> None:
    d = await keyed(["timeout"] * 5, retry_count=3)

    class Expiring(KeyedTools):
        async def execute_operation(self, call: Any, sc: Any, operation: Any) -> Any:
            d.world.clock.now = d.world.clock.now + timedelta(days=400)  # past valid_until
            return await super().execute_operation(call, sc, operation)

    d.tools = Expiring(d.system)
    d.loop = d.make_loop(d.runtime)
    result = await d.loop.start(d.request(), make_ctx())
    assert result.status is LoopStatus.FAILED
    assert len(d.system.received) == 1  # no retry under an expired capability
    [row] = d.journal.rows.values()
    assert (row.state, row.attempts, row.operation_id is not None) == ("unknown", 1, True)
    assert items(d)[0][0] == "tool_outcome_unknown_keyed"  # carries the key
    assert tool_execution.ALERT_CAPABILITY_UNAVAILABLE in alerts(d)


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


async def _paused_with_earlier_attempt(**artifact: Any) -> tuple[Any, Any, Any]:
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
    clock.advance(120)  # lease (30 s) expired; the request may still be in flight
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


async def test_s25_takeover_with_the_guarantee_resends_once_the_bound_has_passed() -> None:
    d, paused, _stale = await _paused_with_earlier_attempt(takeover_resend=True)
    # the bound (60 s) has passed (clock advanced 120 s); the earlier request is refused
    # by the provider once its bound passes: model it as no longer in flight
    d.system.in_flight.clear()
    done = await d.loop.resume(paused.run_id, paused.review_id, make_ctx(**USER))
    assert done.status is LoopStatus.COMPLETED
    keys = {k for k, _ in d.system.received}
    assert len(keys) == 1 and len(d.system.effects) == 1  # same key, one effect
    [row] = d.journal.rows.values()
    assert (row.state, row.attempts) == ("finished", 2)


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
