"""F-3T: automatic recovery of crashed STANDARD runs (cases A and C only), as the original
initiator, by the least-privilege recovery principal. Cases B and D, an unavailable initiator
source and anything ambiguous stay with reconciliation. Nothing is ever executed twice.

A "crash" is a ``BaseException`` that nothing converts into a result (the process dies
mid-step); the checkpoint is left RUNNING, as after a real crash."""

from datetime import timedelta
from types import SimpleNamespace
from typing import Any

import pytest
from panasa_runtime_core.contracts import (
    PrincipalType,
    SecurityContext,
    ToolCall,
    ToolOutcome,
)
from panasa_runtime_core.contracts.delegation import InitiatorAuthority, derive_initiator_authority
from panasa_runtime_core.contracts.security import OperatorScope
from panasa_runtime_core.errors import AuthorizationError
from panasa_runtime_core.testing.builders import NOW, make_ctx

from agent_harness.loop import LoopStatus, ModelReply
from agent_harness.resume_refusal import ResumeRefusedError
from agent_harness.standard_recovery import (
    TOOL_NOT_EXECUTED,
    TOOL_REJECTED,
    RecoveryCase,
    classify,
)
from agent_harness.tool_journal import AttemptRecord, InMemoryToolJournal
from tests.loop_fixtures import deployment, tool_call

pytestmark = pytest.mark.virtual_time


class _Crash(BaseException):
    """The process dies here."""


def recovery(*scopes: str) -> SecurityContext:
    return SecurityContext.issue(
        tenant_id="tenant-a",
        agent_id="agent-a",
        principal_id="recovery:agent-a",
        principal_type=PrincipalType.OPERATOR,
        authenticated_at=NOW,
        scopes=scopes or (OperatorScope.RUN_RECOVER.value,),
    )


class Initiators:
    """Test-only ``InitiatorSource`` (decision F3T-D2 chooses the production one)."""

    def __init__(self) -> None:
        self.by_run: dict[str, InitiatorAuthority] = {}
        self.calls = 0

    async def initiator(self, recovery: SecurityContext, run_id: str) -> InitiatorAuthority | None:
        self.calls += 1
        return self.by_run.get(run_id)


class CrashingJournal(InMemoryToolJournal):
    """Crashes the process at a chosen point around the write-ahead record."""

    def __init__(self, crash: str, failure_class: str | None = None) -> None:
        super().__init__()
        self.crash = crash
        self.failure_class = failure_class

    async def begin(self, sc: Any, run_id: str, call: ToolCall, at: Any) -> bool:
        if self.crash == "before_begin":
            self.crash = ""
            raise _Crash()
        started = await super().begin(sc, run_id, call, at)
        if self.crash == "after_begin":
            self.crash = ""
            raise _Crash()
        return started

    async def finish(self, sc: Any, run_id: str, call_id: str, outcome: Any, at: Any) -> None:
        await super().finish(sc, run_id, call_id, outcome, at)
        row = self.rows[self._key(sc, run_id, call_id)]
        if self.failure_class is not None:
            row.failure_class = self.failure_class  # as the operation journal records it
        if self.crash == "after_finish":
            self.crash = ""
            raise _Crash()


async def crashed(*replies: Any, journal: Any = None, tools: Any = None) -> tuple[Any, str]:
    kw: dict[str, Any] = {}
    if journal is not None:
        kw["journal"] = journal
    if tools is not None:
        kw["tools"] = tools
    d = await deployment(*replies, **kw)
    d.initiators = Initiators()
    d.loop._initiator_source = d.initiators
    ctx = make_ctx()
    with pytest.raises(_Crash):
        await d.loop.start(d.request(), ctx)
    [run_id] = list(d.state._checkpoints)
    d.initiators.by_run[run_id] = derive_initiator_authority(ctx, ())
    d.world.clock.now = d.world.clock.now + timedelta(seconds=120)  # past the lease
    return d, run_id


def recovered_events(d: Any) -> list[Any]:
    return [e for e in d.audit.events if e.event_type.value == "run.recovered"]


# --- case A ------------------------------------------------------------------------------


async def test_case_a_a_crash_in_the_model_step_is_continued_once() -> None:
    d, run_id = await crashed(_Crash(), "done after recovery")
    result = await d.loop.recover(run_id, recovery())
    assert result.status is LoopStatus.COMPLETED
    [event] = recovered_events(d)
    assert (event.result.value, event.attributes["recovery_case"]) == ("success", "A")
    assert event.attributes["reason_code"] == "crash_outside_tools"
    assert event.attributes["recovered_by"] == "recovery:agent-a"
    assert event.principal_id == make_ctx().principal_id  # continued as the initiator
    with pytest.raises(ResumeRefusedError):  # finished: never continued twice
        await d.loop.recover(run_id, recovery())


async def test_case_a_a_crash_before_the_write_ahead_record_executes_the_tool_once() -> None:
    d, run_id = await crashed(
        ModelReply(tool_calls=(tool_call("lookup"),)),
        "done",
        journal=CrashingJournal("before_begin"),
    )
    assert d.tools.calls == []  # nothing was sent before the crash
    result = await d.loop.recover(run_id, recovery())
    assert result.status is LoopStatus.COMPLETED
    assert [c.tool_name for c in d.tools.calls] == ["lookup"]  # exactly once, after recovery
    [event] = recovered_events(d)
    assert event.attributes["reason_code"] == "no_attempt_started"


# --- case C ------------------------------------------------------------------------------


async def test_case_c_a_definite_rejection_is_replayed_never_re_executed() -> None:
    d, run_id = await crashed(
        ModelReply(tool_calls=(tool_call("lookup"),)),
        "done",
        journal=CrashingJournal("after_finish", failure_class="failed"),
    )
    assert len(d.tools.calls) == 1
    result = await d.loop.recover(run_id, recovery())
    assert result.status is LoopStatus.COMPLETED
    assert len(d.tools.calls) == 1  # never re-executed
    [event] = recovered_events(d)
    assert (event.attributes["recovery_case"], event.attributes["replayed_calls"]) == ("C", 1)
    assert TOOL_REJECTED in d.model.requests[-1]  # the model received the recorded rejection


async def test_case_a_a_not_executed_attempt_is_replayed_too() -> None:
    d, run_id = await crashed(
        ModelReply(tool_calls=(tool_call("lookup"),)),
        "done",
        journal=CrashingJournal("after_finish", failure_class="not_executed"),
    )
    result = await d.loop.recover(run_id, recovery())
    assert result.status is LoopStatus.COMPLETED and len(d.tools.calls) == 1
    [event] = recovered_events(d)
    assert (event.attributes["recovery_case"], event.attributes["reason_code"]) == (
        "A",
        "attempts_not_executed",
    )
    assert TOOL_NOT_EXECUTED in d.model.requests[-1]


# --- cases B and D stay with reconciliation ----------------------------------------------


async def test_case_b_a_confirmed_success_is_never_re_executed() -> None:
    d, run_id = await crashed(
        ModelReply(tool_calls=(tool_call("lookup"),)),
        "done",
        journal=CrashingJournal("after_finish"),
    )
    with pytest.raises(ResumeRefusedError):
        await d.loop.recover(run_id, recovery())
    assert len(d.tools.calls) == 1
    [event] = recovered_events(d)
    assert (event.result.value, event.attributes["recovery_case"]) == ("denied", "B")


async def test_case_d_a_started_attempt_is_never_resent() -> None:
    d, run_id = await crashed(
        ModelReply(tool_calls=(tool_call("lookup"),)),
        "done",
        journal=CrashingJournal("after_begin"),
    )
    with pytest.raises(ResumeRefusedError):
        await d.loop.recover(run_id, recovery())
    assert d.tools.calls == []
    [event] = recovered_events(d)
    assert (event.attributes["recovery_case"], event.attributes["reason_code"]) == (
        "D",
        "attempt_started",
    )


# --- identity and authority --------------------------------------------------------------


async def test_without_an_initiator_source_nothing_is_continued() -> None:
    """F3T-D2 is open: production has no source, so recovery classifies and stops."""
    d, run_id = await crashed(_Crash(), "never")
    d.loop._initiator_source = None
    with pytest.raises(ResumeRefusedError):
        await d.loop.recover(run_id, recovery())
    [event] = recovered_events(d)
    assert (event.result.value, event.attributes["reason_code"]) == (
        "denied",
        "initiator_unavailable",
    )
    assert event.attributes["recovery_case"] == "A"  # the classification is still recorded
    assert len(d.model.requests) == 1


async def test_another_initiator_never_passes_the_subject_binding() -> None:
    d, run_id = await crashed(_Crash(), "never")
    impostor = make_ctx(subject_id="someone-else")
    d.initiators.by_run[run_id] = derive_initiator_authority(impostor, ())
    with pytest.raises((AuthorizationError, ResumeRefusedError)):
        await d.loop.recover(run_id, recovery())
    assert len(d.model.requests) == 1


@pytest.mark.parametrize(
    "principal",
    [
        recovery(OperatorScope.RUN_RECOVER.value, OperatorScope.HITL_DECIDE.value),
        recovery(OperatorScope.HITL_DECIDE.value),
        make_ctx(),
    ],
    ids=["extra-scope", "hitl-operator", "end-user"],
)
async def test_only_the_exact_recovery_principal_recovers(principal: Any) -> None:
    d, run_id = await crashed(_Crash(), "never")
    with pytest.raises(AuthorizationError):
        await d.loop.recover(run_id, principal)
    assert len(d.model.requests) == 1


async def test_nothing_is_recovered_before_the_lease() -> None:
    d, run_id = await crashed(_Crash(), "never")
    d.world.clock.now = d.world.clock.now - timedelta(seconds=110)  # 10 s after the crash
    with pytest.raises(ResumeRefusedError):
        await d.loop.recover(run_id, recovery())
    assert len(d.model.requests) == 1


async def test_standard_checkpoints_still_carry_no_initiator_identity() -> None:
    d, _ = await crashed(_Crash(), "never")
    for payload in d.payloads.raw():
        assert make_ctx().principal_id.encode() not in payload


# --- the classifier, unit level ----------------------------------------------------------


def state(step: str, calls: tuple[str, ...] = (), **extra: Any) -> Any:
    data: dict[str, Any] = {"pending": [{"call_id": c} for c in calls], **extra.pop("data", {})}
    return SimpleNamespace(
        current_step=step,
        data=data,
        resume=extra.pop("resume", None),
        execution=SimpleNamespace(lineage=extra.pop("lineage", None)),
    )


def row(state_: str, outcome: str | None = None, failure: str | None = None) -> AttemptRecord:
    return AttemptRecord(state_, outcome, failure)


@pytest.mark.parametrize(
    ("run", "attempts", "case", "reason"),
    [
        (state("model"), None, "A", "crash_outside_tools"),
        (state("prepare"), None, "A", "crash_outside_tools"),
        (state("tools", ("c1",)), {}, "A", "no_attempt_started"),
        (state("tools", ("c1",)), None, "D", "journal_unavailable"),
        (
            state("tools", ("c1", "c2")),
            {"c1": row("finished", "error", "failed")},
            "C",
            "definite_rejection",
        ),
        (
            state("tools", ("c1",)),
            {"c1": row("finished", "denied", "not_executed")},
            "A",
            "attempts_not_executed",
        ),
        (
            state("tools", ("c1",)),
            {"c1": row("finished", "success")},
            "B",
            "finished_not_checkpointed",
        ),
        (state("tools", ("c1",)), {"c1": row("started")}, "D", "attempt_started"),
        (state("tools", ("c1",)), {"c1": row("unknown", None, "unknown")}, "D", "attempt_unknown"),
        (
            state("tools", ("c1",)),
            {"c1": row("finished", "error")},
            "D",
            "finished_without_definite_class",
        ),
        (
            state("tools", ("c1", "c2")),
            {"c2": row("finished", "error", "failed")},
            "D",
            "not_a_prefix",
        ),
        (
            state("tools", ("c1", "c2")),
            {"c1": row("finished", "error", "failed"), "c2": row("finished", "success")},
            "B",
            "finished_not_checkpointed",
        ),
        (state("tools", ("c1",), resume=object()), {}, "D", "hitl_claim_in_flight"),
        (state("tools", ("c1",), data={"awaiting": {}}), {}, "D", "hitl_claim_in_flight"),
        (state("model", lineage=object()), None, "D", "delegated_run"),
        (state("tools"), {}, "D", "tools_step_without_pending_calls"),
        (state("end"), None, "D", "unrecognised_step"),
    ],
)
def test_classification(run: Any, attempts: Any, case: str, reason: str) -> None:
    result = classify(run, attempts)
    assert (result.case.value, reason in result.reason) == (case, True)
    assert result.continuable == (
        result.case in (RecoveryCase.BEFORE_SIDE_EFFECT, RecoveryCase.CONFIRMED_FAILURE)
    )


def test_replayed_results_are_the_recorded_definite_outcomes() -> None:
    result = classify(
        state("tools", ("c1", "c2")),
        {"c1": row("finished", "denied", "not_executed"), "c2": row("finished", "error", "failed")},
    )
    assert result.replay["c1"].outcome is ToolOutcome.DENIED
    assert result.replay["c1"].reason_code == TOOL_NOT_EXECUTED
    assert result.replay["c2"].outcome is ToolOutcome.ERROR
    assert result.replay["c2"].reason_code == TOOL_REJECTED
