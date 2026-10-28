"""D16-C recovery review: write-ahead tool attempts in the Harness.

An attempt is recorded BEFORE a tool executes and finished afterwards. A second attempt for
the same (run, call) is never executed (its earlier external outcome may already have
happened); a journal that cannot be written means the tool is not executed. Exactly-once
external execution is not claimed: unknown outcomes are raised for human reconciliation."""

from datetime import datetime
from typing import Any

from panasa_runtime_core.contracts import ReviewStatus, SecurityContext, ToolCall, ToolOutcome
from panasa_runtime_core.testing.builders import make_ctx

from agent_harness.loop import LoopStatus, ModelReply
from agent_harness.tool_journal import TOOL_OUTCOME_UNKNOWN, InMemoryToolJournal, ToolJournal
from tests.loop_fixtures import ScriptedTools, deployment, tool_call


class RefusingJournal(InMemoryToolJournal):
    """Every attempt already exists (a re-entry after a crash)."""

    async def begin(
        self, security_context: SecurityContext, run_id: str, call: ToolCall, at: datetime
    ) -> bool:
        return False


class BrokenJournal(InMemoryToolJournal):
    def __init__(self, *, begin_fails: bool = False, finish_fails: bool = False) -> None:
        super().__init__()
        self.begin_fails = begin_fails
        self.finish_fails = finish_fails

    async def begin(
        self, security_context: SecurityContext, run_id: str, call: ToolCall, at: datetime
    ) -> bool:
        if self.begin_fails:
            raise ConnectionError("journal unavailable")
        return await super().begin(security_context, run_id, call, at)

    async def finish(
        self,
        security_context: SecurityContext,
        run_id: str,
        call_id: str,
        outcome: ToolOutcome,
        at: datetime,
    ) -> None:
        if self.finish_fails:
            raise ConnectionError("journal unavailable")
        await super().finish(security_context, run_id, call_id, outcome, at)


async def _with_journal(journal: ToolJournal, *replies: Any, **kw: Any) -> Any:
    d = await deployment(*replies, **kw)
    d.journal = journal
    d.loop._journal = journal  # the same loop, with this journal
    return d


async def test_an_attempt_is_written_before_and_finished_after_execution() -> None:
    d = await deployment(ModelReply(tool_calls=(tool_call("lookup"),)), "done")
    result = await d.loop.start(d.request(), make_ctx())
    assert result.status is LoopStatus.COMPLETED
    assert [c.tool_name for c in d.tools.calls] == ["lookup"]
    [(key, state)] = d.journal.attempts.items()
    assert key[2] == result.run_id and key[3] == "call-1"
    assert state == "finished:success"


async def test_a_call_with_an_existing_attempt_is_never_executed_again() -> None:
    d = await _with_journal(RefusingJournal(), ModelReply(tool_calls=(tool_call("lookup"),)))
    result = await d.loop.start(d.request(), make_ctx())
    assert result.status is LoopStatus.FAILED
    assert d.tools.calls == []  # NOT executed: its outcome may already have happened
    assert (TOOL_OUTCOME_UNKNOWN, "lookup") in [
        (code, attributes.get("tool_name")) for code, attributes in d.alerts.alerts
    ]
    assert "tool.failed" in d.audit.types()


async def test_an_unwritable_journal_means_the_tool_is_not_executed() -> None:
    d = await _with_journal(
        BrokenJournal(begin_fails=True), ModelReply(tool_calls=(tool_call("lookup"),))
    )
    result = await d.loop.start(d.request(), make_ctx())
    assert result.status is LoopStatus.FAILED
    assert d.tools.calls == []
    assert "tool.denied" in d.audit.types()


async def test_an_unfinished_attempt_is_left_for_reconciliation_not_retried() -> None:
    journal = BrokenJournal(finish_fails=True)
    d = await _with_journal(journal, ModelReply(tool_calls=(tool_call("lookup"),)), "done")
    result = await d.loop.start(d.request(), make_ctx())
    assert result.status is LoopStatus.COMPLETED  # the result itself was obtained
    assert [c.tool_name for c in d.tools.calls] == ["lookup"]  # exactly once
    assert set(journal.attempts.values()) == {"started"}  # the sweep will report it
    assert "tool_attempt_not_finished" in [code for code, _ in d.alerts.alerts]


async def test_an_unknown_tool_failure_leaves_its_attempt_for_reconciliation() -> None:
    """F-1: an unclassified failure is UNKNOWN. The attempt is not finished as a definite
    error; the sweep turns it into a reconciliation item. The run stops."""
    tools = ScriptedTools({"lookup": RuntimeError("upstream down")})
    d = await deployment(ModelReply(tool_calls=(tool_call("lookup"),)), "done", tools=tools)
    result = await d.loop.start(d.request(), make_ctx())
    assert result.status is LoopStatus.FAILED
    assert set(d.journal.attempts.values()) == {"started"}


async def test_a_definite_tool_failure_finishes_its_attempt_with_the_error_outcome() -> None:
    from panasa_runtime_core.contracts.tool_idempotency import ToolRejectedError

    tools = ScriptedTools({"lookup": ToolRejectedError()})
    d = await deployment(ModelReply(tool_calls=(tool_call("lookup"),)), "done", tools=tools)
    await d.loop.start(d.request(), make_ctx())
    assert set(d.journal.attempts.values()) == {"finished:error"}


async def test_an_approved_operation_is_journalled_once_across_its_resume() -> None:
    user = {"subject_id": "user-1"}
    d = await deployment(ModelReply(tool_calls=(tool_call("wire_transfer", amount="10"),)), "ok")
    paused = await d.loop.start(d.request(), make_ctx(**user))
    assert paused.status is LoopStatus.PENDING_REVIEW and d.journal.attempts == {}
    assert paused.review_id is not None
    await d.hitl.decide(paused.review_id, ReviewStatus.APPROVED)
    done = await d.loop.resume(paused.run_id, paused.review_id, make_ctx(**user))
    assert done.status is LoopStatus.COMPLETED
    assert list(d.journal.attempts.values()) == ["finished:success"]
    assert [c.tool_name for c in d.tools.calls] == ["wire_transfer"]
