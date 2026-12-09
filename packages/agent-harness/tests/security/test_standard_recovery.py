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
    CurrentAuthorization,
    InMemoryRecoveryIdentityStore,
    RecoveryCase,
    classify,
    recovery_event_id,
    scope_digest,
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


class Status:
    """Test ``CurrentAuthorizationSource``: the customer's CURRENT view of the initiator (an
    IdP, a credential registry, grants), obtained at recovery time."""

    def __init__(
        self,
        active: bool = True,
        fails: bool = False,
        may_invoke: bool = True,
        scopes: frozenset[str] | None = None,
    ) -> None:
        self.active = active
        self.fails = fails
        self.may_invoke = may_invoke
        self.scopes = scopes
        self.checked: list[tuple[str, int]] = []

    async def current(
        self, recovery: SecurityContext, initiator: InitiatorAuthority, *, agent_version: int
    ) -> CurrentAuthorization | None:
        self.checked.append((initiator.principal_id, agent_version))
        if self.fails:
            raise ConnectionError("identity provider unavailable")
        scopes = self.scopes if self.scopes is not None else frozenset(make_ctx().scopes)
        return CurrentAuthorization(self.active, self.may_invoke, scopes)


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
    d.identities = InMemoryRecoveryIdentityStore(d.world.clock)
    d.status = Status()
    d.loop._identities = d.identities
    d.loop._current_authorization = d.status
    ctx = make_ctx()
    with pytest.raises(_Crash):
        await d.loop.start(d.request(), ctx)
    [run_id] = list(d.state._checkpoints)
    d.world.clock.now = d.world.clock.now + timedelta(seconds=120)  # past the lease
    return d, run_id


def recovered_events(d: Any, *phases: str) -> list[Any]:
    """``run.recovered`` events; by default the outcome phases (completed, refused)."""
    wanted = phases or ("completed", "refused")
    return [
        e
        for e in d.audit.events
        if e.event_type.value == "run.recovered" and e.attributes["recovery_phase"] in wanted
    ]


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


async def test_without_an_identity_store_nothing_is_continued() -> None:
    d, run_id = await crashed(_Crash(), "never")
    d.loop._identities = None
    with pytest.raises(ResumeRefusedError):
        await d.loop.recover(run_id, recovery())
    [event] = recovered_events(d)
    assert (event.result.value, event.attributes["reason_code"]) == (
        "denied",
        "identity_store_unavailable",
    )
    assert event.attributes["recovery_case"] == "A"  # the classification is still recorded
    assert len(d.model.requests) == 1


async def test_another_initiator_never_passes_the_subject_binding() -> None:
    d, run_id = await crashed(_Crash(), "never")
    impostor = make_ctx(subject_id="someone-else")
    row = d.identities.rows[("tenant-a", "agent-a", run_id)]
    row.initiator = derive_initiator_authority(impostor, ())  # a record altered at rest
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


# --- F3T-D2: the recovery identity record --------------------------------------------------


async def test_the_identity_is_recorded_at_start_and_retired_at_completion() -> None:
    d, run_id = await crashed(_Crash(), "done")
    stored = d.identities.rows[("tenant-a", "agent-a", run_id)]
    assert stored.initiator.principal_id == make_ctx().principal_id
    assert stored.agent_version == 1 and stored.definition_hash.startswith("sha256:")
    assert len(stored.scope_digest) == 64  # a digest of the scopes, not the scopes
    await d.loop.recover(run_id, recovery())
    assert ("tenant-a", "agent-a", run_id) not in d.identities.rows  # terminal: retired


async def test_a_paused_run_keeps_its_identity_until_it_terminates() -> None:
    d = await deployment(ModelReply(tool_calls=(tool_call("wire_transfer"),)), "done")
    d.loop._identities = store = InMemoryRecoveryIdentityStore(d.world.clock)
    result = await d.loop.start(d.request(), make_ctx())
    assert result.status is LoopStatus.PENDING_REVIEW
    assert ("tenant-a", "agent-a", result.run_id) in store.rows


async def test_a_missing_or_expired_identity_refuses() -> None:
    d, run_id = await crashed(_Crash(), "never")
    d.world.clock.now = d.world.clock.now + timedelta(hours=7)  # past the 6-hour lifetime
    with pytest.raises(ResumeRefusedError):
        await d.loop.recover(run_id, recovery())
    [event] = recovered_events(d)
    assert event.attributes["reason_code"] == "identity_missing_or_expired"
    assert len(d.model.requests) == 1


async def test_an_identity_for_another_version_refuses() -> None:
    d, run_id = await crashed(_Crash(), "never")
    d.identities.rows[("tenant-a", "agent-a", run_id)].agent_version = 2
    with pytest.raises(ResumeRefusedError):
        await d.loop.recover(run_id, recovery())
    assert recovered_events(d)[0].attributes["reason_code"] == "identity_version_mismatch"


async def test_the_identity_is_written_once() -> None:
    d, run_id = await crashed(_Crash(), "never")
    row = d.identities.rows[("tenant-a", "agent-a", run_id)]
    other = derive_initiator_authority(make_ctx(principal_id="user-mallory"), ())
    assert not await d.identities.record(
        make_ctx(),
        run_id,
        initiator=other,
        agent_version=1,
        definition_hash=row.definition_hash,
        original_scopes=row.original_scopes,
        scope_digest=row.scope_digest,
    )
    assert d.identities.rows[("tenant-a", "agent-a", run_id)].initiator.principal_id != (
        "user-mallory"
    )


async def test_an_identity_is_invisible_to_another_tenant_or_agent() -> None:
    d, run_id = await crashed(_Crash(), "never")
    for tenant, agent in (("tenant-b", "agent-a"), ("tenant-a", "agent-b")):
        assert await d.identities.read(make_ctx(tenant_id=tenant, agent_id=agent), run_id) is None


@pytest.mark.parametrize(
    ("status", "reason"),
    [
        (None, "current_authorization_unverifiable"),
        (Status(active=False), "principal_inactive"),
        (Status(fails=True), "principal_inactive"),
    ],
)
async def test_the_principal_is_revalidated_before_recovery(status: Any, reason: str) -> None:
    d, run_id = await crashed(_Crash(), "never")
    d.loop._current_authorization = status
    with pytest.raises(ResumeRefusedError):
        await d.loop.recover(run_id, recovery())
    assert recovered_events(d)[0].attributes["reason_code"] == reason
    assert len(d.model.requests) == 1


async def test_recovery_never_widens_the_initiators_authority() -> None:
    """The rebuilt context carries the recorded identity with NO scopes: a recovered run can
    never do more than its initiator could, and the recovery principal's own scope is gone."""
    d, run_id = await crashed(_Crash(), "done")
    await d.loop.recover(run_id, recovery())
    [completed] = recovered_events(d, "completed")
    assert completed.principal_id == make_ctx().principal_id
    assert d.status.checked == [(make_ctx().principal_id, 1)]


# --- F3T-A1: the run.recovered audit contract ----------------------------------------------


async def test_attempted_then_completed_with_immutable_ids() -> None:
    d, run_id = await crashed(_Crash(), "done")
    await d.loop.recover(run_id, recovery())
    events = recovered_events(d, "attempted", "completed")
    assert [(e.attributes["recovery_phase"], e.result.value) for e in events] == [
        ("attempted", "pending"),
        ("completed", "success"),
    ]
    sequence = events[0].attributes["checkpoint_sequence"]
    assert [e.event_id for e in events] == [
        recovery_event_id("tenant-a", "agent-a", run_id, sequence, phase)
        for phase in ("attempted", "completed")
    ]
    for event in events:
        assert set(event.attributes) <= {
            "run_id",
            "recovery_phase",
            "recovery_case",
            "reason_code",
            "replayed_calls",
            "checkpoint_sequence",
            "recovered_by",
            "definition_version",
            "effective_scope_count",
            "effective_max_risk",
            "run_status",
            "run_error",
        }  # codes only: no credential, prompt or tool payload


async def test_a_repeated_recovery_emits_no_second_completion() -> None:
    d, run_id = await crashed(_Crash(), "done")
    await d.loop.recover(run_id, recovery())
    with pytest.raises(ResumeRefusedError):
        await d.loop.recover(run_id, recovery())
    assert len(recovered_events(d, "completed")) == 1
    [refused] = recovered_events(d, "refused")
    assert refused.attributes["recovery_case"] == "D"


class CrashOnceAudit:
    """Persists the event, then the process dies (crash during audit emission). The store
    deduplicates by event id, as the PostgreSQL audit chain does."""

    def __init__(self, inner: Any) -> None:
        self.inner = inner
        self.by_id: dict[str, Any] = {}
        self.crashed = False

    async def write(self, event: Any) -> None:
        if event.event_id not in self.by_id:
            self.by_id[event.event_id] = event
            await self.inner.write(event)
        if event.attributes.get("recovery_phase") == "attempted" and not self.crashed:
            self.crashed = True
            raise _Crash()

    # P2-R1 D-F02-1: mandatory events take the confirmed path; same crash behaviour.
    write_required = write


async def test_a_crash_during_audit_emission_executes_nothing_and_a_retry_is_idempotent() -> None:
    d, run_id = await crashed(_Crash(), "done")
    audit = CrashOnceAudit(d.audit)
    original = d.audit.write
    d.audit.write = audit.write  # type: ignore[method-assign]
    d.audit.write_required = audit.write_required  # type: ignore[method-assign]
    audit.inner = type("Inner", (), {"write": staticmethod(original)})()
    with pytest.raises(_Crash):
        await d.loop.recover(run_id, recovery())
    assert len(d.model.requests) == 1  # crashed before the claim: nothing ran
    result = await d.loop.recover(run_id, recovery())  # the next sweep
    assert result.status is LoopStatus.COMPLETED
    attempted = [
        e for e in audit.by_id.values() if e.attributes.get("recovery_phase") == "attempted"
    ]
    assert len(attempted) == 1  # the retried emission had the SAME id: deduplicated
    assert len(recovered_events(d, "completed")) == 1


# --- authorisation correctness: effective = original ∩ current -----------------------------


def scoped_ctx(*scopes: str) -> SecurityContext:
    """``make_ctx()`` with verified scopes (as an authentication step would issue them)."""
    base = make_ctx()
    return SecurityContext.issue(
        tenant_id=base.tenant_id,
        agent_id=base.agent_id,
        principal_id=base.principal_id,
        principal_type=base.principal_type,
        authenticated_at=base.authenticated_at,
        scopes=scopes,
        subject=base.subject,
    )


async def _crashed_with_scopes(*scopes: str) -> tuple[Any, str]:
    """A run started by an initiator holding ``scopes`` (the record keeps them, verified)."""
    d = await deployment(_Crash(), "done")
    d.identities = InMemoryRecoveryIdentityStore(d.world.clock)
    d.status = Status(scopes=frozenset(scopes))
    d.loop._identities = d.identities
    d.loop._current_authorization = d.status
    with pytest.raises(_Crash):
        await d.loop.start(d.request(), scoped_ctx(*scopes))
    [run_id] = list(d.state._checkpoints)
    d.world.clock.now = d.world.clock.now + timedelta(seconds=120)
    return d, run_id


async def test_a_permission_removed_after_the_crash_is_not_regained() -> None:
    d, run_id = await _crashed_with_scopes("agent:invoke", "reports:read")
    d.status.scopes = frozenset({"agent:invoke"})  # reports:read revoked meanwhile
    assert (await d.loop.recover(run_id, recovery())).status is LoopStatus.COMPLETED
    [completed] = recovered_events(d, "completed")
    assert completed.attributes["effective_scope_count"] == 1  # original ∩ current


async def test_a_wider_current_authorisation_never_widens_the_run() -> None:
    d, run_id = await _crashed_with_scopes("agent:invoke")
    d.status.scopes = frozenset({"agent:invoke", "admin:everything"})
    await d.loop.recover(run_id, recovery())
    [completed] = recovered_events(d, "completed")
    assert completed.attributes["effective_scope_count"] == 1  # never more than the original
    assert completed.attributes["effective_max_risk"] == "MEDIUM"


async def test_losing_the_right_to_invoke_this_agent_refuses() -> None:
    d, run_id = await _crashed_with_scopes("agent:invoke")
    d.status.may_invoke = False
    with pytest.raises(ResumeRefusedError):
        await d.loop.recover(run_id, recovery())
    assert recovered_events(d)[0].attributes["reason_code"] == "permission_removed"
    assert len(d.model.requests) == 1


async def test_a_deactivated_principal_refuses() -> None:
    d, run_id = await _crashed_with_scopes("agent:invoke")
    d.status.active = False
    with pytest.raises(ResumeRefusedError):
        await d.loop.recover(run_id, recovery())
    assert recovered_events(d)[0].attributes["reason_code"] == "principal_inactive"


@pytest.mark.parametrize("tamper", ["scopes", "risk"])
async def test_an_original_authorisation_that_cannot_be_verified_refuses(tamper: str) -> None:
    d, run_id = await _crashed_with_scopes("agent:invoke")
    row = d.identities.rows[("tenant-a", "agent-a", run_id)]
    if tamper == "scopes":
        row.original_scopes = frozenset({"agent:invoke", "admin:everything"})  # digest differs
    else:
        row.initiator = row.initiator.model_copy(update={"max_risk": "HIGH"})  # not derivable
    with pytest.raises(ResumeRefusedError):
        await d.loop.recover(run_id, recovery())
    assert recovered_events(d)[0].attributes["reason_code"] == "original_authorization_unverifiable"
    assert len(d.model.requests) == 1


async def test_the_recorded_digest_is_the_scopes_digest() -> None:
    d, run_id = await _crashed_with_scopes("b:scope", "a:scope")
    row = d.identities.rows[("tenant-a", "agent-a", run_id)]
    assert row.scope_digest == scope_digest({"a:scope", "b:scope"})


async def test_a_changed_agent_version_refuses() -> None:
    from types import SimpleNamespace

    d, run_id = await crashed(_Crash(), "never")
    real = d.loop._runtime.definition
    newer = SimpleNamespace(
        definition=real.definition.model_copy(update={"version": real.definition.version + 1}),
        definition_hash=real.definition_hash,
    )

    class Runtime:
        def __getattr__(self, name: str) -> Any:
            return getattr(d.runtime, name)

        definition = newer

    d.loop._runtime = Runtime()
    with pytest.raises(ResumeRefusedError):
        await d.loop.recover(run_id, recovery())
    assert recovered_events(d)[0].attributes["reason_code"] == "agent_version_changed"
    assert len(d.model.requests) == 1


async def test_a_recovery_principal_of_another_tenant_is_refused() -> None:
    d, run_id = await crashed(_Crash(), "never")
    other = SecurityContext.issue(
        tenant_id="tenant-b",
        agent_id="agent-a",
        principal_id="recovery:agent-a",
        principal_type=PrincipalType.OPERATOR,
        authenticated_at=NOW,
        scopes=(OperatorScope.RUN_RECOVER.value,),
    )
    with pytest.raises((AuthorizationError, ResumeRefusedError)):
        await d.loop.recover(run_id, other)
    assert len(d.model.requests) == 1


async def test_a_paused_run_is_never_recovered() -> None:
    d = await deployment(ModelReply(tool_calls=(tool_call("wire_transfer"),)), "done")
    d.loop._identities = InMemoryRecoveryIdentityStore(d.world.clock)
    d.loop._current_authorization = Status()
    result = await d.loop.start(d.request(), make_ctx())
    assert result.status is LoopStatus.PENDING_REVIEW
    d.world.clock.now = d.world.clock.now + timedelta(seconds=120)
    with pytest.raises(ResumeRefusedError):
        await d.loop.recover(result.run_id, recovery())
    [refused] = recovered_events(d)
    assert refused.attributes["reason_code"] == "run_not_running"


async def test_a_completed_run_is_never_recovered_and_cannot_be_rerecorded() -> None:
    d, run_id = await crashed(_Crash(), "done")
    await d.loop.recover(run_id, recovery())
    key = ("tenant-a", "agent-a", run_id)
    assert key in d.identities.tombstones and key not in d.identities.rows
    row_scopes = frozenset(make_ctx().scopes)
    assert not await d.identities.record(
        make_ctx(),
        run_id,
        initiator=derive_initiator_authority(make_ctx(), ()),
        agent_version=1,
        definition_hash="sha256:" + "0" * 64,
        original_scopes=row_scopes,
        scope_digest=scope_digest(row_scopes),
    )
    with pytest.raises(ResumeRefusedError):
        await d.loop.recover(run_id, recovery())
    assert recovered_events(d, "refused")[-1].attributes["reason_code"] == "run_not_running"


async def test_conflicting_recovery_attempts_have_exactly_one_winner() -> None:
    import asyncio

    d, run_id = await crashed(_Crash(), "done")
    outcomes = await asyncio.gather(
        d.loop.recover(run_id, recovery()),
        d.loop.recover(run_id, recovery()),
        return_exceptions=True,
    )
    completed = [o for o in outcomes if not isinstance(o, BaseException)]
    refused = [o for o in outcomes if isinstance(o, ResumeRefusedError)]
    assert len(completed) == 1 and len(refused) == 1
    assert completed[0].status is LoopStatus.COMPLETED
    assert len(d.model.requests) == 2  # the crashed call and ONE continuation
    assert len(recovered_events(d, "completed")) == 1


# --- F3T-D3: effective authorisation during the recovered execution --------------------------


class ChangingStatus(Status):
    """The customer's authorisation changes BETWEEN the recovery check and a later tool call:
    ``later`` applies from the second ``current()`` call on."""

    def __init__(self, initial: frozenset[str], **later: Any) -> None:
        super().__init__(scopes=initial)
        self.later = later

    async def current(
        self, recovery: SecurityContext, initiator: InitiatorAuthority, *, agent_version: int
    ) -> CurrentAuthorization | None:
        if self.checked:
            for name, value in self.later.items():
                setattr(self, name, value)
        return await super().current(recovery, initiator, agent_version=agent_version)


async def _crashed_before_a_tool(*scopes: str) -> tuple[Any, str]:
    """Crashed before the tool's write-ahead record (case A): recovery executes the tool."""
    d = await deployment(
        ModelReply(tool_calls=(tool_call("lookup"),)),
        "done",
        journal=CrashingJournal("before_begin"),
    )
    d.identities = InMemoryRecoveryIdentityStore(d.world.clock)
    d.status = Status(scopes=frozenset(scopes))
    d.loop._identities = d.identities
    d.loop._current_authorization = d.status
    with pytest.raises(_Crash):
        await d.loop.start(d.request(), scoped_ctx(*scopes))
    [run_id] = list(d.state._checkpoints)
    d.world.clock.now = d.world.clock.now + timedelta(seconds=120)
    return d, run_id


def _denied_reasons(d: Any) -> list[str]:
    return [
        e.attributes.get("reason_code", "")
        for e in d.audit.events
        if e.event_type.value == "tool.denied"
    ]


async def test_the_recovered_run_executes_with_exactly_the_effective_scopes() -> None:
    seen: list[frozenset[str]] = []
    d, run_id = await _crashed_before_a_tool("agent:invoke", "reports:read", "files:write")
    d.status.scopes = frozenset({"agent:invoke", "reports:read", "admin:everything"})
    original_execute = d.tools.execute

    async def recording(call: ToolCall, sc: SecurityContext) -> Any:
        seen.append(sc.scopes)
        return await original_execute(call, sc)

    d.tools.execute = recording
    assert (await d.loop.recover(run_id, recovery())).status is LoopStatus.COMPLETED
    # original ∩ current: files:write was revoked, admin:everything was never original
    assert seen == [frozenset({"agent:invoke", "reports:read"})]
    assert OperatorScope.RUN_RECOVER.value not in seen[0]


@pytest.mark.parametrize(
    ("later", "reason"),
    [
        ({"active": False}, "recovery_principal_inactive"),
        ({"may_invoke": False}, "recovery_permission_removed"),
        ({"fails": True}, "recovery_principal_inactive"),
        ({"scopes": frozenset({"agent:invoke"})}, "recovery_authorization_changed"),
    ],
)
async def test_an_authorisation_change_during_execution_stops_the_external_effect(
    later: dict[str, Any], reason: str
) -> None:
    d, run_id = await _crashed_before_a_tool("agent:invoke", "reports:read")
    d.loop._current_authorization = ChangingStatus(
        frozenset({"agent:invoke", "reports:read"}), **later
    )
    failed = await d.loop.recover(run_id, recovery())
    assert (failed.status, failed.error_code) == (LoopStatus.FAILED, "authorization_error")
    assert d.tools.calls == []  # never sent
    assert reason in _denied_reasons(d)
    assert len(d.journal.rows) == 0  # nothing journalled either
    [done] = recovered_events(d, "completed")  # P5: never recorded as a successful recovery
    assert done.result.value == "error"
    assert (done.attributes["run_status"], done.attributes["run_error"]) == (
        "failed",
        "AUTHORIZATION_ERROR",
    )


async def test_a_wider_authorisation_during_execution_changes_nothing() -> None:
    d, run_id = await _crashed_before_a_tool("agent:invoke")
    d.loop._current_authorization = ChangingStatus(
        frozenset({"agent:invoke"}), scopes=frozenset({"agent:invoke", "admin:everything"})
    )
    assert (await d.loop.recover(run_id, recovery())).status is LoopStatus.COMPLETED
    assert [c.tool_name for c in d.tools.calls] == ["lookup"]  # exactly once
    [done] = recovered_events(d, "completed")
    assert (done.result.value, done.attributes["run_status"]) == ("success", "completed")


async def test_the_source_disappearing_during_execution_fails_closed() -> None:
    d, run_id = await _crashed_before_a_tool("agent:invoke")
    status = d.status

    async def vanish(*args: Any, **kwargs: Any) -> Any:
        d.loop._current_authorization = None  # the source is gone after the recovery check
        return await Status.current(status, *args, **kwargs)

    status.current = vanish  # type: ignore[method-assign]
    failed = await d.loop.recover(run_id, recovery())
    assert (failed.status, failed.error_code) == (LoopStatus.FAILED, "authorization_error")
    assert d.tools.calls == []
    assert "recovery_current_authorization_unverifiable" in _denied_reasons(d)


async def test_ordinary_runs_are_never_revalidated() -> None:
    d = await deployment(ModelReply(tool_calls=(tool_call("lookup"),)), "done")
    d.loop._identities = InMemoryRecoveryIdentityStore(d.world.clock)
    d.loop._current_authorization = status = Status(active=False)
    assert (await d.loop.start(d.request(), make_ctx())).status is LoopStatus.COMPLETED
    assert status.checked == []  # only a RECOVERED run is revalidated
    assert [c.tool_name for c in d.tools.calls] == ["lookup"]


async def test_a_refused_revalidation_leaves_no_grant_behind() -> None:
    d, run_id = await _crashed_before_a_tool("agent:invoke")
    d.loop._current_authorization = ChangingStatus(frozenset({"agent:invoke"}), active=False)
    failed = await d.loop.recover(run_id, recovery())
    assert (failed.status, failed.error_code) == (LoopStatus.FAILED, "authorization_error")
    assert d.loop._recovering == {}
    with pytest.raises(ResumeRefusedError):  # failed closed: terminal, never retried
        await d.loop.recover(run_id, recovery())
    assert d.tools.calls == []
