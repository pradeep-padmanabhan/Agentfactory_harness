"""P2-R1 (AR-20261208-AI-SECURITY-P2R1-02): Harness-side acceptance of the four approved
decisions.

* D-F25-1: a PRODUCTION runtime never acts on a human decision unless the tenant is
  ``authority_enforced`` and the gated decision contract (0019) is activated: start-up and
  every resume (a downgrade after start-up is refused).
* D-F25-2: a provider-side evidence refusal in the resume claim refuses the resume
  (``decision_evidence_invalid``), audited, and nothing executes.
* D-F02-1: a mandatory event on a sink that cannot confirm a commit is a failure (never a
  silent best-effort success); such sinks, and non-finalising production state, are refused
  at composition. ``GuaranteedAuditSink`` keeps the capability only over a confirmable sink.
* D-F02-2: no external side effect after an unconfirmed mandatory event of the request (the
  approved tool is not journalled and not executed; the result is withheld).
"""

import uuid
from typing import Any

import pytest
from panasa_runtime_core.contracts import AuditEvent, AuditEventType, ReviewStatus
from panasa_runtime_core.contracts.audit import AuditUnavailableError
from panasa_runtime_core.contracts.common import utc_now
from panasa_runtime_core.contracts.hitl import DecisionEvidenceInvalidError
from panasa_runtime_core.errors import CheckpointError
from panasa_runtime_core.registry import CapabilityName, RuntimeEnvironment
from panasa_runtime_core.testing.builders import make_ctx
from panasa_runtime_core.testing.reference_fakes import (
    EnforcedDecisionAuthority,
    FinalizingInMemoryStateProvider,
    InMemoryHITLProvider,
    InMemoryStateProvider,
    StubAuditSink,
)

from agent_harness.audit_integrity import (
    AUDIT_INCOMPLETE,
    AUDIT_NOT_CONFIRMABLE,
    MANDATORY_AUDIT_FAILURES,
    MandatoryAuditIncompleteError,
    audit_confirmable,
    audit_scope,
    mandatory_audit_incomplete,
    require_audit_complete,
    write_audit,
)
from agent_harness.composition import ProviderRegistration, bundle_problems
from agent_harness.decision_enforcement import (
    CONTRACT_NOT_ACTIVATED,
    NOT_ENFORCED,
    PROBE_UNAVAILABLE,
    enforcement_problems,
)
from agent_harness.errors import RunInterruptedError
from agent_harness.loop import LoopStatus
from agent_harness.resume_refusal import ResumeRefusalReason, ResumeRefusedError
from agent_harness.revocation import GuaranteedAuditSink
from tests.security.test_execution_loop import USER, _paused, _resume_refusals
from tests.security.test_phase4a4b import _descriptor, _full_bundle, _world
from tests.security.test_resume import _Alerts, _Outbox


class BestEffortSink:
    """A sink that cannot confirm a commit (``AuditSink.write`` only), e.g. the S-003 sink."""

    def __init__(self) -> None:
        self.events: list[AuditEvent] = []

    async def write(self, event: AuditEvent) -> None:
        self.events.append(event)


def _event(event_type: AuditEventType = AuditEventType.TOOL_INVOKED) -> AuditEvent:
    ctx = make_ctx()
    return AuditEvent(
        event_id=f"p2r1-{uuid.uuid4().hex}",
        timestamp=utc_now(),
        event_type=event_type,
        tenant_id=ctx.tenant_id,
        agent_id=ctx.agent_id,
        principal_id="user-1",
        action="tool.invoke",
        resource="tool:x",
        result="success",  # type: ignore[arg-type]
    )


# --- D-F02-1: no silent downgrade --------------------------------------------------------


async def test_a_mandatory_event_on_a_best_effort_sink_is_a_failure_never_a_success() -> None:
    alerts: list[tuple[str, dict[str, Any]]] = []

    async def alert(code: str, attributes: dict[str, Any]) -> None:
        alerts.append((code, attributes))

    before = MANDATORY_AUDIT_FAILURES.mandatory_failed
    sink = BestEffortSink()
    with audit_scope():
        assert await write_audit(sink, _event(), alert=alert) is False
        assert mandatory_audit_incomplete()
        with pytest.raises(MandatoryAuditIncompleteError):
            require_audit_complete()
    assert MANDATORY_AUDIT_FAILURES.mandatory_failed == before + 1
    assert alerts and alerts[0][1]["reason"] == AUDIT_NOT_CONFIRMABLE
    assert len(sink.events) == 1  # still handed to the sink, but never counted as committed


async def test_an_informational_event_keeps_best_effort() -> None:
    with audit_scope():
        assert await write_audit(BestEffortSink(), _event(AuditEventType.SUBJECT_KEY_ROTATED))
        assert not mandatory_audit_incomplete()


async def test_a_confirmable_sink_commits_the_mandatory_event() -> None:
    sink = StubAuditSink()
    with audit_scope():
        assert await write_audit(sink, _event()) is True
        require_audit_complete()  # nothing unconfirmed: no refusal
    assert len(sink.events) == 1


async def test_guaranteed_sink_confirms_only_over_a_confirmable_primary() -> None:
    over_best_effort = GuaranteedAuditSink(BestEffortSink(), _Outbox(), _Alerts())
    over_confirmed = GuaranteedAuditSink(StubAuditSink(), _Outbox(), _Alerts())
    assert not audit_confirmable(over_best_effort)
    assert audit_confirmable(over_confirmed)
    with pytest.raises(AuditUnavailableError):  # queued is not committed
        await over_best_effort.write_required(_event())
    await over_confirmed.write_required(_event())


async def test_guaranteed_sink_never_reports_success_when_the_primary_fails() -> None:
    class Failing(StubAuditSink):
        async def write_required(self, event: AuditEvent) -> None:
            raise AuditUnavailableError()

    outbox = _Outbox()
    sink = GuaranteedAuditSink(Failing(), outbox, _Alerts())
    with pytest.raises(AuditUnavailableError):
        await sink.write_required(_event())
    with audit_scope():
        assert await write_audit(sink, _event()) is False
        assert mandatory_audit_incomplete()


def test_composition_refuses_a_non_confirmable_audit_sink_in_every_environment() -> None:
    world = _world()
    for environment in (RuntimeEnvironment.DEVELOPMENT, RuntimeEnvironment.PRODUCTION):
        problems = bundle_problems(_full_bundle(world, audit=BestEffortSink()), environment)
        assert "provider:audit_not_confirmable" in problems
    caps = dict(_full_bundle(world).capabilities)
    caps[CapabilityName.AUDIT] = ProviderRegistration(
        _descriptor(CapabilityName.AUDIT), BestEffortSink()
    )
    problems = bundle_problems(
        _full_bundle(world, capabilities=caps), RuntimeEnvironment.DEVELOPMENT
    )
    assert "provider:audit_not_confirmable" in problems


def test_production_composition_refuses_a_state_store_that_cannot_finalise() -> None:
    world = _world()
    caps = dict(_full_bundle(world).capabilities)
    caps[CapabilityName.STATE] = ProviderRegistration(
        _descriptor(CapabilityName.STATE), InMemoryStateProvider()
    )
    bundle = _full_bundle(world, capabilities=caps)
    assert "provider:state_not_finalizer" in bundle_problems(bundle, RuntimeEnvironment.PRODUCTION)
    assert "provider:state_not_finalizer" not in bundle_problems(
        bundle, RuntimeEnvironment.DEVELOPMENT
    )
    caps[CapabilityName.STATE] = ProviderRegistration(
        _descriptor(CapabilityName.STATE), FinalizingInMemoryStateProvider()
    )
    assert (
        bundle_problems(_full_bundle(world, capabilities=caps), RuntimeEnvironment.PRODUCTION) == []
    )


# --- D-F25-1: production requires the enforced decision authority ---------------------


def test_production_composition_with_hitl_requires_the_enforcement_probe() -> None:
    world = _world()
    bundle = _full_bundle(world, decision_enforcement=None)
    assert "provider:missing:decision_enforcement" in bundle_problems(
        bundle, RuntimeEnvironment.PRODUCTION
    )
    assert "provider:missing:decision_enforcement" not in bundle_problems(
        bundle, RuntimeEnvironment.DEVELOPMENT
    )


async def test_enforcement_problems_fail_closed() -> None:
    assert await enforcement_problems(EnforcedDecisionAuthority(), "t") == []
    assert await enforcement_problems(EnforcedDecisionAuthority("runtime_recorded"), "t") == [
        NOT_ENFORCED
    ]
    assert await enforcement_problems(EnforcedDecisionAuthority("authority_enabled"), "t") == [
        NOT_ENFORCED
    ]
    assert await enforcement_problems(EnforcedDecisionAuthority(activated=False), "t") == [
        CONTRACT_NOT_ACTIVATED
    ]

    class Broken(EnforcedDecisionAuthority):
        async def state(self, tenant_id: str) -> str:
            raise OSError("database unavailable")

    assert await enforcement_problems(Broken(), "t") == [PROBE_UNAVAILABLE]


@pytest.mark.parametrize(
    ("state", "activated"),
    [("runtime_recorded", True), ("authority_enabled", True), ("authority_enforced", False)],
)
async def test_a_production_resume_is_refused_after_an_enforcement_downgrade(
    state: str, activated: bool
) -> None:
    d, review_id = await _paused()
    await d.hitl.decide(review_id, ReviewStatus.APPROVED)
    d.decision_enforcement.decision_state = state  # downgraded after start-up
    d.decision_enforcement.activated = activated
    with pytest.raises(ResumeRefusedError) as refused:
        await d.loop.resume(d.paused_run_id, review_id, make_ctx(**USER))
    assert refused.value.reason is ResumeRefusalReason.DECISION_AUTHORITY_NOT_ENFORCED
    assert d.tools.calls == []
    refusals = _resume_refusals(d)
    assert refusals and refusals[-1]["reason_code"] == "decision_authority_not_enforced"
    # nothing was claimed: once enforcement is restored the genuine decision proceeds once
    d.decision_enforcement.decision_state, d.decision_enforcement.activated = (
        "authority_enforced",
        True,
    )
    result = await d.loop.resume(d.paused_run_id, review_id, make_ctx(**USER))
    assert result.status is LoopStatus.COMPLETED and len(d.tools.calls) == 1


# --- D-F25-2: evidence refusal at the claim ---------------------------------------------


class EvidenceRefusingHITL(InMemoryHITLProvider):
    """A HITL provider whose claim verifies decision evidence and finds none (the PostgreSQL
    provider's D-F25-2 behaviour for a review the runtime credential approved itself)."""

    async def claim_resume(self, review_id: str, security_context: Any) -> bool:
        raise DecisionEvidenceInvalidError


async def test_an_approval_without_valid_evidence_is_refused_and_nothing_executes() -> None:
    d, review_id = await _paused(hitl=EvidenceRefusingHITL())
    await d.hitl.decide(review_id, ReviewStatus.APPROVED)
    with pytest.raises(ResumeRefusedError) as refused:
        await d.loop.resume(d.paused_run_id, review_id, make_ctx(**USER))
    assert refused.value.reason is ResumeRefusalReason.DECISION_EVIDENCE_INVALID
    assert d.tools.calls == [] and d.journal.rows == {}
    refusals = _resume_refusals(d)
    assert refusals and refusals[-1]["reason_code"] == "decision_evidence_invalid"


# --- D-F02-2: side-effect gate -------------------------------------------------------------


class FailingOn(StubAuditSink):
    """Confirms every event except the named mandatory event types (store unavailable)."""

    def __init__(self, *failing: AuditEventType) -> None:
        super().__init__()
        self.failing = set(failing)

    async def write_required(self, event: AuditEvent) -> None:
        if event.event_type in self.failing:
            raise AuditUnavailableError()
        await super().write_required(event)

    def types(self) -> list[str]:
        return [e.event_type.value for e in self.events]


async def test_an_unconfirmed_approval_event_stops_the_approved_tool_before_any_side_effect() -> (
    None
):
    """G6 / F02 T6: ``human.approval.granted`` fails to commit on resume, before the transfer:
    the tool is not journalled and not executed, and no success is released."""
    d, review_id = await _paused()
    await d.hitl.decide(review_id, ReviewStatus.APPROVED)
    sink = FailingOn(AuditEventType.HUMAN_APPROVAL_GRANTED)
    d.audit = sink  # type: ignore[assignment]
    assert d.runtime is not None
    d.loop = d.make_loop(d.runtime)
    with pytest.raises(RunInterruptedError) as interrupted:
        await d.loop.resume(d.paused_run_id, review_id, make_ctx(**USER))
    assert interrupted.value.cause_code == AUDIT_INCOMPLETE
    assert d.tools.calls == []  # 0 transfers
    assert d.journal.rows == {}  # no write-ahead attempt: nothing uncertain to reconcile


async def test_a_failure_before_the_claim_never_consumes_the_review() -> None:
    """An unconfirmed mandatory event earlier in the resume request refuses before the
    single-use claim, so the genuine decision can still be resumed once audit recovers."""
    d, review_id = await _paused()
    await d.hitl.decide(review_id, ReviewStatus.APPROVED)
    with audit_scope() as scope:
        scope.mandatory_failures = 1  # an earlier mandatory event of this request failed
        with pytest.raises(RunInterruptedError) as interrupted:
            await d.loop.resume(d.paused_run_id, review_id, make_ctx(**USER))
    assert interrupted.value.cause_code == AUDIT_INCOMPLETE
    assert interrupted.value.side_effects_possible is False
    assert d.tools.calls == []
    result = await d.loop.resume(d.paused_run_id, review_id, make_ctx(**USER))
    assert result.status is LoopStatus.COMPLETED and len(d.tools.calls) == 1


async def test_an_unaudited_approval_request_never_becomes_a_resumable_pause() -> None:
    """D-F02-2 at the approval pause: ``human.approval.requested`` fails to commit after the
    review row exists. The run is interrupted (never a usable pause), and a genuine approval
    later recorded on the orphaned review cannot resume it: nothing executes."""
    from tests.security.test_execution_loop import HIGH, deployment

    d = await deployment(HIGH, "transfer complete")
    d.audit = FailingOn(AuditEventType.HUMAN_APPROVAL_REQUESTED)  # type: ignore[assignment]
    assert d.runtime is not None
    d.loop = d.make_loop(d.runtime)
    with pytest.raises(RunInterruptedError) as interrupted:
        await d.loop.start(d.request(), make_ctx(**USER))
    assert interrupted.value.cause_code == AUDIT_INCOMPLETE
    [review_id] = list(d.hitl._decisions)  # the orphaned review row
    await d.hitl.decide(review_id, ReviewStatus.APPROVED)
    with pytest.raises((ResumeRefusedError, RunInterruptedError, CheckpointError)):
        await d.loop.resume(interrupted.value.run_id, review_id, make_ctx(**USER))
    assert d.tools.calls == []
    assert d.journal.rows == {}
