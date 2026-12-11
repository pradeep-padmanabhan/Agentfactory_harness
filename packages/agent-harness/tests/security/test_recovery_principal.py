"""draft.14 recovery identity (Step 4): a least-privilege RECOVERY principal continues a
crashed orchestrator run as its CHECKPOINTED initiator, verified against the run's subject
binding. It can do nothing else."""

from typing import Any

import pytest
from panasa_runtime_core.contracts import PrincipalType, SecurityContext
from panasa_runtime_core.contracts.security import OperatorScope
from panasa_runtime_core.errors import AuthorizationError
from panasa_runtime_core.testing.builders import NOW

from agent_harness.loop import LoopStatus
from agent_harness.resume_refusal import ResumeRefusedError
from tests.delegation_fixtures import TENANT, initiator
from tests.helpers import reseal_as_compromised_runtime
from tests.orchestration_fixtures import Orchestra

# crash recovery: the crashed run is bounded by a real-clock deadline; run it on the
# virtual-clock loop so a host stall cannot consume it (panasa_runtime_core.testing.virtual_time)
pytestmark = pytest.mark.virtual_time

SUBJECT = "subject-alice-7"


def recovery(*scopes: str, agent_id: str = "orchestrator-a") -> SecurityContext:
    return SecurityContext.issue(
        tenant_id=TENANT,
        agent_id=agent_id,
        principal_id=f"recovery:{agent_id}",
        principal_type=PrincipalType.OPERATOR,
        authenticated_at=NOW,
        scopes=scopes or (OperatorScope.RUN_RECOVER.value,),
    )


async def _crashed(subject: str | None = None) -> tuple[Orchestra, str]:
    from tests.security.test_orchestrator_graph import _Crash, _three

    o = await _three("alpha output", "beta output", "gamma output")
    o.transport.crash_after = 1  # alpha executes, then the parent process dies
    await o.start(order=["alpha", "beta", "gamma"])
    with pytest.raises(_Crash):
        await o.loop.start(o.request(), initiator(subject_id=subject))  # type: ignore[union-attr]
    run_id = next(iter(o.tree._trees))[1]
    o.advance(120)  # past the recovery lease
    return o, run_id


async def test_recovery_continues_as_the_checkpointed_initiator() -> None:
    o, run_id = await _crashed()
    recovered = await o.loop.recover(run_id, recovery())  # type: ignore[union-attr]
    assert recovered.status is LoopStatus.COMPLETED
    assert [o.calls(n) for n in ("alpha", "beta", "gamma")] == [1, 1, 1]  # never twice
    [event] = o.events("agent.orchestration.recovered")
    assert event.principal_id == "user-app"  # the original initiator, not the service
    assert event.attributes["recovered_by"] == "recovery:orchestrator-a"


async def test_a_subject_bound_run_is_recovered_through_its_binding() -> None:
    """The rebuilt context passes the run's HMAC subject binding (tenant, agent, run,
    subject): only the original subject can ever match."""
    o, run_id = await _crashed(SUBJECT)
    recovered = await o.loop.recover(run_id, recovery())  # type: ignore[union-attr]
    assert recovered.status is LoopStatus.COMPLETED
    [event] = o.events("agent.orchestration.recovered")
    assert event.attributes["recovered_by"] == "recovery:orchestrator-a"


@pytest.mark.parametrize(
    "principal",
    [
        recovery(OperatorScope.RUN_RECOVER.value, OperatorScope.HITL_DECIDE.value),
        recovery(OperatorScope.HITL_DECIDE.value),
        recovery(OperatorScope.RUN_READ.value),
        recovery(agent_id="orchestrator-b"),
    ],
    ids=["extra-scope", "hitl-operator", "read-operator", "other-agent"],
)
async def test_anything_but_the_exact_recovery_principal_is_refused(principal: Any) -> None:
    o, run_id = await _crashed()
    with pytest.raises(AuthorizationError):
        await o.loop.recover(run_id, principal)  # type: ignore[union-attr]
    assert o.calls("beta") == 0 and not o.events("agent.orchestration.recovered")


async def test_the_recovery_principal_never_starts_or_resumes_a_run() -> None:
    o, run_id = await _crashed()
    with pytest.raises(AuthorizationError):
        await o.loop.start(o.request(), recovery())  # type: ignore[union-attr]
    with pytest.raises((AuthorizationError, ResumeRefusedError)):
        await o.loop.resume(run_id, "review-1", recovery())  # type: ignore[union-attr]
    assert o.calls("beta") == 0


async def test_a_tampered_checkpoint_initiator_fails_the_subject_binding() -> None:
    o, run_id = await _crashed(SUBJECT)
    checkpoint, _ = await o.parent_state(run_id)
    tenant, agent, body = o.payloads._payloads[checkpoint.payload_ref]
    assert SUBJECT.encode() in body
    o.payloads._payloads[checkpoint.payload_ref] = (
        tenant,
        agent,
        body.replace(SUBJECT.encode(), b"subject-mallory"),
    )
    # P2-R1 D-F03-1: a payload modified through the database alone fails its keyed MAC
    with pytest.raises(ResumeRefusedError) as refused:
        await o.loop.recover(run_id, recovery())  # type: ignore[union-attr]
    assert refused.value.reason.value == "checkpoint_integrity_failed"
    # a compromised runtime can re-MAC its forgery; the subject binding still refuses it
    reseal_as_compromised_runtime(o.loop._runtime, o.state, o.payloads)  # type: ignore[union-attr]
    with pytest.raises(AuthorizationError):
        await o.loop.recover(run_id, recovery())  # type: ignore[union-attr]
    assert not o.events("agent.orchestration.recovered")
