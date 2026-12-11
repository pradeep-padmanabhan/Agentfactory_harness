"""Core draft.10 in the Harness: operator principals never run agents and are the only
principals that replay reconciliations; typed UNKNOWN activation status refuses."""

from typing import Any

import pytest
from panasa_runtime_core.config import (
    ActivationState,
    KnownActivationStatus,
    UnknownActivationStatus,
)
from panasa_runtime_core.contracts import AgentIdentity, PrincipalType, QuotaLimits, UsageRecord
from panasa_runtime_core.errors import AuthorizationError
from panasa_runtime_core.testing import kits
from panasa_runtime_core.testing.builders import make_ctx
from panasa_runtime_core.testing.reference_fakes import InMemoryQuotaProvider

from agent_harness.controls import PendingReconciliation, replay_reconciliation
from agent_harness.errors import ActivationRefusedError
from agent_harness.loop import ModelReply
from tests.helpers import make_artifact, operator_ctx
from tests.loop_fixtures import TOOL_SCHEMA, deployment, tool_call

HIGH = ModelReply(tool_calls=(tool_call("wire_transfer"),))
JWT: dict[str, Any] = {"subject_id": "user-1", "principal_type": PrincipalType.JWT}


def _artifact() -> Any:
    from panasa_runtime_core.testing.builders import policy, tool_binding

    return make_artifact(
        capabilities={
            "tools": {
                "bindings": [tool_binding("wire_transfer", input_schema=TOOL_SCHEMA)],
                "policies": [policy("wire_transfer", "HIGH")],
            },
            "hitl": {"enabled": True, "timeout_hours": 24},
        }
    )


def _entry() -> PendingReconciliation:
    return PendingReconciliation(
        reservation_id="r1",
        tenant_id="tenant-a",
        agent_id="agent-a",
        usage=UsageRecord(cost_usd=0.3),
        attempts=3,
    )


async def test_operator_principal_cannot_start_a_run() -> None:
    d = await deployment("never", artifact=_artifact())
    with pytest.raises(AuthorizationError):
        await d.loop.start(d.request(), operator_ctx())
    assert d.model.requests == [] and d.quota.held(make_ctx()) == 0.0


async def test_operator_principal_cannot_resume_or_claim_an_approval() -> None:
    d = await deployment(HIGH, "done", artifact=_artifact())
    paused = await d.loop.start(d.request(), make_ctx(**JWT))
    await d.hitl.decide(paused.review_id, "approved")  # type: ignore[arg-type]
    with pytest.raises(AuthorizationError):
        await d.loop.resume(paused.run_id, paused.review_id, operator_ctx())
    assert d.tools.calls == []
    assert await d.hitl.claim_resume(paused.review_id, make_ctx(**JWT))  # claim not burnt


@pytest.mark.parametrize(
    "ctx",
    [
        make_ctx(),  # API key agent principal
        make_ctx(**JWT),  # end user
        operator_ctx("subject_key:revoke"),  # operator without the replay scope
        operator_ctx(agent_id="agent-b"),  # operator for another agent
    ],
)
async def test_only_a_scoped_operator_replays_reconciliations(ctx: Any) -> None:
    quota = InMemoryQuotaProvider()
    await quota.reserve(
        make_ctx(), QuotaLimits(monthly_budget_usd=5.0), reservation_id="r1", amount_usd=0.1
    )
    with pytest.raises(AuthorizationError):
        await replay_reconciliation(quota, ctx, _entry())
    assert quota.spent(make_ctx()) == 0.0
    assert await replay_reconciliation(quota, operator_ctx(), _entry())
    assert quota.spent(make_ctx()) == pytest.approx(0.3)


async def test_typed_unknown_status_refuses_runs() -> None:
    d = await deployment("x", artifact=_artifact())
    d.world.status.states[1] = ActivationState.UNKNOWN
    status = await d.world.status.status(AgentIdentity(tenant_id="tenant-a", agent_id="agent-a"), 1)
    assert isinstance(status, UnknownActivationStatus)
    with pytest.raises(ActivationRefusedError) as info:
        await d.loop.start(d.request(), make_ctx())
    assert info.value.reasons == ("activation_status_unknown",)


async def test_fixture_status_store_passes_the_draft10_kits() -> None:
    d = await deployment("x", artifact=_artifact())
    identity = AgentIdentity(tenant_id="tenant-a", agent_id="agent-a")
    assert isinstance(await d.world.status.status(identity, 1), KnownActivationStatus)
    await kits.check_activation_status_unknown_is_typed(d.world.status, identity, 42)
