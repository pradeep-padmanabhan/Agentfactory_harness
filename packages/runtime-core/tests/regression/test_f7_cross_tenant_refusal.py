"""F-7 regression: HITL reviews and State checkpoints are refused across tenants/agents."""

import pytest

from panasa_runtime_core.contracts import (
    Checkpoint,
    HITLRequest,
    ReviewDecision,
    ReviewKind,
    SecurityContext,
)
from panasa_runtime_core.testing import kits
from panasa_runtime_core.testing.builders import make_call, make_ctx
from panasa_runtime_core.testing.reference_fakes import InMemoryHITLProvider, InMemoryStateProvider

OWNER = make_ctx(tenant_id="tenant-a", agent_id="agent-a")
OTHERS = [
    make_ctx(tenant_id="tenant-b", agent_id="agent-a"),
    make_ctx(tenant_id="tenant-a", agent_id="agent-b"),
]


def _request(ctx: SecurityContext) -> HITLRequest:
    return HITLRequest(
        security_context=ctx,
        run_id="run-1",
        kind=ReviewKind.TOOL_APPROVAL,
        trigger_code="tool_risk",
        tool_call=make_call(),
    )


async def test_hitl_reference_refuses_other_tenants_and_agents() -> None:
    provider = InMemoryHITLProvider()
    await kits.check_hitl_cross_tenant_refused(
        provider, OWNER, OTHERS, _request(OWNER), provider.decide
    )


async def test_hitl_kit_catches_provider_without_tenant_check() -> None:
    class NoTenantCheck(InMemoryHITLProvider):
        async def get_decision(
            self, review_id: str, security_context: SecurityContext
        ) -> ReviewDecision:
            return self._decisions[review_id]

    provider = NoTenantCheck()
    with pytest.raises(kits.ContractViolationError, match="read another tenant"):
        await kits.check_hitl_cross_tenant_refused(
            provider, OWNER, OTHERS, _request(OWNER), provider.decide
        )


async def test_state_reference_refuses_other_tenants_and_agents() -> None:
    await kits.check_state_cross_tenant_refused(InMemoryStateProvider(), OWNER, OTHERS)


async def test_state_kit_catches_provider_without_tenant_check() -> None:
    class NoTenantCheck(InMemoryStateProvider):
        async def load(self, run_id: str, security_context: SecurityContext) -> Checkpoint:
            return self._checkpoints[run_id]

    with pytest.raises(kits.ContractViolationError, match="loaded another tenant"):
        await kits.check_state_cross_tenant_refused(NoTenantCheck(), OWNER, OTHERS)
