"""D3 operational state contract (DT-21 tracks the real implementation)."""

import pytest
from pydantic import ValidationError

from panasa_runtime_core.config import OperationalState, OperationalStateSource, ensure_not_revoked
from panasa_runtime_core.contracts import AgentIdentity
from panasa_runtime_core.errors import AuthenticationError
from panasa_runtime_core.registry import conformance_problems


class ReferenceOperationalState:
    def __init__(self) -> None:
        self.state = OperationalState(tenant_id="tenant-a", agent_id="agent-a")
        self.spend = 0.0

    async def get(self, identity: AgentIdentity) -> OperationalState:
        return self.state

    async def record_spend(self, identity: AgentIdentity, cost_usd: float | None) -> None:
        if cost_usd is not None:
            self.spend += cost_usd


def test_reference_conforms_to_protocol() -> None:
    assert conformance_problems(ReferenceOperationalState(), OperationalStateSource) == []


async def test_record_spend_none_is_accepted() -> None:
    source = ReferenceOperationalState()
    await source.record_spend(AgentIdentity(tenant_id="tenant-a", agent_id="agent-a"), None)
    assert source.spend == 0.0


def test_revoked_key_fails_closed() -> None:
    ensure_not_revoked(OperationalState(tenant_id="t", agent_id="a"))
    with pytest.raises(AuthenticationError):
        ensure_not_revoked(OperationalState(tenant_id="t", agent_id="a", access_key_revoked=True))


def test_state_holds_references_not_secrets() -> None:
    state = OperationalState(
        tenant_id="t",
        agent_id="a",
        access_key_ref="arn:aws:secretsmanager:eu-west-2:123456789012:secret:agent-key",
    )
    assert state.access_key_ref is not None and state.access_key_ref.startswith("arn:")
    with pytest.raises(ValidationError):
        OperationalState(tenant_id="t", agent_id="a", access_key_ref="has spaces in it")


@pytest.mark.parametrize("url", ["http://idp.example.com/jwks", "ftp://x", "not a url"])
def test_jwks_url_must_be_https(url: str) -> None:
    with pytest.raises(ValidationError):
        OperationalState(tenant_id="t", agent_id="a", jwt_jwks_url=url)


@pytest.mark.parametrize("period", ["2026-13", "26-10", "2026/10"])
def test_spend_period_format(period: str) -> None:
    with pytest.raises(ValidationError):
        OperationalState(tenant_id="t", agent_id="a", spend_period=period)
