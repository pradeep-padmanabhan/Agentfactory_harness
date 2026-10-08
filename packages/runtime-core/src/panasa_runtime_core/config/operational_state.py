"""Mutable operational state, separate from the immutable definition (D3). Contract only.

Real implementations (DT-21) must make key revocation effective per request and, for
legacy deployments, keep writing spend where the control plane reads it.
"""

from typing import Annotated, Protocol, runtime_checkable

from pydantic import AwareDatetime, NonNegativeFloat, StringConstraints

from panasa_runtime_core.config.catalog import ProviderRef
from panasa_runtime_core.contracts.auth import AgentIdentity
from panasa_runtime_core.contracts.common import AgentId, CoreModel, TenantId
from panasa_runtime_core.errors import AuthenticationError

HttpsUrl = Annotated[str, StringConstraints(max_length=2048, pattern=r"^https://[^\s]+$")]


class OperationalState(CoreModel):
    """References and flags only; no secret values."""

    tenant_id: TenantId
    agent_id: AgentId
    access_key_ref: ProviderRef | None = None
    previous_access_key_ref: ProviderRef | None = None
    previous_access_key_expires_at: AwareDatetime | None = None
    access_key_revoked: bool = False
    jwt_issuer: Annotated[str, StringConstraints(max_length=2048)] | None = None
    jwt_audience: Annotated[str, StringConstraints(max_length=512)] | None = None
    jwt_jwks_url: HttpsUrl | None = None
    jwt_tenant_claim: Annotated[str, StringConstraints(pattern=r"^[A-Za-z_][\w.:-]{0,63}$")] = (
        "tenant_id"
    )
    current_month_spend_usd: NonNegativeFloat = 0.0
    spend_period: Annotated[str, StringConstraints(pattern=r"^\d{4}-(0[1-9]|1[0-2])$")] | None = (
        None
    )


@runtime_checkable
class OperationalStateSource(Protocol):
    async def get(self, identity: AgentIdentity) -> OperationalState:
        """Fresh (or very short TTL) read: revocation must take effect per request."""
        ...

    async def record_spend(self, identity: AgentIdentity, cost_usd: float | None) -> None:
        """``None`` means cost unavailable: a no-op, never an error."""
        ...


def ensure_not_revoked(state: OperationalState) -> None:
    """Fail closed when the agent's access key is revoked."""
    if state.access_key_revoked:
        raise AuthenticationError()
