"""Authentication contract (D6). Legacy reference: services/agent-runtime/auth.py."""

from typing import Literal, Protocol, runtime_checkable

from pydantic import SecretStr, field_validator

from panasa_runtime_core.contracts.common import AgentId, CoreModel, TenantId
from panasa_runtime_core.contracts.security import SecurityContext


class Credentials(CoreModel):
    """Raw caller credential. The only contract field allowed to hold secret material."""

    scheme: Literal["bearer"] = "bearer"
    token: SecretStr

    @field_validator("token")
    @classmethod
    def _non_empty(cls, value: SecretStr) -> SecretStr:
        if not value.get_secret_value():
            raise ValueError("token must not be empty")
        return value


class AgentIdentity(CoreModel):
    tenant_id: TenantId
    agent_id: AgentId


@runtime_checkable
class Authenticator(Protocol):
    async def authenticate(
        self, credentials: Credentials, agent: AgentIdentity
    ) -> SecurityContext | None:
        """Return a trusted SecurityContext, or ``None`` on ANY failure (fail closed, R39)."""
        ...
