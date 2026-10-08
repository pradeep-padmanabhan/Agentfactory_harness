"""Authentication contract (D6). Legacy reference: services/agent-runtime/auth.py."""

from typing import Literal, Protocol, runtime_checkable

from pydantic import SecretStr, field_validator

from panasa_runtime_core.contracts.common import AgentId, CoreModel, TenantId
from panasa_runtime_core.contracts.security import SecurityContext


class Credentials(CoreModel):
    """Raw caller credential. The only contract field allowed to hold secret material.

    Never serialized: a dump masks the token, and a masked token is rejected on
    input (F-4), so a serialize/deserialize round trip can never produce a usable
    credential.
    """

    scheme: Literal["bearer"] = "bearer"
    token: SecretStr

    @field_validator("token")
    @classmethod
    def _valid_token(cls, value: SecretStr) -> SecretStr:
        secret = value.get_secret_value()
        if not secret:
            raise ValueError("token must not be empty")
        if set(secret) == {"*"}:
            raise ValueError("token is a masked placeholder, not a credential")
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
