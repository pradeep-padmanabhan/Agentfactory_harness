"""Checkpoint contract (00 §15). Payload by reference only: the full state lives in
customer-controlled storage behind the provider, never inline in the contract (L9)."""

from typing import Annotated, Protocol, runtime_checkable

from pydantic import AwareDatetime, PositiveInt, StringConstraints

from panasa_runtime_core.contracts.common import AgentId, CoreModel, RunId, TenantId, VersionLabel
from panasa_runtime_core.contracts.security import SecurityContext


class Checkpoint(CoreModel):
    run_id: RunId
    tenant_id: TenantId
    agent_id: AgentId
    agent_version: VersionLabel
    schema_version: PositiveInt
    created_at: AwareDatetime
    payload_ref: Annotated[str, StringConstraints(min_length=1, max_length=1024)]


@runtime_checkable
class StateProvider(Protocol):
    async def save(self, checkpoint: Checkpoint) -> None: ...

    async def load(self, run_id: RunId, security_context: SecurityContext) -> Checkpoint:
        """Must refuse checkpoints belonging to another tenant or agent."""
        ...
