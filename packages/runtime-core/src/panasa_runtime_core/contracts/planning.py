"""Planning contract (contract only in P0)."""

from typing import Annotated, Protocol, runtime_checkable

from pydantic import Field, StringConstraints

from panasa_runtime_core.contracts.common import CoreModel, Identifier
from panasa_runtime_core.contracts.requests import AgentRequest
from panasa_runtime_core.contracts.security import SecurityContext
from panasa_runtime_core.contracts.tools import ToolName


class PlanningRequest(CoreModel):
    security_context: SecurityContext
    request: AgentRequest
    available_tools: tuple[ToolName, ...] = ()


class PlanStep(CoreModel):
    step_id: Identifier
    description: Annotated[str, StringConstraints(min_length=1, max_length=4096)]
    tool_name: ToolName | None = None


class ExecutionPlan(CoreModel):
    steps: tuple[PlanStep, ...] = Field(default=(), max_length=50)


@runtime_checkable
class PlanningProvider(Protocol):
    async def plan(self, request: PlanningRequest) -> ExecutionPlan: ...
