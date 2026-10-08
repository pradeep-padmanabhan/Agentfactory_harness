"""Model-context contract with an explicit trust boundary (R65).

Only TRUSTED_SYSTEM content may occupy the system position. User input,
retrieved documents, tool output and history are always untrusted segments.
"""

from enum import StrEnum
from typing import Annotated, Protocol, Self, runtime_checkable

from pydantic import NonNegativeInt, PositiveInt, StringConstraints, model_validator

from panasa_runtime_core.contracts.common import CoreModel
from panasa_runtime_core.contracts.requests import AgentRequest
from panasa_runtime_core.contracts.security import SecurityContext

SourceRef = Annotated[str, StringConstraints(min_length=1, max_length=1024)]


class ContentTrust(StrEnum):
    TRUSTED_SYSTEM = "trusted_system"
    UNTRUSTED_USER = "untrusted_user"
    UNTRUSTED_RETRIEVED = "untrusted_retrieved"
    UNTRUSTED_TOOL = "untrusted_tool"
    UNTRUSTED_HISTORY = "untrusted_history"


class ContextSegment(CoreModel):
    trust: ContentTrust
    content: Annotated[str, StringConstraints(max_length=2_000_000)]
    source_ref: SourceRef | None = None


class ContextRequest(CoreModel):
    security_context: SecurityContext
    request: AgentRequest
    system_prompt_ref: SourceRef
    max_context_tokens: PositiveInt


class ModelContext(CoreModel):
    system: ContextSegment
    segments: tuple[ContextSegment, ...] = ()
    estimated_tokens: NonNegativeInt = 0

    @model_validator(mode="after")
    def _enforce_trust_boundary(self) -> Self:
        if self.system.trust is not ContentTrust.TRUSTED_SYSTEM:
            raise ValueError("the system position accepts TRUSTED_SYSTEM content only")
        if any(seg.trust is ContentTrust.TRUSTED_SYSTEM for seg in self.segments):
            raise ValueError("TRUSTED_SYSTEM content is only allowed in the system position")
        return self


@runtime_checkable
class ContextProvider(Protocol):
    async def build_context(self, request: ContextRequest) -> ModelContext: ...
