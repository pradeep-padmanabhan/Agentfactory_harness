"""Agent request contract. Legacy reference: ``ChatRequest{message, session_id, user_id}``."""

from typing import Annotated

from pydantic import Field, StringConstraints

from panasa_runtime_core.contracts.common import (
    CoreModel,
    Frozen,
    RequestId,
    SessionId,
    SubjectId,
)

MetadataKey = Annotated[str, StringConstraints(pattern=r"^[a-z][a-z0-9_]{0,63}$")]
MetadataValue = Annotated[str, StringConstraints(max_length=256)]


class AgentRequest(CoreModel):
    request_id: RequestId
    session_id: SessionId
    message: Annotated[str, StringConstraints(min_length=1, max_length=100_000)]
    asserted_subject_id: SubjectId | None = None
    """Legacy body ``user_id``. Untrusted: only an assertion that the runtime API
    resolves into ``SecurityContext.subject`` according to the agent's delegation
    policy (LD-3). Never used directly for authorization or data scoping."""
    metadata: Annotated[dict[MetadataKey, MetadataValue], Frozen] = Field(
        default_factory=dict, max_length=32
    )
