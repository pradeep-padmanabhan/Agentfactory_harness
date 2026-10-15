"""Guardrail contracts: ALLOW / BLOCK / TRANSFORM decisions (§6.1).

Legacy reference: services/agent-runtime/guardrail.py (block or sanitise,
fail closed).

draft.8 (C8-1, C8-2): every request names the customer policy from the VERIFIED definition
and the run it belongs to; a CONTEXT stage checks untrusted memory, retrieved and
tool-result content before it reaches the model (R65).
"""

from enum import StrEnum
from typing import Annotated, Protocol, Self, runtime_checkable

from pydantic import StringConstraints, model_validator

from panasa_runtime_core.contracts.common import CoreModel, ReasonCode, RunId
from panasa_runtime_core.contracts.context import ContentTrust, SourceRef
from panasa_runtime_core.contracts.references import GuardrailRef
from panasa_runtime_core.contracts.security import SecurityContext

GuardedText = Annotated[str, StringConstraints(max_length=1_000_000)]


class GuardrailStage(StrEnum):
    INPUT = "input"
    OUTPUT = "output"
    CONTEXT = "context"
    """draft.8: untrusted memory, retrieved and tool-result content."""


class GuardrailAction(StrEnum):
    ALLOW = "allow"
    BLOCK = "block"
    TRANSFORM = "transform"
    """Content allowed after modification (e.g. PII masking)."""


class GuardrailRequest(CoreModel):
    security_context: SecurityContext
    policy: GuardrailRef
    run_id: RunId
    text: GuardedText


class GuardrailResponse(CoreModel):
    security_context: SecurityContext
    policy: GuardrailRef
    run_id: RunId
    text: GuardedText


_CONTEXT_TRUST = frozenset(
    {
        ContentTrust.UNTRUSTED_HISTORY,
        ContentTrust.UNTRUSTED_RETRIEVED,
        ContentTrust.UNTRUSTED_TOOL,
        ContentTrust.UNTRUSTED_PLAN,
        ContentTrust.UNTRUSTED_AGENT,
    }
)


class GuardrailContextRequest(CoreModel):
    """draft.8 (C8-2): content that will enter the model context from memory, retrieval or
    a tool result. Always untrusted; never system content, never the user's own turn."""

    security_context: SecurityContext
    policy: GuardrailRef
    run_id: RunId
    trust: ContentTrust
    text: GuardedText
    source_ref: SourceRef | None = None

    @model_validator(mode="after")
    def _untrusted_context_only(self) -> Self:
        if self.trust not in _CONTEXT_TRUST:
            raise ValueError(
                "context checks are for memory, retrieved, tool, plan or agent content only"
            )
        return self


class GuardrailDecision(CoreModel):
    stage: GuardrailStage
    action: GuardrailAction
    transformed_text: GuardedText | None = None
    reason_code: ReasonCode | None = None

    @model_validator(mode="after")
    def _check_action_fields(self) -> Self:
        if (self.action is GuardrailAction.TRANSFORM) != (self.transformed_text is not None):
            raise ValueError("transformed_text is required for, and only for, TRANSFORM")
        if self.action is GuardrailAction.BLOCK and self.reason_code is None:
            raise ValueError("BLOCK requires reason_code")
        return self


@runtime_checkable
class GuardrailProvider(Protocol):
    async def check_input(self, request: GuardrailRequest) -> GuardrailDecision:
        """Must fail closed: an internal failure yields BLOCK, never ALLOW."""
        ...

    async def check_output(self, response: GuardrailResponse) -> GuardrailDecision:
        """Must fail closed: an internal failure yields BLOCK, never ALLOW."""
        ...

    async def check_context(self, request: GuardrailContextRequest) -> GuardrailDecision:
        """draft.8: stage CONTEXT. Must fail closed: an internal failure yields BLOCK."""
        ...
