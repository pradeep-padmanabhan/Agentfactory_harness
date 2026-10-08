"""Guardrail contracts: ALLOW / BLOCK / TRANSFORM decisions (§6.1).

Legacy reference: services/agent-runtime/guardrail.py (block or sanitise,
fail closed).
"""

from enum import StrEnum
from typing import Annotated, Protocol, Self, runtime_checkable

from pydantic import StringConstraints, model_validator

from panasa_runtime_core.contracts.common import CoreModel, ReasonCode
from panasa_runtime_core.contracts.security import SecurityContext

GuardedText = Annotated[str, StringConstraints(max_length=1_000_000)]


class GuardrailStage(StrEnum):
    INPUT = "input"
    OUTPUT = "output"


class GuardrailAction(StrEnum):
    ALLOW = "allow"
    BLOCK = "block"
    TRANSFORM = "transform"
    """Content allowed after modification (e.g. PII masking)."""


class GuardrailRequest(CoreModel):
    security_context: SecurityContext
    text: GuardedText


class GuardrailResponse(CoreModel):
    security_context: SecurityContext
    text: GuardedText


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
