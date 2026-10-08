"""Recovery contract operating on the common error model."""

from enum import StrEnum
from typing import Protocol, runtime_checkable

from pydantic import NonNegativeInt, PositiveInt

from panasa_runtime_core.contracts.common import CoreModel, ReasonCode
from panasa_runtime_core.contracts.execution import ExecutionState
from panasa_runtime_core.errors.codes import ErrorCode


class FailureContext(CoreModel):
    error_code: ErrorCode
    stage: ReasonCode
    attempt: PositiveInt = 1


class RecoveryAction(StrEnum):
    RETRY = "retry"
    FALLBACK = "fallback"
    ABORT = "abort"
    ESCALATE = "escalate"


class RecoveryDecision(CoreModel):
    action: RecoveryAction
    delay_ms: NonNegativeInt = 0


@runtime_checkable
class RecoveryProvider(Protocol):
    async def handle(self, failure: FailureContext, state: ExecutionState) -> RecoveryDecision: ...
