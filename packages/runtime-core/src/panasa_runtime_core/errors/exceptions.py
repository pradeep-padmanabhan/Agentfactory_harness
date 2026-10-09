"""Exception hierarchy for the common error model.

``safe_message`` is the only text that may reach a caller, log or trace. It is a
fixed per-code string by default. The original cause is chained with
``raise ... from cause`` and its text is never copied into ``safe_message``.
"""

from typing import ClassVar

from panasa_runtime_core.errors.codes import DEFAULT_SAFE_MESSAGES, RETRYABLE_BY_DEFAULT, ErrorCode


class PanasaRuntimeError(Exception):
    """Base class for all Panasa runtime errors."""

    code: ClassVar[ErrorCode] = ErrorCode.INTERNAL_ERROR

    def __init__(self, safe_message: str | None = None, *, retryable: bool | None = None) -> None:
        self.safe_message: str = (
            safe_message if safe_message is not None else DEFAULT_SAFE_MESSAGES[self.code]
        )
        self.retryable: bool = (
            retryable if retryable is not None else self.code in RETRYABLE_BY_DEFAULT
        )
        super().__init__(self.safe_message)

    def __str__(self) -> str:
        return self.safe_message

    def __repr__(self) -> str:
        return f"{type(self).__name__}(code={self.code.value!r}, retryable={self.retryable!r})"


class InputValidationError(PanasaRuntimeError):
    code = ErrorCode.VALIDATION_ERROR


class ConfigurationError(PanasaRuntimeError):
    code = ErrorCode.CONFIGURATION_ERROR


class AuthenticationError(PanasaRuntimeError):
    code = ErrorCode.AUTHENTICATION_ERROR


class AuthorizationError(PanasaRuntimeError):
    code = ErrorCode.AUTHORIZATION_ERROR


class PolicyBlockedError(PanasaRuntimeError):
    code = ErrorCode.POLICY_BLOCKED


class BudgetExceededError(PanasaRuntimeError):
    code = ErrorCode.BUDGET_EXCEEDED


class ModelError(PanasaRuntimeError):
    code = ErrorCode.MODEL_ERROR


class ToolError(PanasaRuntimeError):
    code = ErrorCode.TOOL_ERROR


class RAGError(PanasaRuntimeError):
    code = ErrorCode.RAG_ERROR


class MemoryProviderError(PanasaRuntimeError):
    code = ErrorCode.MEMORY_ERROR


class PlanningError(PanasaRuntimeError):
    code = ErrorCode.PLANNING_ERROR


class CheckpointError(PanasaRuntimeError):
    code = ErrorCode.CHECKPOINT_ERROR


class HITLPendingError(PanasaRuntimeError):
    code = ErrorCode.HITL_PENDING


class RuntimeTimeoutError(PanasaRuntimeError):
    code = ErrorCode.TIMEOUT


class RateLimitError(PanasaRuntimeError):
    code = ErrorCode.RATE_LIMIT


class DependencyUnavailableError(PanasaRuntimeError):
    code = ErrorCode.DEPENDENCY_UNAVAILABLE


class InternalError(PanasaRuntimeError):
    code = ErrorCode.INTERNAL_ERROR


class ExecutionLimitExceededError(PanasaRuntimeError):
    code = ErrorCode.EXECUTION_LIMIT_EXCEEDED


EXCEPTION_BY_CODE: dict[ErrorCode, type[PanasaRuntimeError]] = {
    cls.code: cls
    for cls in (
        InputValidationError,
        ConfigurationError,
        AuthenticationError,
        AuthorizationError,
        PolicyBlockedError,
        BudgetExceededError,
        ModelError,
        ToolError,
        RAGError,
        MemoryProviderError,
        PlanningError,
        CheckpointError,
        HITLPendingError,
        RuntimeTimeoutError,
        RateLimitError,
        DependencyUnavailableError,
        InternalError,
        ExecutionLimitExceededError,
    )
}


def exception_for(code: ErrorCode) -> type[PanasaRuntimeError]:
    """Return the exception class for an error code."""
    return EXCEPTION_BY_CODE[code]
