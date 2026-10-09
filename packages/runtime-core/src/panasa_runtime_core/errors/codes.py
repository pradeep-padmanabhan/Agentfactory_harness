"""Common runtime error taxonomy (00_AGENT_RUNTIME_CORE.md §17, D5)."""

from enum import StrEnum


class ErrorCode(StrEnum):
    """Single error taxonomy used by the Harness, Recovery and the runtime API."""

    VALIDATION_ERROR = "VALIDATION_ERROR"
    CONFIGURATION_ERROR = "CONFIGURATION_ERROR"
    AUTHENTICATION_ERROR = "AUTHENTICATION_ERROR"  # D5: legacy HTTP 401
    AUTHORIZATION_ERROR = "AUTHORIZATION_ERROR"
    POLICY_BLOCKED = "POLICY_BLOCKED"
    BUDGET_EXCEEDED = "BUDGET_EXCEEDED"  # D5: legacy HTTP 402
    MODEL_ERROR = "MODEL_ERROR"
    TOOL_ERROR = "TOOL_ERROR"
    RAG_ERROR = "RAG_ERROR"
    MEMORY_ERROR = "MEMORY_ERROR"
    PLANNING_ERROR = "PLANNING_ERROR"
    CHECKPOINT_ERROR = "CHECKPOINT_ERROR"
    HITL_PENDING = "HITL_PENDING"
    TIMEOUT = "TIMEOUT"
    RATE_LIMIT = "RATE_LIMIT"
    DEPENDENCY_UNAVAILABLE = "DEPENDENCY_UNAVAILABLE"
    INTERNAL_ERROR = "INTERNAL_ERROR"
    EXECUTION_LIMIT_EXCEEDED = "EXECUTION_LIMIT_EXCEEDED"
    """draft.4 (P4-D6): an execution exceeded its iteration/step limit. No legacy equivalent:
    the legacy runtime had no execution loop."""


DEFAULT_SAFE_MESSAGES: dict[ErrorCode, str] = {
    ErrorCode.VALIDATION_ERROR: "The request is invalid.",
    # Legacy runtime body for an agent-record lookup failure (HTTP 500).
    ErrorCode.CONFIGURATION_ERROR: "Agent configuration unavailable",
    # Legacy runtime bodies (services/agent-runtime/main.py).
    ErrorCode.AUTHENTICATION_ERROR: "Authentication failed",
    ErrorCode.AUTHORIZATION_ERROR: "Access denied",
    ErrorCode.POLICY_BLOCKED: "This request cannot be processed.",
    ErrorCode.BUDGET_EXCEEDED: "Monthly cost budget exceeded for this agent",
    ErrorCode.MODEL_ERROR: "Agent execution failed",
    ErrorCode.TOOL_ERROR: "Agent execution failed",
    ErrorCode.RAG_ERROR: "Agent execution failed",
    ErrorCode.MEMORY_ERROR: "Agent execution failed",
    ErrorCode.PLANNING_ERROR: "Agent execution failed",
    ErrorCode.CHECKPOINT_ERROR: "Agent execution failed",
    ErrorCode.HITL_PENDING: "This request requires human review. You will be notified.",
    ErrorCode.TIMEOUT: "The request timed out.",
    ErrorCode.RATE_LIMIT: "Rate limit exceeded",
    ErrorCode.DEPENDENCY_UNAVAILABLE: "A required service is temporarily unavailable.",
    ErrorCode.INTERNAL_ERROR: "Agent execution failed",
    ErrorCode.EXECUTION_LIMIT_EXCEEDED: "Execution limit exceeded",
}
"""Fixed, content-free messages. Never derived from exception causes or payloads."""

RETRYABLE_BY_DEFAULT: frozenset[ErrorCode] = frozenset(
    {ErrorCode.TIMEOUT, ErrorCode.RATE_LIMIT, ErrorCode.DEPENDENCY_UNAVAILABLE}
)
