"""Default HTTP status for each error code.

Preserves the legacy deployed-agent contract (services/agent-runtime/main.py):
401 authentication, 402 budget, 403 authorization / tool denied, 429 rate limit,
500 internal. These are defaults; the runtime API owns final HTTP behaviour.
"""

from panasa_runtime_core.errors.codes import ErrorCode

_HTTP_STATUS: dict[ErrorCode, int] = {
    ErrorCode.VALIDATION_ERROR: 422,
    ErrorCode.CONFIGURATION_ERROR: 500,
    ErrorCode.AUTHENTICATION_ERROR: 401,
    ErrorCode.AUTHORIZATION_ERROR: 403,
    ErrorCode.POLICY_BLOCKED: 403,
    ErrorCode.BUDGET_EXCEEDED: 402,
    ErrorCode.MODEL_ERROR: 500,
    ErrorCode.TOOL_ERROR: 500,
    ErrorCode.RAG_ERROR: 500,
    ErrorCode.MEMORY_ERROR: 500,
    ErrorCode.PLANNING_ERROR: 500,
    ErrorCode.CHECKPOINT_ERROR: 500,
    ErrorCode.HITL_PENDING: 202,
    ErrorCode.TIMEOUT: 504,
    ErrorCode.RATE_LIMIT: 429,
    ErrorCode.DEPENDENCY_UNAVAILABLE: 503,
    ErrorCode.INTERNAL_ERROR: 500,
    ErrorCode.EXECUTION_LIMIT_EXCEEDED: 500,
}


def default_http_status(code: ErrorCode) -> int:
    """Return the default HTTP status code for ``code``."""
    return _HTTP_STATUS[code]
