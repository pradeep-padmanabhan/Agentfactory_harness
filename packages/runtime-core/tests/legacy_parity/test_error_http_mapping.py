"""Legacy deployed-agent error statuses and bodies are preserved by the error model.

Source: legacy-reference/agent-factory-api/services/agent-runtime/main.py
(lines 80, 94, 114, 146-147, 165-166, 239, 252). Copied as literals, not imported.
"""

import pytest

from panasa_runtime_core.errors import DEFAULT_SAFE_MESSAGES, ErrorCode, default_http_status

# (legacy condition, legacy HTTP status, legacy body "detail" or None if composed, code)
LEGACY_ERRORS: list[tuple[str, int, str | None, ErrorCode]] = [
    (
        "agent_record_lookup_failed",
        500,
        "Agent configuration unavailable",
        ErrorCode.CONFIGURATION_ERROR,
    ),
    ("authentication_failed", 401, "Authentication failed", ErrorCode.AUTHENTICATION_ERROR),
    ("tenant_mismatch", 403, "Access denied", ErrorCode.AUTHORIZATION_ERROR),
    # Legacy body is "Rate limit exceeded (<reason>)": the runtime appends the reason code.
    ("rate_limit_exceeded", 429, None, ErrorCode.RATE_LIMIT),
    (
        "monthly_budget_exceeded",
        402,
        "Monthly cost budget exceeded for this agent",
        ErrorCode.BUDGET_EXCEEDED,
    ),
    # Legacy body is "Tool denied: <reason>": the runtime composes it from the reason code.
    ("tool_denied", 403, None, ErrorCode.POLICY_BLOCKED),
    ("agent_execution_failed", 500, "Agent execution failed", ErrorCode.INTERNAL_ERROR),
]


@pytest.mark.parametrize(
    ("status", "detail", "code"),
    [case[1:] for case in LEGACY_ERRORS],
    ids=[case[0] for case in LEGACY_ERRORS],
)
def test_legacy_status_and_body_preserved(status: int, detail: str | None, code: ErrorCode) -> None:
    assert default_http_status(code) == status
    if detail is not None:
        assert DEFAULT_SAFE_MESSAGES[code] == detail


def test_rate_limit_prefix_matches_legacy() -> None:
    assert DEFAULT_SAFE_MESSAGES[ErrorCode.RATE_LIMIT] == "Rate limit exceeded"


def test_legacy_guardrail_block_text_matches_policy_blocked() -> None:
    assert DEFAULT_SAFE_MESSAGES[ErrorCode.POLICY_BLOCKED] == "This request cannot be processed."


def test_legacy_hitl_pending_text_matches() -> None:
    assert (
        DEFAULT_SAFE_MESSAGES[ErrorCode.HITL_PENDING]
        == "This request requires human review. You will be notified."
    )
