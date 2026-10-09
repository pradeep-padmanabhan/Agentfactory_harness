import pytest

from panasa_runtime_core.errors import (
    DEFAULT_SAFE_MESSAGES,
    EXCEPTION_BY_CODE,
    ErrorCode,
    PanasaRuntimeError,
    RateLimitError,
    ToolError,
    default_http_status,
    exception_for,
)


def test_every_code_has_exception_message_and_status() -> None:
    for code in ErrorCode:
        assert exception_for(code).code is code
        assert DEFAULT_SAFE_MESSAGES[code]
        assert 200 <= default_http_status(code) < 600
    assert set(EXCEPTION_BY_CODE) == set(ErrorCode)


def test_d5_codes_present() -> None:
    assert ErrorCode.AUTHENTICATION_ERROR in ErrorCode
    assert ErrorCode.BUDGET_EXCEEDED in ErrorCode


@pytest.mark.parametrize("code", list(ErrorCode))
def test_default_safe_message(code: ErrorCode) -> None:
    exc = exception_for(code)()
    assert str(exc) == DEFAULT_SAFE_MESSAGES[code]
    assert exc.safe_message == DEFAULT_SAFE_MESSAGES[code]


def test_cause_text_never_in_safe_message() -> None:
    cause = ValueError("Bearer sk-SECRET-123 rejected by upstream for user bob@example.com")
    try:
        raise ToolError() from cause
    except PanasaRuntimeError as exc:
        assert "SECRET" not in str(exc)
        assert "SECRET" not in repr(exc)
        assert "bob@" not in exc.safe_message
        assert exc.__cause__ is cause


def test_retryable_defaults() -> None:
    assert RateLimitError().retryable is True
    assert ToolError().retryable is False
    assert ToolError(retryable=True).retryable is True


def test_repr_shows_code_only() -> None:
    assert repr(ToolError()) == "ToolError(code='TOOL_ERROR', retryable=False)"


def test_execution_limit_exceeded_draft4() -> None:
    """draft.4 / P4-D6: fixed safe message, HTTP 500, not retryable, own exception class."""
    from panasa_runtime_core.errors import (
        DEFAULT_SAFE_MESSAGES,
        ErrorCode,
        ExecutionLimitExceededError,
        default_http_status,
        exception_for,
    )

    code = ErrorCode.EXECUTION_LIMIT_EXCEEDED
    assert code.value == "EXECUTION_LIMIT_EXCEEDED"
    assert DEFAULT_SAFE_MESSAGES[code] == "Execution limit exceeded"
    assert default_http_status(code) == 500
    assert exception_for(code) is ExecutionLimitExceededError
    assert ExecutionLimitExceededError().retryable is False
