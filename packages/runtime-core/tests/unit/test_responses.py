import pytest
from pydantic import ValidationError

from panasa_runtime_core.contracts import (
    AgentResponse,
    ErrorInfo,
    PendingKind,
    PendingRun,
    ReviewKind,
    RunStatus,
    Usage,
)
from panasa_runtime_core.errors import AuthenticationError, ErrorCode


def _resp(**overrides: object) -> AgentResponse:
    data: dict[str, object] = {"run_id": "r-1", "session_id": "s-1"}
    data.update(overrides)
    return AgentResponse.model_validate(data)


def test_completed_with_text() -> None:
    assert _resp(status=RunStatus.COMPLETED, output_text="hi").output_text == "hi"


def test_completed_with_structured_output() -> None:
    resp = _resp(status=RunStatus.COMPLETED, structured_output={"decision": "APPROVE"})
    assert resp.structured_output == {"decision": "APPROVE"}


def test_completed_without_output_rejected() -> None:
    with pytest.raises(ValidationError):
        _resp(status=RunStatus.COMPLETED)


def test_pending_requires_pending_run() -> None:
    with pytest.raises(ValidationError):
        _resp(status=RunStatus.PENDING)
    pending = PendingRun(kind=PendingKind.TOOL_APPROVAL, review_id="TAPR-1")
    assert _resp(status=RunStatus.PENDING, pending=pending).pending == pending


def test_pending_run_only_with_pending_status() -> None:
    pending = PendingRun(kind=PendingKind.TOOL_APPROVAL, review_id="TAPR-1")
    with pytest.raises(ValidationError):
        _resp(status=RunStatus.COMPLETED, output_text="x", pending=pending)


def test_failed_requires_error_and_error_requires_failed() -> None:
    error = ErrorInfo(code=ErrorCode.INTERNAL_ERROR, safe_message="Agent execution failed")
    with pytest.raises(ValidationError):
        _resp(status=RunStatus.FAILED)
    with pytest.raises(ValidationError):
        _resp(status=RunStatus.BLOCKED, output_text="x", error=error)
    assert _resp(status=RunStatus.FAILED, error=error).error == error


def test_blocked_may_carry_fixed_text() -> None:
    resp = _resp(status=RunStatus.BLOCKED, output_text="This request cannot be processed.")
    assert resp.status is RunStatus.BLOCKED


def test_usage_allows_unknown_cost_and_rejects_negatives() -> None:
    assert Usage(cost_usd=None).cost_usd is None
    with pytest.raises(ValidationError):
        Usage(input_tokens=-1)
    with pytest.raises(ValidationError):
        Usage(cost_usd=-0.01)


def test_pending_kind_is_review_kind() -> None:
    assert PendingKind is ReviewKind


def test_error_info_from_runtime_error_uses_safe_message() -> None:
    info = ErrorInfo.from_exception(AuthenticationError())
    assert info.code is ErrorCode.AUTHENTICATION_ERROR
    assert info.safe_message == "Authentication failed"


def test_error_info_from_foreign_exception_hides_text() -> None:
    info = ErrorInfo.from_exception(RuntimeError("db password=hunter2 at host x"))
    assert info.code is ErrorCode.INTERNAL_ERROR
    assert "hunter2" not in info.safe_message
    assert info.retryable is False
