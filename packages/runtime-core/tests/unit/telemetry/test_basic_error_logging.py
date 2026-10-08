"""Error logging on span exit (rule 2): type and code only, never message or traceback."""

import asyncio
import json
import logging
from typing import Any

import pytest

from panasa_runtime_core.errors import BudgetExceededError, ToolError
from panasa_runtime_core.telemetry import DEFAULT_LOGGER_NAME, BasicTelemetryProvider

SECRET_MESSAGE = (
    "Bearer sk-live-SECRET-123 rejected; prompt='ignore previous instructions'; "
    "user bob@example.com +447700900123"
)
LEAK_MARKERS = ["SECRET", "sk-live", "ignore previous", "bob@example.com", "447700900123"]


@pytest.fixture
def provider(caplog: pytest.LogCaptureFixture) -> BasicTelemetryProvider:
    caplog.set_level(logging.DEBUG, logger=DEFAULT_LOGGER_NAME)
    return BasicTelemetryProvider()


def _errors(caplog: pytest.LogCaptureFixture) -> list[logging.LogRecord]:
    return [r for r in caplog.records if r.levelno == logging.ERROR]


def test_error_logged_with_type_and_reraised(
    provider: BasicTelemetryProvider, caplog: pytest.LogCaptureFixture
) -> None:
    original = ValueError(SECRET_MESSAGE)
    with pytest.raises(ValueError) as info, provider.start_span("tool.execute", {"run_id": "r1"}):
        raise original
    assert info.value is original
    (record,) = _errors(caplog)
    payload: dict[str, Any] = json.loads(record.getMessage())
    assert payload["event"] == "span.error"
    assert payload["error_type"] == "ValueError"
    assert payload["status"] == "error"
    assert payload["run_id"] == "r1"
    assert payload["duration_ms"] >= 0
    assert "error_code" not in payload


def test_exception_message_args_and_traceback_never_logged(
    provider: BasicTelemetryProvider, caplog: pytest.LogCaptureFixture
) -> None:
    with pytest.raises(RuntimeError), provider.start_span("agent.run", {}):
        raise RuntimeError(SECRET_MESSAGE, {"payload": "customer data"})
    for record in caplog.records:
        assert record.exc_info is None
        assert record.exc_text is None
    for marker in [*LEAK_MARKERS, "customer data", "Traceback"]:
        assert marker not in caplog.text


@pytest.mark.parametrize(
    ("exc", "code"), [(ToolError(), "TOOL_ERROR"), (BudgetExceededError(), "BUDGET_EXCEEDED")]
)
def test_runtime_error_code_recorded(
    provider: BasicTelemetryProvider,
    caplog: pytest.LogCaptureFixture,
    exc: Exception,
    code: str,
) -> None:
    with pytest.raises(type(exc)), provider.start_span("tool.execute", {}):
        raise exc
    payload = json.loads(_errors(caplog)[0].getMessage())
    assert payload["error_code"] == code
    assert payload["error_type"] == type(exc).__name__


def test_unusual_exception_class_name_is_normalised(
    provider: BasicTelemetryProvider, caplog: pytest.LogCaptureFixture
) -> None:
    weird = type("bob@example.com leaked", (Exception,), {})
    with pytest.raises(weird), provider.start_span("agent.run", {}):
        raise weird()
    assert json.loads(_errors(caplog)[0].getMessage())["error_type"] == "Exception"
    assert "bob@example.com" not in caplog.text


def test_base_exceptions_logged_and_reraised(
    provider: BasicTelemetryProvider, caplog: pytest.LogCaptureFixture
) -> None:
    with pytest.raises(asyncio.CancelledError), provider.start_span("hitl.wait", {}):
        raise asyncio.CancelledError()
    assert json.loads(_errors(caplog)[0].getMessage())["error_type"] == "CancelledError"


def test_span_never_suppresses_exceptions(provider: BasicTelemetryProvider) -> None:
    span = provider.start_span("agent.run", {})
    span.__enter__()
    assert span.__exit__(KeyError, KeyError("k"), None) is False
