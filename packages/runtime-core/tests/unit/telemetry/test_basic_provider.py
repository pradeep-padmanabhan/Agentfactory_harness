"""BasicTelemetryProvider: execution ids, timing, levels, robustness (rules 1, 2, 4, 5)."""

import json
import logging
import uuid
from typing import Any

import pytest

from panasa_runtime_core.contracts import TelemetryProvider
from panasa_runtime_core.registry import conformance_problems
from panasa_runtime_core.telemetry import DEFAULT_LOGGER_NAME, BasicTelemetryProvider

CORRELATION = {
    "trace_id": "4bf92f3577b34da6a3ce929d0e0e4736",
    "run_id": "run-42",
    "agent_id": "kyc-agent-a1b2c3",
    "agent_version": "4",
    "tenant_id": "tenant-acme-prod",
    "session_id": "7f1c9a3e-1b2d-4c5e-9f00-123456789abc",
    "runtime_version": "0.2.0",
}


def _records(
    caplog: pytest.LogCaptureFixture, logger: str = DEFAULT_LOGGER_NAME
) -> list[dict[str, Any]]:
    return [json.loads(r.getMessage()) for r in caplog.records if r.name == logger]


@pytest.fixture
def provider(caplog: pytest.LogCaptureFixture) -> BasicTelemetryProvider:
    caplog.set_level(logging.DEBUG, logger=DEFAULT_LOGGER_NAME)
    return BasicTelemetryProvider()


def test_implements_telemetry_protocol(provider: BasicTelemetryProvider) -> None:
    assert conformance_problems(provider, TelemetryProvider) == []


def test_span_records_ids_and_timing(
    provider: BasicTelemetryProvider, caplog: pytest.LogCaptureFixture
) -> None:
    with provider.start_span("agent.run", CORRELATION):
        pass
    start, end = _records(caplog)
    assert start["event"] == "span.start" and end["event"] == "span.end"
    assert start["span_id"] == end["span_id"]
    for key, value in CORRELATION.items():
        assert end[key] == value
    assert end["status"] == "ok"
    assert isinstance(end["duration_ms"], float) and end["duration_ms"] >= 0
    levels = [r.levelno for r in caplog.records if r.name == DEFAULT_LOGGER_NAME]
    assert levels == [logging.DEBUG, logging.INFO]


def test_span_start_is_debug_only(caplog: pytest.LogCaptureFixture) -> None:
    caplog.set_level(logging.INFO, logger=DEFAULT_LOGGER_NAME)
    with BasicTelemetryProvider().start_span("agent.run", {}):
        pass
    assert [r["event"] for r in _records(caplog)] == ["span.end"]


def test_metric_is_debug_and_finite(
    provider: BasicTelemetryProvider, caplog: pytest.LogCaptureFixture
) -> None:
    provider.record_metric("model.tokens", 128, {"agent_id": "a1"})
    provider.record_metric("model.cost", float("nan"), {})
    first, second = _records(caplog)
    assert first == {"event": "metric", "metric": "model.tokens", "value": 128.0, "agent_id": "a1"}
    assert second["value"] is None
    assert all(r.levelno == logging.DEBUG for r in caplog.records)


def test_each_message_is_one_json_object(
    provider: BasicTelemetryProvider, caplog: pytest.LogCaptureFixture
) -> None:
    with provider.start_span("tool.execute", {"tool_name": "lookup"}):
        pass
    for record in caplog.records:
        assert isinstance(json.loads(record.getMessage()), dict)


def test_no_handlers_attached() -> None:
    name = f"panasa.test.{uuid.uuid4().hex}"
    provider = BasicTelemetryProvider(name)
    with provider.start_span("agent.run", {}):
        pass
    assert provider.logger.name == name
    assert provider.logger.handlers == []


def test_broken_handler_never_breaks_execution() -> None:
    class Broken(logging.Handler):
        def emit(self, record: logging.LogRecord) -> None:
            raise OSError("disk full")

        def handleError(self, record: logging.LogRecord) -> None:  # noqa: N802
            raise OSError("still broken")

    name = f"panasa.test.{uuid.uuid4().hex}"
    logger = logging.getLogger(name)
    logger.setLevel(logging.DEBUG)
    logger.propagate = False
    logger.addHandler(Broken())
    provider = BasicTelemetryProvider(name)
    with provider.start_span("agent.run", {"run_id": "r1"}):
        result = "work done"
    provider.record_metric("x", 1.0, {})
    assert result == "work done"


def test_non_mapping_attributes_never_raise(
    provider: BasicTelemetryProvider, caplog: pytest.LogCaptureFixture
) -> None:
    with provider.start_span("agent.run", ["not", "a", "mapping"]):  # type: ignore[arg-type]
        pass
    assert _records(caplog)[-1]["redacted_attributes"] == 1
