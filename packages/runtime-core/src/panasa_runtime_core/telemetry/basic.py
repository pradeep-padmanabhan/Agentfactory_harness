"""BasicTelemetryProvider: minimal, always-available telemetry on standard-library logging.

Implements the existing ``TelemetryProvider`` Protocol; no contract change.

- Records execution ids (allowlisted correlation attributes), timing
  (``duration_ms``) and errors (on span exit).
- Never logs prompts, customer content, credentials or exception messages; see
  ``redaction.py``.
- Levels: ``span.start`` and ``metric`` DEBUG, ``span.end`` INFO, ``span.error``
  ERROR (R-2). Attaches no handlers; the runtime decides where logs go.
- Telemetry failures are swallowed so they never break agent execution, and the
  span never suppresses the caller's exception.
- No AWS, LangGraph, LiteLLM or OpenTelemetry dependency. Full observability is a
  separate module that replaces this provider through the Capability Registry.
"""

import json
import logging
import math
import re
import time
import uuid
from collections.abc import Mapping
from types import TracebackType
from typing import Any, Final, Literal

from panasa_runtime_core.errors import PanasaRuntimeError
from panasa_runtime_core.telemetry.redaction import (
    TelemetryScalar,
    redact_attributes,
    safe_name,
)

DEFAULT_LOGGER_NAME: Final = "panasa.runtime.telemetry"
_ERROR_TYPE: Final = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,63}$")


class BasicTelemetryProvider:
    """Content-free JSON log records via ``logging``. One JSON object per record."""

    def __init__(self, logger_name: str = DEFAULT_LOGGER_NAME) -> None:
        self._logger = logging.getLogger(logger_name)

    @property
    def logger(self) -> logging.Logger:
        return self._logger

    def start_span(self, name: str, attributes: Mapping[str, TelemetryScalar]) -> "_BasicSpan":
        return _BasicSpan(self, name, attributes)

    def record_metric(
        self, name: str, value: float, attributes: Mapping[str, TelemetryScalar]
    ) -> None:
        try:
            kept, dropped = redact_attributes(attributes)
            record: dict[str, Any] = {"event": "metric", "metric": safe_name(name), **kept}
            is_number = isinstance(value, int | float) and not isinstance(value, bool)
            record["value"] = float(value) if is_number and math.isfinite(value) else None
            if dropped:
                record["redacted_attributes"] = dropped
            self._emit(logging.DEBUG, record)
        except Exception:  # telemetry must never break execution
            return

    def warn(self, event: str, attributes: Mapping[str, TelemetryScalar]) -> None:
        """Emit one WARNING record (e.g. ``telemetry.fallback``). Not part of the
        ``TelemetryProvider`` Protocol; used by the runtime for operational warnings.
        Same allowlist redaction as spans; never raises."""
        try:
            kept, dropped = redact_attributes(attributes)
            record: dict[str, Any] = {"event": safe_name(event), **kept}
            if dropped:
                record["redacted_attributes"] = dropped
            self._emit(logging.WARNING, record)
        except Exception:
            return

    def _emit(self, level: int, record: dict[str, Any]) -> None:
        try:
            if self._logger.isEnabledFor(level):
                message = json.dumps(record, sort_keys=True, separators=(",", ":"), allow_nan=False)
                self._logger.log(level, message)
        except Exception:  # broken handler, serialisation error, ...: swallow
            return


class _BasicSpan:
    __slots__ = ("_attributes", "_dropped", "_name", "_provider", "_span_id", "_started")

    def __init__(
        self, provider: BasicTelemetryProvider, name: str, attributes: Mapping[str, Any]
    ) -> None:
        self._provider = provider
        self._name = safe_name(name)
        self._attributes, self._dropped = redact_attributes(attributes)
        self._span_id = uuid.uuid4().hex[:16]
        self._started = 0.0

    def _base(self, event: str) -> dict[str, Any]:
        record: dict[str, Any] = {
            "event": event,
            "span": self._name,
            "span_id": self._span_id,
            **self._attributes,
        }
        if self._dropped:
            record["redacted_attributes"] = self._dropped
        return record

    def __enter__(self) -> "_BasicSpan":
        self._started = time.perf_counter()
        self._provider._emit(logging.DEBUG, self._base("span.start"))
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        traceback: TracebackType | None,
    ) -> Literal[False]:
        try:
            duration_ms = round((time.perf_counter() - self._started) * 1000, 3)
            if exc_type is None:
                record = self._base("span.end")
                record.update(status="ok", duration_ms=duration_ms)
                self._provider._emit(logging.INFO, record)
            else:
                record = self._base("span.error")
                name = exc_type.__name__
                record.update(
                    status="error",
                    duration_ms=duration_ms,
                    error_type=name if _ERROR_TYPE.fullmatch(name) else "Exception",
                )
                if isinstance(exc, PanasaRuntimeError):
                    record["error_code"] = exc.code.value
                # Exception message, args and traceback are never logged.
                self._provider._emit(logging.ERROR, record)
        except Exception:  # noqa: S110 - telemetry never breaks the caller
            pass
        return False  # never suppress the caller's exception
