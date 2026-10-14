"""Local ``TelemetryProvider``: keeps spans and metrics in memory for inspection.

The Harness redacts attributes before they reach any telemetry provider; this provider
adds nothing and never leaves the process (no exporter).
"""

from collections.abc import Iterator, Mapping
from contextlib import AbstractContextManager, contextmanager
from typing import Any


class LocalTelemetry:
    def __init__(self) -> None:
        self.spans: list[tuple[str, dict[str, Any]]] = []
        self.metrics: list[tuple[str, float, dict[str, Any]]] = []

    def start_span(
        self, name: str, attributes: Mapping[str, Any]
    ) -> AbstractContextManager[object]:
        @contextmanager
        def span() -> Iterator[object]:
            self.spans.append((name, dict(attributes)))
            yield None

        return span()

    def record_metric(self, name: str, value: float, attributes: Mapping[str, Any]) -> None:
        self.metrics.append((name, value, dict(attributes)))
