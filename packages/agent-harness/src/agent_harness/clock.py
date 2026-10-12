"""Clock-drift alarm (CS-1, approved 2026-10-12).

Approvals expire ``APPROVAL_EXPIRY_MARGIN`` (5 s) early to absorb skew between replicas and
the HITL store. The margin only holds while clocks are synchronised, so the runtime compares
its clock with a customer time reference (e.g. the host's time-sync service) and raises an
operational alarm when the drift exceeds ``CLOCK_DRIFT_ALARM`` (1 s). The alarm never
refuses work: expiry stays conservative, and a drift alarm is for operators.
"""

import contextlib
from collections.abc import Callable
from datetime import datetime, timedelta
from typing import Protocol, runtime_checkable

from panasa_runtime_core.contracts import CLOCK_DRIFT_ALARM


@runtime_checkable
class TimeReference(Protocol):
    """Customer time reference (deployment adapter)."""

    async def now(self) -> datetime: ...


@runtime_checkable
class DriftAlerts(Protocol):
    async def raise_alert(self, code: str, attributes: dict[str, str | int]) -> None: ...


class ClockDriftMonitor:
    def __init__(
        self,
        clock: Callable[[], datetime],
        reference: TimeReference,
        alerts: DriftAlerts | None,
        threshold: timedelta = CLOCK_DRIFT_ALARM,
    ) -> None:
        if threshold > CLOCK_DRIFT_ALARM:
            raise ValueError("the drift alarm threshold may not exceed CLOCK_DRIFT_ALARM")
        self._clock = clock
        self._reference = reference
        self._alerts = alerts
        self._threshold = threshold

    async def check(self) -> timedelta | None:
        """Measure drift once. Returns it, or ``None`` when the reference is unavailable."""
        try:
            reference = await self._reference.now()
        except Exception:
            await self._alert("clock_reference_unavailable", {})
            return None
        drift = self._clock() - reference
        if abs(drift) > self._threshold:
            await self._alert(
                "clock_drift_exceeded", {"drift_ms": int(drift.total_seconds() * 1000)}
            )
        return drift

    async def _alert(self, code: str, attributes: dict[str, str | int]) -> None:
        if self._alerts is not None:
            with contextlib.suppress(Exception):
                await self._alerts.raise_alert(code, attributes)
