"""TEST SUPPORT: a deployment clock for crash-recovery fixtures that can never fall behind
real time.

Checkpoint and execution timestamps are written with Core's REAL clock (``utc_now``; making
them injectable is the deferred C4A-5), while lease and staleness decisions use the
deployment clock. A frozen fixture clock ("now" captured at setup, moved only by the test)
mixes the two: if the host stalls long enough, real timestamps written later overtake the
frozen "now plus advances", and a checkpoint the test has aged past its lease looks fresh
(observed as ``NOT_RECOVERABLE`` during an unexplained 100-fold host slowdown).

``AnchoredClock`` is real time plus the test's accumulated advances: ``advance(400)`` still
means "400 s later than it would otherwise be", but no stall can make a real timestamp
newer than the fixture's "now". ``now`` remains assignable (``clock.now += delta``), as the
fixtures expect.
"""

from datetime import datetime, timedelta

from panasa_runtime_core.contracts.common import utc_now


class AnchoredClock:
    def __init__(self) -> None:
        self._offset = timedelta(0)

    def __call__(self) -> datetime:
        return utc_now() + self._offset

    @property
    def now(self) -> datetime:
        return self()

    @now.setter
    def now(self, value: datetime) -> None:
        self._offset = value - utc_now()

    def advance(self, seconds: float) -> None:
        self._offset += timedelta(seconds=seconds)


__all__ = ["AnchoredClock"]
