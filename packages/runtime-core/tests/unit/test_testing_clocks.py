"""Test support: the anchored fixture clock never falls behind real time."""

import time
from datetime import timedelta

from panasa_runtime_core.contracts import utc_now
from panasa_runtime_core.testing.clocks import AnchoredClock


def test_it_follows_real_time_plus_the_advances() -> None:
    clock = AnchoredClock()
    before = utc_now()
    clock.advance(400)
    assert clock() - before >= timedelta(seconds=400)
    clock.now += timedelta(seconds=60)  # the fixtures' assignment form
    assert clock.now - utc_now() >= timedelta(seconds=459)


def test_a_stall_never_makes_a_real_timestamp_newer_than_now() -> None:
    """The failure class of §8.1: a frozen clock, advanced 0.05 s, would be overtaken by a
    real timestamp written after a 0.1 s stall; the anchored clock is not."""
    clock = AnchoredClock()
    clock.advance(0.05)
    time.sleep(0.1)  # the host stall
    written = utc_now()  # a checkpoint timestamp written after it
    assert written < clock()
