"""The virtual-clock loop used by crash-recovery tests
(``panasa_runtime_core.testing.virtual_time``) keeps deadlines exactly as strict as before,
but stops host stalls from consuming them."""

import asyncio
import time
from typing import Any

import pytest
from panasa_runtime_core.contracts import ExecutionSettings
from panasa_runtime_core.testing.virtual_time import VirtualTimeLoop

from agent_harness.loop import LoopStatus
from tests import orchestration_fixtures
from tests.orchestration_fixtures import Orchestra, _Crash
from tests.security.test_orchestrator_graph import _three


async def _crashing(stall_seconds: float) -> Orchestra:
    """alpha executes, then the parent crashes; every delegation first blocks the whole
    process for ``stall_seconds`` (a host stall: no await, the loop cannot run)."""
    o = await _three("alpha output", "beta output", "gamma output")
    o.transport.crash_after = 1
    send = o.transport._send

    async def stalled(*args: Any) -> Any:
        time.sleep(stall_seconds)  # noqa: ASYNC251 - deliberately blocks the loop
        return await send(*args)

    o.transport._send = stalled  # type: ignore[method-assign]
    await o.start(order=["alpha", "beta", "gamma"])
    return o


@pytest.fixture
def short_deadline(monkeypatch: pytest.MonkeyPatch) -> None:
    """A run deadline shorter than the stall (0.2 s against 0.3 s): only for proving what
    a stall does to a deadline; no other test changes its deadline."""
    monkeypatch.setattr(
        orchestration_fixtures,
        "ORCH_SETTINGS",
        ExecutionSettings(max_iterations=48, timeout_seconds=0.2),
    )


@pytest.mark.virtual_time
async def test_marked_tests_run_on_the_virtual_clock() -> None:
    assert isinstance(asyncio.get_running_loop(), VirtualTimeLoop)


async def test_unmarked_tests_keep_the_default_loop() -> None:
    assert not isinstance(asyncio.get_running_loop(), VirtualTimeLoop)


@pytest.mark.virtual_time
async def test_a_host_stall_does_not_consume_a_virtual_deadline(short_deadline: None) -> None:
    o = await _crashing(0.3)
    with pytest.raises(_Crash):  # the crash the test is about, despite the 0.3 s stall
        await o.loop.start(o.request(), o.ctx())  # type: ignore[union-attr]


async def test_on_the_default_loop_the_same_stall_consumes_the_deadline(
    short_deadline: None,
) -> None:
    """The failure class seen in the unexplained 420 s gate run (§6 of the remediation
    report): the run times out instead of reaching the crash."""
    o = await _crashing(0.3)
    result = await o.loop.start(o.request(), o.ctx())  # type: ignore[union-attr]
    assert result.status is LoopStatus.FAILED


@pytest.mark.virtual_time
async def test_real_waiting_still_hits_the_unchanged_deadline_in_virtual_time() -> None:
    """The fixture's 10 s run deadline is unchanged: a delegation that WAITS 11 s (an
    ``asyncio.sleep``) times the run out, in virtual time, without a wall-clock wait."""
    assert orchestration_fixtures.ORCH_SETTINGS.timeout_seconds == 10.0
    o = await _three("alpha output", "beta output", "gamma output")
    o.transport.delay = 11.0
    await o.start(order=["alpha", "beta", "gamma"])
    loop = asyncio.get_running_loop()
    virtual, wall = loop.time(), time.monotonic()
    result = await o.loop.start(o.request(), o.ctx())  # type: ignore[union-attr]
    assert result.status is LoopStatus.FAILED
    assert loop.time() - virtual >= 10.0  # the deadline elapsed in virtual time
    assert time.monotonic() - wall < 5.0  # without waiting for it in real time
