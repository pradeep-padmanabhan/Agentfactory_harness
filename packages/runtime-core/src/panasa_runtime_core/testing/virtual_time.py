"""TEST SUPPORT: an event loop whose clock is virtual, for crash-recovery tests whose run is
bounded by a real deadline (``asyncio.timeout(settings.timeout_seconds)`` in both engines).

Why: on the default loop a host stall (scheduling, I/O, scanning) consumes the run's
deadline even though the code under test never waited. The unexplained 420 s gate run
(``D16C_TOOL_IDEMPOTENCY_REMEDIATION.md`` §6, §8.1) showed this test class can then fail
(``DID NOT RAISE _Crash``) for reasons unrelated to the code.

How: ``time()`` returns virtual seconds. Virtual time advances ONLY while the loop is idle
waiting for a timer, and then jumps straight to that timer. Computation and host stalls
take no virtual time; real waiting (``asyncio.sleep``, a hung step, a deadline) takes
exactly its duration in virtual time. Deadlines are therefore unchanged and still fire,
deterministically and without wall-clock waits.

Worker threads (``run_in_executor``/``to_thread``, used by the LangGraph engine): while
any executor work is in flight the loop waits for it in REAL time instead of jumping; if
that real wait runs its whole length (the thread genuinely took that long), virtual time
advances by it, so a hung thread still meets the deadline. Production code is untouched;
both engines run on it unchanged. Only for in-process tests without real network I/O.
"""

import asyncio
import selectors
import time
from collections.abc import Callable
from concurrent.futures import Executor
from typing import Any


class _TimeTravelSelector(selectors.SelectSelector):
    def __init__(self, loop: "VirtualTimeLoop") -> None:
        super().__init__()
        self._loop = loop

    def select(self, timeout: float | None = None) -> list[Any]:
        if timeout is None:  # nothing scheduled: only real I/O can wake the loop
            return super().select(None)
        if self._loop.executor_work:  # a worker thread is running: wait for it for real
            started = time.monotonic()
            events = super().select(timeout)
            if not events and time.monotonic() - started >= timeout:
                self._loop.advance(timeout)  # the thread really took that long
            return events
        events = super().select(0)  # never block for a timer in real time
        if not events and timeout > 0:
            self._loop.advance(timeout)  # idle until the next timer: jump to it
        return events


class VirtualTimeLoop(asyncio.SelectorEventLoop):
    def __init__(self) -> None:
        self._virtual = 0.0
        self.executor_work = 0
        super().__init__(_TimeTravelSelector(self))

    def run_in_executor[*Ts, T](
        self, executor: Executor | None, func: Callable[[*Ts], T], *args: *Ts
    ) -> asyncio.Future[T]:
        self.executor_work += 1
        future = super().run_in_executor(executor, func, *args)
        future.add_done_callback(self._executor_done)
        return future

    def _executor_done(self, _future: "asyncio.Future[Any]") -> None:
        self.executor_work -= 1

    async def shutdown_default_executor(self, timeout: float | None = None) -> None:  # noqa: ASYNC109 - asyncio signature
        """Join the executor's threads for real: a join timeout measured in virtual time
        would expire at once and report threads that are in fact finishing normally."""
        await super().shutdown_default_executor(None)

    def time(self) -> float:
        return self._virtual

    def advance(self, seconds: float) -> None:
        self._virtual += seconds


def virtual_time_loop() -> asyncio.AbstractEventLoop:
    return VirtualTimeLoop()


__all__ = ["VirtualTimeLoop", "virtual_time_loop"]
