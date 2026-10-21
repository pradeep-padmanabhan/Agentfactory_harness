"""Blocking Factory work off the server event loop (D16-C decision 1).

Every synchronous service call (PostgreSQL through the bridge, local accounts) made from an
async route or service runs on ONE dedicated, bounded worker pool, never on the event loop
(the bridge refuses calls made on a loop). The pool is sized independently of the default
asyncio executor (``min(32, cpus + 4)``), so writers queued behind a tenant's write gate
never starve reads of worker threads.
"""

import asyncio
import functools
import os
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from typing import Any, Final

WORKERS: Final = int(os.environ.get("PANASA_FACTORY_WORKER_THREADS", "48"))
EXECUTOR: Final = ThreadPoolExecutor(max_workers=WORKERS, thread_name_prefix="factory-io")


async def off[R](fn: Callable[..., R], /, *args: Any, **kwargs: Any) -> R:
    """Run ``fn`` on the Factory worker pool and await its result."""
    loop = asyncio.get_running_loop()
    return await loop.run_in_executor(EXECUTOR, functools.partial(fn, *args, **kwargs))


__all__ = ["EXECUTOR", "WORKERS", "off"]
