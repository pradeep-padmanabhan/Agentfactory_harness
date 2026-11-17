"""Blocking Factory work off the server event loop (D16-C decision 2).

Every synchronous service call (PostgreSQL through the bridge, local accounts) made from an
async route or service runs on ONE dedicated, bounded worker pool, never on the event loop
(the bridge refuses calls made on a loop). The pool is sized independently of the default
asyncio executor (``min(32, cpus + 4)``).

Fairness between tenants: once a request is authenticated (``bind_tenant``), its work is
admitted through that tenant's own slots (``TENANT_WORKERS`` of the ``WORKERS``). A tenant
flooding the Factory waits on its own slots (bounded: ``QUEUE_WAIT_SECONDS``, then 503
``tenant_busy``) and can never take the workers other tenants need.

Cancellation: a slot is released when the WORKER finishes, not when the awaiting request
is cancelled, so a cancelled request cannot over-admit its tenant. A cancelled request's
database transaction is not interrupted: it commits or rolls back on the worker (and is
bounded by the server-side statement and lock timeouts).
"""

import asyncio
import concurrent.futures
import contextvars
import functools
import os
from collections.abc import Callable
from typing import Any, Final

from panasa_factory_api.errors import ApiError

WORKERS: Final = int(os.environ.get("PANASA_FACTORY_WORKER_THREADS", "48"))
TENANT_WORKERS: Final = int(os.environ.get("PANASA_FACTORY_TENANT_WORKERS", "16"))
QUEUE_WAIT_SECONDS: Final = float(os.environ.get("PANASA_FACTORY_QUEUE_WAIT_SECONDS", "30"))
EXECUTOR: Final = concurrent.futures.ThreadPoolExecutor(
    max_workers=WORKERS, thread_name_prefix="factory-io"
)

_TENANT: contextvars.ContextVar[str | None] = contextvars.ContextVar("factory_tenant", default=None)


class Admission:
    """Per-tenant slots (tests may construct their own limits)."""

    def __init__(self, per_tenant: int, queue_wait_seconds: float) -> None:
        self.per_tenant = per_tenant
        self.queue_wait = queue_wait_seconds
        self._slots: dict[tuple[int, str], asyncio.Semaphore] = {}
        self._busy: dict[tuple[int, str], int] = {}

    def _key(self, tenant: str) -> tuple[int, str]:
        return id(asyncio.get_running_loop()), tenant

    def slots(self, tenant: str) -> asyncio.Semaphore:
        key = self._key(tenant)
        if key not in self._slots:
            self._slots[key] = asyncio.Semaphore(self.per_tenant)
        return self._slots[key]

    def started(self, tenant: str) -> None:
        key = self._key(tenant)
        self._busy[key] = self._busy.get(key, 0) + 1

    def finished(self, key: tuple[int, str]) -> None:
        self._busy[key] -= 1
        self._slots[key].release()

    def in_flight(self, tenant: str) -> int:
        return self._busy.get(self._key(tenant), 0)


ADMISSION = Admission(TENANT_WORKERS, QUEUE_WAIT_SECONDS)


def bind_tenant(tenant_id: str) -> None:
    """The authenticated tenant of the current request (set once per request)."""
    _TENANT.set(tenant_id)


def in_flight(tenant_id: str) -> int:
    """Admitted, unfinished work items of a tenant on the current loop."""
    return ADMISSION.in_flight(tenant_id)


async def off[R](fn: Callable[..., R], /, *args: Any, **kwargs: Any) -> R:
    """Run ``fn`` on the Factory worker pool, admitted through the request tenant's slots."""
    loop = asyncio.get_running_loop()
    # the worker runs in a COPY of the request context (G3: audit correlation ids)
    call = functools.partial(contextvars.copy_context().run, fn, *args, **kwargs)
    tenant = _TENANT.get()
    if tenant is None:  # before authentication (login, token checks)
        return await loop.run_in_executor(EXECUTOR, call)
    admission = ADMISSION
    slots = admission.slots(tenant)
    try:
        await asyncio.wait_for(slots.acquire(), admission.queue_wait)
    except TimeoutError:
        raise ApiError(503, "tenant_busy") from None
    key = admission._key(tenant)
    admission.started(tenant)
    try:
        work = EXECUTOR.submit(call)
    except BaseException:
        admission.finished(key)
        raise
    # released when the WORKER finishes, even if the awaiting request was cancelled
    work.add_done_callback(lambda _: loop.call_soon_threadsafe(admission.finished, key))
    return await asyncio.wrap_future(work)


__all__ = [
    "ADMISSION",
    "EXECUTOR",
    "QUEUE_WAIT_SECONDS",
    "TENANT_WORKERS",
    "WORKERS",
    "Admission",
    "bind_tenant",
    "in_flight",
    "off",
]
