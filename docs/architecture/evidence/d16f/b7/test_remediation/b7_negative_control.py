"""Negative control for the corrected F7.2 test (B7, AR-20261202-B7-TEST-01).

Loaded only on the command line (``-p b7_negative_control`` with this folder on PYTHONPATH).
It replaces ``PgAuditSink.write_required`` IN MEMORY for the test process with a deliberately
broken version, selected by ``B7_MUTATION``. No file of the product or of the test changes.

    swallow  mandatory audit failure is swallowed: the call returns as if committed
    leak     the internal pool error escapes instead of the typed ``AuditUnavailableError``
    uncounted the typed error is raised but the failure is not counted

The corrected test must FAIL under every mutation.
"""

import os

from panasa_providers_postgres import audit_stores
from panasa_runtime_core.contracts.audit import AuditUnavailableError

_original = audit_stores.PgAuditSink.write_required
MUTATION = os.environ.get("B7_MUTATION", "")


async def _swallow(self, event):  # type: ignore[no-untyped-def]
    try:
        await _original(self, event)
    except AuditUnavailableError:
        self.failed_required -= 1  # hide the failure too: a "successful" write
        return None


async def _leak(self, event):  # type: ignore[no-untyped-def]
    try:
        await _original(self, event)
    except AuditUnavailableError as error:
        raise error.__cause__ from None  # the raw pool error, not the typed audit error


async def _uncounted(self, event):  # type: ignore[no-untyped-def]
    try:
        await _original(self, event)
    except AuditUnavailableError:
        self.failed_required -= 1
        raise


_MUTATIONS = {"swallow": _swallow, "leak": _leak, "uncounted": _uncounted}


def pytest_configure(config):  # type: ignore[no-untyped-def]
    if MUTATION not in _MUTATIONS:
        raise SystemExit(f"B7_MUTATION must be one of {sorted(_MUTATIONS)}")
    audit_stores.PgAuditSink.write_required = _MUTATIONS[MUTATION]
    print(f"b7 negative control: write_required mutated ({MUTATION})")
