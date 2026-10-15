"""draft.11 ``DelegationProvider`` capability protocol (X11-7).

Kept in its own module with type-only imports so the capability registry can reference it
without importing configuration models (no import cycle). The full contract is in
``panasa_runtime_core.contracts.delegation``.
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Protocol, runtime_checkable

if TYPE_CHECKING:
    from panasa_runtime_core.contracts.delegation import (
        DelegationAssertion,
        DelegationRequest,
        DelegationResult,
    )
    from panasa_runtime_core.contracts.security import SecurityContext


@runtime_checkable
class DelegationProvider(Protocol):
    """Parent-side TRANSPORT to the pinned specialist's runtime. Every specialist-side check
    runs in the SPECIALIST's Harness, never in the provider. A fresh assertion (and nonce)
    is used for every call, including status and cancel (D11-3)."""

    async def delegate(
        self,
        assertion: DelegationAssertion,
        request: DelegationRequest,
        security_context: SecurityContext,
    ) -> DelegationResult: ...

    async def status(
        self, assertion: DelegationAssertion, security_context: SecurityContext
    ) -> DelegationResult: ...

    async def cancel(
        self, assertion: DelegationAssertion, security_context: SecurityContext
    ) -> DelegationResult: ...
