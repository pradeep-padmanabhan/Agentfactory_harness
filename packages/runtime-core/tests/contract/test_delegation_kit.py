"""The draft.11 delegation contract kit passes the reference fakes and catches broken
adapters (negative tests prove each check actually detects its failure mode)."""

import asyncio
from collections.abc import Sequence
from datetime import datetime

import pytest

from panasa_runtime_core.config import SignatureAlgorithm
from panasa_runtime_core.contracts.delegation import (
    DelegationLedger,
    DelegationResult,
    DelegationUsage,
    LedgerBegin,
    LedgerOutcome,
    NonceCache,
    SpecialistPin,
)
from panasa_runtime_core.contracts.run_tree import (
    SliceOutcome,
    SliceReconciliation,
    SliceRequest,
    TreeBudget,
    TreeBudgetLedger,
    plan_slices,
)
from panasa_runtime_core.contracts.security import SecurityContext
from panasa_runtime_core.contracts.specialist_wait import SpecialistWait, SpecialistWaitStore
from panasa_runtime_core.testing import delegation_kit as kit
from panasa_runtime_core.testing.builders import NOW
from panasa_runtime_core.testing.delegation import (
    TEST_DELEGATION_KEY_ID,
    InMemoryDelegationLedger,
    InMemoryNonceCache,
    InMemoryRoundRobinCursor,
    InMemorySpecialistWaitStore,
    InMemoryTreeBudgetLedger,
    delegation_trust,
)
from panasa_runtime_core.testing.kits import ContractViolationError


def _fresh(kind: str) -> object:
    return {
        "nonce": lambda: InMemoryNonceCache(clock=lambda: NOW),
        "ledger": InMemoryDelegationLedger,
        "tree": InMemoryTreeBudgetLedger,
        "wait": lambda: InMemorySpecialistWaitStore(clock=lambda: NOW),
        "cursor": InMemoryRoundRobinCursor,
    }[kind]()


@pytest.mark.parametrize(
    ("kind", "check"), kit.ALL_ASYNC_CHECKS, ids=[c.__name__ for _, c in kit.ALL_ASYNC_CHECKS]
)
async def test_reference_fakes_pass_the_kit(kind: str, check) -> None:  # type: ignore[no-untyped-def]
    adapter = _fresh(kind)
    if kind == "ledger":
        await check(adapter)
    else:
        await check(adapter, NOW)


def test_fakes_satisfy_the_protocols() -> None:
    assert isinstance(_fresh("nonce"), NonceCache)
    assert isinstance(_fresh("ledger"), DelegationLedger)
    assert isinstance(_fresh("tree"), TreeBudgetLedger)
    assert isinstance(_fresh("wait"), SpecialistWaitStore)


def test_trust_domain_binding_check() -> None:
    kit.check_trust_domain_binding(
        delegation_trust(),
        key_id=TEST_DELEGATION_KEY_ID,
        tenant_id="tenant-a",
        algorithm=SignatureAlgorithm.ED25519,
        revoked_key_id="revoked-key",
    )
    with pytest.raises(ContractViolationError):
        kit.check_trust_domain_binding(
            delegation_trust(),
            key_id=TEST_DELEGATION_KEY_ID,
            tenant_id="tenant-b",
            algorithm=SignatureAlgorithm.ED25519,
        )


# --- negative: broken adapters are caught ---------------------------------------------------


class ForgetfulNonceCache:
    async def remember(self, tenant_id: str, nonce: str, until: datetime) -> bool:
        return True


class GlobalNonceCache(InMemoryNonceCache):
    def __init__(self) -> None:
        super().__init__(clock=lambda: NOW)

    async def remember(self, tenant_id: str, nonce: str, until: datetime) -> bool:
        return await super().remember("*", nonce, until)


class AlwaysNewLedger:
    async def begin(
        self,
        tenant_id: str,
        audience: SpecialistPin,
        delegation_key: str,
        request_digest: str,
        origin: str,
    ) -> LedgerBegin:
        return LedgerBegin(outcome=LedgerOutcome.NEW)

    async def record(
        self, tenant_id: str, audience: SpecialistPin, result: DelegationResult
    ) -> None:
        return None

    async def lookup(
        self, tenant_id: str, audience: SpecialistPin, delegation_key: str, origin: str
    ) -> DelegationResult | None:
        return None


class RacyLedger:
    """Check-then-act without atomicity."""

    def __init__(self) -> None:
        self._seen: set[str] = set()

    async def begin(
        self,
        tenant_id: str,
        audience: SpecialistPin,
        delegation_key: str,
        request_digest: str,
        origin: str,
    ) -> LedgerBegin:
        known = delegation_key in self._seen
        await asyncio.sleep(0)
        self._seen.add(delegation_key)
        return LedgerBegin(outcome=LedgerOutcome.DUPLICATE if known else LedgerOutcome.NEW)

    async def record(
        self, tenant_id: str, audience: SpecialistPin, result: DelegationResult
    ) -> None:
        return None

    async def lookup(
        self, tenant_id: str, audience: SpecialistPin, delegation_key: str, origin: str
    ) -> DelegationResult | None:
        return None


class RacyTreeLedger:
    """Reads the remaining budget, yields, then writes: concurrent reserves over-commit."""

    def __init__(self) -> None:
        self._remaining: TreeBudget | None = None

    async def open_tree(self, tenant_id: str, root_run_id: str, budget: TreeBudget) -> None:
        self._remaining = budget

    async def reserve(
        self, tenant_id: str, root_run_id: str, requests: Sequence[SliceRequest], now: datetime
    ) -> SliceOutcome:
        assert self._remaining is not None
        snapshot = self._remaining
        outcome = plan_slices(snapshot, requests, now)
        await asyncio.sleep(0)
        if outcome.slices:
            used = sum(s.steps for s in outcome.slices)
            self._remaining = snapshot.model_copy(update={"steps": snapshot.steps - used})
        return outcome

    async def reconcile(
        self, tenant_id: str, root_run_id: str, delegation_key: str, usage: DelegationUsage
    ) -> SliceReconciliation:
        raise NotImplementedError

    async def remaining(self, tenant_id: str, root_run_id: str) -> TreeBudget:
        assert self._remaining is not None
        return self._remaining


class OwnerBlindWaitStore(InMemorySpecialistWaitStore):
    """Skips the owner check on reads."""

    def __init__(self) -> None:
        super().__init__(clock=lambda: NOW)

    async def get_wait(
        self, wait_id: str, run_id: str, security_context: SecurityContext
    ) -> SpecialistWait:
        return self._waits[wait_id]


class MultiSettleWaitStore(InMemorySpecialistWaitStore):
    def __init__(self) -> None:
        super().__init__(clock=lambda: NOW)

    async def settle_wait(
        self, wait_id: str, run_id: str, security_context: SecurityContext
    ) -> bool:
        await super().settle_wait(wait_id, run_id, security_context)
        return True


@pytest.mark.parametrize(
    ("adapter", "check", "needs_now"),
    [
        (ForgetfulNonceCache, kit.check_nonce_single_use, True),
        (ForgetfulNonceCache, kit.check_nonce_concurrent_single_winner, True),
        (GlobalNonceCache, kit.check_nonce_tenant_scoped, True),
        (AlwaysNewLedger, kit.check_ledger_idempotency, False),
        (RacyLedger, kit.check_ledger_concurrent_begin_single_new, False),
        (RacyTreeLedger, kit.check_tree_concurrent_reservations_bounded, True),
        (OwnerBlindWaitStore, kit.check_wait_owner_only, True),
        (MultiSettleWaitStore, kit.check_wait_settle_and_claim_once, True),
    ],
    ids=lambda v: getattr(v, "__name__", str(v)),
)
async def test_kit_catches_broken_adapters(adapter, check, needs_now: bool) -> None:  # type: ignore[no-untyped-def]
    instance = adapter()
    with pytest.raises(ContractViolationError):
        if needs_now:
            await check(instance, NOW)
        else:
            await check(instance)
