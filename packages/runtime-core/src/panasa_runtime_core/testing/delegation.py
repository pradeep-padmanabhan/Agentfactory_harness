"""Test-only draft.11 delegation doubles: an assertion signer and in-memory reference
implementations of ``NonceCache``, ``DelegationLedger``, ``TreeBudgetLedger`` and
``SpecialistWaitStore``.

HMAC stands in for the customer's asymmetric signature (as in ``testing.activation``), so
no crypto dependency is needed. These fakes are NOT production grade; production adapters
must pass ``testing.delegation_kit``.
"""

import asyncio
import hashlib
import hmac
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from datetime import datetime, timedelta

from panasa_runtime_core.config.activation import SignatureAlgorithm
from panasa_runtime_core.config.agent_definition import DelegationGrant
from panasa_runtime_core.contracts import SecurityContext, utc_now
from panasa_runtime_core.contracts.delegation import (
    DelegationAssertion,
    DelegationClaims,
    DelegationOperation,
    DelegationRequest,
    DelegationResult,
    DelegationUsage,
    EnvelopeSlice,
    InitiatorAuthority,
    LedgerBegin,
    LedgerOutcome,
    RunLineage,
    SpecialistPin,
    TenantKeyTrustDomain,
    canonical_delegation_payload,
    encode_signature,
    request_digest,
)
from panasa_runtime_core.contracts.run_tree import (
    ReconcileState,
    SliceOutcome,
    SliceReconciliation,
    SliceRecord,
    SliceRequest,
    TreeBudget,
    apply_reconciliation,
    apply_reservation,
    apply_resume_clock,
    apply_suspend_clock,
    plan_slices,
)
from panasa_runtime_core.contracts.security import PrincipalType
from panasa_runtime_core.contracts.specialist_wait import (
    SpecialistWait,
    SpecialistWaitStatus,
    ensure_wait_owner,
)
from panasa_runtime_core.errors import AuthorizationError
from panasa_runtime_core.testing.activation import TestSignatureVerifier

_DELEGATION_SECRET = bytes(range(32, 64))  # test-only key material, built at runtime
TEST_DELEGATION_KEY_ID = "tenant-a-delegation-key-1"
_Clock = Callable[[], datetime]


def pin(agent_id: str, version: int = 1, fill: str = "a") -> SpecialistPin:
    return SpecialistPin(agent_id=agent_id, version=version, definition_hash="sha256:" + fill * 64)


def delegation_trust(
    key_tenants: dict[str, str] | None = None,
    *,
    keys: dict[str, tuple[bytes, SignatureAlgorithm]] | None = None,
) -> TenantKeyTrustDomain:
    """Per-tenant trust domain over the HMAC test verifier (one key for ``tenant-a``)."""
    keys = keys or {TEST_DELEGATION_KEY_ID: (_DELEGATION_SECRET, SignatureAlgorithm.ED25519)}
    tenants = key_tenants or {TEST_DELEGATION_KEY_ID: "tenant-a"}
    return TenantKeyTrustDomain(TestSignatureVerifier(keys), tenants)


def make_claims(
    *,
    now: datetime,
    tenant_id: str = "tenant-a",
    issuer: SpecialistPin | None = None,
    audience: SpecialistPin | None = None,
    operation: DelegationOperation = DelegationOperation.DELEGATE,
    request: DelegationRequest | None = None,
    delegation_key: str = "dk1-" + "1" * 64,
    nonce: str = "0" * 32,
    lifetime: timedelta = timedelta(seconds=60),
    issued_at: datetime | None = None,
    grant: DelegationGrant | None = None,
    initiator: InitiatorAuthority | None = None,
    envelope: EnvelopeSlice | None = None,
    ancestry: Sequence[SpecialistPin] = (),
) -> DelegationClaims:
    issuer = issuer or pin("orchestrator-a")
    audience = audience or pin("specialist-a", fill="b")
    if operation is DelegationOperation.DELEGATE and request is None:
        request = DelegationRequest(input="synthetic question", input_trust="user")
    issued = issued_at or now
    lineage = RunLineage.root("run-root")
    for ancestor in ancestry:
        lineage = lineage.child(ancestor, "run-ancestor")
    lineage = lineage.child(issuer, "run-parent")
    return DelegationClaims(
        issuer=issuer,
        audience=audience,
        tenant_id=tenant_id,
        operation=operation,
        delegation_key=delegation_key,
        nonce=nonce,
        request_digest=request_digest(operation, request),
        lineage=lineage,
        grant=grant or DelegationGrant(operations="specialist_definition"),
        initiator=initiator
        or InitiatorAuthority(principal_type=PrincipalType.API_KEY, principal_id="backend-app"),
        envelope=envelope
        or EnvelopeSlice(steps=5, deadline=now + timedelta(minutes=5), max_parallel=4, max_depth=1),
        root_run_ref="lr1-v1-" + "c" * 64,
        issued_at=issued,
        expires_at=issued + lifetime,
    )


def sign_delegation(
    claims: DelegationClaims,
    *,
    key_id: str = TEST_DELEGATION_KEY_ID,
    secret: bytes = _DELEGATION_SECRET,
    algorithm: SignatureAlgorithm = SignatureAlgorithm.ED25519,
) -> DelegationAssertion:
    signature = hmac.new(secret, canonical_delegation_payload(claims), hashlib.sha256).digest()
    return DelegationAssertion(
        claims=claims, key_id=key_id, algorithm=algorithm, signature=encode_signature(signature)
    )


class InMemoryNonceCache:
    def __init__(self, clock: _Clock = utc_now) -> None:
        self._seen: dict[tuple[str, str], datetime] = {}
        self._lock = asyncio.Lock()
        self._clock = clock

    async def remember(self, tenant_id: str, nonce: str, until: datetime) -> bool:
        async with self._lock:
            now = self._clock()
            self._seen = {k: v for k, v in self._seen.items() if v >= now}
            key = (tenant_id, nonce)
            if key in self._seen:
                return False
            self._seen[key] = until
            return True


def _pin_key(audience: SpecialistPin) -> tuple[str, int, str]:
    return (audience.agent_id, audience.version, audience.definition_hash)


class InMemoryDelegationLedger:
    def __init__(self, clock: Callable[[], datetime] = utc_now) -> None:
        self._entries: dict[
            tuple[str, tuple[str, int, str], str], tuple[str, str, DelegationResult | None]
        ] = {}
        self._began: dict[tuple[str, tuple[str, int, str], str], datetime] = {}
        self._clock = clock
        self._lock = asyncio.Lock()

    async def begin(
        self,
        tenant_id: str,
        audience: SpecialistPin,
        delegation_key: str,
        request_digest: str,
        origin: str,
    ) -> LedgerBegin:
        async with self._lock:
            key = (tenant_id, _pin_key(audience), delegation_key)
            entry = self._entries.get(key)
            if entry is None:
                self._entries[key] = (request_digest, origin, None)
                self._began[key] = self._clock()
                return LedgerBegin(outcome=LedgerOutcome.NEW)
            if not (
                hmac.compare_digest(entry[0], request_digest)
                and hmac.compare_digest(entry[1], origin)
            ):
                return LedgerBegin(outcome=LedgerOutcome.CONFLICT)
            return LedgerBegin(outcome=LedgerOutcome.DUPLICATE, result=entry[2])

    async def record(
        self, tenant_id: str, audience: SpecialistPin, result: DelegationResult
    ) -> None:
        async with self._lock:
            key = (tenant_id, _pin_key(audience), result.delegation_key)
            entry = self._entries.get(key)
            if entry is None:
                raise LookupError("unknown delegation")
            self._entries[key] = (entry[0], entry[1], result)

    async def lookup(
        self, tenant_id: str, audience: SpecialistPin, delegation_key: str, origin: str
    ) -> DelegationResult | None:
        async with self._lock:
            entry = self._entries.get((tenant_id, _pin_key(audience), delegation_key))
            if entry is None or not hmac.compare_digest(entry[1], origin):
                return None
            return entry[2]

    async def abandon_stale(
        self,
        tenant_id: str,
        audience: SpecialistPin,
        delegation_key: str,
        origin: str,
        began_before: datetime,
        result: DelegationResult,
    ) -> DelegationResult | None:
        async with self._lock:
            key = (tenant_id, _pin_key(audience), delegation_key)
            entry = self._entries.get(key)
            if entry is None or not hmac.compare_digest(entry[1], origin):
                return None
            if entry[2] is not None:
                return entry[2]
            began = self._began.get(key)
            if began is None or began >= began_before:
                return None
            self._entries[key] = (entry[0], entry[1], result)
            return result


@dataclass
class _Tree:
    budget: TreeBudget
    remaining: TreeBudget
    slices: dict[str, EnvelopeSlice] = field(default_factory=dict)
    reconciled: dict[str, SliceReconciliation] = field(default_factory=dict)


def _sub(total: float | None, part: float | None) -> float | None:
    if total is None:
        return None
    return max(0.0, round(total - (part or 0.0), 6))


class InMemoryTreeBudgetLedger:
    """Atomic under one lock: concurrent reservations never over-commit."""

    def __init__(self) -> None:
        self._trees: dict[tuple[str, str], _Tree] = {}
        self._lock = asyncio.Lock()

    async def open_tree(self, tenant_id: str, root_run_id: str, budget: TreeBudget) -> None:
        async with self._lock:
            tree = self._trees.get((tenant_id, root_run_id))
            if tree is None:
                self._trees[(tenant_id, root_run_id)] = _Tree(budget=budget, remaining=budget)
            elif tree.budget != budget:
                raise ValueError("a different budget is already open for this tree")

    def _tree(self, tenant_id: str, root_run_id: str) -> _Tree:
        tree = self._trees.get((tenant_id, root_run_id))
        if tree is None:
            raise LookupError("unknown run tree")
        return tree

    async def reserve(
        self, tenant_id: str, root_run_id: str, requests: Sequence[SliceRequest], now: datetime
    ) -> SliceOutcome:
        async with self._lock:
            tree = self._tree(tenant_id, root_run_id)
            keys = [r.delegation_key for r in requests]
            known = [k in tree.slices for k in keys]
            if all(known):
                return SliceOutcome(slices=tuple(tree.slices[k] for k in keys))
            if any(known):
                raise ValueError("a batch is either wholly new or a wholly repeated reservation")
            outcome = plan_slices(tree.remaining, requests, now)
            if outcome.refused is not None:
                return outcome
            for key, piece in zip(keys, outcome.slices, strict=True):
                tree.slices[key] = piece
            tree.remaining = apply_reservation(tree.remaining, outcome.slices)
            return outcome

    async def reconcile(
        self, tenant_id: str, root_run_id: str, delegation_key: str, usage: DelegationUsage
    ) -> SliceReconciliation:
        async with self._lock:
            tree = self._tree(tenant_id, root_run_id)
            if delegation_key in tree.reconciled:
                done = tree.reconciled[delegation_key]
                return done.model_copy(update={"state": ReconcileState.ALREADY_APPLIED})
            piece = tree.slices.get(delegation_key)
            if piece is None:
                raise LookupError("unknown delegation")
            tree.remaining, over = apply_reconciliation(tree.remaining, piece, usage)
            result = SliceReconciliation(
                state=ReconcileState.APPLIED, charged=usage, over_slice=over
            )
            tree.reconciled[delegation_key] = result
            return result

    async def remaining(self, tenant_id: str, root_run_id: str) -> TreeBudget:
        async with self._lock:
            return self._tree(tenant_id, root_run_id).remaining

    async def lookup_slice(
        self, tenant_id: str, root_run_id: str, delegation_key: str
    ) -> SliceRecord | None:
        async with self._lock:
            tree = self._tree(tenant_id, root_run_id)
            piece = tree.slices.get(delegation_key)
            if piece is None:
                return None
            return SliceRecord(slice=piece, reconciliation=tree.reconciled.get(delegation_key))

    async def suspend_clock(self, tenant_id: str, root_run_id: str, now: datetime) -> TreeBudget:
        async with self._lock:
            tree = self._tree(tenant_id, root_run_id)
            tree.remaining = apply_suspend_clock(tree.remaining, now)
            return tree.remaining

    async def resume_clock(self, tenant_id: str, root_run_id: str, now: datetime) -> TreeBudget:
        async with self._lock:
            tree = self._tree(tenant_id, root_run_id)
            tree.remaining = apply_resume_clock(tree.remaining, now)
            return tree.remaining


class InMemoryRoundRobinCursor:
    def __init__(self) -> None:
        self._positions: dict[tuple[str, str], int] = {}
        self._assigned: dict[tuple[str, str, str], int] = {}
        self._lock = asyncio.Lock()

    async def advance(self, tenant_id: str, agent_id: str, run_id: str, size: int) -> int:
        if size < 1:
            raise ValueError("size must be positive")
        async with self._lock:
            run = (tenant_id, agent_id, run_id)
            if run not in self._assigned:
                key = (tenant_id, agent_id)
                self._assigned[run] = self._positions.get(key, 0)
                self._positions[key] = self._assigned[run] + 1
            return self._assigned[run] % size


class InMemorySpecialistWaitStore:
    def __init__(self, clock: _Clock = utc_now) -> None:
        self._waits: dict[str, SpecialistWait] = {}
        self._lock = asyncio.Lock()
        self._clock = clock

    async def open_wait(self, wait: SpecialistWait, security_context: SecurityContext) -> None:
        ensure_wait_owner(wait, security_context, wait.run_id)
        async with self._lock:
            existing = self._waits.get(wait.wait_id)
            if existing is not None:
                if existing != wait:
                    raise ValueError("a different wait already uses this id")
                return
            for other in self._waits.values():
                if (other.tenant_id, other.agent_id, other.run_id) == (
                    wait.tenant_id,
                    wait.agent_id,
                    wait.run_id,
                ) and other.effective_status(self._clock()) is SpecialistWaitStatus.OPEN:
                    raise ValueError("this run already has an open specialist wait")
            self._waits[wait.wait_id] = wait

    def _owned(
        self, wait_id: str, run_id: str, security_context: SecurityContext
    ) -> SpecialistWait:
        wait = self._waits.get(wait_id)
        if wait is None:
            raise LookupError("unknown wait")
        try:
            ensure_wait_owner(wait, security_context, run_id)
        except AuthorizationError:
            raise LookupError("unknown wait") from None
        status = wait.effective_status(self._clock())
        if status is not wait.status:
            wait = wait.model_copy(update={"status": status})
            self._waits[wait_id] = wait
        return wait

    async def get_wait(
        self, wait_id: str, run_id: str, security_context: SecurityContext
    ) -> SpecialistWait:
        async with self._lock:
            return self._owned(wait_id, run_id, security_context)

    async def _transition(
        self,
        wait_id: str,
        run_id: str,
        security_context: SecurityContext,
        allowed: Callable[[SpecialistWait], bool],
        update: Callable[[], dict[str, object]],
    ) -> bool:
        async with self._lock:
            wait = self._owned(wait_id, run_id, security_context)
            if not allowed(wait):
                return False
            self._waits[wait_id] = SpecialistWait.model_validate({**wait.model_dump(), **update()})
            return True

    async def settle_wait(
        self, wait_id: str, run_id: str, security_context: SecurityContext
    ) -> bool:
        return await self._transition(
            wait_id,
            run_id,
            security_context,
            lambda w: w.status is SpecialistWaitStatus.OPEN,
            lambda: {"status": SpecialistWaitStatus.SETTLED, "settled_at": self._clock()},
        )

    async def claim_wait(
        self, wait_id: str, run_id: str, security_context: SecurityContext
    ) -> bool:
        return await self._transition(
            wait_id,
            run_id,
            security_context,
            lambda w: w.status is SpecialistWaitStatus.SETTLED and not w.claimed,
            lambda: {"claimed": True},
        )

    async def cancel_wait(
        self, wait_id: str, run_id: str, security_context: SecurityContext
    ) -> bool:
        return await self._transition(
            wait_id,
            run_id,
            security_context,
            lambda w: w.status is SpecialistWaitStatus.OPEN,
            lambda: {"status": SpecialistWaitStatus.CANCELLED},
        )


__all__ = [
    "TEST_DELEGATION_KEY_ID",
    "InMemoryDelegationLedger",
    "InMemoryNonceCache",
    "InMemoryRoundRobinCursor",
    "InMemorySpecialistWaitStore",
    "InMemoryTreeBudgetLedger",
    "delegation_trust",
    "make_claims",
    "pin",
    "sign_delegation",
]
