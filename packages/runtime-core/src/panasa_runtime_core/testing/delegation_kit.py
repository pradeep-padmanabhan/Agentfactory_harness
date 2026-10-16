"""Contract kit for draft.11 delegation adapters (proposal §17).

Production ``NonceCache``, ``DelegationLedger``, ``TreeBudgetLedger``,
``SpecialistWaitStore`` and ``DelegationTrustDomain`` implementations must pass these
checks before the Harness may use them. Each check raises ``ContractViolationError``.
Every check uses a fresh, unique namespace, so a shared backend can run them all.
``now`` must be the adapter's own current time (expiry-based adapters prune by it).
"""

import asyncio
import uuid
from collections.abc import Callable
from datetime import datetime, timedelta

from panasa_runtime_core.config.activation import SignatureAlgorithm
from panasa_runtime_core.config.agent_definition import SpecialistBudget
from panasa_runtime_core.contracts.delegation import (
    DelegationLedger,
    DelegationReason,
    DelegationResult,
    DelegationStatus,
    DelegationTrustDomain,
    DelegationUsage,
    LedgerOutcome,
    NonceCache,
)
from panasa_runtime_core.contracts.orchestration import RoundRobinCursor
from panasa_runtime_core.contracts.run_tree import (
    ReconcileState,
    SliceRequest,
    TreeBudget,
    TreeBudgetLedger,
)
from panasa_runtime_core.contracts.security import OperatorScope, PrincipalType, SecurityContext
from panasa_runtime_core.contracts.specialist_wait import (
    PendingSpecialist,
    SpecialistWait,
    SpecialistWaitStatus,
    SpecialistWaitStore,
)
from panasa_runtime_core.errors import AuthorizationError
from panasa_runtime_core.testing.builders import make_ctx
from panasa_runtime_core.testing.delegation import pin
from panasa_runtime_core.testing.kits import ContractViolationError


def _expect(condition: bool, message: str) -> None:
    if not condition:
        raise ContractViolationError(message)


ORIGIN = "0" * 64
OTHER_ORIGIN = "1" * 64


def _hex(n: int = 32) -> str:
    return (uuid.uuid4().hex * 2)[:n]


def _key() -> str:
    return "dk1-" + _hex(64)


# --- NonceCache -------------------------------------------------------------------------------


async def check_nonce_single_use(cache: NonceCache, now: datetime) -> None:
    tenant, nonce, until = f"t-{_hex(8)}", _hex(), now + timedelta(minutes=5)
    _expect(await cache.remember(tenant, nonce, until), "a new nonce must be accepted")
    _expect(not await cache.remember(tenant, nonce, until), "a replayed nonce must be refused")


async def check_nonce_concurrent_single_winner(cache: NonceCache, now: datetime) -> None:
    tenant, nonce, until = f"t-{_hex(8)}", _hex(), now + timedelta(minutes=5)
    results = await asyncio.gather(*(cache.remember(tenant, nonce, until) for _ in range(16)))
    _expect(sum(results) == 1, "exactly one concurrent remember may win")


async def check_nonce_tenant_scoped(cache: NonceCache, now: datetime) -> None:
    nonce, until = _hex(), now + timedelta(minutes=5)
    _expect(await cache.remember(f"t-{_hex(8)}", nonce, until), "tenant one accepted")
    _expect(await cache.remember(f"t-{_hex(8)}", nonce, until), "nonces are per tenant")


# --- DelegationLedger -------------------------------------------------------------------------


async def check_ledger_idempotency(ledger: DelegationLedger) -> None:
    tenant, audience, key = f"t-{_hex(8)}", pin("specialist-kit"), _key()
    digest, other = _hex(64), _hex(64)
    _expect(
        (await ledger.begin(tenant, audience, key, digest, ORIGIN)).outcome is LedgerOutcome.NEW,
        "NEW",
    )
    again = await ledger.begin(tenant, audience, key, digest, ORIGIN)
    _expect(again.outcome is LedgerOutcome.DUPLICATE, "the same key and digest is a DUPLICATE")
    conflict = await ledger.begin(tenant, audience, key, other, ORIGIN)
    _expect(conflict.outcome is LedgerOutcome.CONFLICT, "a different digest is a CONFLICT")
    result = DelegationResult(
        delegation_key=key, status=DelegationStatus.COMPLETED, child_run_id="run-c", output="x"
    )
    await ledger.record(tenant, audience, result)
    stored = await ledger.begin(tenant, audience, key, digest, ORIGIN)
    _expect(stored.result == result, "a DUPLICATE returns the stored result (never re-runs)")
    _expect(
        await ledger.lookup(tenant, audience, key, ORIGIN) == result, "lookup returns the result"
    )
    _expect(
        await ledger.lookup(tenant, audience, key, OTHER_ORIGIN) is None,
        "lookup never answers another origin",
    )
    stolen = await ledger.begin(tenant, audience, key, digest, OTHER_ORIGIN)
    _expect(stolen.outcome is LedgerOutcome.CONFLICT, "another origin with the same key conflicts")
    _expect(
        await ledger.lookup(f"t-{_hex(8)}", audience, key, ORIGIN) is None
        and await ledger.lookup(tenant, pin("specialist-kit", version=2), key, ORIGIN) is None
        and await ledger.lookup(tenant, audience, _key(), ORIGIN) is None,
        "lookup is namespaced by tenant and audience pin; unknown keys are None",
    )


async def check_ledger_abandon_stale_settles_once(ledger: DelegationLedger) -> None:
    """draft.13: an execution that died is settled ONCE after its lease, never re-run; a
    fresh execution, another origin or an already stored result are never overwritten."""
    from panasa_runtime_core.contracts import utc_now

    tenant, audience, key, digest = f"t-{_hex(8)}", pin("specialist-kit"), _key(), _hex(64)
    interrupted = DelegationResult(
        delegation_key=key,
        status=DelegationStatus.FAILED,
        reason=DelegationReason.SPECIALIST_INTERRUPTED,
    )
    _expect(
        await ledger.abandon_stale(tenant, audience, key, ORIGIN, utc_now(), interrupted) is None,
        "an unknown key is never settled",
    )
    await ledger.begin(tenant, audience, key, digest, ORIGIN)
    early = utc_now() - timedelta(hours=1)
    _expect(
        await ledger.abandon_stale(tenant, audience, key, ORIGIN, early, interrupted) is None,
        "an execution inside its lease is never settled",
    )
    late = utc_now() + timedelta(hours=1)
    _expect(
        await ledger.abandon_stale(tenant, audience, key, OTHER_ORIGIN, late, interrupted) is None,
        "another origin can never settle it",
    )
    settled = await ledger.abandon_stale(tenant, audience, key, ORIGIN, late, interrupted)
    _expect(settled == interrupted, "a stale execution is settled with the given result")
    replay = await ledger.begin(tenant, audience, key, digest, ORIGIN)
    _expect(replay.result == interrupted, "a repeated delegation returns it (never re-runs)")
    other = DelegationResult(
        delegation_key=key, status=DelegationStatus.COMPLETED, child_run_id="run-c", output="x"
    )
    _expect(
        await ledger.abandon_stale(tenant, audience, key, ORIGIN, late, other) == interrupted,
        "a stored result is never overwritten",
    )


async def check_ledger_concurrent_begin_single_new(ledger: DelegationLedger) -> None:
    tenant, audience, key, digest = f"t-{_hex(8)}", pin("specialist-kit"), _key(), _hex(64)
    outcomes = await asyncio.gather(
        *(ledger.begin(tenant, audience, key, digest, ORIGIN) for _ in range(16))
    )
    news = [o for o in outcomes if o.outcome is LedgerOutcome.NEW]
    _expect(len(news) == 1, "exactly one concurrent begin may be NEW")


async def check_ledger_namespaced(ledger: DelegationLedger) -> None:
    key, digest = _key(), _hex(64)
    tenant = f"t-{_hex(8)}"
    first = await ledger.begin(tenant, pin("specialist-kit"), key, digest, ORIGIN)
    other_tenant = await ledger.begin(f"t-{_hex(8)}", pin("specialist-kit"), key, digest, ORIGIN)
    other_pin = await ledger.begin(tenant, pin("specialist-kit", version=2), key, digest, ORIGIN)
    _expect(
        first.outcome is other_tenant.outcome is other_pin.outcome is LedgerOutcome.NEW,
        "keys are namespaced by tenant and audience pin",
    )


# --- TreeBudgetLedger -------------------------------------------------------------------------


def _budget(now: datetime, steps: int = 10, tokens: int | None = 1000) -> TreeBudget:
    return TreeBudget(
        steps=steps,
        tokens=tokens,
        cost_usd=1.0,
        deadline=now + timedelta(minutes=5),
        max_parallel=4,
        max_depth=2,
    )


def _requests(count: int, *, capped: bool = False) -> list[SliceRequest]:
    def cap(agent_id: str) -> SpecialistBudget | None:
        if not capped:
            return None
        return SpecialistBudget(agent_id=agent_id, max_steps=1, max_tokens=40, max_cost_usd=0.05)

    return [
        SliceRequest(delegation_key=_key(), agent_id=f"spec-{i}", cap=cap(f"spec-{i}"))
        for i in range(count)
    ]


async def check_tree_concurrent_reservations_bounded(
    ledger: TreeBudgetLedger, now: datetime
) -> None:
    tenant, root = f"t-{_hex(8)}", f"run-{_hex()}"
    budget = _budget(now)
    await ledger.open_tree(tenant, root, budget)
    outcomes = await asyncio.gather(
        *(ledger.reserve(tenant, root, _requests(1, capped=True), now) for _ in range(24))
    )
    granted = [s for o in outcomes for s in o.slices]
    _expect(
        sum(s.steps for s in granted) <= budget.steps,
        "concurrent reservations exceeded the tree step budget",
    )
    _expect(
        sum(s.tokens or 0 for s in granted) <= (budget.tokens or 0),
        "concurrent reservations exceeded the tree token budget",
    )
    _expect(
        sum(s.cost_usd or 0.0 for s in granted) <= (budget.cost_usd or 0.0) + 1e-9,
        "concurrent reservations exceeded the tree cost budget",
    )
    _expect(len(granted) > 1, "capped slices must allow several reservations")
    _expect(any(o.refused is not None for o in outcomes), "an exhausted tree must refuse (typed)")


async def check_tree_reserve_idempotent(ledger: TreeBudgetLedger, now: datetime) -> None:
    tenant, root = f"t-{_hex(8)}", f"run-{_hex()}"
    await ledger.open_tree(tenant, root, _budget(now))
    batch = _requests(2)
    first = await ledger.reserve(tenant, root, batch, now)
    after_first = await ledger.remaining(tenant, root)
    again = await ledger.reserve(tenant, root, batch, now)
    _expect(first.slices == again.slices, "re-reserving the same keys returns the same slices")
    _expect(await ledger.remaining(tenant, root) == after_first, "a repeat never reserves twice")


async def check_tree_reconcile_once_and_counts_overrun(
    ledger: TreeBudgetLedger, now: datetime
) -> None:
    tenant, root = f"t-{_hex(8)}", f"run-{_hex()}"
    await ledger.open_tree(tenant, root, _budget(now, steps=10))
    batch = _requests(1)
    reserved = (await ledger.reserve(tenant, root, batch, now)).slices[0]
    key = batch[0].delegation_key
    usage = DelegationUsage(steps=reserved.steps + 3)
    first = await ledger.reconcile(tenant, root, key, usage)
    _expect(first.state is ReconcileState.APPLIED and first.over_slice, "overrun is reported")
    second = await ledger.reconcile(tenant, root, key, usage)
    _expect(second.state is ReconcileState.ALREADY_APPLIED, "reconcile is idempotent")
    remaining = await ledger.remaining(tenant, root)
    _expect(remaining.steps == 0, "the overrun is counted in full (clamped at zero)")


async def check_tree_clock_suspends_durably_and_is_bounded(
    ledger: TreeBudgetLedger, now: datetime
) -> None:
    """draft.13 (D12-4): paused time extends the active deadline, at most to the hard
    deadline; suspend and resume are idempotent; a suspended tree refuses reservations."""
    tenant, root = f"t-{_hex(8)}", f"run-{_hex()}"
    budget = _budget(now).model_copy(update={"hard_deadline": now + timedelta(minutes=30)})
    await ledger.open_tree(tenant, root, budget)
    later = now + timedelta(minutes=1)
    first = await ledger.suspend_clock(tenant, root, later)
    again = await ledger.suspend_clock(tenant, root, later + timedelta(minutes=5))
    _expect(first.paused_at == later and again.paused_at == later, "suspend is idempotent")
    refused = False
    try:
        await ledger.reserve(tenant, root, _requests(1), later)
    except ValueError:
        refused = True
    _expect(refused, "a suspended tree refuses reservations")
    resumed = await ledger.resume_clock(tenant, root, later + timedelta(minutes=10))
    _expect(resumed.paused_at is None, "resume clears the pause")
    _expect(
        resumed.deadline == budget.deadline + timedelta(minutes=10),
        "paused time extends the active-time deadline exactly",
    )
    _expect(
        await ledger.resume_clock(tenant, root, later + timedelta(hours=1)) == resumed,
        "resume is idempotent",
    )
    await ledger.suspend_clock(tenant, root, later + timedelta(minutes=11))
    capped = await ledger.resume_clock(tenant, root, later + timedelta(days=2))
    _expect(capped.deadline == budget.hard_deadline, "the extension stops at the hard deadline")
    _expect(
        await ledger.remaining(tenant, root) == capped, "the clock state is durable in the ledger"
    )


async def check_tree_lookup_slice_reports_write_ahead_state(
    ledger: TreeBudgetLedger, now: datetime
) -> None:
    """draft.13 (D12-6): reserved-but-unreconciled is visible, so a recovered parent can
    charge an interrupted attempt in full instead of forgetting it."""
    tenant, root = f"t-{_hex(8)}", f"run-{_hex()}"
    await ledger.open_tree(tenant, root, _budget(now))
    batch = _requests(1)
    key = batch[0].delegation_key
    _expect(await ledger.lookup_slice(tenant, root, key) is None, "unknown key: nothing")
    piece = (await ledger.reserve(tenant, root, batch, now)).slices[0]
    pending = await ledger.lookup_slice(tenant, root, key)
    _expect(
        pending is not None and pending.slice == piece and pending.reconciliation is None,
        "a reserved key is reported with its slice and no reconciliation",
    )
    await ledger.reconcile(tenant, root, key, DelegationUsage(steps=1))
    done = await ledger.lookup_slice(tenant, root, key)
    _expect(
        done is not None and done.reconciliation is not None,
        "a reconciled key is reported as reconciled",
    )
    try:
        foreign = await ledger.lookup_slice(f"t-{_hex(8)}", root, key)
    except LookupError:
        foreign = None
    _expect(foreign is None, "lookup is tenant-scoped (another tenant learns nothing)")


# --- SpecialistWaitStore ----------------------------------------------------------------------


def _wait(tenant: str, agent: str, run: str, now: datetime) -> SpecialistWait:
    return SpecialistWait(
        wait_id="SWAIT-" + _hex(),
        tenant_id=tenant,
        agent_id=agent,
        run_id=run,
        pending=(
            PendingSpecialist(
                delegation_key=_key(),
                specialist=pin("specialist-kit"),
                child_run_id="run-child",
                child_review_id="review-child",
            ),
        ),
        opened_at=now,
        expires_at=now + timedelta(hours=1),
    )


async def check_wait_owner_only(store: SpecialistWaitStore, now: datetime) -> None:
    tenant, agent, run = f"t-{_hex(8)}", "orchestrator-kit", f"run-{_hex()}"
    owner = make_ctx(tenant_id=tenant, agent_id=agent)
    wait = _wait(tenant, agent, run, now)
    await store.open_wait(wait, owner)
    strangers = (
        (make_ctx(tenant_id=f"t-{_hex(8)}", agent_id=agent), run),
        (make_ctx(tenant_id=tenant, agent_id="other-agent"), run),
        (owner, f"run-{_hex()}"),
        (
            SecurityContext.issue(
                tenant_id=tenant,
                agent_id=agent,
                principal_id="ops-kit",
                principal_type=PrincipalType.OPERATOR,
                authenticated_at=now,
                scopes=(OperatorScope.HITL_DECIDE.value, OperatorScope.RUN_READ.value),
            ),
            run,
        ),
    )
    for ctx, run_id in strangers:
        for operation in (store.get_wait, store.settle_wait, store.claim_wait, store.cancel_wait):
            try:
                await operation(wait.wait_id, run_id, ctx)
            except (LookupError, AuthorizationError):
                continue
            raise ContractViolationError("a non-owner (or an operator) reached a specialist wait")
    _expect(
        (await store.get_wait(wait.wait_id, run, owner)).status is SpecialistWaitStatus.OPEN,
        "non-owner attempts must not change the wait",
    )


async def check_wait_settle_and_claim_once(store: SpecialistWaitStore, now: datetime) -> None:
    tenant, agent, run = f"t-{_hex(8)}", "orchestrator-kit", f"run-{_hex()}"
    owner = make_ctx(tenant_id=tenant, agent_id=agent)
    wait = _wait(tenant, agent, run, now)
    await store.open_wait(wait, owner)
    _expect(not await store.claim_wait(wait.wait_id, run, owner), "an OPEN wait cannot be claimed")
    settles = await asyncio.gather(*(store.settle_wait(wait.wait_id, run, owner) for _ in range(8)))
    _expect(sum(settles) == 1, "a wait settles exactly once")
    claims = await asyncio.gather(*(store.claim_wait(wait.wait_id, run, owner) for _ in range(8)))
    _expect(sum(claims) == 1, "a settled wait is claimed exactly once (single resume)")


# --- RoundRobinCursor (draft.12) --------------------------------------------------------


async def check_cursor_rotates(cursor: RoundRobinCursor, now: datetime) -> None:
    tenant, agent = f"t-{_hex(8)}", f"orch-{_hex(8)}"
    runs = [f"run-{i}" for i in range(7)]
    seen = [await cursor.advance(tenant, agent, run, 3) for run in runs]
    _expect(seen == [0, 1, 2, 0, 1, 2, 0], "the cursor rotates strictly through every position")
    again = [await cursor.advance(tenant, agent, run, 3) for run in runs]
    _expect(again == seen, "a run always gets its original position back (never re-advanced)")
    other = await cursor.advance(tenant, f"orch-{_hex(8)}", "run-0", 3)
    foreign = await cursor.advance(f"t-{_hex(8)}", agent, "run-0", 3)
    _expect(other == 0 and foreign == 0, "cursors are per tenant and orchestrator")


async def check_cursor_concurrent_distinct(cursor: RoundRobinCursor, now: datetime) -> None:
    tenant, agent = f"t-{_hex(8)}", f"orch-{_hex(8)}"
    positions = await asyncio.gather(
        *(cursor.advance(tenant, agent, f"run-{i}", 100) for i in range(20))
    )
    _expect(sorted(positions) == list(range(20)), "concurrent advances get distinct positions")


# --- DelegationTrustDomain --------------------------------------------------------------------


def check_trust_domain_binding(
    trust: DelegationTrustDomain,
    *,
    key_id: str,
    tenant_id: str,
    algorithm: SignatureAlgorithm,
    revoked_key_id: str | None = None,
) -> None:
    _expect(trust.tenant_of(key_id, algorithm) == tenant_id, "a key binds to exactly its tenant")
    wrong = next(a for a in SignatureAlgorithm if a is not algorithm)
    _expect(trust.tenant_of(key_id, wrong) is None, "a key is trusted for one algorithm only")
    _expect(trust.tenant_of("unknown-" + _hex(8), algorithm) is None, "unknown keys untrusted")
    if revoked_key_id is not None:
        _expect(trust.tenant_of(revoked_key_id, algorithm) is None, "revoked keys untrusted")


ALL_ASYNC_CHECKS: tuple[tuple[str, Callable[..., object]], ...] = (
    ("nonce", check_nonce_single_use),
    ("nonce", check_nonce_concurrent_single_winner),
    ("nonce", check_nonce_tenant_scoped),
    ("ledger", check_ledger_idempotency),
    ("ledger", check_ledger_concurrent_begin_single_new),
    ("ledger", check_ledger_namespaced),
    ("ledger", check_ledger_abandon_stale_settles_once),
    ("tree", check_tree_concurrent_reservations_bounded),
    ("tree", check_tree_reserve_idempotent),
    ("tree", check_tree_reconcile_once_and_counts_overrun),
    ("tree", check_tree_clock_suspends_durably_and_is_bounded),
    ("tree", check_tree_lookup_slice_reports_write_ahead_state),
    ("wait", check_wait_owner_only),
    ("wait", check_wait_settle_and_claim_once),
    ("cursor", check_cursor_rotates),
    ("cursor", check_cursor_concurrent_distinct),
)
"""(adapter kind, check). Ledger checks take only the adapter; the others also ``now``."""
