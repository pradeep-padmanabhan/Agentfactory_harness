"""D16-C C1: the PostgreSQL durable runtime stores pass the SAME Core contract kits as the
local stores, on the real database, each tenant through its OWN login role.

Also: durability across a new connection pool (process restart), audit append-only and
tamper evidence, and concurrency across independent pools (separate processes)."""

import asyncio
from collections.abc import AsyncIterator, Callable
from datetime import UTC, datetime, timedelta
from typing import Any

import asyncpg
import pytest
from panasa_runtime_core.contracts import (
    AuditEvent,
    AuditEventType,
    AuditResult,
    HITLRequest,
    QuotaLimits,
    ReviewKind,
    ReviewStatus,
    UsageRecord,
    utc_now,
)
from panasa_runtime_core.testing import delegation_kit as dkit
from panasa_runtime_core.testing import kits
from panasa_runtime_core.testing.builders import make_call, make_ctx

from panasa_providers_postgres.audit_stores import (
    PgAlerts,
    PgAuditSink,
    PgReconciliationRecovery,
    read_chain,
    verify_chain,
)
from panasa_providers_postgres.coordination_stores import (
    PgDelegationLedger,
    PgNonceCache,
    PgRoundRobinCursor,
    PgSpecialistWaitStore,
    PgTreeBudgetLedger,
)
from panasa_providers_postgres.pools import ResolvedTenantPools, TenantPools
from panasa_providers_postgres.runtime_stores import (
    PgHITLProvider,
    PgMemoryProvider,
    PgPayloadStore,
    PgQuotaProvider,
    PgStateProvider,
)
from panasa_providers_postgres.settings import DatabaseSettings
from tests.conftest import ProvisionedDatabase

NOW = datetime(2026, 10, 16, 12, 0, tzinfo=UTC)
CTX = make_ctx()
OTHERS = [make_ctx(tenant_id="tenant-b"), make_ctx(agent_id="agent-b")]


def tenant_pools(database: ProvisionedDatabase, workload: str = "runtime") -> ResolvedTenantPools:
    """Every tenant id a kit uses gets its OWN provisioned login role on first use."""

    async def resolve(tenant_id: str) -> DatabaseSettings | None:
        return await database.tenant_settings(tenant_id, workload)  # type: ignore[arg-type]

    return ResolvedTenantPools(resolve, application_name="kit", max_size=8)


@pytest.fixture
async def pools(database: ProvisionedDatabase) -> AsyncIterator[ResolvedTenantPools]:
    p = tenant_pools(database)
    yield p
    await p.close()


class Clock:
    def __init__(self) -> None:
        self.now = utc_now()

    def __call__(self) -> datetime:
        return self.now


def _request() -> HITLRequest:
    return HITLRequest(
        security_context=CTX,
        run_id="run-1",
        kind=ReviewKind.TOOL_APPROVAL,
        trigger_code="tool_risk",
        tool_call=make_call(),
    )


# --- Core kits ----------------------------------------------------------------------------


async def test_state_kits(pools: TenantPools) -> None:
    await kits.check_state_compare_and_set(PgStateProvider(pools), CTX)
    await kits.check_state_cross_tenant_refused(PgStateProvider(pools), CTX, OTHERS)
    await kits.check_state_concurrent_create_single_winner(PgStateProvider(pools), CTX)


async def test_hitl_kits(pools: TenantPools) -> None:
    clock = Clock()
    hitl = PgHITLProvider(pools, CTX.tenant_id, CTX.agent_id, clock)

    async def decide(review_id: str, status: ReviewStatus) -> None:
        await hitl.decide(review_id, status)

    await kits.check_hitl_claim_single_use(hitl, CTX, _request(), decide)
    await kits.check_hitl_concurrent_claims_single_winner(hitl, CTX, _request(), decide)
    await kits.check_hitl_unknown_review_never_approved(hitl, CTX)
    await kits.check_hitl_binds_tool_call(hitl, CTX, _request(), decide)
    await kits.check_hitl_cross_tenant_refused(hitl, CTX, OTHERS, _request(), decide)

    async def expire() -> None:
        clock.now += timedelta(hours=48)

    await kits.check_hitl_expired_approval_never_claimable(hitl, CTX, decide, expire)

    fresh_clock = Clock()
    fresh = PgHITLProvider(pools, CTX.tenant_id, CTX.agent_id, fresh_clock)

    async def shift(delta: timedelta) -> None:
        fresh_clock.now += delta

    async def decide_fresh(review_id: str, status: ReviewStatus) -> None:
        await fresh.decide(review_id, status)

    await kits.check_hitl_expiry_is_early_and_never_reverts(fresh, CTX, decide_fresh, shift)


async def test_hitl_expiry_latch_survives_a_new_process(database: ProvisionedDatabase) -> None:
    first = tenant_pools(database)
    clock = Clock()
    hitl = PgHITLProvider(first, CTX.tenant_id, CTX.agent_id, clock)
    review = await hitl.request_review(_request())
    clock.now += timedelta(days=2)
    assert (await hitl.get_decision(review.review_id, CTX)).status is ReviewStatus.TIMED_OUT
    await first.close()
    second = tenant_pools(database)
    try:
        reopened = PgHITLProvider(second, CTX.tenant_id, CTX.agent_id, utc_now)  # clock back
        decision = await reopened.get_decision(review.review_id, CTX)
        assert decision.status is ReviewStatus.TIMED_OUT
        assert not await reopened.decide(review.review_id, ReviewStatus.APPROVED)
    finally:
        await second.close()


async def test_memory_kits(pools: TenantPools) -> None:
    await kits.check_memory_isolation(PgMemoryProvider(pools), make_ctx)
    await kits.check_memory_session_isolation(PgMemoryProvider(pools), CTX)


async def test_quota_kits(pools: TenantPools) -> None:
    quota = PgQuotaProvider(pools)
    await quota.record_cost(CTX, 100.0)
    await kits.check_budget_never_fails_open(quota, CTX, QuotaLimits(monthly_budget_usd=50.0))
    await kits.check_budget_reservations_atomic(
        PgQuotaProvider(pools), make_ctx(tenant_id="tenant-q")
    )
    await kits.check_reservation_and_reconcile_idempotent(
        PgQuotaProvider(pools), make_ctx(tenant_id="tenant-r")
    )
    await kits.check_release_frees_the_hold(PgQuotaProvider(pools), make_ctx(tenant_id="tenant-s"))
    await kits.check_reconcile_counts_overrun_in_full(
        PgQuotaProvider(pools), make_ctx(tenant_id="tenant-t")
    )
    await kits.check_reconcile_returns_outcome(
        PgQuotaProvider(pools), make_ctx(tenant_id="tenant-u")
    )


async def test_quota_rate_limits_and_cross_tenant_accounting(pools: TenantPools) -> None:
    ctx = make_ctx(tenant_id="tenant-rl")
    quota = PgQuotaProvider(pools, clock=lambda: 1_000_000.0)
    outcomes = [(await quota.check(ctx, QuotaLimits(rpm=2))).outcome.value for _ in range(3)]
    assert outcomes == ["allowed", "allowed", "rate_limited"]
    reservation = await quota.reserve(ctx, QuotaLimits(), reservation_id="r1", amount_usd=0.1)
    assert reservation.reserved_usd == 0.1
    other = make_ctx(tenant_id="tenant-rl-other")
    with pytest.raises(LookupError):
        await quota.reconcile(other, reservation_id="r1", usage=UsageRecord(cost_usd=1.0))
    assert (await quota.totals(other.tenant_id, other.agent_id))["spent_usd"] == 0.0


async def test_payloads_are_owner_scoped(pools: TenantPools) -> None:
    store = PgPayloadStore(pools)
    ref = await store.put(CTX, "run-p", 1, b"payload")
    assert await store.get(CTX, ref) == b"payload"
    for other in OTHERS:
        with pytest.raises(LookupError):
            await store.get(other, ref)


@pytest.mark.parametrize(
    "check",
    [
        dkit.check_nonce_single_use,
        dkit.check_nonce_concurrent_single_winner,
        dkit.check_nonce_tenant_scoped,
    ],
)
async def test_nonce_cache_kit(pools: TenantPools, check: Any) -> None:
    await check(PgNonceCache(pools, clock=lambda: NOW), NOW)


@pytest.mark.parametrize(
    "check",
    [
        dkit.check_ledger_idempotency,
        dkit.check_ledger_concurrent_begin_single_new,
        dkit.check_ledger_namespaced,
        dkit.check_ledger_abandon_stale_settles_once,
    ],
)
async def test_delegation_ledger_kit(pools: TenantPools, check: Any) -> None:
    await check(PgDelegationLedger(pools))


ORCHESTRATION: dict[str, Callable[[TenantPools], Any]] = {
    "tree": PgTreeBudgetLedger,
    "wait": lambda p: PgSpecialistWaitStore(p, clock=lambda: NOW),
    "cursor": PgRoundRobinCursor,
}


@pytest.mark.parametrize(
    ("kind", "check"),
    [(k, c) for k, c in dkit.ALL_ASYNC_CHECKS if k in ORCHESTRATION],
    ids=[c.__name__ for k, c in dkit.ALL_ASYNC_CHECKS if k in ORCHESTRATION],
)
async def test_orchestration_kit(pools: TenantPools, kind: str, check: Any) -> None:
    await check(ORCHESTRATION[kind](pools), NOW)


# --- durability and concurrency across processes -----------------------------------------


async def test_nonce_and_cursor_survive_a_new_process(database: ProvisionedDatabase) -> None:
    first = tenant_pools(database)
    until = NOW + timedelta(minutes=5)
    assert await PgNonceCache(first, clock=lambda: NOW).remember("tenant-dur", "n-1", until)
    position = await PgRoundRobinCursor(first).advance("tenant-dur", "orch", "run-1", 3)
    await first.close()
    second = tenant_pools(database)
    try:
        assert not await PgNonceCache(second, clock=lambda: NOW).remember(
            "tenant-dur", "n-1", until
        )
        assert (
            await PgRoundRobinCursor(second).advance("tenant-dur", "orch", "run-1", 3) == position
        )
    finally:
        await second.close()


async def test_concurrent_reservations_across_processes_never_overcommit(
    database: ProvisionedDatabase,
) -> None:
    """Five independent pools (five 'processes') race for a budget of 1.0 in 0.3 holds."""
    processes = [tenant_pools(database) for _ in range(5)]
    ctx = make_ctx(tenant_id="tenant-race")
    limits = QuotaLimits(monthly_budget_usd=1.0)
    try:
        results = await asyncio.gather(
            *(
                PgQuotaProvider(p).reserve(ctx, limits, reservation_id=f"r-{i}", amount_usd=0.3)
                for i, p in enumerate(processes)
            )
        )
        allowed = [r for r in results if r.outcome.value == "allowed"]
        assert len(allowed) == 3  # 0.9 <= 1.0 < 1.2
        totals = await PgQuotaProvider(processes[0]).totals(ctx.tenant_id, ctx.agent_id)
        assert totals["held_usd"] == pytest.approx(0.9)
    finally:
        for p in processes:
            await p.close()


async def test_concurrent_hitl_claims_across_processes_single_winner(
    database: ProvisionedDatabase,
) -> None:
    processes = [tenant_pools(database) for _ in range(4)]
    try:
        first = PgHITLProvider(processes[0], CTX.tenant_id, CTX.agent_id)
        review = await first.request_review(_request())
        assert await first.decide(review.review_id, ReviewStatus.APPROVED)
        wins = await asyncio.gather(
            *(
                PgHITLProvider(p, CTX.tenant_id, CTX.agent_id).claim_resume(review.review_id, CTX)
                for p in processes
            )
        )
        assert sorted(wins) == [False, False, False, True]
    finally:
        for p in processes:
            await p.close()


async def test_a_replayed_nonce_is_accepted_by_exactly_one_process(
    database: ProvisionedDatabase,
) -> None:
    """D16-C C4: the same delegation nonce presented concurrently to six independent pools
    (six specialist processes) is accepted once; every replay is refused."""
    processes = [tenant_pools(database) for _ in range(6)]
    try:
        until = NOW.replace(year=2099)
        accepted = await asyncio.gather(
            *(PgNonceCache(p).remember(CTX.tenant_id, "nonce-replayed", until) for p in processes)
        )
        assert sorted(accepted) == [False] * 5 + [True]
        assert not await PgNonceCache(processes[0]).remember(CTX.tenant_id, "nonce-replayed", until)
    finally:
        for p in processes:
            await p.close()


# --- audit: append-only and tamper-evident ------------------------------------------------


def _event(n: int, tenant: str = "tenant-audit") -> AuditEvent:
    return AuditEvent(
        event_id=f"evt-{n}",
        timestamp=NOW,
        tenant_id=tenant,
        agent_id="agent-a",
        event_type=AuditEventType.KB_RETRIEVAL,
        principal_id="usr-1",
        action="retrieve",
        resource="kb-1",
        result=AuditResult.SUCCESS,
    )


async def test_audit_chain_is_append_only_and_verifiable(
    database: ProvisionedDatabase, pools: TenantPools
) -> None:
    sink = PgAuditSink(pools)
    await asyncio.gather(*(sink.write(_event(n)) for n in range(20)))
    assert sink.failed_writes == 0
    assert len(await sink.events("tenant-audit")) == 20
    ops = await database.connection("panasa_ops")
    try:
        rows, head = await read_chain(ops, "tenant-audit")
    finally:
        await ops.close()
    assert verify_chain(rows, head).valid
    # The writer itself cannot change, delete or bypass the chain.
    writer = await database.tenant_connection("tenant-audit", "runtime")
    try:
        async with writer.transaction():
            await writer.execute("SELECT set_config('app.tenant_id', 'tenant-audit', true)")
            for statement in (
                "UPDATE panasa.audit_events SET event = '{}'",
                "DELETE FROM panasa.audit_events",
                "UPDATE panasa.audit_chain_heads SET head_hash = 'x'",
                "INSERT INTO panasa.audit_events (tenant_id, sequence, event, previous_hash, "
                "event_hash) VALUES ('tenant-audit', 999, '{}', 'x', 'y')",
            ):
                with pytest.raises(asyncpg.InsufficientPrivilegeError):
                    async with writer.transaction():
                        await writer.execute(statement)
    finally:
        await writer.close()
    # And it cannot append to another tenant's chain.
    other = PgAuditSink(pools)
    forged = _event(1, tenant="tenant-audit-b")
    async with (await pools.pool("tenant-audit")).acquire() as conn, conn.transaction():
        await conn.execute("SELECT set_config('app.tenant_id', 'tenant-audit-b', true)")
        with pytest.raises(asyncpg.PostgresError, match="outside the session tenant"):
            await conn.fetchval("SELECT panasa.append_audit_event($1)", "{}")
    await other.write(forged)  # through ITS own credential this is fine
    assert len(await other.events("tenant-audit-b")) == 1


def test_chain_verification_detects_tampering() -> None:
    import hashlib

    rows: list[tuple[int, str, str, str]] = []
    previous = "0" * 64
    for n in range(1, 6):
        event = f'{{"n":{n}}}'
        digest = hashlib.sha256((previous + event).encode()).hexdigest()
        rows.append((n, event, previous, digest))
        previous = digest
    head = (5, previous)
    assert verify_chain(rows, head).valid
    modified = [*rows[:2], (3, '{"n":99}', rows[2][2], rows[2][3]), *rows[3:]]
    assert verify_chain(modified, head).reason == "modified_event"
    assert verify_chain([*rows[:2], *rows[3:]], head).reason == "sequence_gap"
    assert verify_chain(rows[:4], head).reason == "head_mismatch"  # truncated tail


async def test_reconciliation_recovery_and_alerts(pools: TenantPools) -> None:
    class Entry:  # the Harness PendingReconciliation shape (ids and counters only)
        tenant_id = "tenant-rec"

        def model_dump_json(self) -> str:
            return '{"reservation_id":"r-1","tenant_id":"tenant-rec","attempts":3}'

    recovery = PgReconciliationRecovery(pools)
    await recovery.record(Entry())
    assert [e["reservation_id"] for e in await recovery.entries("tenant-rec")] == ["r-1"]
    alerts = PgAlerts(pools, "tenant-rec")
    await alerts.raise_alert("reconcile_failed", {"reservation_id": "r-1", "attempts": 3})
    assert await alerts.alerts() == [
        {"code": "reconcile_failed", "attributes": {"attempts": 3, "reservation_id": "r-1"}}
    ]


async def test_reviews_are_scoped_to_the_runtime_version(pools: TenantPools) -> None:
    """One runtime process per pinned version: v1 never lists, reads or decides v2's
    reviews (as with the per-version local stores)."""
    v1 = PgHITLProvider(pools, CTX.tenant_id, CTX.agent_id, version=1)
    v2 = PgHITLProvider(pools, CTX.tenant_id, CTX.agent_id, version=2)
    review = await v2.request_review(_request())
    own = {r.review_id for r in await v2.list_reviews(CTX.tenant_id, CTX.agent_id)}
    assert review.review_id in own
    assert review.review_id not in {
        r.review_id for r in await v1.list_reviews(CTX.tenant_id, CTX.agent_id)
    }
    assert not await v1.decide(review.review_id, ReviewStatus.APPROVED)
    with pytest.raises(LookupError):
        await v1.get_decision(review.review_id, CTX)
    assert await v1.run_id_of(review.review_id, CTX.tenant_id, CTX.agent_id) is None
    assert await v2.decide(review.review_id, ReviewStatus.APPROVED)
