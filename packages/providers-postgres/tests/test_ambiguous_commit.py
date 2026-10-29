"""D16-C recovery review: AMBIGUOUS COMMIT outcomes on the real database.

The server commits but the client loses the acknowledgement (simulated precisely: the
transaction really commits, then the client sees the connection end). Every mutating store
operation must then be safe: its own retry returns the committed effect, nothing is applied
twice, and other callers are still refused where the operation is single use."""

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from typing import Any

import asyncpg
import pytest
from panasa_runtime_core.contracts import (
    AuditEvent,
    AuditEventType,
    AuditResult,
    Checkpoint,
    HITLRequest,
    QuotaLimits,
    ReviewKind,
    ReviewStatus,
    ToolOutcome,
    UsageRecord,
    utc_now,
)
from panasa_runtime_core.contracts.state import CheckpointConflictError
from panasa_runtime_core.testing.builders import make_call, make_ctx

from panasa_providers_postgres import pools as pools_module
from panasa_providers_postgres.audit_stores import PgAuditSink, read_chain, verify_chain
from panasa_providers_postgres.coordination_stores import PgNonceCache
from panasa_providers_postgres.pools import ResolvedTenantPools
from panasa_providers_postgres.runtime_stores import (
    PgHITLProvider,
    PgQuotaProvider,
    PgStateProvider,
)
from tests.conftest import ProvisionedDatabase
from tests.test_runtime_stores import NOW, tenant_pools

CTX = make_ctx(tenant_id="tenant-ack")


class AckLoss:
    """After the NEXT ``count`` committed transactions, the client sees the connection
    end (the commit already happened on the server)."""

    def __init__(self) -> None:
        self.remaining = 0
        self.lost = 0

    def arm(self, count: int = 1) -> None:
        self.remaining = count


@pytest.fixture
def ack_loss(monkeypatch: pytest.MonkeyPatch) -> AckLoss:
    state = AckLoss()
    original = pools_module.scoped

    @asynccontextmanager
    async def lossy(pool: Any, scope: Any) -> AsyncIterator[Any]:
        async with original(pool, scope) as connection:
            yield connection
        if state.remaining > 0:  # committed: now lose the acknowledgement
            state.remaining -= 1
            state.lost += 1
            raise asyncpg.ConnectionDoesNotExistError("acknowledgement lost after commit")

    monkeypatch.setattr(pools_module, "scoped", lossy)
    return state


@pytest.fixture
async def pools(database: ProvisionedDatabase) -> AsyncIterator[ResolvedTenantPools]:
    p = tenant_pools(database)
    yield p
    await p.close()


async def _count(pools: ResolvedTenantPools, sql: str, *args: Any) -> int:
    from panasa_providers_postgres.pools import tenant_tx

    async with tenant_tx(pools, CTX.tenant_id) as db:
        return int(await db.fetchval(sql, *args))


def _checkpoint(run: str, sequence: int) -> Checkpoint:
    return Checkpoint(
        run_id=run,
        tenant_id=CTX.tenant_id,
        agent_id=CTX.agent_id,
        agent_version="1",
        definition_hash="sha256:" + "0" * 64,
        schema_version=1,
        created_at=utc_now(),
        payload_ref=f"checkpoints/{run}/{sequence}",
        sequence=sequence,
    )


async def test_a_checkpoint_whose_commit_ack_was_lost_is_saved_exactly_once(
    pools: ResolvedTenantPools, ack_loss: AckLoss
) -> None:
    state = PgStateProvider(pools)
    first, second = _checkpoint("run-ack", 0), _checkpoint("run-ack", 1)
    ack_loss.arm()
    await state.save(first, None)  # committed, ack lost, retried: success
    ack_loss.arm()
    await state.save(second, 0)
    assert ack_loss.lost == 2
    loaded = await state.load("run-ack", CTX)
    assert loaded.sequence == 1 and loaded == second
    with pytest.raises(CheckpointConflictError):  # a genuinely stale writer is refused
        await state.save(_checkpoint("run-ack", 1), 0)


async def test_a_review_request_whose_ack_was_lost_creates_one_review(
    pools: ResolvedTenantPools, ack_loss: AckLoss
) -> None:
    hitl = PgHITLProvider(pools, CTX.tenant_id, CTX.agent_id)
    request = HITLRequest(
        security_context=CTX,
        run_id="run-review",
        kind=ReviewKind.TOOL_APPROVAL,
        trigger_code="tool_risk",
        tool_call=make_call(),
    )
    ack_loss.arm()
    review = await hitl.request_review(request)
    assert ack_loss.lost == 1
    assert (
        await _count(pools, "SELECT count(*) FROM panasa.reviews WHERE run_id = $1", "run-review")
        == 1
    )
    assert (await hitl.get_decision(review.review_id, CTX)).review_id == review.review_id


async def test_an_approval_consumed_then_ack_lost_is_still_owned_by_its_claimant(
    pools: ResolvedTenantPools, ack_loss: AckLoss
) -> None:
    """The claim committed; the connection failed before the claimant heard. Its retry
    recognises its own claim (the run proceeds); every other claimant is refused."""
    hitl = PgHITLProvider(pools, CTX.tenant_id, CTX.agent_id)
    review = await hitl.request_review(
        HITLRequest(
            security_context=CTX,
            run_id="run-claim",
            kind=ReviewKind.TOOL_APPROVAL,
            trigger_code="tool_risk",
            tool_call=make_call(),
        )
    )
    ack_loss.arm()
    assert await hitl.decide(review.review_id, ReviewStatus.APPROVED)  # decision ack lost too
    ack_loss.arm()
    assert await hitl.claim_resume(review.review_id, CTX)  # committed, ack lost, own retry
    assert ack_loss.lost == 2
    assert not await hitl.claim_resume(review.review_id, CTX)  # another claimant
    assert not await hitl.decide(review.review_id, ReviewStatus.REJECTED)  # decision is final


async def test_a_budget_reservation_whose_ack_was_lost_is_held_once(
    pools: ResolvedTenantPools, ack_loss: AckLoss
) -> None:
    quota = PgQuotaProvider(pools)
    limits = QuotaLimits(monthly_budget_usd=1.0)
    ack_loss.arm()
    reservation = await quota.reserve(CTX, limits, reservation_id="r-ack", amount_usd=0.6)
    assert ack_loss.lost == 1 and reservation.outcome.value == "allowed"
    totals = await quota.totals(CTX.tenant_id, CTX.agent_id)
    assert totals["held_usd"] == pytest.approx(0.6)  # held ONCE, not 1.2
    second = await quota.reserve(CTX, limits, reservation_id="r-other", amount_usd=0.6)
    assert second.outcome.value == "budget_exceeded"  # the lost-ack hold still counts
    ack_loss.arm()
    usage = UsageRecord(input_tokens=10, output_tokens=5, cost_usd=0.4)
    await quota.reconcile(CTX, reservation_id="r-ack", usage=usage)
    totals = await quota.totals(CTX.tenant_id, CTX.agent_id)
    assert totals["spent_usd"] == pytest.approx(0.4) and totals["held_usd"] == pytest.approx(0)


async def test_a_nonce_whose_ack_was_lost_is_accepted_once(
    pools: ResolvedTenantPools, ack_loss: AckLoss
) -> None:
    nonces = PgNonceCache(pools)
    until = NOW.replace(year=2099)
    ack_loss.arm()
    assert await nonces.remember(CTX.tenant_id, "nonce-ack", until)  # own retry accepted
    assert ack_loss.lost == 1
    assert not await nonces.remember(CTX.tenant_id, "nonce-ack", until)  # a replay


async def test_an_audit_event_whose_ack_was_lost_is_chained_once(
    pools: ResolvedTenantPools, ack_loss: AckLoss, database: ProvisionedDatabase
) -> None:
    sink = PgAuditSink(pools)
    event = AuditEvent(
        event_id="evt-ack-1",
        timestamp=NOW,
        tenant_id=CTX.tenant_id,
        agent_id=CTX.agent_id,
        event_type=AuditEventType.KB_RETRIEVAL,
        principal_id="usr-1",
        action="retrieve",
        resource="kb-1",
        result=AuditResult.SUCCESS,
    )
    ack_loss.arm()
    await sink.write(event)
    assert ack_loss.lost == 1 and sink.failed_writes == 0
    await sink.write(event)  # even a deliberate duplicate is not chained twice
    assert (
        await _count(
            pools,
            "SELECT count(*) FROM panasa.audit_events WHERE event::jsonb ->> 'event_id' = $1",
            "evt-ack-1",
        )
        == 1
    )
    ops = await database.connection("panasa_ops")
    try:
        rows, head = await read_chain(ops, CTX.tenant_id)
    finally:
        await ops.close()
    assert verify_chain(rows, head).valid


async def test_without_the_idempotency_key_a_retry_would_double_count(
    pools: ResolvedTenantPools,
) -> None:
    """Negative control: two DIFFERENT reservation ids are two holds. The protection above
    comes from the key, not from luck."""
    quota = PgQuotaProvider(pools)
    limits = QuotaLimits(monthly_budget_usd=10.0)
    tenant = make_ctx(tenant_id="tenant-ack-control")
    await quota.reserve(tenant, limits, reservation_id="a", amount_usd=0.5)
    await quota.reserve(tenant, limits, reservation_id="b", amount_usd=0.5)
    totals = await quota.totals(tenant.tenant_id, tenant.agent_id)
    assert totals["held_usd"] == pytest.approx(1.0)


# --- tool journal and reconciliation --------------------------------------------------


async def test_a_tool_attempt_whose_ack_was_lost_belongs_to_its_caller_only(
    pools: ResolvedTenantPools, ack_loss: AckLoss
) -> None:
    from panasa_providers_postgres.tool_journal import PgToolJournal

    journal = PgToolJournal(pools)
    call = make_call("call-ack")
    ack_loss.arm()
    assert await journal.begin(CTX, "run-tool", call, NOW)  # own retry after lost ack
    assert ack_loss.lost == 1
    assert not await journal.begin(CTX, "run-tool", call, NOW)  # any other attempt: refused
    ack_loss.arm()
    await journal.finish(CTX, "run-tool", "call-ack", ToolOutcome.SUCCESS, NOW)
    await journal.finish(CTX, "run-tool", "call-ack", ToolOutcome.ERROR, NOW)  # no change
    rows = await _count(
        pools,
        "SELECT count(*) FROM panasa.tool_attempts WHERE run_id = $1 AND state = 'finished' "
        "AND outcome = 'success'",
        "run-tool",
    )
    assert rows == 1


async def test_reconciliation_detects_once_and_records_one_human_resolution(
    pools: ResolvedTenantPools, database: ProvisionedDatabase
) -> None:
    from datetime import timedelta

    from panasa_providers_postgres.tool_journal import PgReconciliation, PgToolJournal
    from tests.operator_identity_helpers import grant, operator

    for reviewer in ("reviewer-1", "reviewer-2"):
        await grant(database, CTX.tenant_id, reviewer, CTX.agent_id)

    journal = PgToolJournal(pools)
    await journal.begin(CTX, "run-unknown", make_call("call-u"), NOW - timedelta(hours=1))
    await journal.begin(CTX, "run-known", make_call("call-k"), NOW - timedelta(hours=1))
    await journal.finish(CTX, "run-known", "call-k", ToolOutcome.SUCCESS, NOW)
    reconciliation = PgReconciliation(pools, CTX.tenant_id, CTX.agent_id)
    opened = await reconciliation.detect(NOW - timedelta(minutes=5), NOW)
    assert [(i.kind, i.run_id) for i in opened] == [("tool_outcome_unknown", "run-unknown")]
    assert await reconciliation.detect(NOW - timedelta(minutes=5), NOW) == []  # idempotent
    [item] = await reconciliation.items()
    first = operator("reviewer-1", item.item_id, "not_executed")
    second = operator("reviewer-2", item.item_id, "executed")
    assert await reconciliation.resolve(item.item_id, "not_executed", first, NOW, version=1)
    assert not await reconciliation.resolve(item.item_id, "executed", second, NOW, version=1)
    [resolved] = await reconciliation.items()
    assert (resolved.resolution, resolved.resolved_by) == ("not_executed", "reviewer-1")
    other = PgReconciliation(pools, "tenant-ack-other", CTX.agent_id)
    assert await other.items() == []  # another tenant never sees them
