"""Tool idempotency plan revision 3 on the REAL database (§5, §6, §6.1, F-10).

Journal ownership (T1-T5) in database time, takeover without resend, the unknown outcome
written atomically with its reconciliation item and audit event, audited operator
resolution that refuses when the audit cannot be persisted, business-level duplicate
claims and durable, bound, single-use duplicate approvals; all tenant-isolated."""

import asyncio
from collections.abc import AsyncIterator
from datetime import timedelta
from typing import Any

import pytest
from panasa_runtime_core.contracts import (
    HITLRequest,
    ReviewKind,
    ReviewStatus,
    ToolOutcome,
    utc_now,
)
from panasa_runtime_core.contracts.tool_idempotency import (
    DuplicateApprovalRequest,
    ReconciliationAttemptActiveError,
    ToolFailureClass,
    ToolIdempotency,
    ToolOperation,
    business_reference,
    tool_arguments_digest,
    tool_idempotency_key,
    tool_operation_id,
)
from panasa_runtime_core.testing.builders import make_call, make_ctx

from panasa_providers_postgres import tool_journal as journal_module
from panasa_providers_postgres.audit_stores import PgAuditSink, read_chain, verify_chain
from panasa_providers_postgres.business_operations import PgBusinessOperations
from panasa_providers_postgres.pools import ResolvedTenantPools, tenant_tx
from panasa_providers_postgres.runtime_stores import PgHITLProvider
from panasa_providers_postgres.tool_journal import PgReconciliation, PgToolJournal
from tests.conftest import ProvisionedDatabase
from tests.operator_identity_helpers import grant, operator
from tests.test_ambiguous_commit import AckLoss, ack_loss  # noqa: F401  (fixture)
from tests.test_runtime_stores import NOW, tenant_pools

CTX = make_ctx(tenant_id="tenant-idem")
OTHER = make_ctx(tenant_id="tenant-idem-b")
OPERATORS = ("operator-1", "operator-2")


@pytest.fixture
async def pools(database: ProvisionedDatabase) -> AsyncIterator[ResolvedTenantPools]:
    for user in OPERATORS:  # D-1: resolutions need a current review grant
        await grant(database, CTX.tenant_id, user, CTX.agent_id)
    p = tenant_pools(database)
    yield p
    await p.close()


async def _resolve(
    reconciliation: PgReconciliation, item_id: str, resolution: Any, subject: str
) -> bool:
    return await reconciliation.resolve(
        item_id, resolution, operator(subject, item_id, resolution), NOW, version=1
    )


def _op(run: str, call: Any, idempotency: ToolIdempotency = ToolIdempotency.KEYED) -> Any:
    op_id = tool_operation_id(CTX.tenant_id, CTX.agent_id, run, call)
    keyed = idempotency is not ToolIdempotency.NONE
    return ToolOperation(
        operation_id=op_id,
        idempotency_key=tool_idempotency_key(op_id),
        idempotency=idempotency,
        attempt=1,
        capability_id="cap-pay-invoke" if keyed else None,
        capability_version=1 if keyed else None,
    )


async def _fetch(pools: ResolvedTenantPools, tenant: str, sql: str, *args: Any) -> list[Any]:
    async with tenant_tx(pools, tenant) as db:
        return list(await db.fetch(sql, *args))


async def _events(pools: ResolvedTenantPools, tenant: str) -> list[dict[str, Any]]:
    return await PgAuditSink(pools).events(tenant)


# --- T1-T4: ownership ---------------------------------------------------------------------


async def test_begin_gives_one_owner_and_its_lease_in_database_time(
    pools: ResolvedTenantPools,
) -> None:
    journal = PgToolJournal(pools)
    call = make_call("c-t1", "pay", amount="10")
    lease = await journal.begin_operation(CTX, "run-t1", call, _op("run-t1", call), 30)
    assert lease is not None and lease.attempt == 1
    assert lease.lease_until > lease.db_now and lease.last_attempt_at is not None
    assert await journal.begin_operation(CTX, "run-t1", call, _op("run-t1", call), 30) is None
    assert not await journal.begin(CTX, "run-t1", call, NOW)  # legacy path refused too
    [row] = await _fetch(
        pools,
        CTX.tenant_id,
        "SELECT operation_id, idempotency, attempts FROM panasa.tool_attempts WHERE run_id = $1",
        "run-t1",
    )
    assert (row["operation_id"], row["idempotency"], row["attempts"]) == (
        _op("run-t1", call).operation_id,
        "keyed",
        1,
    )


async def test_lost_acknowledgements_on_t1_and_t2_belong_to_the_owner_only(
    pools: ResolvedTenantPools,
    ack_loss: AckLoss,  # noqa: F811
) -> None:
    journal = PgToolJournal(pools)
    call = make_call("c-ack", "pay")
    ack_loss.arm()
    lease = await journal.begin_operation(CTX, "run-ack", call, _op("run-ack", call), 30)
    assert lease is not None and ack_loss.lost == 1
    ack_loss.arm()
    second = await journal.record_attempt(CTX, "run-ack", "c-ack", lease, 2, 30)
    assert second is not None and second.attempt == 2 and ack_loss.lost == 2
    # attempts are recorded one at a time
    with pytest.raises(ValueError):
        await journal.record_attempt(CTX, "run-ack", "c-ack", second, 4, 30)


async def test_record_attempt_needs_the_owner_token_and_a_keyed_operation(
    pools: ResolvedTenantPools,
) -> None:
    journal = PgToolJournal(pools)
    call = make_call("c-none", "lookup")
    lease = await journal.begin_operation(
        CTX, "run-none", call, _op("run-none", call, ToolIdempotency.NONE), 30
    )
    assert lease is not None
    assert await journal.record_attempt(CTX, "run-none", "c-none", lease, 2, 30) is None
    renewed = await journal.record_attempt(CTX, "run-none", "c-none", lease, 1, 30)
    assert renewed is not None and renewed.attempt == 1  # a NONE lease may only be renewed
    forged = lease.model_copy(update={"owner_nonce": "f" * 32})
    keyed = make_call("c-k", "pay")
    owned = await journal.begin_operation(CTX, "run-k", keyed, _op("run-k", keyed), 30)
    assert owned is not None
    assert await journal.record_attempt(CTX, "run-k", "c-k", forged, 2, 30) is None


async def test_takeover_transfers_ownership_only_after_expiry_and_never_increments(
    pools: ResolvedTenantPools,
) -> None:
    journal = PgToolJournal(pools)
    call = make_call("c-take", "pay", amount="5")
    op = _op("run-take", call)
    owner = await journal.begin_operation(CTX, "run-take", call, op, 0.3)
    assert owner is not None
    assert await journal.takeover(CTX, "run-take", call, op, 30) is None  # lease active
    await asyncio.sleep(0.6)
    other_args = make_call("c-take", "pay", amount="6")  # same call id, other digest
    assert await journal.takeover(CTX, "run-take", other_args, op, 30) is None
    assert await journal.takeover(CTX, "run-take", call, _op("run-x", call), 30) is None
    taken = await journal.takeover(CTX, "run-take", call, op, 30)
    assert taken is not None and taken.attempt == 1  # ownership only: nothing was sent
    assert taken.last_attempt_at == owner.last_attempt_at
    # the stalled owner wakes: every write needing its token now fails
    assert await journal.record_attempt(CTX, "run-take", "c-take", owner, 2, 30) is None
    await journal.finish_operation(
        CTX, "run-take", "c-take", owner, ToolOutcome.SUCCESS, None
    )  # no effect
    assert not await journal.mark_unknown(CTX, "run-take", "c-take", owner, "tool_timeout")
    [row] = await _fetch(
        pools,
        CTX.tenant_id,
        "SELECT state, attempts FROM panasa.tool_attempts WHERE run_id = $1",
        "run-take",
    )
    assert (row["state"], row["attempts"]) == ("started", 1)


async def test_concurrent_takeovers_have_exactly_one_winner(pools: ResolvedTenantPools) -> None:
    journal = PgToolJournal(pools)
    call = make_call("c-race", "pay")
    op = _op("run-race", call)
    assert await journal.begin_operation(CTX, "run-race", call, op, 0.2) is not None
    await asyncio.sleep(0.5)
    results = await asyncio.gather(
        *(journal.takeover(CTX, "run-race", call, op, 30) for _ in range(6))
    )
    assert sum(r is not None for r in results) == 1


async def test_none_operations_cannot_be_taken_over(pools: ResolvedTenantPools) -> None:
    journal = PgToolJournal(pools)
    call = make_call("c-nt", "lookup")
    op = _op("run-nt", call, ToolIdempotency.NONE)
    assert await journal.begin_operation(CTX, "run-nt", call, op, 0.1) is not None
    await asyncio.sleep(0.4)
    assert await journal.takeover(CTX, "run-nt", call, op, 30) is None


async def test_takeover_is_refused_once_a_reconciliation_item_is_open(
    pools: ResolvedTenantPools,
) -> None:
    journal = PgToolJournal(pools)
    call = make_call("c-open", "pay")
    op = _op("run-open", call)
    assert await journal.begin_operation(CTX, "run-open", call, op, 0.1) is not None
    await asyncio.sleep(0.4)
    reconciliation = PgReconciliation(pools, CTX.tenant_id, CTX.agent_id)
    opened = await reconciliation.detect(utc_now() + timedelta(hours=1), NOW)
    assert [i.run_id for i in opened if i.run_id == "run-open"] == ["run-open"]
    assert await journal.takeover(CTX, "run-open", call, op, 30) is None  # humans own it


async def test_finish_needs_the_owner_and_records_the_failure_class(
    pools: ResolvedTenantPools,
) -> None:
    journal = PgToolJournal(pools)
    call = make_call("c-fin", "pay")
    lease = await journal.begin_operation(CTX, "run-fin", call, _op("run-fin", call), 30)
    assert lease is not None
    forged = lease.model_copy(update={"owner_nonce": "0" * 32})
    await journal.finish_operation(CTX, "run-fin", "c-fin", forged, ToolOutcome.SUCCESS, None)
    await journal.finish_operation(
        CTX, "run-fin", "c-fin", lease, ToolOutcome.ERROR, ToolFailureClass.FAILED
    )
    [row] = await _fetch(
        pools,
        CTX.tenant_id,
        "SELECT state, outcome, failure_class FROM panasa.tool_attempts WHERE run_id = $1",
        "run-fin",
    )
    assert tuple(row.values()) == ("finished", "error", "failed")


# --- T5 and detection: unknown outcomes ---------------------------------------------------


async def test_unknown_outcome_item_and_audit_commit_together(
    pools: ResolvedTenantPools,
    ack_loss: AckLoss,  # noqa: F811
) -> None:
    journal = PgToolJournal(pools, runtime_version=1)
    call = make_call("c-unk", "pay")
    op = _op("run-unk", call)
    lease = await journal.begin_operation(CTX, "run-unk", call, op, 30)
    assert lease is not None
    ack_loss.arm()
    assert await journal.mark_unknown(CTX, "run-unk", "c-unk", lease, "tool_outcome_unknown")
    assert ack_loss.lost == 1
    assert await journal.mark_unknown(CTX, "run-unk", "c-unk", lease, "tool_outcome_unknown")
    items = [
        i
        for i in await PgReconciliation(pools, CTX.tenant_id, CTX.agent_id).items()
        if i.run_id == "run-unk"
    ]
    assert len(items) == 1
    assert items[0].kind == "tool_outcome_unknown_keyed"
    assert items[0].operation_id == op.operation_id
    assert items[0].idempotency_key == op.idempotency_key
    opened = [
        e
        for e in await _events(pools, CTX.tenant_id)
        if e["action"] == "reconciliation.opened" and e["resource"] == items[0].item_id
    ]
    assert len(opened) == 1 and opened[0]["attributes"]["operation_id"] == op.operation_id
    assert "idempotency_key" not in opened[0]["attributes"]
    [row] = await _fetch(
        pools,
        CTX.tenant_id,
        "SELECT state, failure_class FROM panasa.tool_attempts WHERE run_id = $1",
        "run-unk",
    )
    assert (row["state"], row["failure_class"]) == ("unknown", "unknown")


async def test_a_failed_unknown_transaction_leaves_the_attempt_for_the_sweep(
    pools: ResolvedTenantPools, monkeypatch: pytest.MonkeyPatch
) -> None:
    journal = PgToolJournal(pools)
    call = make_call("c-s21", "pay")
    lease = await journal.begin_operation(CTX, "run-s21", call, _op("run-s21", call), 0.1)
    assert lease is not None

    async def broken(*_args: Any, **_kwargs: Any) -> None:
        raise ConnectionError("audit store unavailable")

    monkeypatch.setattr(journal_module, "_append_audit", broken)
    with pytest.raises(ConnectionError):
        await journal.mark_unknown(CTX, "run-s21", "c-s21", lease, "tool_outcome_unknown")
    [row] = await _fetch(
        pools, CTX.tenant_id, "SELECT state FROM panasa.tool_attempts WHERE run_id = $1", "run-s21"
    )
    assert row["state"] == "started"  # rolled back: neither state nor item
    monkeypatch.undo()
    await asyncio.sleep(0.3)
    opened = await PgReconciliation(pools, CTX.tenant_id, CTX.agent_id).detect(
        utc_now() + timedelta(hours=1), NOW
    )
    assert any(i.run_id == "run-s21" and i.kind == "tool_outcome_unknown_keyed" for i in opened)


async def test_the_sweep_waits_for_an_active_lease(pools: ResolvedTenantPools) -> None:
    journal = PgToolJournal(pools)
    call = make_call("c-live", "pay")
    assert await journal.begin_operation(CTX, "run-live", call, _op("run-live", call), 60)
    opened = await PgReconciliation(pools, CTX.tenant_id, CTX.agent_id).detect(
        utc_now() + timedelta(hours=1), NOW
    )
    assert all(i.run_id != "run-live" for i in opened)


# --- D-3: fencing once reconciliation is open ---------------------------------------------


async def _business_state(pools: ResolvedTenantPools, run: str) -> str:
    [row] = await _fetch(
        pools,
        CTX.tenant_id,
        "SELECT state FROM panasa.business_operations WHERE run_id = $1",
        run,
    )
    return str(row["state"])


async def _attempt(pools: ResolvedTenantPools, run: str) -> Any:
    [row] = await _fetch(
        pools,
        CTX.tenant_id,
        "SELECT state, attempts, last_failure FROM panasa.tool_attempts WHERE run_id = $1",
        run,
    )
    return row


async def test_d3_the_sweep_fences_a_stalled_owner_and_resolution_is_then_safe(
    pools: ResolvedTenantPools,
) -> None:
    """The review's D-3 sequence: the sweep opens an item for a stalled owner; the owner
    then tries to renew, resend, finish. Before the fix its resend was recorded and a
    ``not_executed`` resolution could release the business claim while it was in flight."""
    journal, guard = PgToolJournal(pools), PgBusinessOperations(pools)
    reconciliation = PgReconciliation(pools, CTX.tenant_id, CTX.agent_id)
    call = make_call("c-d3", "pay")
    ref = _ref(CTX.tenant_id, "inv-d3")
    claim: dict[str, Any] = {
        "reference": ref,
        "scope_agent": "",
        "operation_class": "transfer",
        "window_s": 3600,
    }
    assert await guard.claim(CTX, run_id="run-d3", call_id="c-d3", **claim) == "claimed"
    stale = await journal.begin_operation(CTX, "run-d3", call, _op("run-d3", call), 0.1)
    assert stale is not None
    await asyncio.sleep(0.3)
    opened = await reconciliation.detect(utc_now() + timedelta(hours=1), NOW)
    [item] = [i for i in opened if i.run_id == "run-d3"]
    row = await _attempt(pools, "run-d3")
    assert (row["state"], row["attempts"], row["last_failure"]) == (
        "unknown",
        1,
        journal_module.FENCED_REASON,
    )
    assert await _business_state(pools, "run-d3") == "unknown"
    # the stalled owner wakes: nothing it does can initiate another attempt
    assert await journal.record_attempt(CTX, "run-d3", "c-d3", stale, 2, 30) is None
    assert await journal.record_attempt(CTX, "run-d3", "c-d3", stale, 1, 30) is None
    assert await journal.takeover(CTX, "run-d3", call, _op("run-d3", call), 30) is None
    await journal.finish_operation(
        CTX, "run-d3", "c-d3", stale, ToolOutcome.SUCCESS, None
    )  # its late result does not overwrite UNKNOWN
    assert await journal.mark_unknown(CTX, "run-d3", "c-d3", stale, "tool_outcome_unknown")
    row = await _attempt(pools, "run-d3")
    assert (row["state"], row["attempts"]) == ("unknown", 1)
    assert [i.item_id for i in await reconciliation.items() if i.run_id == "run-d3"] == [
        item.item_id
    ]
    opened_events = [
        e
        for e in await _events(pools, CTX.tenant_id)
        if e["resource"] == item.item_id and e["action"] == "reconciliation.opened"
    ]
    assert len(opened_events) == 1
    # resolution now releases the claim, and the stale owner still cannot send
    assert await _resolve(reconciliation, item.item_id, "not_executed", "operator-1")
    assert await guard.claim(CTX, run_id="run-d3b", call_id="c-d3b", **claim) == "claimed"
    assert await journal.record_attempt(CTX, "run-d3", "c-d3", stale, 2, 30) is None


async def test_d3_an_expired_lease_is_never_renewed_before_the_sweep(
    pools: ResolvedTenantPools,
) -> None:
    journal = PgToolJournal(pools)
    call = make_call("c-exp", "pay")
    lease = await journal.begin_operation(CTX, "run-exp", call, _op("run-exp", call), 0.1)
    assert lease is not None
    await asyncio.sleep(0.3)
    assert await journal.record_attempt(CTX, "run-exp", "c-exp", lease, 1, 30) is None
    assert await journal.record_attempt(CTX, "run-exp", "c-exp", lease, 2, 30) is None
    row = await _attempt(pools, "run-exp")
    assert (row["state"], row["attempts"]) == ("started", 1)  # left for the sweep
    # its own definite outcome may still be recorded (finish needs no live lease)
    await journal.finish_operation(CTX, "run-exp", "c-exp", lease, ToolOutcome.SUCCESS, None)
    assert (await _attempt(pools, "run-exp"))["state"] == "finished"


async def test_d3_a_resolution_is_refused_while_the_attempt_holds_a_live_lease(
    pools: ResolvedTenantPools,
) -> None:
    """An item next to a LIVE lease (an item opened by an earlier version, before the
    fence): the owner cannot send, and the resolution is refused until the lease expires,
    then fences the attempt in its own transaction."""
    journal, guard = PgToolJournal(pools), PgBusinessOperations(pools)
    reconciliation = PgReconciliation(pools, CTX.tenant_id, CTX.agent_id)
    call = make_call("c-live-item", "pay")
    claim: dict[str, Any] = {
        "reference": _ref(CTX.tenant_id, "inv-live-item"),
        "scope_agent": "",
        "operation_class": "transfer",
        "window_s": 3600,
    }
    assert await guard.claim(CTX, run_id="run-li", call_id="c-live-item", **claim) == "claimed"
    lease = await journal.begin_operation(CTX, "run-li", call, _op("run-li", call), 1.5)
    assert lease is not None
    async with tenant_tx(pools, CTX.tenant_id) as db:
        done = await journal_module._open_item(
            db,
            tenant=CTX.tenant_id,
            agent=CTX.agent_id,
            kind=journal_module.KEYED_KIND,
            run_id="run-li",
            call_id="c-live-item",
            review_id=None,
            tool_name="pay",
            operation_id=_op("run-li", call).operation_id,
            runtime_version=None,
        )
    assert done is not None
    item_id = done[0]
    assert await journal.record_attempt(CTX, "run-li", "c-live-item", lease, 2, 30) is None
    with pytest.raises(ReconciliationAttemptActiveError):
        await _resolve(reconciliation, item_id, "not_executed", "operator-1")
    [item] = [i for i in await reconciliation.items() if i.item_id == item_id]
    assert item.resolution is None
    assert await _business_state(pools, "run-li") == "claimed"  # not released
    assert not [
        e
        for e in await _events(pools, CTX.tenant_id)
        if e["resource"] == item_id and e["action"] == "reconciliation.resolved"
    ]
    await asyncio.sleep(1.7)
    assert await _resolve(reconciliation, item_id, "not_executed", "operator-1")
    row = await _attempt(pools, "run-li")
    assert (row["state"], row["last_failure"]) == ("unknown", journal_module.FENCED_REASON)
    assert await _business_state(pools, "run-li") == "not_executed"
    assert await journal.record_attempt(CTX, "run-li", "c-live-item", lease, 2, 30) is None


# --- lookup and resolution (N1, F-10) -----------------------------------------------------


async def _open_keyed_item(pools: ResolvedTenantPools, run: str) -> str:
    journal = PgToolJournal(pools)
    call = make_call(f"c-{run}", "pay")
    lease = await journal.begin_operation(CTX, run, call, _op(run, call), 30)
    assert lease is not None
    assert await journal.mark_unknown(CTX, run, call.call_id, lease, "tool_outcome_unknown")
    items = await PgReconciliation(pools, CTX.tenant_id, CTX.agent_id).items()
    return next(i.item_id for i in items if i.run_id == run)


async def test_lookup_is_recorded_and_audited_but_never_closes_the_item(
    pools: ResolvedTenantPools,
) -> None:
    item_id = await _open_keyed_item(pools, "run-look")
    reconciliation = PgReconciliation(pools, CTX.tenant_id, CTX.agent_id)
    assert await reconciliation.record_lookup(item_id, "executed", "found_by_key", NOW)
    [item] = [i for i in await reconciliation.items() if i.item_id == item_id]
    assert (item.lookup_status, item.lookup_evidence, item.resolution) == (
        "executed",
        "found_by_key",
        None,
    )
    actions = [e["action"] for e in await _events(pools, CTX.tenant_id) if e["resource"] == item_id]
    assert "tool.reconciliation_lookup" in actions


async def test_resolution_and_its_audit_event_commit_together(
    pools: ResolvedTenantPools, database: ProvisionedDatabase
) -> None:
    item_id = await _open_keyed_item(pools, "run-res")
    reconciliation = PgReconciliation(pools, CTX.tenant_id, CTX.agent_id)
    assert await _resolve(reconciliation, item_id, "executed", "operator-1")
    assert not await _resolve(reconciliation, item_id, "not_executed", "operator-2")
    resolved = [
        e
        for e in await _events(pools, CTX.tenant_id)
        if e["resource"] == item_id and e["action"] == "reconciliation.resolved"
    ]
    assert len(resolved) == 1 and resolved[0]["principal_id"] == "operator-1"
    assert resolved[0]["attributes"]["resolution"] == "executed"
    assert not await reconciliation.record_lookup(item_id, "unknown", "late", NOW)
    ops = await database.connection("panasa_ops")
    try:
        rows, head = await read_chain(ops, CTX.tenant_id)
    finally:
        await ops.close()
    assert verify_chain(rows, head).valid  # nothing rewritten: the chain verifies


async def test_f10_resolution_is_refused_when_the_audit_cannot_be_persisted(
    pools: ResolvedTenantPools, monkeypatch: pytest.MonkeyPatch
) -> None:
    item_id = await _open_keyed_item(pools, "run-f10")
    reconciliation = PgReconciliation(pools, CTX.tenant_id, CTX.agent_id)

    async def broken(*_args: Any, **_kwargs: Any) -> None:
        raise ConnectionError("audit store unavailable")

    monkeypatch.setattr(journal_module, "_append_audit", broken)
    attempt = operator("operator-1", item_id, "executed")
    with pytest.raises(ConnectionError):
        await reconciliation.resolve(item_id, "executed", attempt, NOW, version=1)
    monkeypatch.undo()
    [item] = [i for i in await reconciliation.items() if i.item_id == item_id]
    assert item.resolution is None and item.resolved_by is None  # nothing recorded
    # D-1 item 9: the rolled-back transaction did not consume the nonce, so the SAME
    # assertion (same nonce, same request) may be retried
    assert await reconciliation.resolve(item_id, "executed", attempt, NOW, version=1)


# --- business operations (§6) --------------------------------------------------------------


def _ref(tenant: str, label: str) -> str:
    return business_reference(tenant, "", "transfer", "arguments", [label])


async def test_business_claim_duplicate_and_release(pools: ResolvedTenantPools) -> None:
    guard = PgBusinessOperations(pools)
    ref = _ref(CTX.tenant_id, "inv-1")
    kwargs: dict[str, Any] = {
        "reference": ref,
        "scope_agent": "",
        "operation_class": "transfer",
        "window_s": 3600,
    }
    assert await guard.claim(CTX, run_id="r1", call_id="c1", **kwargs) == "claimed"
    assert await guard.claim(CTX, run_id="r1", call_id="c1", **kwargs) == "claimed"  # own retry
    assert await guard.claim(CTX, run_id="r2", call_id="c2", **kwargs) == "duplicate"
    await guard.settle(CTX, run_id="r1", call_id="c1", state="not_executed")
    assert await guard.claim(CTX, run_id="r2", call_id="c2", **kwargs) == "claimed"
    await guard.settle(CTX, run_id="r2", call_id="c2", state="executed")
    assert await guard.claim(CTX, run_id="r3", call_id="c3", **kwargs) == "duplicate"
    # another tenant never collides (and never sees the row)
    other = {**kwargs, "reference": _ref(OTHER.tenant_id, "inv-1")}
    assert await guard.claim(OTHER, run_id="r1", call_id="c1", **other) == "claimed"
    assert (
        await _fetch(
            pools,
            OTHER.tenant_id,
            "SELECT * FROM panasa.business_operations WHERE reference = $1",
            ref,
        )
        == []
    )


async def test_an_unknown_business_operation_stays_blocked_until_resolution(
    pools: ResolvedTenantPools,
) -> None:
    journal = PgToolJournal(pools)
    guard = PgBusinessOperations(pools)
    call = make_call("c-bu", "pay")
    ref = _ref(CTX.tenant_id, "inv-unknown")
    kwargs: dict[str, Any] = {
        "reference": ref,
        "scope_agent": "",
        "operation_class": "transfer",
        "window_s": 1,
    }
    assert await guard.claim(CTX, run_id="run-bu", call_id="c-bu", **kwargs) == "claimed"
    lease = await journal.begin_operation(CTX, "run-bu", call, _op("run-bu", call), 30)
    assert lease is not None
    assert await journal.mark_unknown(CTX, "run-bu", "c-bu", lease, "tool_outcome_unknown")
    await asyncio.sleep(1.2)  # the window passed: an unknown outcome still blocks
    assert await guard.claim(CTX, run_id="r-x", call_id="c-x", **kwargs) == "duplicate"
    reconciliation = PgReconciliation(pools, CTX.tenant_id, CTX.agent_id)
    item = next(i for i in await reconciliation.items() if i.run_id == "run-bu")
    assert await _resolve(reconciliation, item.item_id, "not_executed", "operator-1")
    assert await guard.claim(CTX, run_id="r-x", call_id="c-x", **kwargs) == "claimed"


# --- durable duplicate approvals (§6.1) ----------------------------------------------------


async def _approved_review(pools: ResolvedTenantPools, run: str, call: Any) -> str:
    hitl = PgHITLProvider(pools, CTX.tenant_id, CTX.agent_id)
    review = await hitl.request_review(
        HITLRequest(
            security_context=CTX,
            run_id=run,
            kind=ReviewKind.TOOL_APPROVAL,
            trigger_code="duplicate_business_operation",
            tool_call=call,
        )
    )
    assert await hitl.decide(review.review_id, ReviewStatus.APPROVED, decided_by="reviewer-7")
    assert await hitl.claim_resume(review.review_id, CTX)
    return review.review_id


def _request(review_id: str, run: str, call: Any, ref: str, **overrides: Any) -> Any:
    data: dict[str, Any] = {
        "review_id": review_id,
        "run_id": run,
        "call": call,
        "provider": "panasa-agent-a-tool-pay",
        "operation": "invoke",
        "business_reference": ref,
        "arguments_digest": tool_arguments_digest(call.tool_name, call.arguments),
        "scope_agent": "",
        "operation_class": "transfer",
        "window_s": 3600,
    }
    data.update(overrides)
    return DuplicateApprovalRequest.model_validate(data)


async def _holder(pools: ResolvedTenantPools, ref: str) -> None:
    guard = PgBusinessOperations(pools)
    claimed = await guard.claim(
        CTX,
        reference=ref,
        scope_agent="",
        operation_class="transfer",
        run_id="run-first",
        call_id=f"c-first-{ref[-6:]}",
        window_s=3600,
    )
    assert claimed == "claimed"


async def test_a_duplicate_approval_is_bound_revalidated_and_single_use(
    pools: ResolvedTenantPools,
    ack_loss: AckLoss,  # noqa: F811
) -> None:
    guard = PgBusinessOperations(pools)
    ref = _ref(CTX.tenant_id, "inv-dup")
    await _holder(pools, ref)
    call = make_call("c-dup", "pay", amount="100")
    review_id = await _approved_review(pools, "run-dup", call)
    request = _request(review_id, "run-dup", call, ref)
    ack_loss.arm()
    assert await guard.consume_duplicate_approval(CTX, request)
    assert ack_loss.lost == 1
    assert await guard.consume_duplicate_approval(CTX, request)  # own consumption read back
    # replay by another call of the same run: refused (single use)
    replay = make_call("c-dup-2", "pay", amount="100")
    assert not await guard.consume_duplicate_approval(
        CTX, _request(review_id, "run-dup", replay, ref)
    )
    [row] = await _fetch(
        pools,
        CTX.tenant_id,
        "SELECT approved_by, consumed_run_id, consumed_call_id FROM panasa.duplicate_approvals "
        "WHERE approval_id = $1",
        review_id,
    )
    assert tuple(row.values()) == ("reviewer-7", "run-dup", "c-dup")


@pytest.mark.parametrize("change", ["arguments", "provider", "operation", "reference"])
async def test_a_changed_binding_is_refused(pools: ResolvedTenantPools, change: str) -> None:
    guard = PgBusinessOperations(pools)
    ref = _ref(CTX.tenant_id, f"inv-{change}")
    await _holder(pools, ref)
    call = make_call(f"c-{change}", "pay", amount="100")
    run = f"run-{change}"
    review_id = await _approved_review(pools, run, call)
    if change == "arguments":
        changed = make_call(f"c-{change}", "pay", amount="999")
        request = _request(review_id, run, changed, ref)
    elif change == "provider":
        request = _request(review_id, run, call, ref, provider="another-executor")
    elif change == "operation":
        request = _request(review_id, run, call, ref, operation="refund")
    else:
        other = _ref(CTX.tenant_id, "inv-other")
        await _holder(pools, other)
        request = _request(review_id, run, call, other)
    # the approval row is created from the FIRST valid revalidation; bind it first
    if change != "arguments":
        assert await guard.consume_duplicate_approval(CTX, _request(review_id, run, call, ref))
        replay_call = make_call(f"c-{change}-2", "pay", amount="100")
        request = request.model_copy(
            update={
                "call": replay_call,
                "arguments_digest": tool_arguments_digest("pay", replay_call.arguments),
            }
        )
    assert not await guard.consume_duplicate_approval(CTX, request)


async def test_an_unapproved_expired_or_foreign_review_is_refused(
    pools: ResolvedTenantPools, database: ProvisionedDatabase
) -> None:
    guard = PgBusinessOperations(pools)
    ref = _ref(CTX.tenant_id, "inv-refused")
    await _holder(pools, ref)
    call = make_call("c-ref", "pay", amount="1")
    hitl = PgHITLProvider(pools, CTX.tenant_id, CTX.agent_id)
    pending = await hitl.request_review(
        HITLRequest(
            security_context=CTX,
            run_id="run-ref",
            kind=ReviewKind.TOOL_APPROVAL,
            trigger_code="duplicate_business_operation",
            tool_call=call,
        )
    )
    assert not await guard.consume_duplicate_approval(
        CTX, _request(pending.review_id, "run-ref", call, ref)
    )  # not decided
    review_id = await _approved_review(pools, "run-exp", call)
    # the approval window has passed (test setup through the owner connection: since 0014
    # the runtime role can no longer move a review's expiry)
    admin = await database.connection("postgres")
    try:
        await admin.execute(
            "UPDATE panasa.reviews SET expires_at = clock_timestamp() - interval '1 second' "
            "WHERE review_id = $1",
            review_id,
        )
    finally:
        await admin.close()
    assert not await guard.consume_duplicate_approval(
        CTX, _request(review_id, "run-exp", call, ref)
    )
    fresh = await _approved_review(pools, "run-foreign", call)
    assert not await guard.consume_duplicate_approval(  # tenant B cannot use A's review
        OTHER, _request(fresh, "run-foreign", call, _ref(OTHER.tenant_id, "inv-refused"))
    )


async def test_an_approval_is_refused_when_its_call_already_holds_the_reference(
    pools: ResolvedTenantPools,
) -> None:
    guard = PgBusinessOperations(pools)
    ref = _ref(CTX.tenant_id, "inv-self")
    call = make_call("c-self", "pay")
    assert (
        await guard.claim(
            CTX,
            reference=ref,
            scope_agent="",
            operation_class="transfer",
            run_id="run-self",
            call_id="c-self",
            window_s=60,
        )
        == "claimed"
    )
    review_id = await _approved_review(pools, "run-self", call)
    assert not await guard.consume_duplicate_approval(
        CTX, _request(review_id, "run-self", call, ref)
    )


# --- cross-tenant isolation (S13) ---------------------------------------------------------


async def test_tenant_b_cannot_read_take_over_mark_or_settle_tenant_a_rows(
    pools: ResolvedTenantPools,
) -> None:
    journal = PgToolJournal(pools)
    call = make_call("c-iso", "pay")
    op = _op("run-iso", call)
    lease = await journal.begin_operation(CTX, "run-iso", call, op, 0.1)
    assert lease is not None
    await asyncio.sleep(0.3)
    for table in ("tool_attempts", "reconciliation_items", "business_operations"):
        rows = await _fetch(pools, OTHER.tenant_id, f"SELECT * FROM panasa.{table}")
        assert all(r["tenant_id"] == OTHER.tenant_id for r in rows)
    assert await journal.takeover(OTHER, "run-iso", call, op, 30) is None
    assert not await journal.mark_unknown(OTHER, "run-iso", "c-iso", lease, "x")
    async with tenant_tx(pools, OTHER.tenant_id) as db:
        updated = await db.execute(
            "UPDATE panasa.tool_attempts SET state = 'finished' WHERE run_id = $1", "run-iso"
        )
    assert updated == "UPDATE 0"
    # and the same ids in tenant B give different operation ids and keys
    other_op = tool_operation_id(OTHER.tenant_id, CTX.agent_id, "run-iso", call)
    assert other_op != op.operation_id
    assert tool_idempotency_key(other_op) != op.idempotency_key


# --- F-3T: read-only classification view -------------------------------------------------


async def test_f3t_read_attempts_reports_codes_per_call_and_is_tenant_isolated(
    pools: ResolvedTenantPools,
) -> None:
    """The recovery classifier reads state, outcome and failure class of a crashed run's
    pending calls. Absent calls have no row; another tenant never sees the rows."""
    journal = PgToolJournal(pools)
    run = "run-f3t"
    rejected = make_call("c-rejected", "pay", amount="1")
    succeeded = make_call("c-succeeded", "pay", amount="2")
    started = make_call("c-started", "pay", amount="3")
    for call in (rejected, succeeded, started):
        lease = await journal.begin_operation(
            CTX, run, call, _op(run, call, ToolIdempotency.NONE), 30
        )
        assert lease is not None
        if call is rejected:
            await journal.finish_operation(
                CTX, run, call.call_id, lease, ToolOutcome.ERROR, ToolFailureClass.FAILED
            )
        elif call is succeeded:
            await journal.finish_operation(CTX, run, call.call_id, lease, ToolOutcome.SUCCESS, None)
    found = await journal.read_attempts(
        CTX, run, ["c-rejected", "c-succeeded", "c-started", "c-never"]
    )
    assert {k: (v.state, v.outcome, v.failure_class) for k, v in found.items()} == {
        "c-rejected": ("finished", "error", "failed"),
        "c-succeeded": ("finished", "success", None),
        "c-started": ("started", None, None),
    }
    assert await journal.read_attempts(CTX, run, []) == {}
    assert await journal.read_attempts(OTHER, run, ["c-rejected"]) == {}  # RLS
