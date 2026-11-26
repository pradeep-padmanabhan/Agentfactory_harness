"""D16F F7.2 (P0-2) on the REAL database: settling a ``started`` tool attempt from the run's
saved execution evidence, only when that evidence proves THE EXACT attempt.

F7.1 performance finding 4: under pool pressure the owner's finish write was lost after the
tool returned; the sweep then fenced the attempt as ``unknown`` and opened a false human
item. Now the sweep first matches the run's saved evidence (operation id, attempt number,
owner-token digest, definite outcome); a non-match is fenced exactly as before. Nothing is
ever executed by settlement."""

import asyncio
from collections.abc import AsyncIterator
from datetime import timedelta
from typing import Any

import pytest
from panasa_runtime_core.contracts import (
    AuditEvent,
    AuditEventType,
    AuditResult,
    ToolOutcome,
    utc_now,
)
from panasa_runtime_core.contracts.tool_idempotency import (
    ToolIdempotency,
    ToolOperation,
    tool_idempotency_key,
    tool_operation_id,
)
from panasa_runtime_core.testing.builders import make_call, make_ctx

from panasa_providers_postgres.business_operations import PgBusinessOperations
from panasa_providers_postgres.pools import ResolvedTenantPools, tenant_tx
from panasa_providers_postgres.tool_journal import PgReconciliation, PgToolJournal
from tests.conftest import ProvisionedDatabase
from tests.test_runtime_stores import NOW, tenant_pools
from tests.test_tool_idempotency import _ref

CTX = make_ctx(tenant_id="tenant-f72-journal")
OTHER = make_ctx(tenant_id="tenant-f72-journal-b")


def _digest(token: str) -> str:
    import hashlib

    return hashlib.sha256(token.encode("utf-8")).hexdigest()[:32]


@pytest.fixture
async def pools(database: ProvisionedDatabase) -> AsyncIterator[ResolvedTenantPools]:
    p = tenant_pools(database)
    yield p
    await p.close()


def _op(run: str, call: Any) -> ToolOperation:
    op_id = tool_operation_id(CTX.tenant_id, CTX.agent_id, run, call)
    return ToolOperation(
        operation_id=op_id,
        idempotency_key=tool_idempotency_key(op_id),
        idempotency=ToolIdempotency.KEYED,
        attempt=1,
        capability_id="cap-pay-invoke",
        capability_version=1,
    )


def _event(run: str, call_id: str, tenant: str = CTX.tenant_id) -> AuditEvent:
    return AuditEvent(
        event_id=f"tool-outcome-reconciled-{run}-{call_id}",
        timestamp=utc_now(),
        tenant_id=tenant,
        agent_id=CTX.agent_id,
        event_type=AuditEventType.TOOL_OUTCOME_RECONCILED,
        principal_id="recovery",
        action="tool.reconcile",
        resource="tool:pay",
        result=AuditResult.SUCCESS,
        attributes={"run_id": run, "tool_call_id": call_id, "settled_by": "checkpoint_evidence"},
    )


async def _row(pools: ResolvedTenantPools, run: str) -> Any:
    async with tenant_tx(pools, CTX.tenant_id) as db:
        return await db.fetchrow(
            "SELECT state, outcome, attempts FROM panasa.tool_attempts WHERE run_id = $1", run
        )


async def _audited(pools: ResolvedTenantPools, event_id: str) -> int:
    async with tenant_tx(pools, CTX.tenant_id) as db:
        return int(
            await db.fetchval(
                "SELECT count(*) FROM panasa.audit_events WHERE event::jsonb ->> 'event_id' = $1",
                event_id,
            )
        )


async def _stalled(pools: ResolvedTenantPools, run: str) -> tuple[Any, Any, Any]:
    """An attempt sent and returned, whose finish write was lost: still ``started``, lease
    expired. Returns (journal, reconciliation, lease)."""
    journal = PgToolJournal(pools)
    reconciliation = PgReconciliation(pools, CTX.tenant_id, CTX.agent_id)
    call = make_call(f"c-{run}", "pay")
    lease = await journal.begin_operation(CTX, run, call, _op(run, call), 0.1)
    assert lease is not None
    await asyncio.sleep(0.3)
    return journal, reconciliation, lease


async def test_exact_evidence_settles_the_attempt_without_an_item(
    pools: ResolvedTenantPools,
) -> None:
    guard = PgBusinessOperations(pools)
    claim: dict[str, Any] = {
        "reference": _ref(CTX.tenant_id, "inv-f72"),
        "scope_agent": "",
        "operation_class": "transfer",
        "window_s": 3600,
    }
    assert await guard.claim(CTX, run_id="run-f72-ok", call_id="c-run-f72-ok", **claim) == (
        "claimed"
    )
    _, reconciliation, lease = await _stalled(pools, "run-f72-ok")
    later = utc_now() + timedelta(hours=1)
    [row] = [r for r in await reconciliation.stale_started(later) if r["run_id"] == "run-f72-ok"]
    assert row["claim_digest"] == _digest(lease.owner_nonce) and row["attempts"] == 1
    assert "claim_token" not in row  # the token itself never leaves the database
    assert await reconciliation.settle_from_evidence(
        "run-f72-ok",
        "c-run-f72-ok",
        operation_id=row["operation_id"],
        attempt=1,
        claim_digest=_digest(lease.owner_nonce),
        outcome=ToolOutcome.SUCCESS,
        failure_class=None,
        event=_event("run-f72-ok", "c-run-f72-ok"),
    )
    stored = await _row(pools, "run-f72-ok")
    assert (stored["state"], stored["outcome"], stored["attempts"]) == ("finished", "success", 1)
    assert await _audited(pools, "tool-outcome-reconciled-run-f72-ok-c-run-f72-ok") == 1
    async with tenant_tx(pools, CTX.tenant_id) as db:
        state = await db.fetchval(
            "SELECT state FROM panasa.business_operations WHERE run_id = $1", "run-f72-ok"
        )
    assert state == "executed"
    opened = await reconciliation.detect(later, NOW)
    assert [i for i in opened if i.run_id == "run-f72-ok"] == []  # no false human item


@pytest.mark.parametrize("mismatch", ["digest", "attempt", "operation"])
async def test_evidence_of_another_attempt_never_settles(
    pools: ResolvedTenantPools, mismatch: str
) -> None:
    run = f"run-f72-{mismatch}"
    _, reconciliation, lease = await _stalled(pools, run)
    later = utc_now() + timedelta(hours=1)
    [row] = [r for r in await reconciliation.stale_started(later) if r["run_id"] == run]
    kwargs: dict[str, Any] = {
        "operation_id": row["operation_id"],
        "attempt": 1,
        "claim_digest": _digest(lease.owner_nonce),
    }
    if mismatch == "digest":
        kwargs["claim_digest"] = _digest("another-owner")
    elif mismatch == "attempt":
        kwargs["attempt"] = 2
    else:
        kwargs["operation_id"] = "op-other"
    assert not await reconciliation.settle_from_evidence(
        run,
        f"c-{run}",
        outcome=ToolOutcome.SUCCESS,
        failure_class=None,
        event=_event(run, f"c-{run}"),
        **kwargs,
    )
    assert (await _row(pools, run))["state"] == "started"
    [item] = [i for i in await reconciliation.detect(later, NOW) if i.run_id == run]
    assert item.kind == "tool_outcome_unknown_keyed"  # fenced exactly as before


async def test_a_live_lease_is_never_settled(pools: ResolvedTenantPools) -> None:
    journal = PgToolJournal(pools)
    reconciliation = PgReconciliation(pools, CTX.tenant_id, CTX.agent_id)
    call = make_call("c-run-f72-live", "pay")
    lease = await journal.begin_operation(CTX, "run-f72-live", call, _op("run-f72-live", call), 60)
    assert lease is not None
    stale = await reconciliation.stale_started(utc_now() + timedelta(hours=1))
    assert all(r["run_id"] != "run-f72-live" for r in stale)
    assert not await reconciliation.settle_from_evidence(
        "run-f72-live",
        "c-run-f72-live",
        operation_id=_op("run-f72-live", call).operation_id,
        attempt=1,
        claim_digest=_digest(lease.owner_nonce),
        outcome=ToolOutcome.SUCCESS,
        failure_class=None,
        event=_event("run-f72-live", "c-run-f72-live"),
    )
    assert (await _row(pools, "run-f72-live"))["state"] == "started"


async def test_a_fenced_attempt_is_never_settled_afterwards(pools: ResolvedTenantPools) -> None:
    _, reconciliation, lease = await _stalled(pools, "run-f72-fenced")
    later = utc_now() + timedelta(hours=1)
    [row] = [
        r for r in await reconciliation.stale_started(later) if r["run_id"] == "run-f72-fenced"
    ]
    await reconciliation.detect(later, NOW)  # the fence wins first
    assert not await reconciliation.settle_from_evidence(
        "run-f72-fenced",
        "c-run-f72-fenced",
        operation_id=row["operation_id"],
        attempt=1,
        claim_digest=_digest(lease.owner_nonce),
        outcome=ToolOutcome.SUCCESS,
        failure_class=None,
        event=_event("run-f72-fenced", "c-run-f72-fenced"),
    )
    assert (await _row(pools, "run-f72-fenced"))["state"] == "unknown"


async def test_settlement_is_tenant_isolated(pools: ResolvedTenantPools) -> None:
    _, reconciliation, lease = await _stalled(pools, "run-f72-iso")
    later = utc_now() + timedelta(hours=1)
    other = PgReconciliation(pools, OTHER.tenant_id, OTHER.agent_id)
    assert all(r["run_id"] != "run-f72-iso" for r in await other.stale_started(later))
    assert not await other.settle_from_evidence(
        "run-f72-iso",
        "c-run-f72-iso",
        operation_id="any",
        attempt=1,
        claim_digest=_digest(lease.owner_nonce),
        outcome=ToolOutcome.SUCCESS,
        failure_class=None,
        event=_event("run-f72-iso", "c-run-f72-iso", tenant=OTHER.tenant_id),
    )
    # an event of another tenant is refused before any statement
    [row] = [r for r in await reconciliation.stale_started(later) if r["run_id"] == "run-f72-iso"]
    assert not await reconciliation.settle_from_evidence(
        "run-f72-iso",
        "c-run-f72-iso",
        operation_id=row["operation_id"],
        attempt=1,
        claim_digest=_digest(lease.owner_nonce),
        outcome=ToolOutcome.SUCCESS,
        failure_class=None,
        event=_event("run-f72-iso", "c-run-f72-iso", tenant=OTHER.tenant_id),
    )
    assert (await _row(pools, "run-f72-iso"))["state"] == "started"


async def test_the_harness_digest_equals_the_database_digest(pools: ResolvedTenantPools) -> None:
    from agent_harness.tool_execution import claim_digest  # the Harness's own function

    _, reconciliation, lease = await _stalled(pools, "run-f72-dig")
    [row] = [
        r
        for r in await reconciliation.stale_started(utc_now() + timedelta(hours=1))
        if r["run_id"] == "run-f72-dig"
    ]
    assert row["claim_digest"] == claim_digest(lease.owner_nonce)
