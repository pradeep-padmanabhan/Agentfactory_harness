"""D16-C D-1 on the REAL database: verified operator decisions (migration 0012).

The store is called with an operator whose assertion the runtime has ALREADY verified
(signature, issuer, audience, lifetime, bindings; see ``runtime``). Here: the nonce is
consumed exactly once and only together with a recorded decision and its audit event; the
grant is current; the decider is never the recorded requester; and the runtime role's new
access is read-only, column-limited and tenant-isolated."""

import asyncio
import secrets
import uuid
from collections.abc import AsyncIterator
from typing import Any

import asyncpg
import pytest
from panasa_runtime_core.contracts import (
    HITLRequest,
    ReviewKind,
    ReviewStatus,
    utc_now,
)
from panasa_runtime_core.contracts.operator_assertion import (
    AssertionRefusal,
    OperatorAction,
    OperatorAssertionError,
)
from panasa_runtime_core.testing.builders import make_call, make_ctx

from panasa_providers_postgres import tool_journal as journal_module
from panasa_providers_postgres.audit_stores import PgAuditSink
from panasa_providers_postgres.operator_identity import prune_expired_nonces
from panasa_providers_postgres.pools import ResolvedTenantPools, tenant_tx
from panasa_providers_postgres.runtime_stores import PgHITLProvider
from panasa_providers_postgres.tool_journal import PgReconciliation, PgToolJournal
from tests.conftest import ProvisionedDatabase
from tests.operator_identity_helpers import grant, operator, revoke
from tests.test_runtime_stores import NOW, tenant_pools
from tests.test_tool_idempotency import _op

CTX = make_ctx(tenant_id="tenant-oid")  # principal "backend-app" requests and initiates
OTHER = make_ctx(tenant_id="tenant-oid-b")
VERSION = 1


@pytest.fixture
async def pools(database: ProvisionedDatabase) -> AsyncIterator[ResolvedTenantPools]:
    p = tenant_pools(database)
    yield p
    await p.close()


async def _review(pools: ResolvedTenantPools, run: str, ctx: Any = CTX) -> tuple[Any, str]:
    hitl = PgHITLProvider(pools, ctx.tenant_id, ctx.agent_id)
    review = await hitl.request_review(
        HITLRequest(
            security_context=ctx,
            run_id=run,
            kind=ReviewKind.TOOL_APPROVAL,
            trigger_code="tool_approval",
            tool_call=make_call(f"c-{run}", "pay"),
        )
    )
    return hitl, review.review_id


def _decision(subject: str, review_id: str, **kw: Any) -> Any:
    return operator(subject, review_id, "approved", action=OperatorAction.HITL_DECIDE, **kw)


async def _review_row(pools: ResolvedTenantPools, review_id: str) -> Any:
    async with tenant_tx(pools, CTX.tenant_id) as db:
        return await db.fetchrow(
            "SELECT status, decided_by, requested_by FROM panasa.reviews WHERE review_id = $1",
            review_id,
        )


async def _nonces(pools: ResolvedTenantPools, tenant: str = CTX.tenant_id) -> list[Any]:
    async with tenant_tx(pools, tenant) as db:
        return list(await db.fetch("SELECT nonce, subject FROM panasa.operator_assertion_nonces"))


async def _events(pools: ResolvedTenantPools, resource: str, action: str) -> list[Any]:
    events = await PgAuditSink(pools).events(CTX.tenant_id)
    return [e for e in events if e["resource"] == resource and e["action"] == action]


async def _refused(call: Any, refusal: AssertionRefusal) -> None:
    with pytest.raises(OperatorAssertionError) as raised:
        await call
    assert raised.value.refusal is refusal


# --- decisions ------------------------------------------------------------------------------


async def test_a_verified_decision_records_the_subject_nonce_and_audit_together(
    pools: ResolvedTenantPools, database: ProvisionedDatabase
) -> None:
    await grant(database, CTX.tenant_id, "reviewer-1", CTX.agent_id)
    hitl, review_id = await _review(pools, "run-ok")
    assert (await _review_row(pools, review_id))["requested_by"] == CTX.principal_id
    op = _decision("reviewer-1", review_id)
    assert await hitl.decide_verified(review_id, ReviewStatus.APPROVED, op, VERSION)
    row = await _review_row(pools, review_id)
    assert (row["status"], row["decided_by"]) == ("approved", "reviewer-1")
    assert [n["nonce"] for n in await _nonces(pools)] == [op.nonce]
    [event] = await _events(pools, review_id, "review.decided")
    assert event["principal_id"] == "reviewer-1"
    assert event["event_type"] == "human.approval.granted"
    assert event["attributes"]["issuer"] == op.issuer
    assert "nonce" not in event["attributes"]
    # the same request after a lost acknowledgement: its own commit, nothing new
    assert await hitl.decide_verified(review_id, ReviewStatus.APPROVED, op, VERSION)
    assert len(await _events(pools, review_id, "review.decided")) == 1


async def test_a_replayed_assertion_is_refused_after_commit(
    pools: ResolvedTenantPools, database: ProvisionedDatabase
) -> None:
    await grant(database, CTX.tenant_id, "reviewer-1", CTX.agent_id)
    hitl, first = await _review(pools, "run-rp1")
    _, second = await _review(pools, "run-rp2")
    op = _decision("reviewer-1", first)
    assert await hitl.decide_verified(first, ReviewStatus.APPROVED, op, VERSION)
    replay = _decision("reviewer-1", second, nonce=op.nonce)  # another request, same nonce
    await _refused(
        hitl.decide_verified(second, ReviewStatus.APPROVED, replay, VERSION),
        AssertionRefusal.REPLAYED,
    )
    assert (await _review_row(pools, second))["status"] == "pending"


@pytest.mark.parametrize("case", ["no_grant", "other_agent", "other_version", "revoked"])
async def test_an_unauthorised_reviewer_is_refused_and_the_nonce_stays_unused(
    pools: ResolvedTenantPools, database: ProvisionedDatabase, case: str
) -> None:
    user = f"reviewer-{case}"
    if case == "other_agent":
        await grant(database, CTX.tenant_id, user, "agent-other")
    elif case == "other_version":
        await grant(database, CTX.tenant_id, user, CTX.agent_id, version=VERSION + 1)
    elif case == "revoked":
        await grant(database, CTX.tenant_id, user, CTX.agent_id)
        await revoke(database, CTX.tenant_id, user)
    hitl, review_id = await _review(pools, f"run-{case}")
    op = _decision(user, review_id)
    await _refused(
        hitl.decide_verified(review_id, ReviewStatus.APPROVED, op, VERSION),
        AssertionRefusal.NOT_AUTHORISED,
    )
    row = await _review_row(pools, review_id)
    assert (row["status"], row["decided_by"]) == ("pending", None)
    assert op.nonce not in [n["nonce"] for n in await _nonces(pools)]
    assert await _events(pools, review_id, "review.decided") == []
    # granted now: the SAME assertion (unused nonce) succeeds
    await grant(database, CTX.tenant_id, user, CTX.agent_id)
    assert await hitl.decide_verified(review_id, ReviewStatus.APPROVED, op, VERSION)


async def test_a_grant_in_another_tenant_never_authorises(
    pools: ResolvedTenantPools, database: ProvisionedDatabase
) -> None:
    await grant(database, OTHER.tenant_id, "reviewer-x", CTX.agent_id)  # same agent id
    hitl, review_id = await _review(pools, "run-xt")
    await _refused(
        hitl.decide_verified(
            review_id, ReviewStatus.APPROVED, _decision("reviewer-x", review_id), 1
        ),
        AssertionRefusal.NOT_AUTHORISED,
    )


async def test_the_requester_can_never_approve_their_own_review(
    pools: ResolvedTenantPools, database: ProvisionedDatabase
) -> None:
    await grant(database, CTX.tenant_id, CTX.principal_id, CTX.agent_id)
    hitl, review_id = await _review(pools, "run-self")
    await _refused(
        hitl.decide_verified(
            review_id, ReviewStatus.APPROVED, _decision(CTX.principal_id, review_id), VERSION
        ),
        AssertionRefusal.SELF_APPROVAL,
    )
    assert (await _review_row(pools, review_id))["status"] == "pending"


async def test_a_review_without_a_recorded_requester_cannot_be_decided(
    pools: ResolvedTenantPools, database: ProvisionedDatabase
) -> None:
    """Rows written before 0012 cannot prove separation of duties: refused."""
    await grant(database, CTX.tenant_id, "reviewer-1", CTX.agent_id)
    hitl, review_id = await _review(pools, "run-legacy")
    # test setup as the database owner would see legacy data: since 0014 the runtime role
    # can no longer write requested_by at all (test_runtime_credential_bypass)
    admin = await database.connection("postgres")
    try:
        await admin.execute(
            "UPDATE panasa.reviews SET requested_by = NULL WHERE review_id = $1", review_id
        )
    finally:
        await admin.close()
    await _refused(
        hitl.decide_verified(
            review_id, ReviewStatus.APPROVED, _decision("reviewer-1", review_id), 1
        ),
        AssertionRefusal.SELF_APPROVAL,
    )


async def test_an_audit_write_failure_records_nothing_and_the_assertion_can_be_retried(
    pools: ResolvedTenantPools, database: ProvisionedDatabase, monkeypatch: pytest.MonkeyPatch
) -> None:
    await grant(database, CTX.tenant_id, "reviewer-1", CTX.agent_id)
    hitl, review_id = await _review(pools, "run-audit")
    op = _decision("reviewer-1", review_id)

    async def broken(*_args: Any, **_kwargs: Any) -> None:
        raise ConnectionError("audit store unavailable")

    monkeypatch.setattr(journal_module, "_append_audit", broken)
    with pytest.raises(ConnectionError):
        await hitl.decide_verified(review_id, ReviewStatus.APPROVED, op, VERSION)
    monkeypatch.undo()
    row = await _review_row(pools, review_id)
    assert (row["status"], row["decided_by"]) == ("pending", None)
    assert op.nonce not in [n["nonce"] for n in await _nonces(pools)]
    assert await hitl.decide_verified(review_id, ReviewStatus.APPROVED, op, VERSION)


async def test_an_already_decided_review_records_nothing_and_keeps_the_nonce_unused(
    pools: ResolvedTenantPools, database: ProvisionedDatabase
) -> None:
    for user in ("reviewer-1", "reviewer-2"):
        await grant(database, CTX.tenant_id, user, CTX.agent_id)
    hitl, review_id = await _review(pools, "run-twice")
    assert await hitl.decide_verified(
        review_id, ReviewStatus.APPROVED, _decision("reviewer-1", review_id), VERSION
    )
    late = _decision("reviewer-2", review_id)
    assert not await hitl.decide_verified(review_id, ReviewStatus.REJECTED, late, VERSION)
    assert late.nonce not in [n["nonce"] for n in await _nonces(pools)]


# --- resolutions ----------------------------------------------------------------------------


async def _unknown_item(pools: ResolvedTenantPools, run: str) -> str:
    journal = PgToolJournal(pools)
    call = make_call(f"c-{run}", "pay")
    lease = await journal.begin_operation(CTX, run, call, _op(run, call), 30)
    assert lease is not None
    assert await journal.mark_unknown(CTX, run, call.call_id, lease, "tool_outcome_unknown")
    items = await PgReconciliation(pools, CTX.tenant_id, CTX.agent_id).items()
    return next(i.item_id for i in items if i.run_id == run)


async def test_resolution_identity_rules(
    pools: ResolvedTenantPools, database: ProvisionedDatabase
) -> None:
    reconciliation = PgReconciliation(pools, CTX.tenant_id, CTX.agent_id)
    item_id = await _unknown_item(pools, "run-res-id")
    # the run's initiator may not resolve its own unknown outcome
    await grant(database, CTX.tenant_id, CTX.principal_id, CTX.agent_id)
    await _refused(
        reconciliation.resolve(
            item_id, "executed", operator(CTX.principal_id, item_id, "executed"), NOW, version=1
        ),
        AssertionRefusal.SELF_APPROVAL,
    )
    # no grant
    await _refused(
        reconciliation.resolve(
            item_id, "executed", operator("resolver-none", item_id, "executed"), NOW, version=1
        ),
        AssertionRefusal.NOT_AUTHORISED,
    )
    # granted: recorded as the verified subject, audited as that subject
    await grant(database, CTX.tenant_id, "resolver-1", CTX.agent_id)
    op = operator("resolver-1", item_id, "executed")
    assert await reconciliation.resolve(item_id, "executed", op, NOW, version=1)
    [item] = [i for i in await reconciliation.items() if i.item_id == item_id]
    assert item.resolved_by == "resolver-1"
    [event] = await _events(pools, item_id, "reconciliation.resolved")
    assert event["principal_id"] == "resolver-1"
    # replay with another request
    other_item = await _unknown_item(pools, "run-res-id2")
    replay = operator("resolver-1", other_item, "executed", nonce=op.nonce)
    await _refused(
        reconciliation.resolve(other_item, "executed", replay, NOW, version=1),
        AssertionRefusal.REPLAYED,
    )


# --- duplicate approvals: two-person rule ---------------------------------------------------


async def test_a_duplicate_approval_decided_by_its_requester_is_refused(
    pools: ResolvedTenantPools,
) -> None:
    from panasa_providers_postgres.business_operations import PgBusinessOperations
    from tests.test_tool_idempotency import _ref, _request

    hitl, review_id = await _review(pools, "run-dup-self")
    # recorded decided_by == requested_by (only possible through a pre-D-1 write path)
    assert await hitl.decide(review_id, ReviewStatus.APPROVED, decided_by=CTX.principal_id)
    assert await hitl.claim_resume(review_id, CTX)
    call = make_call("c-run-dup-self", "pay")
    guard = PgBusinessOperations(pools)
    request = _request(review_id, "run-dup-self", call, _ref(CTX.tenant_id, "inv-dup-self"))
    assert not await guard.consume_duplicate_approval(CTX, request)


# --- least privilege and isolation (migration 0012) -----------------------------------------


async def test_the_runtime_role_reads_only_the_grant_columns_it_needs(
    database: ProvisionedDatabase,
) -> None:
    await grant(database, CTX.tenant_id, "reviewer-lp", CTX.agent_id)
    pools = tenant_pools(database)
    try:
        async with tenant_tx(pools, CTX.tenant_id) as db:
            assert await db.fetchval(
                "SELECT count(*) FROM panasa.review_grants WHERE user_id = 'reviewer-lp'"
            )
        for statement in (
            "SELECT granted_by FROM panasa.review_grants",
            "INSERT INTO panasa.review_grants VALUES ('tenant-oid', 'u', 'a', 0, 'x', 'y')",
            "DELETE FROM panasa.review_grants",
            "UPDATE panasa.review_grants SET version = 0",
            "UPDATE panasa.operator_assertion_nonces SET subject = 'x'",
            # DELETE is granted by 0013 only for long-expired rows: see
            # test_a_direct_delete_can_never_remove_a_nonce_that_might_still_verify
        ):
            with pytest.raises(asyncpg.InsufficientPrivilegeError):
                async with tenant_tx(pools, CTX.tenant_id) as db:
                    await db.execute(statement)
    finally:
        await pools.close()


async def test_grants_and_nonces_are_tenant_isolated(
    pools: ResolvedTenantPools, database: ProvisionedDatabase
) -> None:
    await grant(database, CTX.tenant_id, "reviewer-iso", CTX.agent_id)
    hitl, review_id = await _review(pools, "run-iso")
    assert await hitl.decide_verified(
        review_id, ReviewStatus.APPROVED, _decision("reviewer-iso", review_id), VERSION
    )
    async with tenant_tx(pools, OTHER.tenant_id) as db:
        for table in ("review_grants", "operator_assertion_nonces"):
            seen = await db.fetchval(
                f"SELECT count(*) FROM panasa.{table} WHERE tenant_id = $1", CTX.tenant_id
            )
            assert seen == 0  # tenant A's rows are invisible to tenant B's runtime
        with pytest.raises(asyncpg.PostgresError):  # WITH CHECK: never another tenant's row
            await db.execute(
                "INSERT INTO panasa.operator_assertion_nonces (tenant_id, issuer, nonce, "
                "agent_id, subject, action, resource, expires_at, request_token) VALUES "
                "($1, 'i', 'nnnnnnnnnnnnnnnnnnnn', 'a', 's', 'hitl.decide', 'r', $2, $3)",
                CTX.tenant_id,
                utc_now(),
                "0" * 32,
            )


# --- nonce retention (migration 0013) -------------------------------------------------------


async def _seed_nonces(
    pools: ResolvedTenantPools, tenant: str, agent: str, count: int, age_seconds: float
) -> None:
    """``count`` nonces whose assertion expired ``age_seconds`` ago (negative: still live)."""
    async with tenant_tx(pools, tenant) as db:
        await db.executemany(
            "INSERT INTO panasa.operator_assertion_nonces (tenant_id, issuer, nonce, agent_id, "
            "subject, action, resource, expires_at, request_token) VALUES ($1, 'iss-seed', $2, "
            "$3, 'usr-seed', 'hitl.decide', 'TAPR-seed', clock_timestamp() - "
            "make_interval(secs => $4), $5)",
            [
                (tenant, secrets.token_urlsafe(24), agent, age_seconds, uuid.uuid4().hex)
                for _ in range(count)
            ],
        )


async def _count_nonces(pools: ResolvedTenantPools, tenant: str, agent: str) -> int:
    async with tenant_tx(pools, tenant) as db:
        return int(
            await db.fetchval(
                "SELECT count(*) FROM panasa.operator_assertion_nonces WHERE tenant_id = $1 "
                "AND agent_id = $2",
                tenant,
                agent,
            )
        )


RETENTION = make_ctx(tenant_id="tenant-oid-ret")
RETENTION_B = make_ctx(tenant_id="tenant-oid-ret-b")


async def test_pruning_deletes_only_long_expired_nonces_in_batches(
    pools: ResolvedTenantPools,
) -> None:
    tenant, agent = RETENTION.tenant_id, RETENTION.agent_id
    await _seed_nonces(pools, tenant, agent, 1200, 7200)  # expired 2 h ago: prunable
    await _seed_nonces(pools, tenant, agent, 5, 1800)  # expired 30 min ago: kept (grace)
    await _seed_nonces(pools, tenant, agent, 5, -60)  # still live: kept
    deleted = await prune_expired_nonces(pools, tenant, agent, batch=500, max_batches=2)
    assert deleted == 1000  # two full batches, then the bound stops it
    assert await prune_expired_nonces(pools, tenant, agent, batch=500) == 200
    assert await prune_expired_nonces(pools, tenant, agent, batch=500) == 0
    assert await _count_nonces(pools, tenant, agent) == 10


async def test_pruning_is_tenant_and_agent_scoped(pools: ResolvedTenantPools) -> None:
    await _seed_nonces(pools, RETENTION_B.tenant_id, RETENTION_B.agent_id, 7, 7200)
    await _seed_nonces(pools, RETENTION.tenant_id, "agent-other", 3, 7200)
    await prune_expired_nonces(pools, RETENTION.tenant_id, RETENTION.agent_id)
    assert await _count_nonces(pools, RETENTION_B.tenant_id, RETENTION_B.agent_id) == 7
    assert await _count_nonces(pools, RETENTION.tenant_id, "agent-other") == 3
    # tenant A's role cannot even see (so never delete) tenant B's rows
    async with tenant_tx(pools, RETENTION.tenant_id) as db:
        status = await db.execute(
            "DELETE FROM panasa.operator_assertion_nonces WHERE tenant_id = $1",
            RETENTION_B.tenant_id,
        )
    assert status == "DELETE 0"
    assert await _count_nonces(pools, RETENTION_B.tenant_id, RETENTION_B.agent_id) == 7


async def test_a_direct_delete_can_never_remove_a_nonce_that_might_still_verify(
    pools: ResolvedTenantPools,
) -> None:
    tenant, agent = RETENTION.tenant_id, "agent-direct"
    await _seed_nonces(pools, tenant, agent, 4, 7200)
    await _seed_nonces(pools, tenant, agent, 3, 1800)
    await _seed_nonces(pools, tenant, agent, 2, -60)
    async with tenant_tx(pools, tenant) as db:  # no WHERE on age: the policy decides
        status = await db.execute(
            "DELETE FROM panasa.operator_assertion_nonces WHERE tenant_id = $1 AND agent_id = $2",
            tenant,
            agent,
        )
    assert status == "DELETE 4"
    assert await _count_nonces(pools, tenant, agent) == 5


async def test_a_replay_is_still_refused_after_pruning(
    pools: ResolvedTenantPools, database: ProvisionedDatabase
) -> None:
    await grant(database, CTX.tenant_id, "reviewer-prune", CTX.agent_id)
    hitl, first = await _review(pools, "run-prune1")
    _, second = await _review(pools, "run-prune2")
    op = _decision("reviewer-prune", first)
    assert await hitl.decide_verified(first, ReviewStatus.APPROVED, op, VERSION)
    await prune_expired_nonces(pools, CTX.tenant_id, CTX.agent_id)
    await _refused(
        hitl.decide_verified(
            second, ReviewStatus.APPROVED, _decision("reviewer-prune", second, nonce=op.nonce), 1
        ),
        AssertionRefusal.REPLAYED,
    )


async def test_concurrent_pruners_delete_each_row_once_while_decisions_continue(
    pools: ResolvedTenantPools, database: ProvisionedDatabase
) -> None:
    tenant, agent = CTX.tenant_id, CTX.agent_id
    await grant(database, tenant, "reviewer-conc", agent)
    before = await _count_nonces(pools, tenant, agent)
    await _seed_nonces(pools, tenant, agent, 2000, 7200)
    reviews = [await _review(pools, f"run-conc-{i}") for i in range(4)]
    pruners = [prune_expired_nonces(pools, tenant, agent, batch=100) for _ in range(6)]
    decisions = [
        hitl.decide_verified(rid, ReviewStatus.APPROVED, _decision("reviewer-conc", rid), 1)
        for hitl, rid in reviews
    ]
    results = await asyncio.gather(*pruners, *decisions)
    assert sum(results[:6]) == 2000  # every expired row exactly once, none twice
    assert all(results[6:])  # decisions were never blocked or refused by the sweep
    # the rows from earlier tests are young (kept); the 4 decisions added theirs
    assert await _count_nonces(pools, tenant, agent) == before + 4
