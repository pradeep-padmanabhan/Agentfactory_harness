"""G-O1 run-tree spend ledger on PostgreSQL: the gateway's rules, cross-process concurrency
(the cap is never exceeded) and tenant isolation, plus the gateway end to end."""

import asyncio

import pytest
from panasa_model_gateway.errors import GatewayError, GatewayReason
from panasa_model_gateway.mock import MockAdapter
from panasa_model_gateway.service import ModelGatewayService
from panasa_runtime_core.errors import BudgetExceededError

from panasa_providers_postgres.pools import ResolvedTenantPools, StaticTenantPools
from panasa_providers_postgres.tree_spend import PgTreeSpendLedger
from tests.conftest import ProvisionedDatabase

TENANT = "tenant-tree"


async def ledger_pools(database: ProvisionedDatabase, tenant: str = TENANT) -> ResolvedTenantPools:
    return StaticTenantPools(
        {tenant: await database.tenant_settings(tenant, "runtime")}, application_name="tree"
    )


async def test_open_is_idempotent_and_a_different_cap_is_refused(
    database: ProvisionedDatabase,
) -> None:
    pools = await ledger_pools(database)
    try:
        book = PgTreeSpendLedger(pools, TENANT)
        await book.open_tree("tree-open", 1.0)
        await book.open_tree("tree-open", 1.0)
        with pytest.raises(GatewayError) as conflict:
            await book.open_tree("tree-open", 2.0)
        assert conflict.value.reason is GatewayReason.TREE_CAP_CONFLICT
        with pytest.raises(GatewayError) as unknown:
            await book.hold("a-0", "tree-never-opened", "run-1", "m", 0.1)
        assert unknown.value.reason is GatewayReason.TREE_UNKNOWN
    finally:
        await pools.close()


async def test_concurrent_holds_from_separate_processes_never_exceed_the_cap(
    database: ProvisionedDatabase,
) -> None:
    processes = [await ledger_pools(database) for _ in range(6)]
    try:
        await PgTreeSpendLedger(processes[0], TENANT).open_tree("tree-race", 1.0)

        async def attempt(i: int) -> bool:
            try:
                await PgTreeSpendLedger(processes[i], TENANT).hold(
                    f"race-{i}", "tree-race", f"run-{i}", "m", 0.3
                )
            except BudgetExceededError:
                return False
            return True

        results = await asyncio.gather(*(attempt(i) for i in range(6)))
        assert results.count(True) == 3
        summary = await PgTreeSpendLedger(processes[0], TENANT).summary("tree-race")
        assert summary is not None and summary.held_usd == pytest.approx(0.9)
        assert summary.committed_usd <= 1.0
    finally:
        for pools in processes:
            await pools.close()


async def test_settle_release_uncertain_and_idempotent_hold(database: ProvisionedDatabase) -> None:
    pools = await ledger_pools(database)
    try:
        book = PgTreeSpendLedger(pools, TENANT)
        await book.open_tree("tree-life", 1.0)
        await book.hold("l-1", "tree-life", "root", "m", 0.4)
        await book.hold("l-1", "tree-life", "root", "m", 0.4)  # idempotent
        assert await book.settle("l-1", 0.1)
        assert not await book.settle("l-1", 0.2)  # settled once
        await book.hold("l-2", "tree-life", "spec", "m", 0.5)
        assert await book.release("l-2")
        await book.hold("l-3", "tree-life", "spec", "m", 0.6)
        assert await book.mark_uncertain("l-3")
        with pytest.raises(BudgetExceededError):  # 0.1 + 0.6 (uncertain) + 0.4 > 1.0
            await book.hold("l-4", "tree-life", "root", "m", 0.4)
        assert await book.resolve_uncertain("l-3", 0.2)
        summary = await book.summary("tree-life")
        assert summary is not None
        assert summary.settled_usd == pytest.approx(0.3)
        assert summary.uncertain_usd == 0 and summary.attempts == 3
        assert summary.by_run == pytest.approx({"root": 0.1, "spec": 0.2})
    finally:
        await pools.close()


async def test_another_tenant_never_sees_or_spends_the_tree(database: ProvisionedDatabase) -> None:
    own = await ledger_pools(database)
    other = await ledger_pools(database, "tenant-tree-other")
    try:
        await PgTreeSpendLedger(own, TENANT).open_tree("tree-private", 1.0)
        intruder = PgTreeSpendLedger(other, "tenant-tree-other")
        assert await intruder.summary("tree-private") is None
        with pytest.raises(GatewayError) as unknown:
            await intruder.hold("x-1", "tree-private", "run", "m", 0.1)
        assert unknown.value.reason is GatewayReason.TREE_UNKNOWN
        with pytest.raises(LookupError):  # its pool cannot even reach another tenant
            await PgTreeSpendLedger(other, TENANT).summary("tree-private")
    finally:
        await own.close()
        await other.close()


async def test_the_gateway_charges_the_postgres_tree(database: ProvisionedDatabase) -> None:
    from tests.gateway_helpers import RUN_1, catalog, request

    pools = await ledger_pools(database)
    try:
        book = PgTreeSpendLedger(pools, TENANT)
        service = ModelGatewayService(catalog(), {"mock": MockAdapter()}, tree_ledger=book)
        await service.open_tree(RUN_1, 1.0)
        reply = await service.complete(request(tree_ref=RUN_1))
        summary = await book.summary(RUN_1)
        assert summary is not None and summary.attempts == 1
        assert summary.settled_usd == pytest.approx(reply.cost_usd)
    finally:
        await pools.close()
