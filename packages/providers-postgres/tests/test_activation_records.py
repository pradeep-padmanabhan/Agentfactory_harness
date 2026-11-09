"""Migration 0021: customer-signed activation records are TRANSPORTED, never trusted, by the
database. The Factory relays (INSERT) and reads its own tenant's; the decider only reads its
own tenant's; the runtime has no access; no application role can change or delete one. The
signature itself is verified by the Decision Authority (decision-authority tests)."""

import secrets
from typing import Any

import asyncpg
import pytest

from panasa_providers_postgres.decision_authority import DecisionAuthorityStore
from panasa_providers_postgres.pools import tenant_tx
from tests.conftest import ProvisionedDatabase
from tests.test_runtime_stores import tenant_pools

AGENT = "agent-a"
INSERT = (
    "INSERT INTO panasa.activation_records (tenant_id, agent_id, version, environment, "
    "record_digest, signed_record) VALUES ($1, $2, $3, 'development', $4, $5)"
)


def _tenant() -> str:
    return "tenant-ar-" + secrets.token_hex(4)


async def _as(
    database: ProvisionedDatabase, workload: str, tenant: str, sql: str, *args: Any
) -> Any:
    pools = tenant_pools(database, workload)
    try:
        async with tenant_tx(pools, tenant) as db:
            return await db.fetch(sql, *args)
    finally:
        await pools.close()


async def test_the_factory_relays_and_the_decider_reads_its_own_tenants_records(
    database: ProvisionedDatabase,
) -> None:
    tenant, other = _tenant(), _tenant()
    for t in (tenant, other):
        await database.tenant(t, "decider")
    await _as(database, "factory", tenant, INSERT, tenant, AGENT, 2, "a" * 64, '{"r": 1}')
    await _as(database, "factory", other, INSERT, other, AGENT, 2, "b" * 64, '{"r": 2}')
    pools = tenant_pools(database, "decider")
    try:
        records = await DecisionAuthorityStore(pools, tenant).activation_records(AGENT, 2)
    finally:
        await pools.close()
    assert records == ['{"r": 1}']  # only its own tenant's, for exactly that version
    seen = await _as(database, "factory", tenant, "SELECT tenant_id FROM panasa.activation_records")
    assert {r["tenant_id"] for r in seen} == {tenant}


@pytest.mark.parametrize(
    "workload, sql",
    [
        ("factory", "UPDATE panasa.activation_records SET signed_record = 'x'"),
        ("factory", "DELETE FROM panasa.activation_records"),
        ("decider", "UPDATE panasa.activation_records SET signed_record = 'x'"),
        ("decider", "DELETE FROM panasa.activation_records"),
        ("decider", INSERT),
        ("runtime", "SELECT * FROM panasa.activation_records"),
        ("runtime", INSERT),
    ],
)
async def test_no_application_role_can_change_or_misuse_a_record(
    database: ProvisionedDatabase, workload: str, sql: str
) -> None:
    tenant = _tenant()
    await database.tenant(tenant, "decider")
    args = (tenant, AGENT, 2, "c" * 64, "{}") if sql == INSERT else ()
    with pytest.raises(asyncpg.InsufficientPrivilegeError):
        await _as(database, workload, tenant, sql, *args)


async def test_the_factory_cannot_write_another_tenants_record(
    database: ProvisionedDatabase,
) -> None:
    tenant, other = _tenant(), _tenant()
    with pytest.raises(asyncpg.InsufficientPrivilegeError):  # row security WITH CHECK
        await _as(database, "factory", tenant, INSERT, other, AGENT, 2, "d" * 64, "{}")
