"""ACT-1 (migration 0020): a reconciliation binds to the ORIGINAL agent version its tool call
ran under, persisted with the attempt and the item, never chosen by a caller, immutable, and
verified by the Decision Authority against the Factory's stored definition artifact. Every
missing, inconsistent or unverifiable binding fails closed."""

import secrets
import uuid
from typing import Any

import asyncpg
import pytest
from panasa_runtime_core.contracts.tool_idempotency import (
    ToolIdempotency,
    ToolOperation,
    tool_idempotency_key,
    tool_operation_id,
)
from panasa_runtime_core.testing.builders import make_artifact, make_call, make_ctx

from panasa_providers_postgres.decision_authority import (
    VERSION_INCONSISTENT,
    VERSION_MISSING,
    VERSION_UNREGISTERED,
    VERSION_UNVERIFIABLE,
    DecisionAuthorityStore,
    ItemBinding,
)
from panasa_providers_postgres.pools import tenant_tx
from panasa_providers_postgres.tool_journal import PgReconciliation, PgToolJournal
from tests.conftest import ProvisionedDatabase
from tests.test_decision_authority_contract import _admin, _review
from tests.test_runtime_stores import tenant_pools

AGENT = "agent-a"


def _tenant() -> str:
    return "tenant-v-" + secrets.token_hex(4)


async def register_version(
    database: ProvisionedDatabase,
    tenant: str,
    agent: str,
    version: int,
    *,
    artifact: str | None = None,
    definition_hash: str | None = None,
) -> None:
    """The Factory's stored definition of an agent version, written by the Factory login."""
    built = make_artifact(tenant_id=tenant, agent_id=agent, version=version)
    factory = tenant_pools(database, "factory")
    try:
        async with tenant_tx(factory, tenant) as db:
            await db.execute(
                "INSERT INTO panasa.agent_versions (tenant_id, agent_id, version, identity, "
                "configuration, artifact, definition_hash, config_hash, change_description, "
                "changed_by, created_at, version_status) VALUES ($1, $2, $3, '{}', '{}', $4, "
                "$5, $6, 'test', 'test', '2026-11-07T00:00:00Z', 'LIVE')",
                tenant,
                agent,
                version,
                artifact or built.model_dump_json(),
                definition_hash or built.definition_hash,
                "0" * 64,
            )
    finally:
        await factory.close()


async def open_item(
    database: ProvisionedDatabase, tenant: str, agent: str, version: int | None
) -> tuple[str, str]:
    """An attempt (run by ``version``) whose outcome is unknown; its item. (item, run)."""
    run_id = "run-" + uuid.uuid4().hex[:8]
    ctx, call = make_ctx(tenant_id=tenant, agent_id=agent), make_call(f"c-{run_id}", "pay")
    op_id = tool_operation_id(tenant, agent, run_id, call)
    operation = ToolOperation(
        operation_id=op_id,
        idempotency_key=tool_idempotency_key(op_id),
        idempotency=ToolIdempotency.KEYED,
        attempt=1,
        capability_id="cap-pay-invoke",
        capability_version=1,
    )
    pools = tenant_pools(database)
    try:
        journal = PgToolJournal(pools, runtime_version=version)
        lease = await journal.begin_operation(ctx, run_id, call, operation, 30)
        assert lease is not None
        assert await journal.mark_unknown(ctx, run_id, call.call_id, lease, "unknown")
        items = await PgReconciliation(pools, tenant, agent).items()
    finally:
        await pools.close()
    return next(i.item_id for i in items if i.run_id == run_id), run_id


async def _binding(database: ProvisionedDatabase, tenant: str, agent: str, item: str) -> Any:
    pools = tenant_pools(database, "decider")
    try:
        return await DecisionAuthorityStore(pools, tenant).item_binding(agent, item)
    finally:
        await pools.close()


async def _item_version(database: ProvisionedDatabase, item: str) -> Any:
    [row] = await _admin(
        database,
        "SELECT agent_version FROM panasa.reconciliation_items WHERE item_id = $1",
        item,
    )
    return row["agent_version"]


async def _runtime(database: ProvisionedDatabase, tenant: str, sql: str, *args: Any) -> Any:
    pools = tenant_pools(database)
    try:
        async with tenant_tx(pools, tenant) as db:
            return await db.execute(sql, *args)
    finally:
        await pools.close()


# --- persisted and derived by the database ------------------------------------------------


async def test_an_item_binds_to_the_version_its_attempt_ran_under(
    database: ProvisionedDatabase,
) -> None:
    tenant = _tenant()
    await database.tenant(tenant, "decider")
    item, run = await open_item(database, tenant, AGENT, 3)
    await register_version(database, tenant, AGENT, 3)
    assert await _item_version(database, item) == 3
    binding = await _binding(database, tenant, AGENT, item)
    assert isinstance(binding, ItemBinding)
    assert (binding.run_id, binding.tool_name, binding.agent_version) == (run, "pay", 3)
    assert binding.definition_hash.startswith("sha256:")  # the stored definition's
    assert binding.executed_at is not None  # the attempt's start


async def test_the_inserting_caller_cannot_choose_an_items_version(
    database: ProvisionedDatabase,
) -> None:
    """The runtime inserts items; whatever version it supplies is discarded and replaced by
    the linked attempt's (or NULL when nothing links one)."""
    tenant = _tenant()
    item, run = await open_item(database, tenant, AGENT, 2)
    [attempt] = await _admin(
        database, "SELECT call_id FROM panasa.tool_attempts WHERE run_id = $1", run
    )
    forged, orphan = "forged-" + secrets.token_hex(3), "orphan-" + secrets.token_hex(3)
    for item_id, call_id in ((forged, attempt["call_id"]), (orphan, "c-none")):
        await _runtime(
            database,
            tenant,
            "INSERT INTO panasa.reconciliation_items (tenant_id, agent_id, item_id, kind, "
            "run_id, call_id, detected_at, agent_version) VALUES ($1, $2, $3, "
            "'tool_outcome_unknown', $4, $5, now(), 99)",
            tenant,
            AGENT,
            item_id,
            run,
            call_id,
        )
    assert await _item_version(database, forged) == 2  # the attempt's, not 99
    assert await _item_version(database, orphan) is None  # nothing to derive it from
    assert await _item_version(database, item) == 2


async def test_an_interrupted_resume_takes_its_reviews_version_and_a_disagreement_is_null(
    database: ProvisionedDatabase,
) -> None:
    tenant = _tenant()
    review_id, run = await _review(database, tenant)  # agent_version 1 (contract helper)
    item_review = "resume-" + secrets.token_hex(3)
    await _runtime(
        database,
        tenant,
        "INSERT INTO panasa.reconciliation_items (tenant_id, agent_id, item_id, kind, run_id, "
        "review_id, detected_at) VALUES ($1, $2, $3, 'approved_resume_interrupted', $4, $5, "
        "now())",
        tenant,
        AGENT,
        item_review,
        run,
        review_id,
    )
    assert await _item_version(database, item_review) == 1
    # the same review, but an attempt of ANOTHER version on the same call: unverifiable
    _, attempt_run = await open_item(database, tenant, AGENT, 5)
    [attempt] = await _admin(
        database, "SELECT call_id FROM panasa.tool_attempts WHERE run_id = $1", attempt_run
    )
    disagree = "disagree-" + secrets.token_hex(3)
    await _runtime(
        database,
        tenant,
        "INSERT INTO panasa.reconciliation_items (tenant_id, agent_id, item_id, kind, run_id, "
        "call_id, review_id, detected_at) VALUES ($1, $2, $3, 'approved_resume_interrupted', "
        "$4, $5, $6, now())",
        tenant,
        AGENT,
        disagree,
        attempt_run,
        attempt["call_id"],
        review_id,
    )
    assert await _item_version(database, disagree) is None


@pytest.mark.parametrize("table", ["tool_attempts", "reconciliation_items"])
async def test_a_recorded_version_is_immutable_for_every_application_role(
    database: ProvisionedDatabase, table: str
) -> None:
    """The guarantee covers the application roles (runtime, decider, Factory, and the schema
    owner that runs migrations). A PostgreSQL SUPERUSER can disable triggers (as
    test_an_item_inconsistent_with_its_attempt_is_refused does on purpose): superuser access
    is outside this guarantee and must be controlled separately (break-glass only, never a
    service credential, audited)."""
    tenant = _tenant()
    await database.tenant(tenant, "decider")
    _, run = await open_item(database, tenant, AGENT, 4)
    sql = f"UPDATE panasa.{table} SET agent_version = 7 WHERE run_id = $1"
    for workload in ("runtime", "decider", "factory"):
        pools = tenant_pools(database, workload)
        try:
            with pytest.raises(asyncpg.PostgresError):  # privilege or the trigger
                async with tenant_tx(pools, tenant) as db:
                    await db.execute(sql, run)
        finally:
            await pools.close()
    owner = await database.connection("panasa_migrator")
    try:
        # the owner: forced row security leaves it no row to update (and the trigger behind)
        assert await owner.execute(sql, run) == "UPDATE 0"
    finally:
        await owner.close()
    with pytest.raises(asyncpg.CheckViolationError, match="immutable"):
        await _admin(database, sql, run)  # a plain superuser UPDATE still meets the trigger
    [row] = await _admin(
        database, f"SELECT agent_version FROM panasa.{table} WHERE run_id = $1", run
    )
    assert row["agent_version"] == 4


# --- the Decision Authority's binding: fail closed ----------------------------------------


async def test_a_missing_version_is_refused(database: ProvisionedDatabase) -> None:
    tenant = _tenant()
    await database.tenant(tenant, "decider")
    item, _ = await open_item(database, tenant, AGENT, None)  # an attempt predating 0020
    assert await _binding(database, tenant, AGENT, item) == VERSION_MISSING


async def test_an_unregistered_version_is_refused(database: ProvisionedDatabase) -> None:
    tenant = _tenant()
    await database.tenant(tenant, "decider")
    item, _ = await open_item(database, tenant, AGENT, 2)
    await register_version(database, tenant, AGENT, 1)  # only ANOTHER version is stored
    assert await _binding(database, tenant, AGENT, item) == VERSION_UNREGISTERED


@pytest.mark.parametrize("tamper", ["hash_column", "artifact_of_other_version", "garbage"])
async def test_an_unverifiable_stored_definition_is_refused(
    database: ProvisionedDatabase, tamper: str
) -> None:
    tenant = _tenant()
    await database.tenant(tenant, "decider")
    item, _ = await open_item(database, tenant, AGENT, 2)
    if tamper == "hash_column":
        await register_version(database, tenant, AGENT, 2, definition_hash="sha256:" + "0" * 64)
    elif tamper == "artifact_of_other_version":
        other = make_artifact(tenant_id=tenant, agent_id=AGENT, version=1)
        await register_version(
            database,
            tenant,
            AGENT,
            2,
            artifact=other.model_dump_json(),
            definition_hash=other.definition_hash,
        )
    else:
        await register_version(database, tenant, AGENT, 2, artifact='{"not": "an artifact"}')
    assert await _binding(database, tenant, AGENT, item) == VERSION_UNVERIFIABLE


async def test_an_item_inconsistent_with_its_attempt_is_refused(
    database: ProvisionedDatabase,
) -> None:
    """Corruption outside every application path (the immutability trigger disabled by a
    superuser): the Decision Authority still refuses the item."""
    tenant = _tenant()
    await database.tenant(tenant, "decider")
    item, _ = await open_item(database, tenant, AGENT, 2)
    await register_version(database, tenant, AGENT, 3)
    admin = await database.connection("postgres")
    try:
        async with admin.transaction():
            await admin.execute(
                "ALTER TABLE panasa.reconciliation_items DISABLE TRIGGER "
                "reconciliation_items_version_immutable"
            )
            await admin.execute(
                "UPDATE panasa.reconciliation_items SET agent_version = 3 WHERE item_id = $1",
                item,
            )
            await admin.execute(
                "ALTER TABLE panasa.reconciliation_items ENABLE TRIGGER "
                "reconciliation_items_version_immutable"
            )
    finally:
        await admin.close()
    assert await _binding(database, tenant, AGENT, item) == VERSION_INCONSISTENT


async def test_another_tenant_or_agent_sees_no_item(database: ProvisionedDatabase) -> None:
    tenant, other = _tenant(), _tenant()
    for t in (tenant, other):
        await database.tenant(t, "decider")
    item, _ = await open_item(database, tenant, AGENT, 2)
    await register_version(database, tenant, AGENT, 2)
    assert await _binding(database, other, AGENT, item) is None
    assert await _binding(database, tenant, "agent-b", item) is None


async def test_the_decider_reads_only_its_tenants_definitions_and_only_the_needed_columns(
    database: ProvisionedDatabase,
) -> None:
    tenant, other = _tenant(), _tenant()
    for t in (tenant, other):
        await database.tenant(t, "decider")
    await register_version(database, other, AGENT, 1)
    pools = tenant_pools(database, "decider")
    try:
        async with tenant_tx(pools, tenant) as db:
            seen = await db.fetchval("SELECT count(*) FROM panasa.agent_versions")
            assert seen == 0  # another tenant's definitions are invisible
        with pytest.raises(asyncpg.InsufficientPrivilegeError):
            async with tenant_tx(pools, tenant) as db:
                await db.fetch("SELECT configuration FROM panasa.agent_versions")
        with pytest.raises(asyncpg.InsufficientPrivilegeError):
            async with tenant_tx(pools, tenant) as db:
                await db.execute("UPDATE panasa.agent_versions SET version_status = 'x'")
    finally:
        await pools.close()
