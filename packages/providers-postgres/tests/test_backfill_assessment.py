"""The READ-ONLY backfill assessment (D16-C, 2026-11-08) on a disposable database whose history
was written BEFORE migration 0020 (no recorded versions), then upgraded. One item per
category; the assessment writes nothing; the CLI exits 5 while an unversioned item is open."""

import asyncio
import json
import os
import secrets
import subprocess
import sys
import uuid
from collections.abc import AsyncIterator
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from panasa_runtime_core.testing.builders import make_artifact

from panasa_providers_postgres.backfill_assessment import assess_tenant
from panasa_providers_postgres.migrations import bundled, migrate
from panasa_providers_postgres.pools import tenant_tx
from panasa_providers_postgres.tenancy import role_name
from panasa_providers_postgres.tool_journal import _audit_document, _item_event
from tests.conftest import (
    HOST,
    PORT,
    ProvisionedDatabase,
    create_database,
    drop_database,
    role_password,
)
from tests.test_decision_authority_contract import _admin, _fingerprint
from tests.test_runtime_stores import tenant_pools

TENANT = "tenant-bf-" + secrets.token_hex(3)
STARTED = datetime(2026, 10, 1, 12, 0, tzinfo=UTC)
BEFORE = (STARTED - timedelta(days=1)).isoformat()
PACKAGE = Path(__file__).resolve().parents[1]


@pytest.fixture(scope="module")
async def history() -> AsyncIterator[tuple[ProvisionedDatabase, dict[str, str]]]:
    database = await create_database(migrated=False)
    migrator = await database.connection("panasa_migrator")
    try:
        # a RESOLVED item can only predate the 0014 guard ("created unresolved"): history
        # starts at 0013 and continues at 0018, both before 0020 (no recorded versions)
        await migrate(migrator, bundled()[:13])
    finally:
        await migrator.close()
    await database.tenant(TENANT, "runtime")
    await database.tenant(TENANT, "factory")
    items: dict[str, str] = {}
    # (scenario, agent, opened-by version, factory run version, deployed versions, stored)
    scenarios: list[tuple[str, int | None, int | None, list[int], bool, bool]] = [
        ("verified_resolved", 1, 1, [1], True, True),  # seeded at 0013
        ("verified", 1, 1, [1], True, True),  # this one and the rest at 0018
        ("single_source", 1, None, [1, 2], True, True),
        ("conflicting", 2, 1, [1], True, True),
        ("no_evidence", None, None, [1, 2], True, True),
        ("identity_unverified", 1, 1, [1], False, True),
        ("definition_unverifiable", 1, 1, [1], True, False),
    ]
    admin = await database.connection("postgres")
    pools = tenant_pools(database)
    try:
        for name, opened, played, deployed, with_attempt, stored in scenarios:
            if name == "verified":
                migrator = await database.connection("panasa_migrator")
                try:
                    await migrate(migrator, bundled()[:18])
                finally:
                    await migrator.close()
            agent = f"agent-{name.replace('_', '-')}"
            run_id, call_id = f"run-{uuid.uuid4().hex[:8]}", f"c-{uuid.uuid4().hex[:6]}"
            item_id = f"RCN-{name}-{uuid.uuid4().hex[:6]}"
            items[name] = item_id
            if with_attempt:
                await admin.execute(
                    "INSERT INTO panasa.tool_attempts (tenant_id, agent_id, run_id, call_id, "
                    "tool_name, call_digest, claim_token, state, started_at) VALUES ($1, $2, "
                    "$3, $4, 'pay', 'd', 't', 'unknown', $5)",
                    TENANT,
                    agent,
                    run_id,
                    call_id,
                    STARTED,
                )
            await admin.execute(
                "INSERT INTO panasa.reconciliation_items (tenant_id, agent_id, item_id, kind, "
                "run_id, call_id, tool_name, detected_at, resolution, resolved_by, resolved_at) "
                "VALUES ($1, $2, $3, 'tool_outcome_unknown', $4, $5, 'pay', $6, $7, $8, $9)",
                TENANT,
                agent,
                item_id,
                run_id,
                call_id,
                STARTED,
                "not_executed" if name.endswith("resolved") else None,
                "resolver-old" if name.endswith("resolved") else None,
                STARTED if name.endswith("resolved") else None,
            )
            if opened is not None:  # the runtime's hash-chained audit event, as 0019-era code
                event = _item_event(
                    tenant=TENANT,
                    agent=agent,
                    item_id=item_id,
                    kind="tool_outcome_unknown",
                    run_id=run_id,
                    operation_id=None,
                    at=STARTED,
                )
                async with tenant_tx(pools, TENANT) as db:
                    await db.fetchval(
                        "SELECT panasa.append_audit_event($1)", _audit_document(event, opened)
                    )
            if played is not None:
                await admin.execute(
                    "INSERT INTO panasa.playground_runs VALUES ($1, $2, $3, $4, 'usr-dev')",
                    TENANT,
                    agent,
                    played,
                    run_id,
                )
            for version in deployed:
                await admin.execute(
                    "INSERT INTO panasa.deployments VALUES ($1, $2, $3, $4, 'ACTIVE', '{}', $5)",
                    f"DEP-{uuid.uuid4().hex[:8]}",
                    TENANT,
                    agent,
                    version,
                    BEFORE,
                )
            if stored:
                artifact = make_artifact(tenant_id=TENANT, agent_id=agent, version=1)
                await admin.execute(
                    "INSERT INTO panasa.agent_versions (tenant_id, agent_id, version, identity, "
                    "configuration, artifact, definition_hash, config_hash, "
                    "change_description, changed_by, created_at, version_status) VALUES ($1, "
                    "$2, 1, '{}', '{}', $3, $4, $5, 'seed', 'seed', $6, 'LIVE')",
                    TENANT,
                    agent,
                    artifact.model_dump_json(),
                    artifact.definition_hash,
                    "0" * 64,
                    BEFORE,
                )
    finally:
        await pools.close()
        await admin.close()
    migrator = await database.connection("panasa_migrator")
    try:
        await migrate(migrator)  # upgrade: 0020 adds the columns; old rows stay NULL
    finally:
        await migrator.close()
    yield database, items
    await drop_database(database)


async def _assess(database: ProvisionedDatabase) -> Any:
    credential = await database.tenant(TENANT, "factory")
    connection = await database.tenant_connection(TENANT, "factory")
    try:
        assert credential.role.endswith("_factory")
        return await assess_tenant(connection, TENANT)
    finally:
        await connection.close()


async def test_each_historical_item_is_classified_and_nothing_is_written(
    history: tuple[ProvisionedDatabase, dict[str, str]],
) -> None:
    database, items = history
    before = await _fingerprint(database)
    report = await _assess(database)
    assert await _fingerprint(database) == before  # read-only
    by_item = {i.item_id: i for i in report.items}
    expected = {
        "verified": ("verified", 1, True),
        "verified_resolved": ("verified", 1, False),
        "single_source": ("single_source", 1, True),
        "conflicting": ("conflicting", None, True),
        "no_evidence": ("no_evidence", None, True),
        "identity_unverified": ("identity_unverified", None, True),
        "definition_unverifiable": ("definition_unverifiable", 1, True),
    }
    for scenario, (category, version, is_open) in expected.items():
        found = by_item[items[scenario]]
        assert (found.category, found.version, found.open) == (category, version, is_open), (
            scenario,
            found,
        )
    assert report.unresolved_without_version == 6
    assert report.summary["resolved"]["verified"] == 1
    # the conflicting item records BOTH versions; the single-source item only the runtime's
    assert by_item[items["conflicting"]].sources["audit_opened_runtime_version"] == [2]
    assert by_item[items["conflicting"]].sources["factory_run_version"] == [1]
    assert "deployment_window_ambiguous:[1, 2]" in by_item[items["single_source"]].reasons


async def test_the_assessment_cannot_write(
    history: tuple[ProvisionedDatabase, dict[str, str]],
) -> None:
    """Its transaction is READ ONLY: even a write the Factory login may make is refused."""
    database, _ = history
    connection = await database.tenant_connection(TENANT, "factory")
    try:
        async with connection.transaction(readonly=True):
            await connection.execute("SELECT set_config('app.tenant_id', $1, true)", TENANT)
            with pytest.raises(Exception, match="read-only"):
                await connection.execute(
                    "UPDATE panasa.agent_versions SET version_status = 'x' WHERE tenant_id = $1",
                    TENANT,
                )
    finally:
        await connection.close()


async def test_the_cli_reports_json_and_exits_5_while_unversioned_items_are_open(
    history: tuple[ProvisionedDatabase, dict[str, str]], tmp_path: Path
) -> None:
    database, items = history
    role = role_name(TENANT, "factory")
    secret = tmp_path / "factory"
    secret.write_text(role_password(role), encoding="utf-8")
    done = await asyncio.to_thread(
        subprocess.run,
        [
            sys.executable,
            "-m",
            "panasa_providers_postgres.cli",
            "backfill-assess",
            "--tenant",
            TENANT,
        ],
        env={
            **{k: v for k, v in os.environ.items() if not k.startswith("PANASA_DB_")},
            "PANASA_DB_HOST": HOST,
            "PANASA_DB_PORT": str(PORT),
            "PANASA_DB_NAME": database.name,
            "PANASA_DB_USER": role,
            "PANASA_DB_PASSWORD_FILE": str(secret),
            "PANASA_DB_SSLMODE": "disable",
        },
        capture_output=True,
        text=True,
        timeout=60,
        cwd=PACKAGE,
    )
    assert done.returncode == 5, done.stderr
    report = json.loads(done.stdout)
    assert report["unresolved_without_version"] == 6
    assert {i["item_id"] for i in report["items"]} == set(items.values())
    rows = await _admin(
        database,
        "SELECT count(*) AS n FROM panasa.reconciliation_items WHERE agent_version IS NULL",
    )
    assert rows[0]["n"] == len(items)  # still all NULL: nothing was backfilled
