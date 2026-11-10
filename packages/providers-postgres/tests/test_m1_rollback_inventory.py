"""F-4 review (2026-11-09): the amended M1 rollback (``rollback/d16c_db_m1_rollback.sql``) on a
disposable database at the full routine schema (0001-0018, 0020-0023; 0019 not activated,
the only state the M1 rollback allows), with a COMPLETE before-and-after privilege inventory
(``privilege_inventory``) and the ACTUAL principals exercising their work before and after.

Expected and asserted: the decider principal keeps nothing but database CONNECT and its group
membership; every other principal's effective privileges are unchanged; every direct-grant
change concerns the decider. With ``PANASA_F4_EVIDENCE=<dir>`` the inventories are written."""

import asyncio
import json
import os
import secrets
from pathlib import Path
from typing import Any, Final

import asyncpg
import pytest
from panasa_runtime_core.contracts import HITLRequest, ReviewKind
from panasa_runtime_core.testing.builders import make_call, make_ctx

from panasa_providers_postgres.migrations import migrate, verify_schema
from panasa_providers_postgres.pools import tenant_tx
from panasa_providers_postgres.runtime_stores import PgHITLProvider
from tests.conftest import ProvisionedDatabase, create_database, drop_database, security_admin
from tests.privilege_inventory import diff, functions, inventory
from tests.test_runtime_stores import tenant_pools

TENANT: Final = "tenant-f4-" + secrets.token_hex(3)
AGENT: Final = "agent-a"
ROLLBACK: Final = (
    Path(__file__).resolve().parents[1]
    / "src"
    / "panasa_providers_postgres"
    / "rollback"
    / "d16c_db_m1_rollback.sql"
)
EVIDENCE: Final = os.environ.get("PANASA_F4_EVIDENCE")
SET_STATE: Final = "SELECT panasa.set_decision_enforcement($1, $2, $3)"


async def _try(database: ProvisionedDatabase, workload: str, sql: str, *args: Any) -> str:
    pools = tenant_pools(database, workload)
    try:
        async with tenant_tx(pools, TENANT) as db:
            await db.fetch(sql, *args)
        return "allowed"
    except asyncpg.InsufficientPrivilegeError:
        return "denied"
    finally:
        await pools.close()


async def _behaviour(database: ProvisionedDatabase) -> dict[str, str]:
    """Representative work of each actual principal (results: allowed / denied)."""
    checks = {
        "decider: read reviews": ("decider", "SELECT count(*) FROM panasa.reviews"),
        "decider: read activation records (0021)": (
            "decider",
            "SELECT count(*) FROM panasa.activation_records",
        ),
        "decider: read revocation checkpoints (0023)": (
            "decider",
            "SELECT count(*) FROM panasa.activation_revocation_checkpoints",
        ),
        "decider: read activation revocations (0022)": (
            "decider",
            "SELECT count(*) FROM panasa.activation_revocations",
        ),
        "decider: read stored definitions (0020)": (
            "decider",
            "SELECT artifact FROM panasa.agent_versions LIMIT 1",
        ),
        "decider: heartbeat (0018)": ("decider", "SELECT panasa.decision_authority_heartbeat()"),
        "factory: read reviews": ("factory", "SELECT count(*) FROM panasa.reviews"),
        "factory: read activation records": (
            "factory",
            "SELECT count(*) FROM panasa.activation_records",
        ),
        "runtime: read its reviews": ("runtime", "SELECT count(*) FROM panasa.reviews"),
    }
    result = {name: await _try(database, w, sql) for name, (w, sql) in checks.items()}
    runtime = tenant_pools(database)
    try:
        await PgHITLProvider(runtime, TENANT, AGENT, version=1).request_review(
            HITLRequest(
                security_context=make_ctx(tenant_id=TENANT),
                run_id="run-" + secrets.token_hex(4),
                kind=ReviewKind.TOOL_APPROVAL,
                trigger_code="tool_approval",
                tool_call=make_call("c-" + secrets.token_hex(4), "pay"),
            )
        )
        result["runtime: raise a review"] = "allowed"
    except asyncpg.InsufficientPrivilegeError:
        result["runtime: raise a review"] = "denied"
    finally:
        await runtime.close()
    migrator = await database.connection("panasa_migrator")
    try:
        await verify_schema(migrator)
        result["migrator: verify the schema"] = "allowed"
    finally:
        await migrator.close()
    return result


@pytest.fixture
async def database() -> Any:
    db = await create_database(migrated=False)
    migrator = await db.connection("panasa_migrator")
    try:
        await migrate(migrator)  # routine: 0001-0018, 0020-0023 (0019 not activated)
    finally:
        await migrator.close()
    yield db
    await drop_database(db)


async def test_the_m1_rollback_removes_only_the_deciders_rights(
    database: ProvisionedDatabase,
) -> None:
    principals: dict[str, str] = {}
    for workload in ("runtime", "factory", "decider", "relay"):
        credential = await database.tenant(TENANT, workload)  # type: ignore[arg-type]
        principals[f"tenant {workload} login"] = credential.role
    principals.update(
        {
            "migrator": "panasa_migrator",
            "security administration login": "panasa_secadmin_login",
            "operations": "panasa_ops",
            "provisioner": "panasa_provisioner",
        }
    )
    # the M1 rollback's precondition: every tenant back at runtime_recorded (recorded)
    await security_admin(database, SET_STATE, TENANT, "authority_enabled", "f4 cut-over drill")
    await security_admin(database, SET_STATE, TENANT, "runtime_recorded", "f4 downgrade drill")

    admin = await database.connection("postgres")
    try:
        before = await inventory(admin, principals)
        functions_before = await functions(admin)
    finally:
        await admin.close()
    behaviour_before = await _behaviour(database)
    assert set(behaviour_before.values()) == {"allowed"}, behaviour_before

    migrator = await database.connection("panasa_migrator")
    try:
        async with migrator.transaction():
            await migrator.execute(ROLLBACK.read_text(encoding="utf-8"))
    finally:
        await migrator.close()

    admin = await database.connection("postgres")
    try:
        after = await inventory(admin, principals)
        dropped = sorted(functions_before - await functions(admin))
    finally:
        await admin.close()
    # the rollback restores the 0014 guards: it DROPS the trigger function added by 0016.
    # Entries about a dropped object are object removals, not privilege changes.
    assert dropped == ["duplicate_approvals_insert_guard()"], dropped

    def about_dropped(entry: str) -> bool:
        return any(entry.startswith(f"function:{f}") for f in dropped)

    behaviour_after = await _behaviour(database)
    changes = diff(before, after)

    decider = "tenant decider login"
    kept = after["effective"][decider]
    assert all(e == "database:CONNECT" or e.startswith("member_of:") for e in kept), kept
    for label, change in changes["effective"].items():
        if label != decider:
            removed = [e for e in change["removed"] if not about_dropped(e)]
            assert (removed, change["added"]) == ([], []), (label, change)
    assert changes["effective"][decider]["added"] == []
    for entry in changes["direct"]["removed"]:
        # only the decider's grants and policies (or an entry about the dropped function)
        assert "panasa_decider" in entry or about_dropped(entry), entry
    for entry in changes["direct"]["added"]:  # policies re-scoped without the decider
        assert entry.startswith("policy:") and "panasa_decider" not in entry, entry
    assert {k: v for k, v in behaviour_after.items() if k.startswith("decider")} == {
        k: "denied" for k in behaviour_after if k.startswith("decider")
    }
    assert {k: v for k, v in behaviour_after.items() if not k.startswith("decider")} == {
        k: "allowed" for k in behaviour_after if not k.startswith("decider")
    }

    if EVIDENCE:
        await asyncio.to_thread(
            _write_evidence,
            {
                "rollback_script": "rollback/d16c_db_m1_rollback.sql",
                "schema": "0001-0018, 0020-0023 (0019 not activated)",
                "principals": principals,
                "before": before,
                "after": after,
                "diff": changes,
                "behaviour_before": behaviour_before,
                "behaviour_after": behaviour_after,
                "emergency_privilege_restore_executed": False,
                "objects_dropped_by_the_rollback": dropped,
            },
        )


def _write_evidence(data: dict[str, Any]) -> None:
    assert EVIDENCE is not None
    folder = Path(EVIDENCE)
    folder.mkdir(parents=True, exist_ok=True)
    (folder / "f4_m1_rollback_inventory.json").write_text(
        json.dumps(data, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
