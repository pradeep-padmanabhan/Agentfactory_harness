"""Privilege inventory of the GATED migrations 0024/0025 on a DISPOSABLE database (D16-C,
2026-11-13; every database role from K2-E1). Evidence only: creates a disposable database (marked for gate cleanup), activates
both gates, provisions one runtime, one decider and one registered trust-update login, records
every principal's EFFECTIVE privileges (has_function_privilege / has_table_privilege, so
inherited grants count) on the new objects, then drops the database and every role it created.
Never touches a persistent database.

Run: packages/providers-postgres/.venv/Scripts/python.exe deploy/local/privilege_inventory_0024_0025.py OUT.json"""

import asyncio
import json
import secrets
import sys
from pathlib import Path

PACKAGE = Path(__file__).resolve().parents[2] / "packages" / "providers-postgres"
sys.path.insert(0, str(PACKAGE))

from panasa_providers_postgres.connection import connect  # noqa: E402
from panasa_providers_postgres.migrations import migrate, verify_schema  # noqa: E402
from tests.conftest import (  # noqa: E402
    CREATED_ROLES,
    create_database,
    drop_database,
    role_settings,
    security_admin,
)

NEW_TABLES = (
    "run_recovery_identities",
    "run_recovery_tombstones",
    "trust_version_floors",
    "trust_version_floor_history",
    "trust_updaters",
    "trust_root_revocations",
    "trust_floor_reset_requests",
)
NEW_FUNCTIONS = (
    "record_recovery_identity",
    "recovery_identity",
    "retire_recovery_identity",
    "prune_recovery_identities",
    "trust_floor_state",
    "trust_updater_view",
    "raise_trust_floor",
    "register_trust_updater",
    "request_trust_floor_reset",
    "approve_trust_floor_reset",
    "_recovery_tenant",
    "_scope_digest",
    "_recovery_identity_event",
    "_trust_floor_tenant",
    "_updater_scope",
    "_is_secadmin",
    "_append_only",
)


async def inventory(db, role: str) -> dict:  # type: ignore[no-untyped-def]
    connection = await db.connection("postgres")
    try:
        functions = await connection.fetch(
            "SELECT p.proname FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace "
            "WHERE n.nspname = 'panasa' AND p.proname = ANY($2) "
            "AND has_function_privilege($1, p.oid, 'EXECUTE') ORDER BY 1",
            role,
            list(NEW_FUNCTIONS),
        )
        tables = await connection.fetch(
            "SELECT c.relname, p.priv FROM pg_class c "
            "JOIN pg_namespace n ON n.oid = c.relnamespace "
            "CROSS JOIN unnest(ARRAY['SELECT','INSERT','UPDATE','DELETE','TRUNCATE']) AS p(priv) "
            "WHERE n.nspname = 'panasa' AND c.relname = ANY($2) "
            "AND has_table_privilege($1, c.oid, p.priv) ORDER BY 1, 2",
            role,
            list(NEW_TABLES),
        )
        groups = await connection.fetch(
            "SELECT g.rolname FROM pg_auth_members m JOIN pg_roles g ON g.oid = m.roleid "
            "JOIN pg_roles r ON r.oid = m.member WHERE r.rolname = $1 ORDER BY 1",
            role,
        )
    finally:
        await connection.close()
    return {
        "member_of": [r["rolname"] for r in groups],
        "execute": [r["proname"] for r in functions],
        "tables": [f"{r['relname']}:{r['priv']}" for r in tables],
    }


async def main(out: Path) -> None:
    db = await create_database()
    updater = f"panasa_test_trustupd_{secrets.token_hex(4)}"
    secadmin2 = f"panasa_test_secadmin2_{secrets.token_hex(4)}"
    try:
        migrator = await db.connection("panasa_migrator")
        try:
            applied = await migrate(migrator, activate={"run_recovery_identities", "trust_version_floor"})
            schema = await verify_schema(migrator)
        finally:
            await migrator.close()
        runtime = (await db.tenant("tenant-inv", "runtime")).role
        decider = (await db.tenant("tenant-inv", "decider")).role
        factory = (await db.tenant("tenant-inv", "factory")).role
        relay = (await db.tenant("tenant-inv", "relay")).role
        other_runtime = (await db.tenant("tenant-inv-b", "runtime")).role
        admin = await connect(role_settings("postgres", "panasa"), application_name="inventory")
        try:
            await admin.execute(f"CREATE ROLE {updater} LOGIN PASSWORD '{secrets.token_hex(24)}'")
            await admin.execute(
                f"CREATE ROLE {secadmin2} LOGIN PASSWORD '{secrets.token_hex(24)}' "
                "IN ROLE panasa_secadmin"
            )
        finally:
            await admin.close()
        await security_admin(
            db, "SELECT panasa.register_trust_updater($1, 'tenant-inv', 'production')", updater
        )
        principals = {
            "runtime (tenant login)": runtime,
            "decider (tenant login)": decider,
            "factory (tenant login)": factory,
            "relay (tenant login)": relay,
            "runtime of another tenant (tenant login)": other_runtime,
            "trust-update principal (registered login)": updater,
            "security administration (panasa_secadmin_login)": "panasa_secadmin_login",
            "second security administrator (member of panasa_secadmin)": secadmin2,
            "migration owner (panasa_migrator)": "panasa_migrator",
            "provisioner (panasa_provisioner)": "panasa_provisioner",
            "operations (panasa_ops)": "panasa_ops",
        }
        report = {
            "database": "disposable (dropped after this inventory)",
            "applied": applied,
            "schema_version": schema,
            "principals": {label: await inventory(db, role) for label, role in principals.items()},
            "role_names_redacted": True,
        }
        for entry in report["principals"].values():  # login names are random: keep groups only
            entry["member_of"] = [g for g in entry["member_of"] if g.startswith("panasa_")]
        out.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
        print(json.dumps({k: v for k, v in report.items() if k != "principals"}))
    finally:
        await drop_database(db)
        admin = await connect(role_settings("postgres", "panasa"), application_name="inventory")
        try:
            await admin.execute(f"DROP ROLE IF EXISTS {updater}")
            await admin.execute(f"DROP ROLE IF EXISTS {secadmin2}")
        finally:
            await admin.close()
        provisioner = await connect(
            role_settings("panasa_provisioner", "panasa"), application_name="inventory"
        )
        try:
            for role in sorted(CREATED_ROLES):
                await provisioner.execute(f"DROP ROLE IF EXISTS {role}")
        finally:
            await provisioner.close()


if __name__ == "__main__":
    asyncio.run(main(Path(sys.argv[1])))
