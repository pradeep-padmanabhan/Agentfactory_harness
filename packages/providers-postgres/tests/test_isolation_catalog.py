"""D16-C isolation review evidence, read from the DATABASE CATALOGUE (not from application
code), plus the tenant credential lifecycle.

Catalogue invariants (any new table, policy, grant or function that breaks one fails here):
- every table in ``panasa`` is either a declared global/administrative table or has row-level
  security ENABLED and FORCED;
- every permissive policy that an application group can use binds rows to the
  AUTHENTICATED login's tenant (``session_tenant()``) in BOTH ``USING`` and ``WITH CHECK``;
- no privilege is granted to PUBLIC or directly to a tenant login role;
- every ``SECURITY DEFINER`` function pins ``search_path`` and is not executable by PUBLIC;
- tenant login roles are plain (no SUPERUSER, BYPASSRLS, CREATEROLE, CREATEDB, REPLICATION),
  connection-limited, carry server-side session limits, and are members ONLY of their
  workload group with ``SET FALSE``.

``PANASA_ISOLATION_EVIDENCE=<file>`` writes the exact mapping, policies and grants found."""

import asyncio
import json
import os
import secrets
from pathlib import Path
from typing import Any

import asyncpg
import pytest

from panasa_providers_postgres.connection import connect
from panasa_providers_postgres.tenancy import CONNECTIONS, GROUP, deprovision, provision, role_name
from tests.conftest import ProvisionedDatabase

APP_GROUPS = ("panasa_factory", "panasa_runtime", "panasa_decider", "panasa_record_relay")
# Tables WITHOUT tenant rows. Each is reachable by application roles read-only or not at all.
GLOBAL_TABLES = {
    "schema_migrations": "migration history (owner only)",
    "tenant_roles": "protected login → tenant mapping (no application privilege)",
    "connector_catalog_global": "Panasa global connector templates (SELECT only, no tenant data)",
    "operator_signing_keys": "K-2a signing-key status (no tenant data; written only by "
    "security-administration functions; the Factory reads it before signing)",
}
WRITE_PRIVILEGES = {"INSERT", "UPDATE", "DELETE", "TRUNCATE", "REFERENCES", "TRIGGER"}


async def _catalogue(database: ProvisionedDatabase) -> dict[str, Any]:
    ops = await database.connection("panasa_ops")
    try:
        tables = await ops.fetch(
            "SELECT c.relname, c.relrowsecurity AS enabled, c.relforcerowsecurity AS forced "
            "FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace "
            "WHERE n.nspname = 'panasa' AND c.relkind IN ('r', 'p') ORDER BY 1"
        )
        policies = await ops.fetch(
            "SELECT tablename, policyname, permissive, roles::text[] AS roles, cmd, qual, "
            "with_check FROM pg_policies WHERE schemaname = 'panasa' ORDER BY 1, 2"
        )
        # From the ACLs themselves: information_schema.table_privileges only shows grants
        # the CURRENT role takes part in, so it would hide most of them from ops.
        grants = await ops.fetch(
            "SELECT c.relname AS table_name, CASE WHEN a.grantee = 0 THEN 'PUBLIC' "
            "ELSE a.grantee::regrole::text END AS grantee, a.privilege_type "
            "FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace, "
            "aclexplode(coalesce(c.relacl, acldefault('r', c.relowner))) a "
            "WHERE n.nspname = 'panasa' AND c.relkind IN ('r', 'p') ORDER BY 1, 2, 3"
        )
        functions = await ops.fetch(
            "SELECT p.proname, p.prosecdef AS definer, p.proconfig AS config, "
            "has_function_privilege('public', p.oid, 'EXECUTE') AS public_execute, "
            "pg_get_function_identity_arguments(p.oid) AS args "
            "FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace "
            "WHERE n.nspname = 'panasa' ORDER BY 1"
        )
        roles = await ops.fetch(
            "SELECT r.rolname, r.rolsuper, r.rolbypassrls, r.rolcreaterole, r.rolcreatedb, "
            "r.rolreplication, r.rolcanlogin, r.rolconnlimit, r.rolconfig "
            "FROM pg_roles r WHERE r.rolname LIKE 'pt\\_%' OR r.rolname LIKE 'panasa\\_%' "
            "ORDER BY 1"
        )
        memberships = await ops.fetch(
            "SELECT m.rolname AS member, g.rolname AS grp, a.inherit_option, a.set_option, "
            "a.admin_option FROM pg_auth_members a JOIN pg_roles m ON m.oid = a.member "
            "JOIN pg_roles g ON g.oid = a.roleid WHERE m.rolname LIKE 'pt\\_%' "
            "OR m.rolname LIKE 'panasa\\_%' ORDER BY 1, 2"
        )
    finally:
        await ops.close()
    return {
        "tables": [dict(r) for r in tables],
        "policies": [dict(r) for r in policies],
        "grants": [dict(r) for r in grants],
        "functions": [dict(r) for r in functions],
        "roles": [dict(r) for r in roles],
        "memberships": [dict(r) for r in memberships],
    }


@pytest.fixture(scope="module")
async def catalogue(database: ProvisionedDatabase) -> dict[str, Any]:
    for tenant in ("tenant-a", "tenant-b"):  # tenant login roles exist and are bound
        for workload in ("runtime", "factory"):
            await database.tenant(tenant, workload)
    found = await _catalogue(database)
    target = os.environ.get("PANASA_ISOLATION_EVIDENCE")
    if target:
        text = json.dumps(found, indent=2, default=str)
        await asyncio.to_thread(Path(target).write_text, text, encoding="utf-8")
    return found


def test_every_table_is_global_or_has_forced_row_level_security(
    catalogue: dict[str, Any],
) -> None:
    names = {t["relname"] for t in catalogue["tables"]}
    assert set(GLOBAL_TABLES) <= names
    for table in catalogue["tables"]:
        if table["relname"] in GLOBAL_TABLES:
            continue
        assert table["enabled"] and table["forced"], table["relname"]


def test_grants_are_read_from_the_acls_not_a_filtered_view(catalogue: dict[str, Any]) -> None:
    grantees = {g["grantee"] for g in catalogue["grants"]}
    assert {"panasa_factory", "panasa_runtime", "panasa_migrator"} <= grantees
    assert len(catalogue["grants"]) > 100


def test_global_tables_are_never_writable_by_applications(catalogue: dict[str, Any]) -> None:
    readable = {("schema_migrations", g) for g in APP_GROUPS} | {
        ("connector_catalog_global", "panasa_factory"),
        ("operator_signing_keys", "panasa_factory"),
    }
    for grant in catalogue["grants"]:
        if grant["table_name"] in GLOBAL_TABLES and grant["grantee"] in APP_GROUPS:
            assert grant["privilege_type"] == "SELECT", grant
            assert (grant["table_name"], grant["grantee"]) in readable, grant
    applications = {g["grantee"] for g in catalogue["grants"] if g["table_name"] == "tenant_roles"}
    assert not applications & set(APP_GROUPS)


def test_every_application_policy_binds_rows_to_the_authenticated_login(
    catalogue: dict[str, Any],
) -> None:
    usable = [
        p
        for p in catalogue["policies"]
        if p["permissive"] == "PERMISSIVE" and set(p["roles"]) & set(APP_GROUPS)
    ]
    assert usable
    for policy in usable:
        for clause in ("qual", "with_check"):
            text = policy[clause] or ""
            if policy["cmd"] == "SELECT" and clause == "with_check":
                continue
            if policy["cmd"] == "INSERT" and clause == "qual":
                continue  # an INSERT policy has only WITH CHECK (0022 relay)
            assert "session_tenant()" in text, (policy["tablename"], policy["policyname"], clause)
            assert "current_setting('app.tenant_id'" in text, (policy["tablename"], clause)
    # every tenant table an application can touch has such a policy
    touched = {
        g["table_name"]
        for g in catalogue["grants"]
        if g["grantee"] in APP_GROUPS and g["table_name"] not in GLOBAL_TABLES
    }
    assert touched <= {p["tablename"] for p in usable}


def test_no_privilege_goes_to_public_or_directly_to_a_tenant_login(
    catalogue: dict[str, Any],
) -> None:
    for grant in catalogue["grants"]:
        assert grant["grantee"] != "PUBLIC", grant
        assert not grant["grantee"].startswith("pt_"), grant
    for grant in catalogue["grants"]:
        if grant["grantee"] == "panasa_ops":
            assert grant["privilege_type"] not in WRITE_PRIVILEGES, grant


def test_security_definer_functions_pin_search_path_and_refuse_public(
    catalogue: dict[str, Any],
) -> None:
    definers = [f for f in catalogue["functions"] if f["definer"]]
    assert {f["proname"] for f in definers} >= {"session_tenant", "append_audit_event"}
    for function in definers:
        assert any(c.startswith("search_path=") for c in function["config"] or []), function
        assert not function["public_execute"], function["proname"]


def test_tenant_logins_are_plain_limited_and_cannot_assume_their_group(
    catalogue: dict[str, Any],
) -> None:
    tenants = [r for r in catalogue["roles"] if r["rolname"].startswith("pt_")]
    assert tenants
    for role in tenants:
        assert role["rolcanlogin"]
        assert not any(
            role[a]
            for a in ("rolsuper", "rolbypassrls", "rolcreaterole", "rolcreatedb", "rolreplication")
        ), role["rolname"]
        workload = role["rolname"].rsplit("_", 1)[1]  # factory | runtime | decider | relay
        assert role["rolconnlimit"] == CONNECTIONS[workload], role["rolname"]
        config = " ".join(role["rolconfig"] or [])
        assert "statement_timeout=" in config and "idle_in_transaction_session_timeout=" in config
        memberships = [m for m in catalogue["memberships"] if m["member"] == role["rolname"]]
        assert [(m["grp"], m["set_option"], m["admin_option"]) for m in memberships] == [
            (GROUP[workload], False, False)
        ], role["rolname"]
        assert memberships[0]["inherit_option"] is True


# --- session settings cannot widen access ---------------------------------------------------


@pytest.mark.parametrize(
    "statement",
    [
        "SET row_security = off",
        "SET LOCAL row_security = off",
    ],
)
async def test_turning_row_security_off_is_refused_not_bypassed(
    database: ProvisionedDatabase, statement: str
) -> None:
    connection = await database.tenant_connection("tenant-a", "runtime")
    try:
        async with connection.transaction():
            await connection.execute(
                "SELECT set_config('app.tenant_id', 'tenant-b', true)"
            )  # spoofed context, too
            await connection.execute(statement)
            with pytest.raises(asyncpg.InsufficientPrivilegeError, match="row-level security"):
                await connection.fetch("SELECT * FROM panasa.checkpoints")
    finally:
        await connection.close()


async def test_role_and_identity_resets_do_not_change_the_bound_tenant(
    database: ProvisionedDatabase,
) -> None:
    connection = await database.tenant_connection("tenant-a", "runtime")
    try:
        for statement in ("RESET ROLE", "SET ROLE NONE", "RESET SESSION AUTHORIZATION"):
            await connection.execute(statement)
            assert await connection.fetchval("SELECT panasa.session_tenant()") == "tenant-a"
    finally:
        await connection.close()


# --- credential lifecycle ---------------------------------------------------------------------


async def _login(database: ProvisionedDatabase, role: str, password: str) -> Any:
    return await connect(
        database.settings("panasa_ops").with_user(role, password), application_name="lifecycle"
    )


async def test_rotation_unbinding_and_deprovisioning(database: ProvisionedDatabase) -> None:
    tenant = "tenant-lc-" + secrets.token_hex(4)  # throwaway: never shared with other suites
    role = role_name(tenant, "runtime")
    provisioner = await database.connection("panasa_provisioner")
    try:
        first = await provision(provisioner, tenant, "runtime")
        session = await _login(database, role, first.password)
        second = await provision(provisioner, tenant, "runtime")  # rotation
        assert second.password != first.password
        with pytest.raises(asyncpg.InvalidPasswordError):
            await _login(database, role, first.password)  # the old password is dead at once
        fresh = await _login(database, role, second.password)
        assert await fresh.fetchval("SELECT panasa.session_tenant()") == tenant
        # an existing session keeps its binding until it is ended (documented: terminate)
        assert await session.fetchval("SELECT panasa.session_tenant()") == tenant
        await fresh.close()
        await session.close()

        await deprovision(provisioner, tenant, "runtime")  # unbind + drop
        with pytest.raises(asyncpg.InvalidAuthorizationSpecificationError):
            await _login(database, role, second.password)
    finally:
        await provisioner.close()
    ops = await database.connection("panasa_ops")
    try:
        assert await ops.fetchval("SELECT count(*) FROM pg_roles WHERE rolname = $1", role) == 0
        assert (
            await ops.fetchval(
                "SELECT count(*) FROM panasa.tenant_roles WHERE role_name = $1", role
            )
            == 0
        )
    finally:
        await ops.close()


def test_the_provisioner_controls_sessions_but_holds_no_data_access(
    catalogue: dict[str, Any],
) -> None:
    held = {
        (m["grp"], m["inherit_option"], m["set_option"], m["admin_option"])
        for m in catalogue["memberships"]
        if m["member"] == "panasa_provisioner"
    }
    # end tenant sessions and read session state (watchdog, rotation, deprovisioning);
    # administer the workload groups without inheriting or assuming them
    assert {(g, True, True, False) for g in ("pg_signal_backend", "pg_read_all_stats")} <= held
    assert ("panasa_factory", False, False, True) in held
    assert ("panasa_runtime", False, False, True) in held
    assert not any(g in ("pg_read_all_data", "pg_write_all_data") for g, *_ in held)
    assert not any(g["grantee"] == "panasa_provisioner" for g in catalogue["grants"])
