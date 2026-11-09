"""R9 (D16-C D-B): the migration AND rollback plan preserve every existing decision, every
resolution, nonce and approval, including records written before migration 0014 (which have
no evidence).

A database is seeded at 0013, before decision evidence existed. Then, checking a hash of
every seeded row (over the 0013 columns) after each step:

1. migrate to the latest release (0014 to 0017);
2. move the tenant to ``authority_enabled``: the legacy snapshot lists EXACTLY the decisions
   and resolutions that predate evidence;
3. downgrade it again (security administration, recorded);
4. apply the reviewed M1 rollback (``rollback/d16c_db_m1_rollback.sql``): the decider loses
   every privilege, the 0014 guards return, and no row is deleted or rewritten.

The rollback also refuses while any tenant is still enabled."""

import uuid
from pathlib import Path
from typing import Any, Final

import asyncpg
import pytest

from panasa_providers_postgres.migrations import bundled, migrate
from panasa_providers_postgres.tenancy import provision, role_name
from tests.conftest import ProvisionedDatabase, role_password

TENANT: Final = "tenant-mig"
AGENT: Final = "agent-a"
ROLLBACK: Final = (
    Path(__file__).resolve().parents[1]
    / "src"
    / "panasa_providers_postgres"
    / "rollback"
    / "d16c_db_m1_rollback.sql"
)
PRESERVED: Final = (
    "reviews",
    "reconciliation_items",
    "operator_assertion_nonces",
    "duplicate_approvals",
    "tool_attempts",
    "business_operations",
)


async def _columns_at_0013(admin: Any) -> dict[str, list[str]]:
    rows = await admin.fetch(
        "SELECT table_name, column_name FROM information_schema.columns WHERE "
        "table_schema = 'panasa' AND table_name = ANY($1::text[]) ORDER BY table_name, "
        "ordinal_position",
        list(PRESERVED),
    )
    columns: dict[str, list[str]] = {}
    for row in rows:
        columns.setdefault(row["table_name"], []).append(row["column_name"])
    return columns


async def _fingerprint(admin: Any, columns: dict[str, list[str]]) -> dict[str, tuple[int, str]]:
    """Row count and an order-independent digest of every row, over the 0013 columns."""
    found = {}
    for table, names in columns.items():
        projection = ", ".join(f'"{n}"' for n in names)
        row = await admin.fetchrow(
            f"SELECT count(*) AS n, coalesce(md5(string_agg(md5(row({projection})::text), "
            f"'' ORDER BY md5(row({projection})::text))), '') AS digest FROM panasa.{table}"
        )
        found[table] = (int(row["n"]), str(row["digest"]))
    return found


async def _seed(admin: Any) -> dict[str, str]:
    """Pre-0014 records, written as the 0013 schema allows (no evidence existed)."""
    ids = {k: f"{k}-{uuid.uuid4().hex[:6]}" for k in ("approved", "rejected", "pending", "timed")}
    for key, status, decided in [
        ("approved", "approved", True),
        ("rejected", "rejected", True),
        ("pending", "pending", False),
        ("timed", "timed_out", False),
    ]:
        await admin.execute(
            "INSERT INTO panasa.reviews (tenant_id, agent_id, review_id, run_id, kind, tool_name, "
            "digest, status, requested_at, expires_at, decided_at, claimed, agent_version, "
            "decided_by, decision_token, requested_by) VALUES ($1, $2, $3, $4, 'tool_approval', "
            "'pay', 'd', $5::text, now(), now() + interval '1 day', CASE WHEN $6::bool OR "
            "$5::text = 'timed_out' THEN now() END, $7::bool, 1, CASE WHEN $6::bool THEN "
            "'reviewer-old' END, CASE WHEN $6::bool THEN $8::text END, 'backend-app')",
            TENANT,
            AGENT,
            ids[key],
            f"run-{key}",
            status,
            decided,
            key == "approved",
            uuid.uuid4().hex,
        )
    ids["item"] = "item-" + uuid.uuid4().hex[:6]
    for item, resolution in [(ids["item"], "executed"), ("item-open-" + ids["item"][-6:], None)]:
        await admin.execute(
            "INSERT INTO panasa.reconciliation_items (tenant_id, agent_id, item_id, kind, run_id, "
            "detected_at, resolution, resolved_by, resolved_at) VALUES ($1, $2, $3, "
            "'tool_outcome_unknown', 'run-item', now(), $4::text, CASE WHEN $4::text IS NOT "
            "NULL THEN 'resolver-old' END, CASE WHEN $4::text IS NOT NULL THEN now() END)",
            TENANT,
            AGENT,
            item,
            resolution,
        )
    await admin.execute(
        "INSERT INTO panasa.operator_assertion_nonces (tenant_id, issuer, nonce, agent_id, "
        "subject, action, resource, expires_at, request_token) VALUES ($1, 'iss', $2, $3, "
        "'reviewer-old', 'hitl.decide', $4, now() + interval '1 minute', $5)",
        TENANT,
        "n" * 24,
        AGENT,
        ids["approved"],
        uuid.uuid4().hex,
    )
    await admin.execute(
        "INSERT INTO panasa.duplicate_approvals (tenant_id, agent_id, approval_id, review_id, "
        "provider, tool_name, operation, business_reference, arguments_digest, approved_by, "
        "approved_at, expires_at) VALUES ($1, $2, $3, $3, 'p', 'pay', 'invoke', $4, $5, "
        "'reviewer-old', now(), now() + interval '1 day')",
        TENANT,
        AGENT,
        ids["approved"],
        "br1-" + "a" * 64,
        "sha256:" + "b" * 64,
    )
    return ids


async def _secadmin(database: ProvisionedDatabase, sql: str, *args: Any) -> Any:
    connection = await database.connection("panasa_secadmin_login")
    try:
        return await connection.fetchval(sql, *args)
    finally:
        await connection.close()


async def test_migration_cut_over_downgrade_and_rollback_preserve_every_record(
    fresh_database: ProvisionedDatabase,
) -> None:
    release = bundled()
    migrator = await fresh_database.connection("panasa_migrator")
    admin = await fresh_database.connection("postgres")  # the superuser sees every row
    try:
        await migrate(migrator, release[:13])
        ids = await _seed(admin)
        columns = await _columns_at_0013(admin)
        before = await _fingerprint(admin, columns)
        assert before["reviews"][0] == 4 and before["reconciliation_items"][0] == 2

        await migrate(migrator, release)  # 0014 .. 0017
        assert await _fingerprint(admin, columns) == before

        provisioner = await fresh_database.connection("panasa_provisioner")
        try:
            for workload in ("runtime", "decider"):
                await provision(
                    provisioner,
                    TENANT,
                    workload,  # type: ignore[arg-type]
                    password=role_password(role_name(TENANT, workload)),  # type: ignore[arg-type]
                )
        finally:
            await provisioner.close()
        await _secadmin(
            fresh_database,
            "SELECT panasa.set_decision_enforcement($1, 'authority_enabled', $2)",
            TENANT,
            "cut-over in the preservation test",
        )
        legacy = await admin.fetch(
            "SELECT action, resource FROM panasa.legacy_unevidenced_decisions WHERE "
            "tenant_id = $1 ORDER BY action, resource",
            TENANT,
        )
        assert [(r["action"], r["resource"]) for r in legacy] == sorted(
            [
                ("hitl.decide", ids["approved"]),
                ("hitl.decide", ids["rejected"]),
                ("reconciliation.resolve", ids["item"]),
            ]
        )
        assert await _fingerprint(admin, columns) == before

        # the rollback refuses while a tenant is enabled
        with pytest.raises(asyncpg.CheckViolationError, match="downgrade every tenant"):
            await migrator.execute(ROLLBACK.read_text(encoding="utf-8"))

        await _secadmin(
            fresh_database,
            "SELECT panasa.set_decision_enforcement($1, 'runtime_recorded', $2)",
            TENANT,
            "rollback drill in the preservation test",
        )
        assert await _fingerprint(admin, columns) == before

        async with migrator.transaction():
            await migrator.execute(ROLLBACK.read_text(encoding="utf-8"))
        assert await _fingerprint(admin, columns) == before
        # the record of the cut-over is kept; the decider holds nothing any more
        assert (
            await admin.fetchval(
                "SELECT count(*) FROM panasa.decision_enforcement_history WHERE tenant_id = $1",
                TENANT,
            )
            == 2
        )
        assert len(legacy) == await admin.fetchval(
            "SELECT count(*) FROM panasa.legacy_unevidenced_decisions WHERE tenant_id = $1",
            TENANT,
        )
        rights = await admin.fetchval(
            "SELECT count(*) FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace, "
            "unnest(ARRAY['SELECT', 'INSERT', 'UPDATE', 'DELETE']) p WHERE n.nspname = 'panasa' "
            "AND c.relkind = 'r' AND has_table_privilege('panasa_decider', c.oid, p)"
        )
        assert rights == 0
        # and nothing narrower either: no column grant, no function, no policy (a table-level
        # check alone missed the decider rights later migrations added; 2026-11-09)
        columns = await admin.fetchval(
            "SELECT count(*) FROM pg_attribute t JOIN pg_class c ON c.oid = t.attrelid "
            "JOIN pg_namespace n ON n.oid = c.relnamespace, aclexplode(t.attacl) a "
            "WHERE n.nspname = 'panasa' AND a.grantee = 'panasa_decider'::regrole"
        )
        functions = await admin.fetchval(
            "SELECT count(*) FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace, "
            "aclexplode(p.proacl) a WHERE n.nspname = 'panasa' "
            "AND a.grantee = 'panasa_decider'::regrole"
        )
        policies = await admin.fetchval(
            "SELECT count(*) FROM pg_policies WHERE schemaname = 'panasa' "
            "AND 'panasa_decider' = ANY (roles)"
        )
        assert (columns, functions, policies) == (0, 0, 0)
    finally:
        await admin.close()
        await migrator.close()
