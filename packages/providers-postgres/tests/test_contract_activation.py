"""Controlled activation of the bundled, GATED global contract (0019), D16-C 2026-11-06.

Only on DISPOSABLE databases created and dropped here (never a shared, staging, customer or
production database), through the real ``panasa-db`` CLI as an operator would run it:

* a CLEAN database: routine migration, refused activation (no signing key), key registered,
  readiness, activation;
* a POPULATED database with representative history: pre-0014 unevidenced decisions and
  resolutions, runtime-recorded decisions with evidence, Decision-Authority decisions after
  cut-over, three tenants. Readiness is checked (refused while one tenant has no heartbeat),
  then the contract is activated; the runtime role's privileges are diffed; every record and
  tenant isolation are compared before and after; the ordinary application rollback runs.

With ``PANASA_ACTIVATION_EVIDENCE=<dir>`` each test writes its evidence there as JSON (the
activation report is built from it). The emergency privilege-restoring script is never run."""

import hashlib
import json
import os
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Final

import asyncpg
import pytest
from panasa_runtime_core.contracts import ReviewStatus
from panasa_runtime_core.contracts.operator_assertion import (
    DecisionAuthorityRequiredError,
    OperatorAction,
)

from panasa_providers_postgres.decision_authority import DecisionAuthorityStore, ItemBinding
from panasa_providers_postgres.migrations import (
    GATED,
    SchemaVersionError,
    bundled,
    migrate,
    routine,
    verify_schema,
)
from panasa_providers_postgres.pools import tenant_tx
from panasa_providers_postgres.runtime_stores import PgHITLProvider
from tests.assertion_signing import ISSUER, KID
from tests.conftest import ProvisionedDatabase, create_database, drop_database, security_admin
from tests.operator_identity_helpers import grant, operator
from tests.test_decision_authority_contract import (
    FORBIDDEN_AFTER_CONTRACT,
    RUNTIME_DEFINER_ALLOWLIST,
    SET_STATE,
    _admin,
    _beat,
    _fingerprint,
    _review,
    _runtime_privileges,
    forbidden,
)
from tests.test_decision_authority_migration import TENANT as LEGACY
from tests.test_decision_authority_migration import _columns_at_0013, _seed
from tests.test_decision_authority_migration import _fingerprint as _legacy_fingerprint
from tests.test_reconciliation_versions import open_item, register_version
from tests.test_runtime_stores import tenant_pools
from tests.test_security_cli import _cli

AGENT, VERSION = "agent-a", 1
REVIEWER: Final = "reviewer-activation"
CONTRACT_NAME: Final = "decision_authority_contract"

# Derived from the release (gated 0019 is skipped by a routine run), so a new routine
# migration does not need every literal updated.
ROUTINE_VERSIONS: Final = [m.version for m in routine()]
# 0024/0025 are gated too (2026-11-12, local only): activating 0019 applies every routine
# migration plus 0019, and the latest applied version is the highest routine one.
ALL_VERSIONS: Final = sorted({*[m.version for m in routine()], 19})
LATEST: Final = max(ALL_VERSIONS)
REASON: Final = "controlled activation validation (disposable database)"
TENANTS: Final = ("tenant-act-1", "tenant-act-2")
EVIDENCE: Final = os.environ.get("PANASA_ACTIVATION_EVIDENCE")


def _record(name: str, data: dict[str, Any]) -> None:
    if EVIDENCE:
        folder = Path(EVIDENCE)
        folder.mkdir(parents=True, exist_ok=True)
        (folder / f"{name}.json").write_text(
            json.dumps(data, indent=2, sort_keys=True, default=str), encoding="utf-8"
        )


def _run(database: ProvisionedDatabase, user: str, *args: str) -> dict[str, Any]:
    done = _cli(database, *args, user=user)
    return {
        "command": " ".join(["panasa-db", *args]),
        "user": user,
        "exit": done.returncode,
        "stdout": done.stdout.strip().splitlines(),
        "stderr": done.stderr.strip().splitlines(),
    }


async def _ledger(database: ProvisionedDatabase) -> list[list[Any]]:
    rows = await _admin(
        database, "SELECT version, name, sha256 FROM panasa.schema_migrations ORDER BY version"
    )
    return [[int(r["version"]), str(r["name"]), str(r["sha256"])] for r in rows]


async def _isolation(database: ProvisionedDatabase, tenants: tuple[str, ...]) -> dict[str, Any]:
    """What each tenant's RUNTIME login sees of every tenant's reviews (row-level security)."""
    seen: dict[str, Any] = {}
    for tenant in tenants:
        pools = tenant_pools(database)
        try:
            async with tenant_tx(pools, tenant) as conn:
                rows = await conn.fetch(
                    "SELECT tenant_id, count(*) AS n FROM panasa.reviews GROUP BY tenant_id"
                )
        finally:
            await pools.close()
        seen[tenant] = {str(r["tenant_id"]): int(r["n"]) for r in rows}
    return seen


def _contract_checksum() -> dict[str, str]:
    [contract] = [m for m in bundled() if m.version == 19]
    path = (
        Path(__file__).resolve().parents[1]
        / "src"
        / "panasa_providers_postgres"
        / "migrations"
        / "0019_decision_authority_contract.sql"
    )
    raw = path.read_bytes()
    return {
        "file": "migrations/0019_decision_authority_contract.sql",
        "sha256_normalised_line_endings": contract.sha256,
        "sha256_bytes_on_disk": hashlib.sha256(raw).hexdigest(),
        "pinned_GATED": GATED[19][1],
        "reviewed_in_commit": "b015097",
    }


# --- a CLEAN disposable database ------------------------------------------------------------


async def test_clean_install_routine_migration_then_explicit_activation() -> None:
    database = await create_database(migrated=False)
    steps: list[dict[str, Any]] = []
    try:
        steps.append(_run(database, "panasa_migrator", "migrate"))
        assert steps[-1]["exit"] == 0
        assert "gated 0019_decision_authority_contract: NOT activated" in steps[-1]["stdout"]
        assert [v for v, _, _ in await _ledger(database)] == ROUTINE_VERSIONS

        steps.append(_run(database, "panasa_migrator", "migrate", "--activate", CONTRACT_NAME))
        assert steps[-1]["exit"] == 2  # its precondition: no active signing key
        assert "0019_decision_authority_contract failed" in "\n".join(steps[-1]["stderr"])
        assert [v for v, _, _ in await _ledger(database)] == ROUTINE_VERSIONS

        steps.append(
            _run(
                database, "panasa_secadmin_login", "register-key", "--issuer", ISSUER, "--kid", KID
            )
        )
        assert steps[-1]["exit"] == 0
        steps.append(_run(database, "panasa_secadmin_login", "readiness"))
        assert steps[-1]["exit"] == 0  # no tenant yet: vacuously ready, as the migration sees it
        assert "contract_precondition=met" in steps[-1]["stdout"]

        steps.append(_run(database, "panasa_migrator", "migrate", "--activate", CONTRACT_NAME))
        assert steps[-1]["exit"] == 0
        assert "gated 0019_decision_authority_contract: activated" in steps[-1]["stdout"]
        steps.append(_run(database, "panasa_migrator", "migrate"))  # routine: a no-op
        assert steps[-1]["exit"] == 0 and steps[-1]["stdout"][0].startswith("applied=[]")
        ledger = await _ledger(database)
        assert [v for v, _, _ in ledger] == ALL_VERSIONS
        assert ledger[18] == [19, CONTRACT_NAME, GATED[19][1]]  # the reviewed checksum
        privileges = await _runtime_privileges(database)
        assert not forbidden(privileges)
        _record(
            "clean_install",
            {"checksum": _contract_checksum(), "steps": steps, "ledger_after": ledger},
        )
    finally:
        await drop_database(database)


# --- a POPULATED disposable database --------------------------------------------------------


async def _decide(database: ProvisionedDatabase, tenant: str, decision: str) -> str:
    """A runtime-recorded decision with evidence (the pre-cut-over path)."""
    review_id, run_id = await _review(database, tenant)
    pools = tenant_pools(database)
    try:
        await PgHITLProvider(pools, tenant, AGENT, version=VERSION).decide_verified(
            review_id,
            ReviewStatus(decision),
            operator(
                REVIEWER,
                review_id,
                decision,
                action=OperatorAction.HITL_DECIDE,
                tenant=tenant,
                agent=AGENT,
                run=run_id,
                tool="pay",
            ),
            VERSION,
        )
    finally:
        await pools.close()
    return review_id


async def _authority_decides(database: ProvisionedDatabase, tenant: str) -> str:
    review_id, run_id = await _review(database, tenant)
    pools = tenant_pools(database, "decider")
    try:
        store = DecisionAuthorityStore(pools, tenant)
        binding = await store.review_binding(AGENT, review_id)
        assert binding is not None
        op = operator(
            REVIEWER,
            review_id,
            "approved",
            action=OperatorAction.HITL_DECIDE,
            tenant=tenant,
            agent=AGENT,
            run=run_id,
            tool="pay",
        )
        assert await store.decide(AGENT, review_id, ReviewStatus.APPROVED, op, binding)
    finally:
        await pools.close()
    return review_id


async def _populate(database: ProvisionedDatabase) -> dict[str, Any]:
    """Representative history, in the order it would have happened."""
    migrator = await database.connection("panasa_migrator")
    admin = await database.connection("postgres")
    try:
        await migrate(migrator, bundled()[:13])  # the schema before decision evidence
        legacy_ids = await _seed(admin)  # pre-0014: unevidenced decisions and resolutions
        legacy_columns = await _columns_at_0013(admin)
        await migrate(migrator)  # routine: 0014-0018, stops before the gated 0019
    finally:
        await migrator.close()
        await admin.close()
    await security_admin(database, "SELECT panasa.register_signing_key($1, $2)", ISSUER, KID)
    history: dict[str, Any] = {"legacy": legacy_ids, "legacy_columns": legacy_columns}
    for tenant in TENANTS:
        await grant(database, tenant, REVIEWER, AGENT)
        history[tenant] = {
            "runtime_approved": await _decide(database, tenant, "approved"),
            "runtime_rejected": await _decide(database, tenant, "rejected"),
            "pending": (await _review(database, tenant))[0],
            # ACT-1: an unknown tool outcome of version 1, opened before activation
            "open_item": (await open_item(database, tenant, AGENT, VERSION))[0],
        }
        await register_version(database, tenant, AGENT, VERSION)
        await database.tenant(tenant, "decider")
        await security_admin(database, SET_STATE, tenant, "authority_enabled", REASON)
        history[tenant]["authority_approved"] = await _authority_decides(database, tenant)
        await security_admin(database, SET_STATE, tenant, "authority_enforced", REASON)
    # the legacy tenant: its logins, cut over (its legacy snapshot is taken here)
    await database.tenant(LEGACY, "runtime")
    await database.tenant(LEGACY, "decider")
    for state in ("authority_enabled", "authority_enforced"):
        await security_admin(database, SET_STATE, LEGACY, state, REASON)
    return history


async def test_populated_database_readiness_activation_preservation_and_rollback() -> None:
    database = await create_database(migrated=False)
    report: dict[str, Any] = {"checksum": _contract_checksum()}
    try:
        history = await _populate(database)
        report["history"] = {k: v for k, v in history.items() if k != "legacy_columns"}
        all_tenants = (*TENANTS, LEGACY)

        # item 4: readiness, refused while ONE tenant has no heartbeat
        for tenant in TENANTS:
            await _beat(database, tenant)
        refused_ready = _run(database, "panasa_secadmin_login", "readiness")
        refused_activation = _run(
            database, "panasa_migrator", "migrate", "--activate", CONTRACT_NAME
        )
        assert refused_ready["exit"] == 4
        assert any(
            f"tenant={LEGACY} " in line and "NOT READY" in line
            for line in (refused_ready["stdout"])
        )
        assert refused_activation["exit"] == 2
        assert "0019_decision_authority_contract failed" in "\n".join(refused_activation["stderr"])
        assert [v for v, _, _ in await _ledger(database)] == ROUTINE_VERSIONS
        await _beat(database, LEGACY)
        ready = _run(database, "panasa_secadmin_login", "readiness")
        assert ready["exit"] == 0 and "contract_precondition=met" in ready["stdout"]
        report["readiness"] = {
            "refused_while_one_tenant_unready": refused_ready,
            "activation_refused_meanwhile": refused_activation,
            "ready": ready,
        }

        # the state before activation
        privileges_before = await _runtime_privileges(database)
        records_before = await _fingerprint(database)
        admin = await database.connection("postgres")
        try:
            legacy_before = await _legacy_fingerprint(admin, history["legacy_columns"])
        finally:
            await admin.close()
        isolation_before = await _isolation(database, all_tenants)

        # activation, as an operator runs it
        activation = _run(database, "panasa_migrator", "migrate", "--activate", CONTRACT_NAME)
        assert activation["exit"] == 0, activation
        assert activation["stdout"][0].startswith("applied=[19]")
        report["activation"] = activation
        report["ledger_after"] = await _ledger(database)
        assert [19, CONTRACT_NAME, GATED[19][1]] in report["ledger_after"]

        # item 5: the runtime role's privileges, diffed
        privileges_after = await _runtime_privileges(database)
        held_before = sorted(forbidden(privileges_before))
        assert not forbidden(privileges_after)
        definers = {o for o, _, p in privileges_after if p == "EXECUTE DEFINER"}
        assert definers <= RUNTIME_DEFINER_ALLOWLIST
        assert privileges_after <= privileges_before  # nothing was GRANTED to the runtime
        report["privileges"] = {
            "forbidden_checked": sorted(FORBIDDEN_AFTER_CONTRACT),
            "forbidden_held_before": held_before,
            "forbidden_held_after": sorted(forbidden(privileges_after)),
            "revoked_by_activation": sorted(privileges_before - privileges_after),
            "granted_by_activation": sorted(privileges_after - privileges_before),
            "runtime_definer_functions_after": sorted(definers),
            "remaining_runtime_privileges_after": sorted(privileges_after),
        }

        # item 8: every record, the pre-0014 history and tenant isolation unchanged
        assert await _fingerprint(database) == records_before
        admin = await database.connection("postgres")
        try:
            assert await _legacy_fingerprint(admin, history["legacy_columns"]) == legacy_before
        finally:
            await admin.close()
        isolation_after = await _isolation(database, all_tenants)
        assert isolation_after == isolation_before
        for tenant, seen in isolation_after.items():
            assert set(seen) <= {tenant}  # a runtime login sees only its own tenant
        report["preservation"] = {
            "records_fingerprint_before": records_before,
            "records_fingerprint_after": await _fingerprint(database),
            "pre_0014_fingerprint_unchanged": True,
            "isolation_before": isolation_before,
            "isolation_after": isolation_after,
        }

        # after activation: the runtime cannot decide; the authority still can
        pending = history[TENANTS[0]]["pending"]
        pools = tenant_pools(database)
        try:
            with pytest.raises((asyncpg.PostgresError, DecisionAuthorityRequiredError)):
                await PgHITLProvider(pools, TENANTS[0], AGENT, version=VERSION).decide_verified(
                    pending,
                    ReviewStatus.APPROVED,
                    operator(
                        REVIEWER,
                        pending,
                        "approved",
                        action=OperatorAction.HITL_DECIDE,
                        tenant=TENANTS[0],
                        agent=AGENT,
                        run="run-unused",
                        tool="pay",
                    ),
                    VERSION,
                )
        finally:
            await pools.close()
        assert await _fingerprint(database) == records_before  # the refusal recorded nothing
        decided_after = await _authority_decides(database, TENANTS[1])

        # ACT-1 after activation: an item opened before activation resolves, bound to the
        # version it ran under, through the Decision Authority's own login
        item = history[TENANTS[0]]["open_item"]
        pools = tenant_pools(database, "decider")
        try:
            store = DecisionAuthorityStore(pools, TENANTS[0])
            binding = await store.item_binding(AGENT, item)
            assert isinstance(binding, ItemBinding) and binding.agent_version == VERSION
            resolved = await store.resolve(
                AGENT,
                item,
                "not_executed",
                operator(
                    REVIEWER,
                    item,
                    "not_executed",
                    action=OperatorAction.RECONCILIATION_RESOLVE,
                    tenant=TENANTS[0],
                    agent=AGENT,
                    run=binding.run_id,
                    tool=binding.tool_name,
                ),
                binding.agent_version,
                datetime.now(UTC),
            )
        finally:
            await pools.close()
        assert resolved
        [row] = await _admin(
            database,
            "SELECT agent_version, resolution, resolved_by FROM panasa.reconciliation_items "
            "WHERE item_id = $1",
            item,
        )
        assert (row["agent_version"], row["resolution"], row["resolved_by"]) == (
            VERSION,
            "not_executed",
            REVIEWER,
        )
        report["reconciliation_after_activation"] = {
            "item": item,
            "binding": {
                "run_id": binding.run_id,
                "tool_name": binding.tool_name,
                "agent_version": binding.agent_version,
            },
            "recorded": dict(row),
        }

        # item 9: the ordinary rollback is an APPLICATION rollback that restores nothing.
        # Releases before 0020 refuse this schema (fail closed); a build of this release starts.
        privileges_now = await _runtime_privileges(database)
        records_now = await _fingerprint(database)
        refused: dict[str, str] = {}
        migrator = await database.connection("panasa_migrator")
        try:
            for name, previous in (
                ("b015097 (0001-0018)", [m for m in bundled() if m.version < 19]),
                ("f6512d6 (0001-0019, 0019 gated)", [m for m in bundled() if m.version < 20]),
                ("b2accf0 (0001-0020)", [m for m in bundled() if m.version < 21]),
            ):
                with pytest.raises(SchemaVersionError) as stopped:
                    await verify_schema(migrator, previous)
                refused[name] = str(stopped.value)
            current_migrate = await migrate(migrator)
            current_version = await verify_schema(migrator)
        finally:
            await migrator.close()
        verify = _run(database, "panasa_migrator", "verify")
        assert current_migrate == [] and current_version == LATEST
        assert verify["exit"] == 0
        assert await _runtime_privileges(database) == privileges_now  # nothing restored
        assert await _fingerprint(database) == records_now
        report["rollback"] = {
            "previous_releases_refused_fail_closed": refused,
            "current_release_migrate_applied": current_migrate,
            "current_release_verify_schema": current_version,
            "current_release_verify": verify,
            "runtime_privileges_unchanged": True,
            "records_unchanged": True,
            "emergency_script_executed": False,
        }
        report["authority_decided_after_activation"] = decided_after
        _record("populated_activation", report)
    finally:
        await drop_database(database)
