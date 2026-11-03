"""The DRAFT global contract (``proposed/0019_decision_authority_contract.sql``), applied ONLY
to throwaway databases. Not applied anywhere else: it awaits separate approval.

* Requirement 7: the switch cannot activate until EVERY tenant has a valid Decision Authority
  path (enforced; a usable decider login; a heartbeat from it in the last 5 minutes) and an
  active signing key exists. Each missing condition refuses, naming the tenant.
* After it: the general runtime credential has no remaining route to a decision, a
  resolution, decision evidence, nonces or review grants (adversarial raw SQL); the runtime
  still latches expiries and claims decided reviews; the Decision Authority still decides; a
  new tenant fails closed; downgrades are refused.
* Requirement 8: every historical decision, resolution, evidence row, enforcement record and
  audit event is identical before and after, and after the reviewed rollback, which is
  fail-safe (enforced tenants stay protected by the per-tenant guards)."""

import secrets
import uuid
from collections.abc import AsyncIterator
from pathlib import Path
from typing import Any, Final

import asyncpg
import pytest
from panasa_runtime_core.contracts import HITLRequest, ReviewKind, ReviewStatus
from panasa_runtime_core.contracts.operator_assertion import (
    DecisionAuthorityRequiredError,
    OperatorAction,
)
from panasa_runtime_core.testing.builders import make_call, make_ctx

from panasa_providers_postgres.decision_authority import DecisionAuthorityStore
from panasa_providers_postgres.migrations import Migration, MigrationError, bundled, migrate
from panasa_providers_postgres.operator_identity import TenantNotEnabledError
from panasa_providers_postgres.pools import tenant_tx
from panasa_providers_postgres.runtime_stores import PgHITLProvider
from tests.assertion_signing import ISSUER, KID
from tests.conftest import (
    ProvisionedDatabase,
    create_database,
    drop_database,
    security_admin,
)
from tests.operator_identity_helpers import grant, operator
from tests.test_runtime_stores import tenant_pools

SOURCE: Final = Path(__file__).resolve().parents[1] / "src" / "panasa_providers_postgres"
# Both are PROPOSED (unbundled, awaiting CT-3 and CT-1): applied here to throwaway databases.
HEARTBEAT: Final = Migration(
    18,
    "decision_authority_heartbeat",
    (SOURCE / "proposed" / "0018_decision_authority_heartbeat.sql")
    .read_text(encoding="utf-8")
    .replace("\r\n", "\n"),
)
CONTRACT: Final = Migration(
    19,
    "decision_authority_contract",
    (SOURCE / "proposed" / "0019_decision_authority_contract.sql")
    .read_text(encoding="utf-8")
    .replace("\r\n", "\n"),
)
ROLLBACK: Final = SOURCE / "rollback" / "d16c_db_0019_rollback.sql"
AGENT, VERSION, REVIEWER = "agent-a", 1, "reviewer-contract"
SET_STATE: Final = "SELECT panasa.set_decision_enforcement($1, $2, $3)"
REASON: Final = "contract readiness in the test"


@pytest.fixture
async def db() -> AsyncIterator[ProvisionedDatabase]:
    """A throwaway database for each test: a contract cannot be un-recorded."""
    database = await create_database()
    migrator = await database.connection("panasa_migrator")
    try:
        await migrate(migrator, [*bundled(), HEARTBEAT])  # the proposed 0018
    finally:
        await migrator.close()
    await security_admin(database, "SELECT panasa.register_signing_key($1, $2)", ISSUER, KID)
    yield database
    await drop_database(database)


def _tenant() -> str:
    return "tenant-c-" + secrets.token_hex(4)


async def _review(database: ProvisionedDatabase, tenant: str) -> tuple[str, str]:
    run = "run-" + uuid.uuid4().hex[:8]
    pools = tenant_pools(database)
    try:
        review = await PgHITLProvider(pools, tenant, AGENT, version=VERSION).request_review(
            HITLRequest(
                security_context=make_ctx(tenant_id=tenant),
                run_id=run,
                kind=ReviewKind.TOOL_APPROVAL,
                trigger_code="tool_approval",
                tool_call=make_call(f"c-{run}", "pay"),
            )
        )
    finally:
        await pools.close()
    return review.review_id, run


async def _beat(database: ProvisionedDatabase, tenant: str) -> None:
    pools = tenant_pools(database, "decider")
    try:
        async with tenant_tx(pools, tenant) as conn:
            await conn.fetchval("SELECT panasa.decision_authority_heartbeat()")
    finally:
        await pools.close()


async def _ready(database: ProvisionedDatabase, tenant: str, *, until: str = "beat") -> None:
    """A tenant with a valid Decision Authority path, or stopped short at ``until``."""
    await grant(database, tenant, REVIEWER, AGENT)
    await _review(database, tenant)  # binds the runtime login
    await database.tenant(tenant, "decider")
    if until == "registered":
        return
    await security_admin(database, SET_STATE, tenant, "authority_enabled", REASON)
    if until == "enabled":
        return
    await security_admin(database, SET_STATE, tenant, "authority_enforced", REASON)
    if until == "enforced":
        return
    await _beat(database, tenant)


async def _apply(database: ProvisionedDatabase) -> None:
    migrator = await database.connection("panasa_migrator")
    try:
        await migrate(migrator, [*bundled(), HEARTBEAT, CONTRACT])
    finally:
        await migrator.close()


async def _admin(database: ProvisionedDatabase, sql: str, *args: Any) -> Any:
    admin = await database.connection("postgres")
    try:
        return await admin.fetch(sql, *args)
    finally:
        await admin.close()


async def _contract_applied(database: ProvisionedDatabase) -> bool:
    rows = await _admin(
        database,
        "SELECT 1 FROM panasa.schema_migrations WHERE name = 'decision_authority_contract'",
    )
    return bool(rows)


async def _fingerprint(database: ProvisionedDatabase) -> dict[str, tuple[int, str]]:
    tables = (
        "reviews",
        "reconciliation_items",
        "operator_decision_evidence",
        "operator_assertion_nonces",
        "decision_enforcement",
        "decision_enforcement_history",
        "legacy_unevidenced_decisions",
        "operator_signing_keys",
        "audit_events",
        "audit_chain_heads",
    )
    found = {}
    for table in tables:
        [row] = await _admin(
            database,
            f"SELECT count(*) AS n, coalesce(md5(string_agg(md5(t::text), '' ORDER BY "
            f"md5(t::text))), '') AS d FROM panasa.{table} t",
        )
        found[table] = (int(row["n"]), str(row["d"]))
    return found


# --- requirement 7: no activation without a valid path for every tenant ------------------


@pytest.mark.parametrize(
    "broken, reason",
    [
        ("registered", "enforcement is runtime_recorded"),
        ("enabled", "enforcement is authority_enabled"),
        ("enforced", "no decision-authority heartbeat in the last 5 minutes"),
        ("stale", "no decision-authority heartbeat in the last 5 minutes"),
        ("nologin", "no usable decision-authority login"),
        ("nokey", "no active operator signing key"),
    ],
)
async def test_the_contract_refuses_until_every_tenant_has_a_valid_authority_path(
    db: ProvisionedDatabase, broken: str, reason: str
) -> None:
    ready, other = _tenant(), _tenant()
    await _ready(db, ready)
    await _ready(
        db, other, until=broken if broken in ("registered", "enabled", "enforced") else "beat"
    )
    if broken == "stale":
        await _admin(
            db,
            "UPDATE panasa.decision_authority_heartbeats SET seen_at = clock_timestamp() - "
            "interval '6 minutes' WHERE tenant_id = $1",
            other,
        )
    role, original = None, None
    if broken == "nologin":
        [found] = await _admin(
            db,
            "SELECT r.rolname, r.rolcanlogin FROM panasa.tenant_roles t JOIN pg_roles r ON "
            "r.rolname = t.role_name WHERE t.tenant_id = $1 AND t.kind = 'decider'",
            other,
        )
        role, original = str(found["rolname"]), bool(found["rolcanlogin"])
    try:  # roles are CLUSTER-wide: whatever happens below, the original state comes back
        if role is not None:
            await _admin(db, f"ALTER ROLE {role} NOLOGIN")
        if broken == "nokey":
            await security_admin(
                db, "SELECT panasa.revoke_signing_key($1, $2, $3)", ISSUER, KID, REASON
            )
        before = await _fingerprint(db)
        with pytest.raises(MigrationError) as raised:
            await _apply(db)
    finally:
        if role is not None:
            await _admin(db, f"ALTER ROLE {role} {'LOGIN' if original else 'NOLOGIN'}")
            [restored] = await _admin(
                db, "SELECT rolcanlogin FROM pg_roles WHERE rolname = $1", role
            )
            assert restored["rolcanlogin"] is original
    message = str(raised.value.__cause__ or raised.value)
    assert reason in message
    if broken != "nokey":
        assert other in message and ready not in message  # names exactly who is not ready
    assert not await _contract_applied(db)
    assert await _fingerprint(db) == before  # a refused contract changes nothing


async def test_the_contract_applies_once_every_tenant_is_ready(db: ProvisionedDatabase) -> None:
    for tenant in (_tenant(), _tenant()):
        await _ready(db, tenant)
    await _apply(db)
    assert await _contract_applied(db)
    [constraint] = await _admin(
        db,
        "SELECT convalidated FROM pg_constraint WHERE conname = 'reviews_decision_complete'",
    )
    assert constraint["convalidated"]  # no legacy violators here: validated


# --- after the contract: adversarial raw SQL with the runtime credential -------------------


@pytest.fixture
async def contracted(db: ProvisionedDatabase) -> AsyncIterator[tuple[ProvisionedDatabase, str]]:
    tenant = _tenant()
    await _ready(db, tenant)
    yield db, tenant


async def _runtime_sql(database: ProvisionedDatabase, tenant: str, sql: str, *args: Any) -> Any:
    pools = tenant_pools(database)
    try:
        async with tenant_tx(pools, tenant) as conn:
            return await conn.execute(sql, *args)
    finally:
        await pools.close()


@pytest.mark.parametrize(
    "sql, error",
    [
        ("UPDATE panasa.reviews SET decided_by = 'x' WHERE review_id = $1", "privilege"),
        ("UPDATE panasa.reviews SET decision_token = 'x' WHERE review_id = $1", "privilege"),
        ("UPDATE panasa.reviews SET status = 'approved' WHERE review_id = $1", "check"),
        (
            "UPDATE panasa.reviews SET status = 'approved', decided_at = now() WHERE "
            "review_id = $1",
            "check",
        ),
        (
            "UPDATE panasa.reconciliation_items SET resolution = 'executed' WHERE item_id = $1",
            "privilege",
        ),
        (
            "UPDATE panasa.reconciliation_items SET resolved_by = 'x' WHERE item_id = $1",
            "privilege",
        ),
        (
            "INSERT INTO panasa.operator_decision_evidence (tenant_id, agent_id, issuer, nonce, "
            "action, resource, subject, decision, key_id, assertion) SELECT tenant_id, agent_id, "
            "'i', 'n123456789abcdefgh', 'hitl.decide', $1, 'x', 'approved', 'k', 'pa1.a.b' "
            "FROM panasa.reviews WHERE review_id = $1",
            "privilege",
        ),
        (
            "INSERT INTO panasa.operator_assertion_nonces (tenant_id, issuer, nonce, agent_id, "
            "subject, action, resource, expires_at, request_token) SELECT tenant_id, 'i', "
            "'n123456789abcdefgh', agent_id, 'x', 'hitl.decide', $1, now(), "
            "'0123456789abcdef0123456789abcdef' FROM panasa.reviews WHERE review_id = $1",
            "privilege",
        ),
        ("DELETE FROM panasa.operator_assertion_nonces WHERE resource = $1", "privilege"),
        ("SELECT count(*) FROM panasa.review_grants WHERE agent_id <> $1", "privilege"),
    ],
)
async def test_after_the_contract_the_runtime_credential_has_no_decision_route(
    contracted: tuple[ProvisionedDatabase, str], sql: str, error: str
) -> None:
    database, tenant = contracted
    review_id, _ = await _review(database, tenant)
    await _apply(database)
    expected = (
        asyncpg.InsufficientPrivilegeError if error == "privilege" else asyncpg.CheckViolationError
    )
    with pytest.raises(expected):
        await _runtime_sql(database, tenant, sql, review_id)


async def test_after_the_contract_the_runtime_still_runs_and_the_authority_still_decides(
    contracted: tuple[ProvisionedDatabase, str],
) -> None:
    database, tenant = contracted
    decided_id, decided_run = await _review(database, tenant)
    latched_id, _ = await _review(database, tenant)
    refused_id, refused_run = await _review(database, tenant)
    before = await _fingerprint(database)
    await _apply(database)
    after = await _fingerprint(database)
    assert after == before  # requirement 8: every record identical
    # the Decision Authority decides
    decider = tenant_pools(database, "decider")
    try:
        store = DecisionAuthorityStore(decider, tenant)
        binding = await store.review_binding(AGENT, decided_id)
        assert binding is not None
        op = operator(
            REVIEWER,
            decided_id,
            "approved",
            action=OperatorAction.HITL_DECIDE,
            tenant=tenant,
            agent=AGENT,
            run=decided_run,
            tool="pay",
        )
        assert await store.decide(AGENT, decided_id, ReviewStatus.APPROVED, op, binding)
    finally:
        await decider.close()
    runtime = tenant_pools(database)
    try:
        hitl = PgHITLProvider(runtime, tenant, AGENT, version=VERSION)
        assert await hitl.claim_resume(decided_id, make_ctx(tenant_id=tenant))  # still claims
        await _runtime_sql(  # still latches an expiry
            database,
            tenant,
            "UPDATE panasa.reviews SET status = 'timed_out', decided_at = now() WHERE "
            "review_id = $1",
            latched_id,
        )
        with pytest.raises(DecisionAuthorityRequiredError):  # its own decision path refuses
            await hitl.decide_verified(
                refused_id,
                ReviewStatus.APPROVED,
                operator(
                    REVIEWER,
                    refused_id,
                    "approved",
                    action=OperatorAction.HITL_DECIDE,
                    tenant=tenant,
                    agent=AGENT,
                    run=refused_run,
                    tool="pay",
                ),
                VERSION,
            )
    finally:
        await runtime.close()


async def test_after_the_contract_a_new_tenant_fails_closed_and_downgrades_are_refused(
    contracted: tuple[ProvisionedDatabase, str],
) -> None:
    database, _ = contracted
    await _apply(database)
    late = _tenant()
    await grant(database, late, REVIEWER, AGENT)
    review_id, run = await _review(database, late)
    await database.tenant(late, "decider")
    op = operator(
        REVIEWER,
        review_id,
        "approved",
        action=OperatorAction.HITL_DECIDE,
        tenant=late,
        agent=AGENT,
        run=run,
        tool="pay",
    )
    runtime = tenant_pools(database)
    try:  # the runtime cannot decide even for a runtime_recorded tenant now
        with pytest.raises(asyncpg.InsufficientPrivilegeError):
            await PgHITLProvider(runtime, late, AGENT, version=VERSION).decide_verified(
                review_id, ReviewStatus.APPROVED, op, VERSION
            )
    finally:
        await runtime.close()
    decider = tenant_pools(database, "decider")
    try:  # nor can its Decision Authority until security administration enables it
        store = DecisionAuthorityStore(decider, late)
        binding = await store.review_binding(AGENT, review_id)
        assert binding is not None
        with pytest.raises(TenantNotEnabledError):
            await store.decide(AGENT, review_id, ReviewStatus.APPROVED, op, binding)
    finally:
        await decider.close()
    await security_admin(database, SET_STATE, late, "authority_enabled", REASON)
    with pytest.raises(asyncpg.CheckViolationError, match="contract migration is applied"):
        await security_admin(database, SET_STATE, late, "runtime_recorded", REASON)


# --- rollback: fail-safe and preserving -----------------------------------------------------


async def test_the_rollback_restores_privileges_but_enforced_tenants_stay_protected(
    contracted: tuple[ProvisionedDatabase, str],
) -> None:
    database, tenant = contracted
    review_id, _ = await _review(database, tenant)
    await _apply(database)
    before = await _fingerprint(database)
    migrator = await database.connection("panasa_migrator")
    try:
        async with migrator.transaction():
            await migrator.execute(ROLLBACK.read_text(encoding="utf-8"))
    finally:
        await migrator.close()
    assert await _fingerprint(database) == before
    [granted] = await _admin(
        database,
        "SELECT has_column_privilege('panasa_runtime', 'panasa.reviews', 'decided_by', "
        "'UPDATE') AS p",
    )
    assert granted["p"]  # the 0018 privileges are back
    with pytest.raises(asyncpg.PostgresError, match="decision_authority_required"):
        await _runtime_sql(  # ...but the enforced tenant's guard still refuses (PD001)
            database,
            tenant,
            "UPDATE panasa.reviews SET status = 'approved', decided_at = now(), "
            "decision_token = 'x', decided_by = 'x' WHERE review_id = $1",
            review_id,
        )
    with pytest.raises(asyncpg.CheckViolationError):  # still terminal, ledger kept
        await security_admin(database, SET_STATE, tenant, "runtime_recorded", REASON)


# --- the heartbeat itself -------------------------------------------------------------------


@pytest.mark.parametrize("workload", ["runtime", "factory"])
async def test_only_a_decider_login_records_a_heartbeat(
    db: ProvisionedDatabase, workload: str
) -> None:
    tenant = _tenant()
    await _review(db, tenant)
    pools = tenant_pools(db, workload)
    try:
        with pytest.raises(asyncpg.InsufficientPrivilegeError):
            async with tenant_tx(pools, tenant) as conn:
                await conn.fetchval("SELECT panasa.decision_authority_heartbeat()")
        with pytest.raises(asyncpg.InsufficientPrivilegeError):
            async with tenant_tx(pools, tenant) as conn:
                await conn.execute(
                    "INSERT INTO panasa.decision_authority_heartbeats (tenant_id, login) "
                    "VALUES ($1, 'x')",
                    tenant,
                )
    finally:
        await pools.close()
    await db.tenant(tenant, "decider")
    await _beat(db, tenant)
    [row] = await _admin(
        db,
        "SELECT login, clock_timestamp() - seen_at < interval '1 minute' AS fresh FROM "
        "panasa.decision_authority_heartbeats WHERE tenant_id = $1",
        tenant,
    )
    assert row["fresh"] and str(row["login"]).endswith("_decider")
