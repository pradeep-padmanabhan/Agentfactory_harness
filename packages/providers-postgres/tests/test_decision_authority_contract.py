"""The global contract (``migrations/0019_decision_authority_contract.sql``: bundled and GATED,
so only an explicit activation applies it), activated ONLY on throwaway databases here.

* Requirement 7 / CT-3: the switch cannot activate until EVERY tenant has a valid Decision
  Authority path (enforced; a usable decider login; a heartbeat FROM that login in the last
  300 s of database time) and an active signing key exists. Each missing condition refuses,
  naming the tenant; readiness is security-administration-only.
* CT-1: after it the general runtime credential has no remaining route to a decision, a
  resolution, decision evidence, nonces or review grants (catalog inventory and adversarial
  raw SQL) and cannot borrow another identity; it still latches expiries and claims decided
  reviews; the Decision Authority still decides; a new tenant fails closed; downgrades are
  refused.
* CT-2: the ordinary rollback is an APPLICATION rollback that keeps every restrictive
  privilege; the privilege-restoring script is a separate, UNAPPROVED emergency script that
  is never executed here: its guard is checked statically and run alone.
* Requirement 8: every historical decision, resolution, evidence row, enforcement record and
  audit event is identical before and after each of these."""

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
from panasa_providers_postgres.migrations import (
    FORWARD_COMPATIBLE,
    GATED,
    MigrationChecksumError,
    MigrationError,
    SchemaVersionError,
    bundled,
    migrate,
    routine,
    verify_schema,
)
from panasa_providers_postgres.operator_identity import TenantNotEnabledError
from panasa_providers_postgres.pools import tenant_tx
from panasa_providers_postgres.runtime_stores import PgHITLProvider
from panasa_providers_postgres.tool_journal import PgReconciliation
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
# 0019 is BUNDLED and GATED (2026-11-06): only an explicit activation applies it; these tests
# activate it on throwaway databases. PREVIOUS is b015097 (0001-0018, 0019 pinned forward-
# compatible): since 0020 (ACT-1) it, like f6512d6, refuses a database that has 0020.
[CONTRACT] = [m for m in bundled() if m.version == 19]
PREVIOUS: Final = [m for m in bundled() if m.version < 19]
EMERGENCY: Final = SOURCE / "emergency_unapproved" / "d16c_db_0019_privilege_restore_UNAPPROVED.sql"
AGENT, VERSION, REVIEWER = "agent-a", 1, "reviewer-contract"
SET_STATE: Final = "SELECT panasa.set_decision_enforcement($1, $2, $3)"
REASON: Final = "contract readiness in the test"


@pytest.fixture
async def db() -> AsyncIterator[ProvisionedDatabase]:
    """A throwaway database for each test: a contract cannot be un-recorded."""
    database = await create_database()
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
        await migrate(migrator, activate={CONTRACT.name})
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
        ("enforced", "no decision-authority heartbeat in the last 300 seconds"),
        ("stale", "no decision-authority heartbeat in the last 300 seconds"),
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


# --- CT-1: the runtime's remaining privileges, and identity isolation ----------------------


async def _runtime_privileges(database: ProvisionedDatabase) -> set[tuple[str, str, str]]:
    """Every privilege the general runtime role holds in schema panasa: (object, column or
    '', privilege), from the catalog ACLs, plus EXECUTE on SECURITY DEFINER functions."""
    rows = await _admin(
        database,
        """
        SELECT c.relname::text AS obj, '' AS col, a.privilege_type AS priv
        FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace,
             aclexplode(c.relacl) a
        WHERE n.nspname = 'panasa' AND a.grantee = 'panasa_runtime'::regrole
        UNION
        SELECT c.relname::text, t.attname::text, a.privilege_type
        FROM pg_attribute t JOIN pg_class c ON c.oid = t.attrelid
             JOIN pg_namespace n ON n.oid = c.relnamespace, aclexplode(t.attacl) a
        WHERE n.nspname = 'panasa' AND a.grantee = 'panasa_runtime'::regrole
        UNION
        SELECT p.proname || '(' || pg_get_function_identity_arguments(p.oid) || ')', '',
               'EXECUTE DEFINER'
        FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace
        WHERE n.nspname = 'panasa' AND p.prosecdef
          AND has_function_privilege('panasa_runtime', p.oid, 'EXECUTE')
        """,
    )
    return {(str(r["obj"]), str(r["col"]), str(r["priv"])) for r in rows}


# What the runtime must NEVER hold once the contract applies (CT-1): each is a route to
# recording a decision or resolution, to decision evidence, or to cleaning up its proof.
FORBIDDEN_AFTER_CONTRACT: Final = {
    ("reviews", "", "UPDATE"),
    ("reviews", "decided_by", "UPDATE"),
    ("reviews", "decision_token", "UPDATE"),
    ("reconciliation_items", "", "UPDATE"),
    ("reconciliation_items", "resolution", "UPDATE"),
    ("reconciliation_items", "resolved_by", "UPDATE"),
    ("reconciliation_items", "resolved_at", "UPDATE"),
    ("operator_decision_evidence", "", "INSERT"),
    ("operator_decision_evidence", "", "UPDATE"),
    ("operator_decision_evidence", "", "DELETE"),
    ("operator_assertion_nonces", "", "INSERT"),
    ("operator_assertion_nonces", "", "UPDATE"),
    ("operator_assertion_nonces", "", "DELETE"),
    ("review_grants", "", "SELECT"),
    ("review_grants", "user_id", "SELECT"),
    ("decision_enforcement", "", "INSERT"),
    ("decision_enforcement", "", "UPDATE"),
    ("operator_signing_keys", "", "INSERT"),
    ("operator_signing_keys", "", "UPDATE"),
    ("decision_authority_heartbeats", "", "INSERT"),
    ("decision_authority_heartbeats", "", "UPDATE"),
}


def forbidden(held: set[tuple[str, str, str]]) -> set[tuple[str, str, str]]:
    """The forbidden privileges among ``held``. For a table that is forbidden as a whole, a
    table-level entry (column ``''``) also matches the same privilege on ANY column of it: a
    column grant is the same route (found 2026-11-07: the runtime's evidence INSERT was
    column-level). ``reviews`` and ``reconciliation_items`` keep legitimate column UPDATEs
    (status, claim, lookup); their decision columns are listed one by one."""
    partial = {"reviews", "reconciliation_items"}
    tables = {(t, p) for t, c, p in FORBIDDEN_AFTER_CONTRACT if c == "" and t not in partial}
    return {
        (t, c, p) for t, c, p in held if (t, c, p) in FORBIDDEN_AFTER_CONTRACT or (t, p) in tables
    }


# SECURITY DEFINER functions the runtime may still execute after the contract. Each was
# reviewed: none records a decision, a resolution, evidence or a nonce, or changes
# enforcement, keys or heartbeats. Anything new fails this test until reviewed and added.
RUNTIME_DEFINER_ALLOWLIST: Final[frozenset[str]] = frozenset(
    {
        "append_audit_event(event text)",  # appends its own audit events only (hash chain)
        "session_tenant()",  # identity derived from the login, read-only
        "session_workload()",  # identity derived from the login, read-only
        "decision_enforcement_state(p_tenant text)",  # read-only
        "signing_key_status(p_issuer text, p_key_id text)",  # K-2a key status, read-only
    }
)


async def test_after_the_contract_the_runtime_privilege_inventory_has_no_decision_route(
    contracted: tuple[ProvisionedDatabase, str],
) -> None:
    database, _ = contracted
    await _apply(database)
    held = await _runtime_privileges(database)
    assert not forbidden(held), sorted(forbidden(held))
    definers = {obj for obj, _, priv in held if priv == "EXECUTE DEFINER"}
    assert definers <= RUNTIME_DEFINER_ALLOWLIST, sorted(definers - RUNTIME_DEFINER_ALLOWLIST)
    # what remains is the runtime's own work: create reviews, latch an expiry, claim, look up
    assert ("reviews", "status", "UPDATE") in held
    assert ("reviews", "claim_token", "UPDATE") in held
    assert ("reconciliation_items", "lookup_status", "UPDATE") in held


@pytest.mark.parametrize(
    "sql",
    [
        "SET ROLE panasa_decider",
        "SET ROLE panasa_migrator",
        "SET ROLE panasa_secadmin",
        "SET SESSION AUTHORIZATION panasa_migrator",
        "SELECT panasa.decision_authority_heartbeat()",
        "SELECT panasa.set_decision_enforcement($1, 'runtime_recorded', 'x')",
        "SELECT * FROM panasa.decision_authority_readiness()",
        "SELECT panasa.register_signing_key('i', $1)",
    ],
)
async def test_after_the_contract_the_runtime_cannot_borrow_another_identity(
    contracted: tuple[ProvisionedDatabase, str], sql: str
) -> None:
    """Credential isolation: the runtime login cannot become the decider, the owner or
    security administration, nor call their functions; settings never confer identity."""
    database, tenant = contracted
    await _apply(database)
    pools = tenant_pools(database)
    try:
        async with tenant_tx(pools, tenant) as conn:
            await conn.execute("SELECT set_config('app.workload', 'decider', true)")
            with pytest.raises(asyncpg.InsufficientPrivilegeError):
                if "$1" in sql:
                    await conn.execute(sql, tenant)
                else:
                    await conn.execute(sql)
    finally:
        await pools.close()


async def test_after_the_contract_the_runtime_never_prunes_even_for_a_late_tenant(
    contracted: tuple[ProvisionedDatabase, str],
) -> None:
    """A tenant registered after the contract is runtime_recorded, but nonce retention is the
    Decision Authority's alone: the runtime's sweep is a no-op, never a privilege error."""
    database, _ = contracted
    await _apply(database)
    late = _tenant()
    await _review(database, late)
    pools = tenant_pools(database)
    try:
        assert await PgReconciliation(pools, late, AGENT).prune_operator_nonces() == 0
    finally:
        await pools.close()


# --- CT-2: the ordinary rollback keeps the restrictive privileges ---------------------------


def test_the_forward_compatibility_pin_matches_the_proposed_contract() -> None:
    assert FORWARD_COMPATIBLE[19] == GATED[19] == (CONTRACT.name, CONTRACT.sha256)


async def test_the_ordinary_rollback_is_an_application_rollback_that_keeps_privileges(
    contracted: tuple[ProvisionedDatabase, str],
) -> None:
    """After the contract, the ordinary rollback is an APPLICATION rollback that restores
    nothing. Since 0020 (ACT-1) the releases before it (b015097, f6512d6) refuse to start on
    this schema (fail closed); a build of this release starts and its migration job is a
    no-op. The schema, every revoked privilege and every record stay exactly as they are,
    and the runtime still cannot decide."""
    database, tenant = contracted
    review_id, run = await _review(database, tenant)
    await _apply(database)
    privileges, records = await _runtime_privileges(database), await _fingerprint(database)
    migrator = await database.connection("panasa_migrator")
    try:
        for previous in (
            PREVIOUS,
            [m for m in bundled() if m.version < 20],
            [m for m in bundled() if m.version < 21],  # b2accf0: does not know 0021
            [m for m in bundled() if m.version < 22],  # d1ba603/8dec158: no 0022
            [m for m in bundled() if m.version < 23],  # d837522/86fe1b1: no 0023
        ):
            with pytest.raises(SchemaVersionError):
                await verify_schema(migrator, previous)
            with pytest.raises(SchemaVersionError):
                await migrate(migrator, previous)
        assert await migrate(migrator) == []
        # the highest ROUTINE version: 0024/0025 are gated (local only) and not activated
        assert await verify_schema(migrator) == max(m.version for m in routine())
    finally:
        await migrator.close()
    assert await _contract_applied(database)
    assert await _runtime_privileges(database) == privileges
    assert await _fingerprint(database) == records
    runtime = tenant_pools(database)
    try:
        with pytest.raises((asyncpg.PostgresError, DecisionAuthorityRequiredError)):
            await PgHITLProvider(runtime, tenant, AGENT, version=VERSION).decide_verified(
                review_id,
                ReviewStatus.APPROVED,
                operator(
                    REVIEWER,
                    review_id,
                    "approved",
                    action=OperatorAction.HITL_DECIDE,
                    tenant=tenant,
                    agent=AGENT,
                    run=run,
                    tool="pay",
                ),
                VERSION,
            )
    finally:
        await runtime.close()
    assert await _fingerprint(database) == records


async def test_a_release_refuses_a_contract_that_differs_from_the_pinned_one(
    contracted: tuple[ProvisionedDatabase, str],
) -> None:
    """A ledger entry for 0019 whose checksum is not the reviewed one (an altered contract
    applied outside this runner) stops both this release and the previous one."""
    database, _ = contracted
    await _apply(database)
    migrator = await database.connection("panasa_migrator")
    try:
        await migrator.execute(
            "UPDATE panasa.schema_migrations SET sha256 = repeat('0', 64) WHERE version = 19"
        )
        with pytest.raises(MigrationChecksumError):
            await verify_schema(migrator)
        with pytest.raises(SchemaVersionError):
            await verify_schema(migrator, PREVIOUS)
        with pytest.raises(SchemaVersionError):
            await migrate(migrator, PREVIOUS)
    finally:
        await migrator.close()


def test_the_emergency_privilege_restore_is_guarded_before_any_grant() -> None:
    """The privilege-restoring script is NOT executed (2026-11-06 restriction: not even on a
    throwaway database). Statically: its first statement is the approval guard; no GRANT,
    REVOKE, CREATE POLICY or ALTER TABLE precedes it."""
    text = EMERGENCY.read_text(encoding="utf-8")
    body = "\n".join(line for line in text.splitlines() if not line.startswith("--"))
    guard = body.index("DO $guard$")
    for statement in ("GRANT", "REVOKE", "CREATE POLICY", "ALTER TABLE"):
        assert statement not in body[:guard]
    assert "panasa.emergency_privilege_restore" in body[guard : body.index("$guard$;")]


async def test_the_emergency_guard_alone_refuses_without_an_approval_reference(
    contracted: tuple[ProvisionedDatabase, str],
) -> None:
    """Only the guard block is run, never the script: without an approval reference it
    raises, so nothing after it could run either."""
    database, _ = contracted
    text = EMERGENCY.read_text(encoding="utf-8")
    guard = text[text.index("DO $guard$") : text.index("$guard$;") + len("$guard$;")]
    migrator = await database.connection("panasa_migrator")
    try:
        with pytest.raises(asyncpg.InsufficientPrivilegeError, match="emergency privilege"):
            async with migrator.transaction():
                await migrator.execute(guard)
    finally:
        await migrator.close()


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


# --- CT-3: readiness is tenant-specific, database-timed and fail-closed ---------------------


async def test_readiness_counts_only_a_beat_from_the_tenants_own_usable_login(
    db: ProvisionedDatabase,
) -> None:
    """A fresh heartbeat row carrying ANOTHER login (another tenant's decider, or a former
    login) does not make a tenant ready. Fail closed: the contract refuses."""
    tenant, other = _tenant(), _tenant()
    await _ready(db, tenant)
    await _ready(db, other)
    [foreign] = await _admin(
        db,
        "SELECT role_name FROM panasa.tenant_roles WHERE tenant_id = $1 AND kind = 'decider'",
        other,
    )
    await _admin(
        db,
        "UPDATE panasa.decision_authority_heartbeats SET login = $2, seen_at = "
        "clock_timestamp() WHERE tenant_id = $1",
        tenant,
        foreign["role_name"],
    )
    readiness = await _admin(
        db, "SELECT tenant_id, ready, reason FROM panasa.decision_authority_readiness()"
    )
    by_tenant = {str(r["tenant_id"]): r for r in readiness}
    assert by_tenant[other]["ready"]
    assert not by_tenant[tenant]["ready"]
    assert "heartbeat" in str(by_tenant[tenant]["reason"])
    with pytest.raises(MigrationError):
        await _apply(db)
    assert not await _contract_applied(db)


@pytest.mark.parametrize("workload", ["runtime", "factory", "decider"])
async def test_only_security_administration_reads_readiness(
    db: ProvisionedDatabase, workload: str
) -> None:
    tenant = _tenant()
    await _ready(db, tenant)
    pools = tenant_pools(db, workload)
    try:
        with pytest.raises(asyncpg.InsufficientPrivilegeError):
            async with tenant_tx(pools, tenant) as conn:
                await conn.fetch("SELECT * FROM panasa.decision_authority_readiness()")
    finally:
        await pools.close()
    ready = await security_admin(
        db, "SELECT count(*) FROM panasa.decision_authority_readiness() WHERE ready"
    )
    assert ready == 1


async def test_a_heartbeat_is_database_time_and_only_for_the_callers_own_tenant(
    db: ProvisionedDatabase,
) -> None:
    """The function takes no time and no tenant: a decider login asking for another tenant's
    context, or supplying a time, records nothing; its own beat is at clock_timestamp()."""
    tenant, other = _tenant(), _tenant()
    await _ready(db, tenant, until="registered")
    await _ready(db, other, until="registered")
    pools = tenant_pools(db, "decider")
    try:
        with pytest.raises(asyncpg.PostgresError):
            async with tenant_tx(pools, tenant) as conn:
                await conn.fetchval("SELECT panasa.decision_authority_heartbeat(now() - '1h')")
        async with tenant_tx(pools, tenant) as conn:  # claims other's context: ignored
            await conn.execute("SELECT set_config('app.tenant_id', $1, true)", other)
            await conn.fetchval("SELECT panasa.decision_authority_heartbeat()")
    finally:
        await pools.close()
    rows = await _admin(
        db,
        "SELECT tenant_id, abs(extract(epoch FROM clock_timestamp() - seen_at)) < 60 AS fresh "
        "FROM panasa.decision_authority_heartbeats",
    )
    assert {str(r["tenant_id"]): r["fresh"] for r in rows} == {tenant: True}
