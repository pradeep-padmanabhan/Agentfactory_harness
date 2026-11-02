"""D16-C D-B / K-2a, database foundation (migrations 0015 and 0016), on the REAL database.

* Only the security-administration identity changes key status or a tenant's decision
  enforcement, through its functions; no application role can.
* Per tenant, from ``authority_enabled``: the runtime records no decision, resolution or
  release (in code AND by direct SQL); the Decision Authority's login records only with
  evidence; before that, the decider records nothing. Other tenants are unaffected.
* The legacy snapshot lists exactly the decisions without evidence at the cut-over.
* K-2a: an unknown or revoked signing key is refused and nothing is recorded; a revocation
  is never undone; a revocation (or an enforcement change) WAITS for an in-flight decision
  and every later decision sees it.
* A compromised runtime credential has no indirect route: the executable functions, table
  privileges, schema CREATE, role escalation and trigger-disabling routes are inventoried."""

import asyncio
import secrets
import uuid
from collections.abc import AsyncIterator
from typing import Any

import asyncpg
import pytest
from panasa_runtime_core.contracts import HITLRequest, ReviewKind, ReviewStatus, utc_now
from panasa_runtime_core.contracts.operator_assertion import (
    AssertionRefusal,
    DecisionAuthorityRequiredError,
    OperatorAction,
    OperatorAssertionError,
)
from panasa_runtime_core.testing.builders import make_call, make_ctx

from panasa_providers_postgres.pools import ResolvedTenantPools, tenant_tx
from panasa_providers_postgres.runtime_stores import PgHITLProvider
from tests.assertion_signing import ISSUER
from tests.conftest import ProvisionedDatabase, security_admin
from tests.operator_identity_helpers import grant, operator
from tests.test_runtime_stores import tenant_pools

AGENT = "agent-a"
REVIEWER = "reviewer-enf"
VERSION = 1
SET_STATE = "SELECT panasa.set_decision_enforcement($1, $2, $3)"
REASON = "cut-over approved for the test"


@pytest.fixture
async def runtime(database: ProvisionedDatabase) -> AsyncIterator[ResolvedTenantPools]:
    p = tenant_pools(database)
    yield p
    await p.close()


@pytest.fixture
async def decider(database: ProvisionedDatabase) -> AsyncIterator[ResolvedTenantPools]:
    p = tenant_pools(database, "decider")
    yield p
    await p.close()


def _tenant() -> str:
    return "tenant-enf-" + secrets.token_hex(4)  # every test owns its tenant and state


async def _review(pools: ResolvedTenantPools, tenant: str, run: str) -> tuple[Any, str]:
    ctx = make_ctx(tenant_id=tenant)
    hitl = PgHITLProvider(pools, tenant, AGENT, version=VERSION)
    review = await hitl.request_review(
        HITLRequest(
            security_context=ctx,
            run_id=run,
            kind=ReviewKind.TOOL_APPROVAL,
            trigger_code="tool_approval",
            tool_call=make_call(f"c-{run}", "pay"),
        )
    )
    return hitl, review.review_id


def _decision(tenant: str, review_id: str, run: str, *, kid: str | None = None) -> Any:
    extra = {} if kid is None else {"kid": kid}
    return operator(
        REVIEWER,
        review_id,
        "approved",
        action=OperatorAction.HITL_DECIDE,
        tenant=tenant,
        agent=AGENT,
        run=run,
        tool="pay",
        **extra,
    )


async def _enable(database: ProvisionedDatabase, tenant: str, target: str) -> None:
    await database.tenant(tenant, "decider")
    await security_admin(database, SET_STATE, tenant, "authority_enabled", REASON)
    if target == "authority_enforced":
        await security_admin(database, SET_STATE, tenant, "authority_enforced", REASON)


async def _status(pools: ResolvedTenantPools, tenant: str, review_id: str) -> str:
    async with tenant_tx(pools, tenant) as db:
        status: str = await db.fetchval(
            "SELECT status FROM panasa.reviews WHERE review_id = $1", review_id
        )
        return status


async def _sql(pools: ResolvedTenantPools, tenant: str, sql: str, *args: Any) -> Any:
    async with tenant_tx(pools, tenant) as db:
        return await db.execute(sql, *args)


async def _decider_decides(
    pools: ResolvedTenantPools, tenant: str, review_id: str, *, evidence: bool
) -> None:
    """The Decision Authority's write, at SQL level (its service is Phase 2)."""
    async with tenant_tx(pools, tenant) as db:
        if evidence:
            await db.execute(
                "INSERT INTO panasa.operator_decision_evidence (tenant_id, agent_id, issuer, "
                "nonce, action, resource, subject, decision, key_id, assertion) VALUES ($1, $2, "
                "$3, $4, 'hitl.decide', $5, $6, 'approved', 'oa-test', 'pa1.a.b')",
                tenant,
                AGENT,
                ISSUER,
                secrets.token_urlsafe(24),
                review_id,
                REVIEWER,
            )
        await db.execute(
            "UPDATE panasa.reviews SET status = 'approved', decided_at = now(), "
            "decision_token = $2, decided_by = $3 WHERE review_id = $1",
            review_id,
            uuid.uuid4().hex,
            REVIEWER,
        )


# --- security administration only --------------------------------------------------------


@pytest.mark.parametrize("workload", ["runtime", "factory", "decider"])
@pytest.mark.parametrize(
    "sql",
    [
        "SELECT panasa.set_decision_enforcement('tenant-x', 'authority_enabled', 'r' || "
        "repeat('x', 20))",
        "SELECT panasa.register_signing_key('i', 'k')",
        "SELECT panasa.revoke_signing_key('i', 'k', repeat('x', 20))",
        "INSERT INTO panasa.decision_enforcement (tenant_id, state, changed_by, reason) VALUES "
        "('t', 'runtime_recorded', 'x', repeat('x', 20))",
        "UPDATE panasa.operator_signing_keys SET status = 'active'",
        "DELETE FROM panasa.legacy_unevidenced_decisions",
    ],
)
async def test_only_security_administration_changes_key_status_or_enforcement(
    database: ProvisionedDatabase, workload: str, sql: str
) -> None:
    tenant = _tenant()
    pools = tenant_pools(database, workload)
    try:
        with pytest.raises(asyncpg.InsufficientPrivilegeError):
            await _sql(pools, tenant, sql)
    finally:
        await pools.close()


async def test_the_state_machine_allows_only_its_edges_and_records_every_change(
    database: ProvisionedDatabase, runtime: ResolvedTenantPools
) -> None:
    tenant = _tenant()
    await _review(runtime, tenant, "run-sm")  # the tenant exists (runtime login bound)
    for target, error in [
        ("authority_enforced", "transition runtime_recorded -> authority_enforced refused"),
        ("authority_enabled", "no decision-authority login"),  # not yet provisioned
        ("runtime_recorded", "transition runtime_recorded -> runtime_recorded refused"),
    ]:
        with pytest.raises(asyncpg.PostgresError, match=error):
            await security_admin(database, SET_STATE, tenant, target, REASON)
    with pytest.raises(asyncpg.CheckViolationError, match="reason"):
        await security_admin(database, SET_STATE, tenant, "authority_enabled", "short")
    await database.tenant(tenant, "decider")
    await security_admin(database, SET_STATE, tenant, "authority_enabled", REASON)
    # a downgrade is possible before 0017, recorded and raised as a security warning
    connection = await database.connection("panasa_secadmin_login")
    warnings: list[str] = []
    connection.add_log_listener(lambda _c, message: warnings.append(str(message)))
    try:
        await connection.execute(
            "SELECT panasa.set_decision_enforcement($1, 'runtime_recorded', $2)", tenant, REASON
        )
    finally:
        await connection.close()
    assert any("DOWNGRADED" in w for w in warnings)
    await security_admin(database, SET_STATE, tenant, "authority_enabled", REASON)
    await security_admin(database, SET_STATE, tenant, "authority_enforced", REASON)
    with pytest.raises(asyncpg.CheckViolationError):  # enforced is terminal
        await security_admin(database, SET_STATE, tenant, "runtime_recorded", REASON)
    connection = await database.connection("panasa_secadmin_login")
    try:
        history = await connection.fetch(
            "SELECT from_state, to_state, changed_by FROM panasa.decision_enforcement_history "
            "WHERE tenant_id = $1 ORDER BY changed_at",
            tenant,
        )
    finally:
        await connection.close()
    assert [(h["from_state"], h["to_state"]) for h in history] == [
        ("runtime_recorded", "authority_enabled"),
        ("authority_enabled", "runtime_recorded"),
        ("runtime_recorded", "authority_enabled"),
        ("authority_enabled", "authority_enforced"),
    ]
    assert {h["changed_by"] for h in history} == {"panasa_secadmin_login"}


# --- per-tenant enforcement ---------------------------------------------------------------


@pytest.mark.parametrize("state", ["authority_enabled", "authority_enforced"])
async def test_an_enforced_tenant_refuses_every_runtime_decision_route(
    database: ProvisionedDatabase, runtime: ResolvedTenantPools, state: str
) -> None:
    tenant, other = _tenant(), _tenant()
    for t in (tenant, other):
        await grant(database, t, REVIEWER, AGENT)
    hitl, review_id = await _review(runtime, tenant, "run-enf")
    other_hitl, other_review = await _review(runtime, other, "run-other")
    await _enable(database, tenant, state)
    # the runtime's verified decision path: refused before anything is written
    with pytest.raises(DecisionAuthorityRequiredError):
        await hitl.decide_verified(
            review_id, ReviewStatus.APPROVED, _decision(tenant, review_id, "run-enf"), VERSION
        )
    # direct SQL with the runtime credential: refused by the database (PD001)
    with pytest.raises(asyncpg.PostgresError, match="decision_authority_required"):
        await _sql(
            runtime,
            tenant,
            "UPDATE panasa.reviews SET status = 'approved', decided_at = now(), "
            "decision_token = 'x', decided_by = $2 WHERE review_id = $1",
            review_id,
            REVIEWER,
        )
    assert await _status(runtime, tenant, review_id) == "pending"
    # another tenant is untouched
    assert await other_hitl.decide_verified(
        other_review,
        ReviewStatus.APPROVED,
        _decision(other, other_review, "run-other"),
        VERSION,
    )


async def test_an_enforced_tenant_refuses_a_runtime_resolution_or_release(
    database: ProvisionedDatabase, runtime: ResolvedTenantPools
) -> None:
    from panasa_runtime_core.contracts.tool_idempotency import (
        ToolIdempotency,
        ToolOperation,
        tool_idempotency_key,
        tool_operation_id,
    )

    from panasa_providers_postgres.business_operations import PgBusinessOperations
    from panasa_providers_postgres.tool_journal import PgReconciliation, PgToolJournal
    from tests.test_tool_idempotency import _ref

    tenant = _tenant()
    ctx = make_ctx(tenant_id=tenant)
    await grant(database, tenant, REVIEWER, AGENT)
    run, call = "run-res", make_call("c-run-res", "pay")
    ref = _ref(tenant, "inv-enf")
    claim = {"reference": ref, "scope_agent": "", "operation_class": "transfer", "window_s": 60}
    assert await PgBusinessOperations(runtime).claim(ctx, run_id=run, call_id=call.call_id, **claim)
    op_id = tool_operation_id(tenant, AGENT, run, call)
    op = ToolOperation(
        operation_id=op_id,
        idempotency_key=tool_idempotency_key(op_id),
        idempotency=ToolIdempotency.KEYED,
        attempt=1,
        capability_id="cap-pay-invoke",
        capability_version=1,
    )
    journal = PgToolJournal(runtime)
    lease = await journal.begin_operation(ctx, run, call, op, 30)
    assert lease is not None
    assert await journal.mark_unknown(ctx, run, call.call_id, lease, "tool_outcome_unknown")
    reconciliation = PgReconciliation(runtime, tenant, AGENT)
    [item] = await reconciliation.items()
    await _enable(database, tenant, "authority_enabled")
    with pytest.raises(DecisionAuthorityRequiredError):
        await reconciliation.resolve(
            item.item_id,
            "not_executed",
            operator(REVIEWER, item.item_id, "not_executed", tenant=tenant, agent=AGENT),
            utc_now(),
            version=VERSION,
        )
    with pytest.raises(asyncpg.PostgresError, match="decision_authority_required"):
        await _sql(
            runtime,
            tenant,
            "UPDATE panasa.reconciliation_items SET resolution = 'not_executed', "
            "resolved_by = $2, resolved_at = now() WHERE item_id = $1",
            item.item_id,
            REVIEWER,
        )


async def test_the_decider_records_only_for_an_enabled_tenant_and_only_with_evidence(
    database: ProvisionedDatabase, runtime: ResolvedTenantPools, decider: ResolvedTenantPools
) -> None:
    tenant = _tenant()
    _, first = await _review(runtime, tenant, "run-d1")
    await database.tenant(tenant, "decider")
    with pytest.raises(asyncpg.PostgresError, match="tenant_not_enabled"):  # PD002
        await _decider_decides(decider, tenant, first, evidence=True)
    await _enable(database, tenant, "authority_enabled")
    with pytest.raises(asyncpg.PostgresError, match="evidence_required"):  # PD003
        await _decider_decides(decider, tenant, first, evidence=False)
    await _decider_decides(decider, tenant, first, evidence=True)
    assert await _status(runtime, tenant, first) == "approved"


async def test_the_decider_cannot_reach_another_tenant(
    database: ProvisionedDatabase, runtime: ResolvedTenantPools, decider: ResolvedTenantPools
) -> None:
    tenant, other = _tenant(), _tenant()
    _, review_b = await _review(runtime, other, "run-xb")
    await _enable(database, tenant, "authority_enabled")
    await _enable(database, other, "authority_enabled")
    async with tenant_tx(decider, tenant) as db:  # tenant's decider, other's review id
        updated = await db.execute(
            "UPDATE panasa.reviews SET status = 'approved', decided_at = now(), "
            "decision_token = 'x', decided_by = $2 WHERE review_id = $1",
            review_b,
            REVIEWER,
        )
        seen = await db.fetchval(
            "SELECT count(*) FROM panasa.reviews WHERE review_id = $1", review_b
        )
    assert (updated, seen) == ("UPDATE 0", 0)
    assert await _status(runtime, other, review_b) == "pending"


# --- legacy snapshot ----------------------------------------------------------------------


async def test_the_cut_over_snapshots_exactly_the_decisions_without_evidence(
    database: ProvisionedDatabase, runtime: ResolvedTenantPools
) -> None:
    tenant = _tenant()
    await grant(database, tenant, REVIEWER, AGENT)
    hitl, legacy = await _review(runtime, tenant, "run-legacy")
    assert await hitl.decide(legacy, ReviewStatus.APPROVED, decided_by=REVIEWER)  # pre-D-1 path
    _, evidenced = await _review(runtime, tenant, "run-evidenced")
    assert await hitl.decide_verified(
        evidenced, ReviewStatus.APPROVED, _decision(tenant, evidenced, "run-evidenced"), VERSION
    )
    _, pending = await _review(runtime, tenant, "run-pending")
    await _enable(database, tenant, "authority_enabled")
    factory = tenant_pools(database, "factory")
    try:
        async with tenant_tx(factory, tenant) as db:  # the Factory reads its own tenant
            rows = await db.fetch(
                "SELECT action, resource FROM panasa.legacy_unevidenced_decisions"
            )
    finally:
        await factory.close()
    assert [(r["action"], r["resource"]) for r in rows] == [("hitl.decide", legacy)]
    assert pending not in {r["resource"] for r in rows}


# --- K-2a: authoritative key status ---------------------------------------------------------


async def test_an_unknown_or_revoked_key_is_refused_and_nothing_is_recorded(
    database: ProvisionedDatabase, runtime: ResolvedTenantPools
) -> None:
    tenant = _tenant()
    await grant(database, tenant, REVIEWER, AGENT)
    kid = "oa-k2a-" + secrets.token_hex(3)
    hitl, review_id = await _review(runtime, tenant, "run-k2a")
    for setup in ("unknown", "revoked"):
        if setup == "revoked":
            await security_admin(
                database, "SELECT panasa.register_signing_key($1, $2)", ISSUER, kid
            )
            await security_admin(
                database, "SELECT panasa.revoke_signing_key($1, $2, $3)", ISSUER, kid, REASON
            )
        op = _decision(tenant, review_id, "run-k2a", kid=kid)
        with pytest.raises(OperatorAssertionError) as raised:
            await hitl.decide_verified(review_id, ReviewStatus.APPROVED, op, VERSION)
        assert raised.value.refusal is AssertionRefusal.INVALID
        assert await _status(runtime, tenant, review_id) == "pending"
        async with tenant_tx(runtime, tenant) as db:
            assert not await db.fetchval(
                "SELECT count(*) FROM panasa.operator_assertion_nonces WHERE nonce = $1", op.nonce
            )
    with pytest.raises(asyncpg.CheckViolationError, match="never re-activated"):
        await security_admin(database, "SELECT panasa.register_signing_key($1, $2)", ISSUER, kid)


async def test_a_revocation_waits_for_an_in_flight_decision_and_the_next_decision_sees_it(
    database: ProvisionedDatabase, runtime: ResolvedTenantPools
) -> None:
    tenant = _tenant()
    await grant(database, tenant, REVIEWER, AGENT)
    kid = "oa-race-" + secrets.token_hex(3)
    await security_admin(database, "SELECT panasa.register_signing_key($1, $2)", ISSUER, kid)
    await _review(runtime, tenant, "run-bind")  # binds the tenant's runtime login
    in_flight = await database.tenant_connection(tenant, "runtime")
    try:
        transaction = in_flight.transaction()
        await transaction.start()
        assert await in_flight.fetchval(
            "SELECT panasa.signing_key_status($1, $2)", ISSUER, kid
        ) == ("active")
        revoke = asyncio.create_task(
            security_admin(
                database, "SELECT panasa.revoke_signing_key($1, $2, $3)", ISSUER, kid, REASON
            )
        )
        await asyncio.sleep(1.0)
        assert not revoke.done()  # serialised behind the decision that read 'active'
        await transaction.commit()
        await asyncio.wait_for(revoke, timeout=15)
    finally:
        await in_flight.close()
    hitl, review_id = await _review(runtime, tenant, "run-after")
    with pytest.raises(OperatorAssertionError):
        await hitl.decide_verified(
            review_id,
            ReviewStatus.APPROVED,
            _decision(tenant, review_id, "run-after", kid=kid),
            VERSION,
        )


async def test_an_enforcement_change_waits_for_an_in_flight_runtime_decision(
    database: ProvisionedDatabase, runtime: ResolvedTenantPools
) -> None:
    tenant = _tenant()
    await grant(database, tenant, REVIEWER, AGENT)
    hitl, review_id = await _review(runtime, tenant, "run-flight")
    await database.tenant(tenant, "decider")
    in_flight = await database.tenant_connection(tenant, "runtime")
    try:
        transaction = in_flight.transaction()
        await transaction.start()
        assert await in_flight.fetchval("SELECT panasa.decision_enforcement_state($1)", tenant) == (
            "runtime_recorded"
        )
        change = asyncio.create_task(
            security_admin(database, SET_STATE, tenant, "authority_enabled", REASON)
        )
        await asyncio.sleep(1.0)
        assert not change.done()
        await transaction.commit()
        await asyncio.wait_for(change, timeout=15)
    finally:
        await in_flight.close()
    with pytest.raises(DecisionAuthorityRequiredError):
        await hitl.decide_verified(
            review_id, ReviewStatus.APPROVED, _decision(tenant, review_id, "run-flight"), VERSION
        )


async def test_a_tenant_login_reads_only_its_own_enforcement_state(
    database: ProvisionedDatabase, runtime: ResolvedTenantPools
) -> None:
    tenant, other = _tenant(), _tenant()
    await _review(runtime, tenant, "run-own")
    with pytest.raises(asyncpg.InsufficientPrivilegeError):
        await _sql(runtime, tenant, "SELECT panasa.decision_enforcement_state($1)", other)


# --- compromised runtime credential: no indirect route --------------------------------------

RUNTIME_FUNCTIONS = {
    "session_tenant",
    "append_audit_event",
    "session_workload",
    "decision_enforcement_state",
    "signing_key_status",
}


async def test_the_runtime_role_holds_no_indirect_route(database: ProvisionedDatabase) -> None:
    ops = await database.connection("panasa_ops")
    try:
        executable = await ops.fetch(
            "SELECT p.proname FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace "
            "WHERE n.nspname = 'panasa' AND has_function_privilege('panasa_runtime', p.oid, "
            "'EXECUTE')"
        )
        definers = await ops.fetch(
            "SELECT n.nspname, p.proname FROM pg_proc p JOIN pg_namespace n ON "
            "n.oid = p.pronamespace WHERE p.prosecdef AND n.nspname NOT IN ('pg_catalog', "
            "'information_schema') AND has_function_privilege('panasa_runtime', p.oid, "
            "'EXECUTE')"
        )
        table_rights = await ops.fetch(
            "SELECT c.relname, priv FROM pg_class c JOIN pg_namespace n ON "
            "n.oid = c.relnamespace, unnest(ARRAY['TRUNCATE', 'TRIGGER', 'REFERENCES']) priv "
            "WHERE n.nspname = 'panasa' AND c.relkind IN ('r', 'p') AND "
            "has_table_privilege('panasa_runtime', c.oid, priv)"
        )
        create = await ops.fetch(
            "SELECT s FROM unnest(ARRAY['panasa', 'public', 'extensions']) s WHERE "
            "has_schema_privilege('panasa_runtime', s, 'CREATE')"
        )
        groups = await ops.fetch(
            "SELECT g.rolname FROM pg_auth_members a JOIN pg_roles g ON g.oid = a.roleid "
            "JOIN pg_roles m ON m.oid = a.member WHERE m.rolname = 'panasa_runtime'"
        )
    finally:
        await ops.close()
    assert {r["proname"] for r in executable} <= RUNTIME_FUNCTIONS
    assert {r["proname"] for r in definers} <= RUNTIME_FUNCTIONS
    assert table_rights == [] and create == [] and groups == []


@pytest.mark.parametrize(
    "statement",
    [
        "SET ROLE panasa_decider",
        "SET ROLE panasa_secadmin",
        "SET session_replication_role = replica",  # would skip every trigger
        "ALTER TABLE panasa.reviews DISABLE TRIGGER ALL",
        "DROP TRIGGER reviews_decision_guard ON panasa.reviews",
        "CREATE FUNCTION panasa.x() RETURNS int LANGUAGE sql AS 'SELECT 1'",
        "CREATE TABLE public.shadow (id int)",
    ],
)
async def test_a_runtime_login_cannot_escalate_or_disable_a_guard(
    database: ProvisionedDatabase, runtime: ResolvedTenantPools, statement: str
) -> None:
    tenant = _tenant()
    await _review(runtime, tenant, "run-esc")
    connection = await database.tenant_connection(tenant, "runtime")
    try:
        with pytest.raises(asyncpg.InsufficientPrivilegeError):
            await connection.execute(statement)
    finally:
        await connection.close()
