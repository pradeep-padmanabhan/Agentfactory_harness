"""The Decision Authority's database operations (D16-C D-B Phase 2) with its OWN login (the
tenant's decider role), on the real database. The transaction rules are the same as the
runtime's (nonce, evidence, K-2a, separation, current grant, audit, one transaction); here:
they hold when the decider runs them, only for an enabled tenant, with bindings taken from
the recorded rows and Factory-approved versions, never from the caller."""

import asyncio
import secrets
from collections.abc import AsyncIterator
from typing import Any

import asyncpg
import pytest
from panasa_runtime_core.contracts import HITLRequest, ReviewKind, ReviewStatus
from panasa_runtime_core.contracts.operator_assertion import (
    AssertionRefusal,
    OperatorAction,
    OperatorAssertionError,
)
from panasa_runtime_core.testing.builders import make_call, make_ctx

from panasa_providers_postgres.audit_stores import PgAuditSink
from panasa_providers_postgres.decision_authority import DecisionAuthorityStore
from panasa_providers_postgres.operator_identity import TenantNotEnabledError
from panasa_providers_postgres.pools import ResolvedTenantPools, tenant_tx
from panasa_providers_postgres.runtime_stores import PgHITLProvider
from tests.assertion_signing import ISSUER
from tests.conftest import ProvisionedDatabase, security_admin
from tests.operator_identity_helpers import grant, operator
from tests.test_decision_enforcement import _enable, _tenant
from tests.test_runtime_stores import tenant_pools

AGENT = "agent-a"
VERSION = 1
REVIEWER, OTHER_REVIEWER = "reviewer-da", "reviewer-da2"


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


async def _review(pools: ResolvedTenantPools, tenant: str, run: str) -> str:
    hitl = PgHITLProvider(pools, tenant, AGENT, version=VERSION)
    review = await hitl.request_review(
        HITLRequest(
            security_context=make_ctx(tenant_id=tenant),
            run_id=run,
            kind=ReviewKind.TOOL_APPROVAL,
            trigger_code="tool_approval",
            tool_call=make_call(f"c-{run}", "pay"),
        )
    )
    return review.review_id


def _op(tenant: str, review_id: str, run: str, subject: str = REVIEWER) -> Any:
    return operator(
        subject,
        review_id,
        "approved",
        action=OperatorAction.HITL_DECIDE,
        tenant=tenant,
        agent=AGENT,
        run=run,
        tool="pay",
    )


async def _ready(database: ProvisionedDatabase, runtime: ResolvedTenantPools) -> str:
    tenant = _tenant()
    for user in (REVIEWER, OTHER_REVIEWER):
        await grant(database, tenant, user, AGENT)
    await _review(runtime, tenant, "run-bind")
    await _enable(database, tenant, "authority_enabled")
    return tenant


async def test_the_decider_records_a_verified_decision_with_evidence_and_audit(
    database: ProvisionedDatabase, runtime: ResolvedTenantPools, decider: ResolvedTenantPools
) -> None:
    tenant = await _ready(database, runtime)
    review_id = await _review(runtime, tenant, "run-da")
    store = DecisionAuthorityStore(decider, tenant)
    binding = await store.review_binding(AGENT, review_id)
    assert binding is not None and (binding.run_id, binding.tool_name, binding.agent_version) == (
        "run-da",
        "pay",
        VERSION,
    )
    op = _op(tenant, review_id, "run-da")
    assert await store.decide(AGENT, review_id, ReviewStatus.APPROVED, op, binding)
    async with tenant_tx(runtime, tenant) as db:  # the runtime READS the decision
        row = await db.fetchrow(
            "SELECT status, decided_by FROM panasa.reviews WHERE review_id = $1", review_id
        )
        evidence = await db.fetchval(
            "SELECT subject FROM panasa.operator_decision_evidence WHERE resource = $1",
            review_id,
        )
    assert (row["status"], row["decided_by"], evidence) == ("approved", REVIEWER, REVIEWER)
    events = [
        e
        for e in await PgAuditSink(runtime).events(tenant)
        if e["resource"] == review_id and e["action"] == "review.decided"
    ]
    assert [e["principal_id"] for e in events] == [REVIEWER]
    # the same request after a lost acknowledgement: its own commit, nothing new
    assert await store.decide(AGENT, review_id, ReviewStatus.APPROVED, op, binding)


async def test_the_decider_records_nothing_for_a_tenant_not_enabled(
    database: ProvisionedDatabase, runtime: ResolvedTenantPools, decider: ResolvedTenantPools
) -> None:
    tenant = _tenant()
    await grant(database, tenant, REVIEWER, AGENT)
    review_id = await _review(runtime, tenant, "run-off")
    await database.tenant(tenant, "decider")
    store = DecisionAuthorityStore(decider, tenant)
    binding = await store.review_binding(AGENT, review_id)
    assert binding is not None
    with pytest.raises(TenantNotEnabledError):
        await store.decide(
            AGENT, review_id, ReviewStatus.APPROVED, _op(tenant, review_id, "run-off"), binding
        )


@pytest.mark.parametrize(
    "subject, refusal",
    [
        ("backend-app", AssertionRefusal.SELF_APPROVAL),  # the requester
        ("user-1", AssertionRefusal.SELF_APPROVAL),  # the end user it named (E-1)
        ("reviewer-without-grant", AssertionRefusal.NOT_AUTHORISED),
    ],
)
async def test_identity_rules_hold_when_the_decider_runs_them(
    database: ProvisionedDatabase,
    runtime: ResolvedTenantPools,
    decider: ResolvedTenantPools,
    subject: str,
    refusal: AssertionRefusal,
) -> None:
    tenant = await _ready(database, runtime)
    if subject != "reviewer-without-grant":
        await grant(database, tenant, subject, AGENT)
    review_id = await _review(runtime, tenant, "run-rule")
    store = DecisionAuthorityStore(decider, tenant)
    binding = await store.review_binding(AGENT, review_id)
    assert binding is not None
    with pytest.raises(OperatorAssertionError) as raised:
        await store.decide(
            AGENT,
            review_id,
            ReviewStatus.APPROVED,
            _op(tenant, review_id, "run-rule", subject),
            binding,
        )
    assert raised.value.refusal is refusal


async def test_concurrent_deciders_on_one_review_record_exactly_one_decision(
    database: ProvisionedDatabase, runtime: ResolvedTenantPools, decider: ResolvedTenantPools
) -> None:
    tenant = await _ready(database, runtime)
    review_id = await _review(runtime, tenant, "run-race")
    store = DecisionAuthorityStore(decider, tenant)
    binding = await store.review_binding(AGENT, review_id)
    assert binding is not None

    async def attempt(subject: str) -> Any:
        try:
            return await store.decide(
                AGENT,
                review_id,
                ReviewStatus.APPROVED,
                _op(tenant, review_id, "run-race", subject),
                binding,
            )
        except OperatorAssertionError as error:
            return error.refusal

    results = await asyncio.gather(*(attempt(s) for s in (REVIEWER, OTHER_REVIEWER) * 3))
    assert results.count(True) == 1
    async with tenant_tx(runtime, tenant) as db:
        assert (
            await db.fetchval(
                "SELECT count(*) FROM panasa.operator_decision_evidence WHERE resource = $1",
                review_id,
            )
            == 1
        )


async def test_a_resolution_binds_only_to_a_factory_approved_version(
    database: ProvisionedDatabase, runtime: ResolvedTenantPools, decider: ResolvedTenantPools
) -> None:
    tenant = await _ready(database, runtime)
    store = DecisionAuthorityStore(decider, tenant)
    assert not await store.approved_version(AGENT, VERSION)
    factory = tenant_pools(database, "factory")
    try:
        async with tenant_tx(factory, tenant) as db:  # only the Factory approves versions
            await db.execute(
                "INSERT INTO panasa.approved_agents (tenant_id, agent_id, version, "
                "definition_hash, approved) VALUES ($1, $2, $3, $4, true)",
                tenant,
                AGENT,
                VERSION,
                "sha256:" + secrets.token_hex(32),
            )
    finally:
        await factory.close()
    assert await store.approved_version(AGENT, VERSION)
    assert not await store.approved_version(AGENT, VERSION + 1)
    with pytest.raises(asyncpg.InsufficientPrivilegeError):  # it never approves a version
        async with tenant_tx(decider, tenant) as db:
            await db.execute(
                "UPDATE panasa.approved_agents SET approved = true WHERE agent_id = $1", AGENT
            )


async def test_a_revoked_key_is_refused_on_the_decider_path(
    database: ProvisionedDatabase, runtime: ResolvedTenantPools, decider: ResolvedTenantPools
) -> None:
    tenant = await _ready(database, runtime)
    review_id = await _review(runtime, tenant, "run-rev")
    kid = "oa-da-" + secrets.token_hex(3)
    await security_admin(database, "SELECT panasa.register_signing_key($1, $2)", ISSUER, kid)
    await security_admin(
        database, "SELECT panasa.revoke_signing_key($1, $2, $3)", ISSUER, kid, "drill on key"
    )
    store = DecisionAuthorityStore(decider, tenant)
    binding = await store.review_binding(AGENT, review_id)
    assert binding is not None
    op = operator(
        REVIEWER,
        review_id,
        "approved",
        action=OperatorAction.HITL_DECIDE,
        tenant=tenant,
        agent=AGENT,
        run="run-rev",
        tool="pay",
        kid=kid,
    )
    with pytest.raises(OperatorAssertionError) as raised:
        await store.decide(AGENT, review_id, ReviewStatus.APPROVED, op, binding)
    assert raised.value.refusal is AssertionRefusal.INVALID
