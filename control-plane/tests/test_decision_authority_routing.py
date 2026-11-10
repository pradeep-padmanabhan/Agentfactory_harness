"""D16-C D-B through the Factory API with REAL runtimes and a REAL Decision Authority process,
on the local engine AND on LangGraph (R4, R5, R7):

* for a tenant in ``authority_enabled`` the Factory sends the decision ONLY to the Decision
  Authority (mutual TLS); it is recorded with evidence and the run resumes;
* the runtime's own decision route answers ``410 decision_authority_required``;
* the Decision Authority down, or not configured: ``503 decision_authority_unavailable`` and
  nothing recorded: there is no fallback to the runtime;
* a revoked Factory signing key: the Factory refuses to sign (K-2a)."""

import asyncio
import hashlib
import uuid
from collections.abc import AsyncIterator
from pathlib import Path
from typing import Any

import pytest
from panasa_providers_postgres.pools import StaticTenantPools, tenant_tx
from panasa_providers_postgres.tenancy import role_name
from panasa_providers_postgres.tool_journal import PgReconciliation, PgToolJournal
from panasa_runtime_core.contracts.operator_assertion import HEADER, OperatorAction
from panasa_runtime_core.contracts.tool_idempotency import (
    ToolIdempotency,
    ToolOperation,
    tool_idempotency_key,
    tool_operation_id,
)
from panasa_runtime_core.testing.builders import make_call, make_ctx

from panasa_factory_api.operator_assertion import FileKeyRing
from panasa_factory_api.runtime_client import call
from tests.conftest import Factory, grant_reviews, make_factory
from tests.da_support import AuthorityProcess
from tests.pg import PORT, TENANTS, admin
from tests.test_e2e_processes import (
    ACTIVATION,
    TRANSFER,
    _deploy,
    _log,
    _play,
    _standard,
    _update,
)

TENANT = "tenant-a"
REASON = "cut-over approved for the routing test"


class Routed:
    def __init__(self, factory: Factory, authority: AuthorityProcess | None) -> None:
        self.f, self.authority = factory, authority
        self.checkpoints = 0  # B-1: the customer's checkpoint sequence for TENANT

    @property
    def database(self) -> Any:
        return self.f.services.database  # type: ignore[attr-defined]

    async def enable(self) -> None:
        password = await self.database.decider(TENANT)
        await self.database.security_admin(
            "SELECT panasa.set_decision_enforcement($1, 'authority_enabled', $2)", TENANT, REASON
        )
        if self.authority is not None:
            await asyncio.to_thread(
                self.authority.start,
                TENANT,
                self.database.name,
                PORT,
                role_name(TENANT, "decider"),
                password,
                self.f.services.settings.data_dir / "operator_assertion",
            )

    async def contract(self) -> None:
        """CT-1: every tenant enforced with a live Decision Authority heartbeat (tenant-a's
        from its running authority; tenant-b's, which serves no request here, through its own
        decider login), then the PROPOSED global contract (0019) applied to this test's own
        database: the runtime role loses every decision privilege."""
        for tenant in TENANTS:
            if tenant != TENANT:
                await self.database.decider(tenant)
                await self.database.security_admin(
                    "SELECT panasa.set_decision_enforcement($1, 'authority_enabled', $2)",
                    tenant,
                    REASON,
                )
            await self.database.security_admin(
                "SELECT panasa.set_decision_enforcement($1, 'authority_enforced', $2)",
                tenant,
                REASON,
            )
            if tenant != TENANT:
                await self.database.beat(tenant)
        for _ in range(100):  # tenant-a's authority beats on start
            if await self.database.security_admin(
                "SELECT bool_and(ready) FROM panasa.decision_authority_readiness()"
            ):
                break
            await asyncio.sleep(0.2)
        await self.database.apply_contract()

    async def unknown_item(self, agent: str, version: int | str | None = "deployed") -> str:
        """An attempt of ``agent`` whose outcome is unknown, recorded through the tenant's
        own RUNTIME login as its runtime does on a lost response. ``version``: the version it
        ran under (default: the deployed one; None: an attempt from before 0020)."""
        runtime = role_name(TENANT, "runtime")
        password = (self.database.credentials / TENANT / "runtime").read_text("utf-8").strip()
        settings = admin("postgres", self.database.name).with_user(runtime, password)
        pools = StaticTenantPools({TENANT: settings}, application_name="test")
        handle = next(
            h
            for h in await asyncio.to_thread(self.f.services.supervisor.running, TENANT)
            if h.agent_id == agent
        )
        run_id = "run-" + uuid.uuid4().hex[:8]
        ctx, call_ = make_ctx(tenant_id=TENANT, agent_id=agent), make_call(f"c-{run_id}", "pay")
        op_id = tool_operation_id(TENANT, agent, run_id, call_)
        operation = ToolOperation(
            operation_id=op_id,
            idempotency_key=tool_idempotency_key(op_id),
            idempotency=ToolIdempotency.KEYED,
            attempt=1,
            capability_id="cap-pay-invoke",
            capability_version=1,
        )
        try:
            ran_under = handle.version if version == "deployed" else version
            assert ran_under is None or isinstance(ran_under, int)
            journal = PgToolJournal(pools, runtime_version=ran_under)
            lease = await journal.begin_operation(ctx, run_id, call_, operation, 30)
            assert lease is not None
            assert await journal.mark_unknown(ctx, run_id, call_.call_id, lease, "unknown")
            items = await PgReconciliation(pools, TENANT, agent).items()
        finally:
            await pools.close()
        return next(i.item_id for i in items if i.run_id == run_id)

    async def restart_authority(self) -> None:
        assert self.authority is not None
        password = await self.database.decider(TENANT)  # idempotent: the same login
        await asyncio.to_thread(
            self.authority.start,
            TENANT,
            self.database.name,
            PORT,
            role_name(TENANT, "decider"),
            password,
            self.f.services.settings.data_dir / "operator_assertion",
        )

    async def authorise(self, agent: str, *, checkpoint: bool = True) -> None:
        """§4.2: the customer's approval system signs an activation record for every stored
        version of ``agent``; the tenant's RELAY login (0022, the only writer of customer
        approvals) stores it. Neither the relay nor the Factory could forge one."""
        assert self.authority is not None
        factory = role_name(TENANT, "factory")
        password = (self.database.credentials / TENANT / "factory").read_text("utf-8").strip()
        settings = admin("postgres", self.database.name).with_user(factory, password)
        pools = StaticTenantPools({TENANT: settings}, application_name="test")
        try:
            async with tenant_tx(pools, TENANT) as db:
                versions = await db.fetch(
                    "SELECT version, definition_hash FROM panasa.agent_versions WHERE "
                    "tenant_id = $1 AND agent_id = $2",
                    TENANT,
                    agent,
                )
        finally:
            await pools.close()
        relay = role_name(TENANT, "relay")
        settings = admin("postgres", self.database.name).with_user(
            relay, await self.database.relay(TENANT)
        )
        pools = StaticTenantPools({TENANT: settings}, application_name="test")
        try:
            async with tenant_tx(pools, TENANT) as db:
                for row in versions:
                    signed = self.authority.customer.signed(
                        TENANT, agent, int(row["version"]), str(row["definition_hash"])
                    )
                    await db.execute(
                        "INSERT INTO panasa.activation_records (tenant_id, agent_id, version, "
                        "environment, record_digest, signed_record) VALUES ($1, $2, $3, "
                        "'development', $4, $5) ON CONFLICT DO NOTHING",  # identical re-sign
                        TENANT,
                        agent,
                        int(row["version"]),
                        hashlib.sha256(signed.encode("utf-8")).hexdigest(),
                        signed,
                    )
        finally:
            await pools.close()
        if checkpoint:
            await self.publish_checkpoint()

    async def publish_checkpoint(self) -> None:
        """B-1 (0023): the customer's current revocation checkpoint (nothing revoked), stored
        through the tenant's relay login."""
        assert self.authority is not None
        relay = role_name(TENANT, "relay")
        settings = admin("postgres", self.database.name).with_user(
            relay, await self.database.relay(TENANT)
        )
        pools = StaticTenantPools({TENANT: settings}, application_name="test")
        self.checkpoints += 1
        checkpoint = self.authority.customer.checkpoint(TENANT, self.checkpoints)
        try:
            async with tenant_tx(pools, TENANT) as db:
                await db.execute(
                    "INSERT INTO panasa.activation_revocation_checkpoints (tenant_id, "
                    "environment, sequence, checkpoint_digest, signed_checkpoint) VALUES "
                    "($1, 'development', $2, $3, $4)",
                    TENANT,
                    self.checkpoints,
                    hashlib.sha256(checkpoint.encode("utf-8")).hexdigest(),
                    checkpoint,
                )
        finally:
            await pools.close()

    async def pending_review(self, *, authorise: bool = True) -> tuple[str, str]:
        agent = await _standard(
            self.f,
            "Payments",
            tool_instances=[{"connector_id": "lookup"}, {"connector_id": "wire_transfer"}],
        )
        record = await _deploy(self.f, agent)
        assert record["status"] == "ACTIVE", _log(self.f)
        if authorise and self.authority is not None:
            await self.authorise(agent)
        paused = await _play(self.f, agent, TRANSFER)
        assert paused["run_status"] == "HITL_PENDING"
        assert (await grant_reviews(self.f, "reviewer", [{"agent_id": agent}]))[0] == 200
        return agent, str(paused["approval_review_id"])

    async def review_row(self, review_id: str) -> dict[str, Any]:
        [row] = await self.database.query(
            "SELECT r.status, r.decided_by, (SELECT count(*) FROM "
            "panasa.operator_decision_evidence e WHERE e.resource = r.review_id) AS evidence "
            "FROM panasa.reviews r WHERE r.review_id = $1",
            review_id,
        )
        return dict(row)


@pytest.fixture(params=["local", "langgraph"])
async def routed(request: pytest.FixtureRequest, tmp_path: Path) -> AsyncIterator[Routed]:
    authority = AuthorityProcess(tmp_path / "authority")
    factory = await make_factory(
        tmp_path, PANASA_ENGINE=request.param, **ACTIVATION, **authority.factory_env()
    )
    world = Routed(factory, authority)
    yield world
    authority.stop()
    await asyncio.to_thread(factory.services.supervisor.stop_all)


async def test_an_enforced_tenant_decides_only_through_the_authority_and_the_run_resumes(
    routed: Routed,
) -> None:
    agent, review = await routed.pending_review()
    await routed.enable()
    status, decided = await routed.f.call(
        "reviewer", "POST", f"/api/v1/hitl/reviews/{review}/approve"
    )
    assert status == 200 and decided["status"] == "approved", decided
    row = await routed.review_row(review)
    assert (row["status"], row["decided_by"], row["evidence"]) == ("approved", "usr-reviewer", 1)
    again = await routed.f.call("reviewer", "POST", f"/api/v1/hitl/reviews/{review}/approve")
    assert again == (409, {"detail": "review_already_decided"})
    _ = agent


async def test_the_runtime_route_is_retired_for_an_enforced_tenant(routed: Routed) -> None:
    agent, review = await routed.pending_review()
    await routed.enable()
    supervisor = routed.f.services.supervisor
    handle = next(
        h for h in await asyncio.to_thread(supervisor.running, TENANT) if h.agent_id == agent
    )
    [stored] = await routed.database.query(
        "SELECT run_id FROM panasa.reviews WHERE review_id = $1", review
    )
    run_id = str(stored["run_id"])
    assertion = supervisor.operator_assertion(
        handle,
        TENANT,
        "usr-reviewer",
        OperatorAction.HITL_DECIDE,
        review,
        "approved",
        run_id,
        "wire_transfer",
    )
    status, answer = await call(
        handle.url,
        "POST",
        f"/operator/reviews/{review}/decision",
        token=handle.operator_token(),
        body={
            "decision": "approved",
            "run_id": run_id,
            "agent_version": handle.version,
            "tool_name": "wire_transfer",
        },
        headers={HEADER: assertion},
    )
    assert (status, answer) == (410, {"detail": "decision_authority_required"})
    assert (await routed.review_row(review))["status"] == "pending"


async def test_no_fallback_when_the_authority_is_down(routed: Routed) -> None:
    _, review = await routed.pending_review()
    await routed.enable()
    assert routed.authority is not None
    routed.authority.stop()
    status, answer = await routed.f.call(
        "reviewer", "POST", f"/api/v1/hitl/reviews/{review}/approve"
    )
    assert (status, answer) == (503, {"detail": "decision_authority_unavailable"})
    assert (await routed.review_row(review))["status"] == "pending"


async def test_a_revoked_factory_key_is_never_used_to_sign(routed: Routed) -> None:
    _, review = await routed.pending_review()
    await routed.enable()
    ring = FileKeyRing(routed.f.services.settings.data_dir / "operator_assertion")
    await routed.database.security_admin(
        "SELECT panasa.revoke_signing_key($1, $2, $3)", ring.issuer, ring.current_kid, REASON
    )
    status, answer = await routed.f.call(
        "reviewer", "POST", f"/api/v1/hitl/reviews/{review}/approve"
    )
    assert (status, answer) == (503, {"detail": "operator_signing_key_not_active"})
    assert (await routed.review_row(review))["status"] == "pending"


async def test_an_enforced_tenant_without_a_configured_authority_is_refused(
    tmp_path: Path,
) -> None:
    factory = await make_factory(tmp_path, **ACTIVATION)  # no PANASA_DA_*
    world = Routed(factory, None)
    try:
        _, review = await world.pending_review()
        await world.enable()
        status, answer = await factory.call(
            "reviewer", "POST", f"/api/v1/hitl/reviews/{review}/approve"
        )
        assert (status, answer) == (503, {"detail": "decision_authority_unavailable"})
        assert (await world.review_row(review))["status"] == "pending"
    finally:
        await asyncio.to_thread(factory.services.supervisor.stop_all)


# --- after the PROPOSED global contract (0019): CT-1 end to end, CT-2 recovery -------------


async def test_after_the_contract_the_factory_decides_through_the_authority(
    routed: Routed,
) -> None:
    """Factory -> Decision Authority -> database, with the runtime role holding no decision
    privilege at all: recorded with evidence, exactly once, on both engines."""
    _, review = await routed.pending_review()
    await routed.enable()
    await routed.contract()
    status, decided = await routed.f.call(
        "reviewer", "POST", f"/api/v1/hitl/reviews/{review}/approve"
    )
    assert status == 200 and decided["status"] == "approved", decided
    row = await routed.review_row(review)
    assert (row["status"], row["decided_by"], row["evidence"]) == ("approved", "usr-reviewer", 1)
    again = await routed.f.call("reviewer", "POST", f"/api/v1/hitl/reviews/{review}/approve")
    assert again == (409, {"detail": "review_already_decided"})


async def test_after_the_contract_an_outage_fails_closed_and_recovery_resumes(
    routed: Routed,
) -> None:
    """CT-2 service recovery: with the contract in place, a Decision Authority outage
    answers 503 and records nothing (no runtime fallback exists, at any privilege level);
    restarting the authority resumes decisions for the SAME pending review."""
    _, review = await routed.pending_review()
    await routed.enable()
    await routed.contract()
    assert routed.authority is not None
    routed.authority.stop()
    status, answer = await routed.f.call(
        "reviewer", "POST", f"/api/v1/hitl/reviews/{review}/approve"
    )
    assert (status, answer) == (503, {"detail": "decision_authority_unavailable"})
    assert (await routed.review_row(review))["status"] == "pending"
    await routed.restart_authority()
    status, decided = await routed.f.call(
        "reviewer", "POST", f"/api/v1/hitl/reviews/{review}/approve"
    )
    assert status == 200 and decided["status"] == "approved", decided
    assert (await routed.review_row(review))["evidence"] == 1


async def test_after_the_contract_a_rejection_goes_through_the_authority(
    routed: Routed,
) -> None:
    _, review = await routed.pending_review()
    await routed.enable()
    await routed.contract()
    status, decided = await routed.f.call(
        "reviewer", "POST", f"/api/v1/hitl/reviews/{review}/reject", {"reason": "not today"}
    )
    assert status == 200 and decided["status"] == "rejected", decided
    row = await routed.review_row(review)
    assert (row["status"], row["decided_by"], row["evidence"]) == ("rejected", "usr-reviewer", 1)
    again = await routed.f.call("reviewer", "POST", f"/api/v1/hitl/reviews/{review}/approve")
    assert again == (409, {"detail": "review_already_decided"})


async def test_after_the_contract_a_reconciliation_resolution_goes_through_the_authority(
    routed: Routed,
) -> None:
    """An unknown tool outcome of a NORMALLY deployed agent (recorded by its own runtime
    login) is resolved by a granted human through the Factory; with the contract in place
    only the Decision Authority can record it, bound to the version the call ran under.
    Exactly once. (ACT-1, fixed: no approved_agents entry is needed.)"""
    agent, _ = await routed.pending_review()
    await routed.enable()
    await routed.contract()
    item_id = await routed.unknown_item(agent)
    path = f"/api/v1/agents/{agent}/reconciliations/{item_id}/resolution"
    status, answer = await routed.f.call("reviewer", "POST", path, {"resolution": "not_executed"})
    assert (status, answer) == (200, {"item_id": item_id, "resolution": "not_executed"})
    [row] = await routed.database.query(
        "SELECT resolution, resolved_by FROM panasa.reconciliation_items WHERE item_id = $1",
        item_id,
    )
    assert (row["resolution"], row["resolved_by"]) == ("not_executed", "usr-reviewer")
    again = await routed.f.call("reviewer", "POST", path, {"resolution": "executed"})
    assert again[0] == 409


async def _item(routed: Routed, item_id: str) -> dict[str, Any]:
    [row] = await routed.database.query(
        "SELECT agent_version, resolution, resolved_by FROM panasa.reconciliation_items "
        "WHERE item_id = $1",
        item_id,
    )
    return dict(row)


async def test_after_an_upgrade_the_old_versions_item_is_resolved_under_the_old_version(
    routed: Routed,
) -> None:
    """ACT-1: the agent was upgraded (v1 retired, v2 deployed) between the tool call and its
    reconciliation. The v1 item resolves bound to v1, with no v1 runtime running."""
    agent, _ = await routed.pending_review()
    await routed.enable()
    await routed.contract()
    old_item = await routed.unknown_item(agent)
    old_version = (await _item(routed, old_item))["agent_version"]
    await _update(routed.f, agent, "upgrade before the reconciliation", temperature=0.6)
    record = await _deploy(routed.f, agent)
    assert record["status"] == "ACTIVE", _log(routed.f)
    await routed.authorise(agent)  # the customer approves the new version too
    supervisor = routed.f.services.supervisor
    await asyncio.to_thread(supervisor.stop, TENANT, agent, old_version)  # v1 retired
    handles = await asyncio.to_thread(supervisor.running, TENANT)
    running = {h.version for h in handles if h.agent_id == agent}
    assert running and old_version not in running, running
    new_version = max(running)
    new_item = await routed.unknown_item(agent)
    assert (await _item(routed, new_item))["agent_version"] == new_version > old_version
    for item_id, version in ((old_item, old_version), (new_item, new_version)):
        path = f"/api/v1/agents/{agent}/reconciliations/{item_id}/resolution"
        status, answer = await routed.f.call(
            "reviewer", "POST", path, {"resolution": "not_executed"}
        )
        assert (status, answer) == (200, {"item_id": item_id, "resolution": "not_executed"})
        row = await _item(routed, item_id)
        assert (row["agent_version"], row["resolution"], row["resolved_by"]) == (
            version,
            "not_executed",
            "usr-reviewer",
        )


async def test_after_the_contract_an_item_without_a_version_is_refused(routed: Routed) -> None:
    """An item from before 0020 (no persisted version) is never resolved: fail closed, before
    anything is signed (a data migration for such items is reported separately)."""
    agent, _ = await routed.pending_review()
    await routed.enable()
    await routed.contract()
    item_id = await routed.unknown_item(agent, None)
    path = f"/api/v1/agents/{agent}/reconciliations/{item_id}/resolution"
    assert await routed.f.call("reviewer", "POST", path, {"resolution": "executed"}) == (
        409,
        {"detail": "item_version_missing"},
    )
    assert (await _item(routed, item_id))["resolution"] is None


async def test_a_resolution_outage_fails_closed_and_recovery_resumes(routed: Routed) -> None:
    agent, _ = await routed.pending_review()
    await routed.enable()
    await routed.contract()
    item_id = await routed.unknown_item(agent)
    path = f"/api/v1/agents/{agent}/reconciliations/{item_id}/resolution"
    assert routed.authority is not None
    routed.authority.stop()
    assert await routed.f.call("reviewer", "POST", path, {"resolution": "not_executed"}) == (
        503,
        {"detail": "decision_authority_unavailable"},
    )
    assert (await _item(routed, item_id))["resolution"] is None
    await routed.restart_authority()
    status, _ = await routed.f.call("reviewer", "POST", path, {"resolution": "not_executed"})
    assert status == 200
    assert (await _item(routed, item_id))["resolution"] == "not_executed"


async def test_without_a_customer_activation_record_nothing_is_decided(routed: Routed) -> None:
    """§4.2 end to end: a deployed version the customer never signed an activation record
    for cannot be decided through the Decision Authority (both engines); nothing recorded."""
    _, review = await routed.pending_review(authorise=False)
    await routed.enable()
    await routed.publish_checkpoint()  # B-1 satisfied: the activation is what is missing
    status, answer = await routed.f.call(
        "reviewer", "POST", f"/api/v1/hitl/reviews/{review}/approve"
    )
    assert (status, answer) == (409, {"detail": "review_version_unauthorised"})
    row = await routed.review_row(review)
    assert (row["status"], row["evidence"]) == ("pending", 0)


async def test_without_a_customer_revocation_checkpoint_nothing_is_decided(
    routed: Routed,
) -> None:
    """B-1 (0023) end to end through the Factory: activations are present but the customer has
    published no revocation checkpoint, so the Decision Authority cannot know the revocation
    state: 503 (reported as decision_authority_unavailable); nothing recorded."""
    agent, review = await routed.pending_review(authorise=False)
    await routed.enable()
    await routed.authorise(agent, checkpoint=False)  # activations, but no checkpoint
    status, answer = await routed.f.call(
        "reviewer", "POST", f"/api/v1/hitl/reviews/{review}/approve"
    )
    assert (status, answer) == (503, {"detail": "decision_authority_unavailable"})
    row = await routed.review_row(review)
    assert (row["status"], row["evidence"]) == ("pending", 0)
    await routed.publish_checkpoint()
    status, _ = await routed.f.call("reviewer", "POST", f"/api/v1/hitl/reviews/{review}/approve")
    assert status == 200
