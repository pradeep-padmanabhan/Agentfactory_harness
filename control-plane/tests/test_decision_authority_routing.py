"""D16-C D-B through the Factory API with REAL runtimes and a REAL Decision Authority process,
on the local engine AND on LangGraph (R4, R5, R7):

* for a tenant in ``authority_enabled`` the Factory sends the decision ONLY to the Decision
  Authority (mutual TLS); it is recorded with evidence and the run resumes;
* the runtime's own decision route answers ``410 decision_authority_required``;
* the Decision Authority down, or not configured: ``503 decision_authority_unavailable`` and
  nothing recorded: there is no fallback to the runtime;
* a revoked Factory signing key: the Factory refuses to sign (K-2a)."""

import asyncio
from collections.abc import AsyncIterator
from pathlib import Path
from typing import Any

import pytest
from panasa_providers_postgres.tenancy import role_name
from panasa_runtime_core.contracts.operator_assertion import HEADER, OperatorAction

from panasa_factory_api.operator_assertion import FileKeyRing
from panasa_factory_api.runtime_client import call
from tests.conftest import Factory, grant_reviews, make_factory
from tests.da_support import AuthorityProcess
from tests.pg import PORT, TENANTS
from tests.test_e2e_processes import ACTIVATION, TRANSFER, _deploy, _log, _play, _standard

TENANT = "tenant-a"
REASON = "cut-over approved for the routing test"


class Routed:
    def __init__(self, factory: Factory, authority: AuthorityProcess | None) -> None:
        self.f, self.authority = factory, authority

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

    async def pending_review(self) -> tuple[str, str]:
        agent = await _standard(
            self.f,
            "Payments",
            tool_instances=[{"connector_id": "lookup"}, {"connector_id": "wire_transfer"}],
        )
        record = await _deploy(self.f, agent)
        assert record["status"] == "ACTIVE", _log(self.f)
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
