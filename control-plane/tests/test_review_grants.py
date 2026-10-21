"""D16-C decision 3: review AUTHORITY is explicit, administered by tenant admins, never
self-granted, tenant-bound and audited. (The decision-time checks against real runtimes
are in ``test_e2e_processes.py``: cross-agent, cross-version, self-approval, binding.)"""

import asyncio
from typing import Any

import pytest

from tests.conftest import Factory, execute, grant_reviews, wizard_body

PATH = "/api/v1/admin/accounts/usr-reviewer/review-grants"


async def _agent(f: Factory, who: str = "dev", name: str = "Payments") -> str:
    status, created = await f.call(who, "POST", "/api/v1/agents", wizard_body(name))
    assert status == 201, created
    return str(created["agent_id"])


def _events(f: Factory, event_type: str) -> list[dict[str, Any]]:
    return [e for e in f.services.audit.events("tenant-a") if e["event_type"] == event_type]


async def test_only_admins_grant_and_grants_are_listed(factory: Factory) -> None:
    agent = await _agent(factory)
    grants = [{"agent_id": agent, "version": 2}, {"agent_id": agent, "version": None}]
    assert (await factory.call("dev", "PUT", PATH, {"grants": grants}))[0] == 403
    status, body = await grant_reviews(factory, "reviewer", grants)
    assert status == 200
    assert body["review_grants"] == [
        {"agent_id": agent, "version": None},
        {"agent_id": agent, "version": 2},
    ]
    _, accounts = await factory.call("admin", "GET", "/api/v1/admin/accounts")
    listed = {a["user_id"]: a["review_grants"] for a in accounts["items"]}
    assert listed["usr-reviewer"] == body["review_grants"] and listed["usr-dev"] == []
    changed = (await asyncio.to_thread(_events, factory, "account.review_grants.changed"))[-1]
    assert changed["attributes"] == {"target_user": "usr-reviewer", "grants": 2}
    assert (await grant_reviews(factory, "reviewer", []))[1]["review_grants"] == []  # revoke


async def test_self_grants_are_refused_by_the_api_and_the_database(factory: Factory) -> None:
    agent = await _agent(factory)
    status, body = await factory.call(
        "admin",
        "PUT",
        "/api/v1/admin/accounts/usr-admin/review-grants",
        {"grants": [{"agent_id": agent}]},
    )
    assert status == 403 and body["detail"][0]["code"] == "self_grant_refused"
    assert await asyncio.to_thread(_events, factory, "account.review_grants.refused")
    with pytest.raises(Exception, match="check"):
        await execute(
            factory,
            "tenant-a",
            "INSERT INTO review_grants VALUES ('tenant-a', 'usr-admin', ?, 0, 'usr-admin', 'x')",
            (agent,),
        )


async def test_grants_are_bound_to_the_tenant(factory: Factory) -> None:
    mine = await _agent(factory)
    theirs = await _agent(factory, "dev_b", "B agent")
    # another tenant's admin cannot touch this tenant's accounts
    assert (await grant_reviews(factory, "reviewer", [{"agent_id": mine}], by="admin_b"))[0] == 404
    # an agent of another tenant (or no agent) cannot be granted: same answer
    for agent in (theirs, "agent-does-not-exist-0000"):
        assert (await grant_reviews(factory, "reviewer", [{"agent_id": agent}]))[0] == 404


@pytest.mark.parametrize(
    "grants",
    [
        "all",
        [{"agent_id": "a", "version": 0}],
        [{"agent_id": "a", "version": True}],
        [{"agent_id": "a", "scope": "*"}],
        [{"agent_id": ""}],
        [{"version": 1}],
    ],
)
async def test_malformed_grants_are_refused(factory: Factory, grants: Any) -> None:
    assert (await factory.call("admin", "PUT", PATH, {"grants": grants}))[0] == 422
