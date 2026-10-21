"""D13-11: who may configure HIGH-risk delegation policy, and who may hold the authority.

- Configuring or changing HIGH policy (an orchestrator's HIGH grant, a specialist's HIGH
  acceptance) is a tenant-admin decision; developers keep every other edit.
- The runtime scope ``agent:delegate_high_risk`` is granted per account by a tenant admin;
  no role implies it and an admin cannot grant it to themselves.
- DESTRUCTIVE is never delegable; the Factory never writes a specialist's acceptance.
"""

import asyncio
from typing import Any

from tests.conftest import Factory, wizard_body

HIGH = "agent:delegate_high_risk"


def _events(f: Factory, event_type: str) -> list[dict[str, Any]]:
    return [e for e in f.services.audit.events("tenant-a") if e["event_type"] == event_type]


async def _create(f: Factory, who: str, body: dict[str, Any]) -> tuple[int, Any]:
    return await f.call(who, "POST", "/api/v1/agents", body)


async def _specialist(f: Factory, name: str = "Payments") -> str:
    status, created = await _create(f, "dev", wizard_body(name))
    assert status == 201, created
    await asyncio.to_thread(_live, f, str(created["agent_id"]), 1)
    return str(created["agent_id"])


def _live(f: Factory, agent: str, version: int) -> None:
    """Test fixture: as if ``version`` had been deployed (real deployments are covered by
    the process-level tests); pins need an ACTIVE specialist version."""
    with f.services.db.transaction("tenant-a") as db:
        db.execute(
            "UPDATE agents SET live_version = ?, status = 'ACTIVE' WHERE agent_id = ?",
            (version, agent),
        )


def _orchestrator_body(specialist: str, max_risk: str | None = None) -> dict[str, Any]:
    body = wizard_body("Coordinator", tool_instances=[])
    body["agent_type"] = "orchestrator"
    ref: dict[str, Any] = {"agent_id": specialist, "capability_description": "payments"}
    if max_risk is not None:
        ref["grant"] = {"max_risk": max_risk}
    body["configuration"]["orchestration"] = {
        "sub_agents": [ref],
        "execution_mode": "sequential",
    }
    return body


async def _accept(
    f: Factory, who: str, specialist: str, orchestrator: str, risk: str
) -> tuple[int, Any]:
    _, detail = await f.call("dev", "GET", f"/api/v1/agents/{specialist}")
    configuration = {
        **detail["configuration"],
        "delegation_acceptance": [
            {
                "orchestrator_agent_id": orchestrator,
                "max_risk": risk,
                "accept_delegated_subjects": True,
            }
        ],
    }
    return await f.call(
        who,
        "PUT",
        f"/api/v1/agents/{specialist}",
        {"configuration": configuration, "change_description": f"accept {risk}"},
    )


def _definition(f: Factory, agent: str, version: int) -> dict[str, Any]:
    artifact = f.services.agents.version("tenant-a", agent, version)["artifact"]
    return dict(artifact["definition"])


# --- specialist acceptance --------------------------------------------------------------


async def test_only_an_admin_can_add_or_change_high_acceptance(factory: Factory) -> None:
    specialist = await _specialist(factory)
    status, refused = await _accept(factory, "dev", specialist, "coordinator-x", "HIGH")
    assert status == 403
    assert refused["detail"][0]["code"] == "delegation_policy_requires_admin"
    assert (await asyncio.to_thread(_events, factory, "delegation_policy.refused"))[-1][
        "result"
    ] == "denied"
    _, detail = await factory.call("dev", "GET", f"/api/v1/agents/{specialist}")
    assert detail["agent"]["current_version"] == 1  # nothing stored

    status, saved = await _accept(factory, "admin", specialist, "coordinator-x", "HIGH")
    assert status == 200 and saved["version"] == 2  # a NEW immutable specialist version
    changed = (await asyncio.to_thread(_events, factory, "delegation_policy.changed"))[-1]
    assert changed["attributes"]["high_risk"] == "accept:coordinator-x"
    assert changed["actor"] == "usr-admin"

    # MEDIUM acceptance is ordinary configuration; lowering HIGH is still a policy change.
    status, _ = await _accept(factory, "dev", specialist, "coordinator-x", "MEDIUM")
    assert status == 403


async def test_developers_keep_edits_that_leave_high_policy_unchanged(factory: Factory) -> None:
    specialist = await _specialist(factory)
    assert (await _accept(factory, "admin", specialist, "coordinator-x", "HIGH"))[0] == 200
    _, detail = await factory.call("dev", "GET", f"/api/v1/agents/{specialist}")
    status, saved = await factory.call(
        "dev",
        "PUT",
        f"/api/v1/agents/{specialist}",
        {
            "configuration": {**detail["configuration"], "temperature": 0.1},
            "change_description": "tune temperature",
        },
    )
    assert status == 200 and saved["version"] == 3


async def test_destructive_is_never_delegable(factory: Factory) -> None:
    specialist = await _specialist(factory)
    status, refused = await _accept(factory, "admin", specialist, "coordinator-x", "DESTRUCTIVE")
    assert status == 422
    assert {e["code"] for e in refused["detail"]} == {"destructive_not_delegable"}
    status, refused = await _create(factory, "admin", _orchestrator_body(specialist, "DESTRUCTIVE"))
    assert status == 422
    assert "destructive_not_delegable" in {e["code"] for e in refused["detail"]}


# --- orchestrator grants ----------------------------------------------------------------


async def test_only_an_admin_can_grant_high_and_the_scope_is_then_required(
    factory: Factory,
) -> None:
    specialist = await _specialist(factory)
    status, refused = await _create(factory, "dev", _orchestrator_body(specialist, "HIGH"))
    assert status == 403
    assert refused["detail"][0]["code"] == "delegation_policy_requires_admin"

    status, created = await _create(factory, "admin", _orchestrator_body(specialist, "MEDIUM"))
    assert status == 201, created
    orchestrator = created["agent_id"]
    assert not (await asyncio.to_thread(_definition, factory, orchestrator, 1))["identity"][
        "high_risk_initiator_scopes"
    ]

    # The grant may not exceed what the specialist's own version accepts.
    assert (await _accept(factory, "admin", specialist, orchestrator, "MEDIUM"))[0] == 200
    await asyncio.to_thread(_live, factory, specialist, 2)
    _, current = await factory.call("dev", "GET", f"/api/v1/agents/{orchestrator}")
    high = {**current["configuration"]}
    high["orchestration"] = _orchestrator_body(specialist, "HIGH")["configuration"]["orchestration"]
    status, refused = await factory.call(
        "admin",
        "PUT",
        f"/api/v1/agents/{orchestrator}",
        {"configuration": high, "change_description": "grant HIGH"},
    )
    assert status == 422
    assert "ceiling_exceeds_acceptance" in {e["code"] for e in refused["detail"]}

    status, _ = await _accept(factory, "admin", specialist, orchestrator, "HIGH")
    assert status == 200
    await asyncio.to_thread(_live, factory, specialist, 3)
    status, saved = await factory.call(
        "dev",
        "PUT",
        f"/api/v1/agents/{orchestrator}",
        {"configuration": high, "change_description": "grant HIGH"},
    )
    assert status == 403  # a developer still cannot introduce the HIGH grant
    status, saved = await factory.call(
        "admin",
        "PUT",
        f"/api/v1/agents/{orchestrator}",
        {"configuration": high, "change_description": "grant HIGH"},
    )
    assert status == 200, saved
    identity = (await asyncio.to_thread(_definition, factory, orchestrator, saved["version"]))[
        "identity"
    ]
    assert identity["high_risk_initiator_scopes"] == [HIGH]
    _, pins = await factory.call(
        "dev", "GET", f"/api/v1/agents/{orchestrator}/versions/{saved['version']}"
    )
    assert pins["specialist_pins"][0]["version"] == 3  # the explicitly accepting version


async def test_clone_and_rollback_cannot_bypass_the_admin_gate(factory: Factory) -> None:
    specialist = await _specialist(factory)
    status, created = await _create(factory, "admin", _orchestrator_body(specialist, "MEDIUM"))
    orchestrator = created["agent_id"]
    assert (await _accept(factory, "admin", specialist, orchestrator, "HIGH"))[0] == 200
    await asyncio.to_thread(_live, factory, specialist, 2)
    _, current = await factory.call("dev", "GET", f"/api/v1/agents/{orchestrator}")
    high = {**current["configuration"]}
    high["orchestration"] = _orchestrator_body(specialist, "HIGH")["configuration"]["orchestration"]
    status, saved = await factory.call(
        "admin",
        "PUT",
        f"/api/v1/agents/{orchestrator}",
        {"configuration": high, "change_description": "grant HIGH"},
    )
    assert status == 200 and saved["version"] == 2
    status, _ = await factory.call(
        "dev", "POST", f"/api/v1/agents/{orchestrator}/clone", {"name": "Copy"}
    )
    assert status == 403  # a clone would carry the HIGH grant into a new agent
    status, _ = await factory.call(
        "dev",
        "POST",
        f"/api/v1/agents/{orchestrator}/rollback",
        {"target_version": 1, "reason": "remove HIGH"},
    )
    assert status == 403  # removing the HIGH grant is also a policy change
    status, rolled = await factory.call(
        "admin",
        "POST",
        f"/api/v1/agents/{orchestrator}/rollback",
        {"target_version": 1, "reason": "remove HIGH"},
    )
    assert status == 200 and rolled["version"] == 3


# --- runtime scopes ---------------------------------------------------------------------


async def test_runtime_scopes_are_granted_per_account_by_another_admin(factory: Factory) -> None:
    path = "/api/v1/admin/accounts/usr-dev/runtime-scopes"
    assert (await factory.call("dev", "PUT", path, {"scopes": [HIGH]}))[0] == 403
    assert (await factory.call("dev", "GET", "/api/v1/admin/accounts"))[0] == 403
    status, granted = await factory.call("admin", "PUT", path, {"scopes": [HIGH]})
    assert status == 200 and granted["runtime_scopes"] == [HIGH]
    _, accounts = await factory.call("admin", "GET", "/api/v1/admin/accounts")
    scopes = {a["user_id"]: a["runtime_scopes"] for a in accounts["items"]}
    assert scopes["usr-dev"] == [HIGH] and scopes["usr-admin"] == []
    assert "usr-dev_b" not in scopes  # another tenant's accounts are never listed
    assert factory.services.accounts.get("usr-dev").runtime_scopes == (HIGH,)  # type: ignore[union-attr]
    changed = (await asyncio.to_thread(_events, factory, "account.runtime_scopes.changed"))[-1]
    assert changed["attributes"] == {"target_user": "usr-dev", "runtime_scopes": HIGH}

    status, refused = await factory.call(
        "admin", "PUT", "/api/v1/admin/accounts/usr-admin/runtime-scopes", {"scopes": [HIGH]}
    )
    assert status == 403 and refused["detail"][0]["code"] == "self_grant_refused"
    assert await asyncio.to_thread(_events, factory, "account.runtime_scopes.refused")
    status, refused = await factory.call("admin", "PUT", path, {"scopes": ["admin:everything"]})
    assert status == 422
    assert refused["detail"][0]["code"] == "unknown_runtime_scope"
    other = "/api/v1/admin/accounts/usr-dev_b/runtime-scopes"
    assert (await factory.call("admin", "PUT", other, {"scopes": [HIGH]}))[0] == 404
    assert (await factory.call("admin", "PUT", path, {"scopes": []}))[1]["runtime_scopes"] == []
    assert factory.services.accounts.get("usr-dev").runtime_scopes == ()  # type: ignore[union-attr]
