"""draft.16 reviewed tool idempotency capability records in the Factory (plan revision 3,
§3.4, D5 revised, N6): drafts, four-eyes approval by a granted approver, immutability
(also in the database), revocation, tenant isolation, audit, and embedding of an APPROVED,
current record into the published (hash-covered) definition."""

import asyncio
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest

from tests.conftest import Factory, execute, wizard_body

GRANT = "/api/v1/admin/accounts/usr-{user}/capability-approver"
BASE = "/api/v1/tool-capabilities"


def draft(**overrides: Any) -> dict[str, Any]:
    now = datetime.now(UTC)
    body: dict[str, Any] = {
        "connector_id": "lookup",
        "capability_id": "cap-lookup",
        "version": 1,
        "provider": "local-lookup",
        "tool_name": "lookup",
        "operation": "invoke",
        "adapter_id": "local-keyed-fake",
        "adapter_versions": ["1.0.0"],
        "idempotency": "natural",
        "documentation_ref": "synthetic read-only lookup",
        "key_transport": "argument:idempotency_key",
        "key_max_length": 255,
        "key_charset": "alnum_dash",
        "key_scope": "per tenant",
        "retention_window_s": 86_400,
        "duplicate_behaviour": "returns_original_result",
        "parameter_mismatch_behaviour": "rejects",
        "concurrent_request_behaviour": "serialises",
        "expired_key_behaviour": "treated_as_new",
        "evidence": [
            {
                "evidence_id": "ev-1",
                "kind": "sandbox_integration_test",
                "covers": ["duplicate", "concurrent", "parameter_mismatch"],
                "adapter_version": "1.0.0",
                "result_digest": "sha256:" + "a" * 64,
                "recorded_at": (now - timedelta(days=1)).isoformat(),
            }
        ],
    }
    body.update(overrides)
    return body


def until(days: int = 30) -> dict[str, str]:
    return {"valid_until": (datetime.now(UTC) + timedelta(days=days)).isoformat()}


def _events(f: Factory, kind: str, tenant: str = "tenant-a") -> list[dict[str, Any]]:
    return [e for e in f.services.audit.events(tenant) if e["event_type"] == kind]


async def _approved(f: Factory, **overrides: Any) -> dict[str, Any]:
    assert (await f.call("admin", "PUT", GRANT.format(user="reviewer"), {"approver": True}))[
        0
    ] == 200
    status, created = await f.call("dev", "POST", BASE, draft(**overrides))
    assert status == 201, created
    path = f"{BASE}/{created['capability_id']}/versions/{created['version']}/approve"
    status, body = await f.call("reviewer", "POST", path, until())
    assert status == 200, body
    return dict(body)


async def test_draft_then_four_eyes_approval_by_a_granted_approver(factory: Factory) -> None:
    status, created = await factory.call("dev", "POST", BASE, draft())
    assert status == 201 and created["status"] == "draft"
    path = f"{BASE}/cap-lookup/versions/1/approve"
    assert (await factory.call("reviewer", "POST", path, until()))[0] == 403  # no grant
    assert (await factory.call("admin", "PUT", GRANT.format(user="dev"), {"approver": True}))[
        0
    ] == 200
    status, body = await factory.call("dev", "POST", path, until())  # the author
    assert (status, body["detail"]) == (403, "capability_self_approval_refused")
    assert (await factory.call("admin", "PUT", GRANT.format(user="reviewer"), {"approver": True}))[
        0
    ] == 200
    status, approved = await factory.call("reviewer", "POST", path, until())
    assert status == 200 and approved["digest"].startswith("sha256:")
    assert (await factory.call("reviewer", "POST", path, until()))[0] == 409  # once
    _, listing = await factory.call("analyst", "GET", BASE)
    [item] = listing["items"]
    assert (item["status"], item["authored_by"], item["approved_by"]) == (
        "approved",
        "usr-dev",
        "usr-reviewer",
    )
    events = await asyncio.to_thread(_events, factory, "tool_capability.approved")
    assert events and events[0]["attributes"]["digest"] == approved["digest"]
    refused = await asyncio.to_thread(_events, factory, "tool_capability.approval_refused")
    assert {e["attributes"]["reason_code"] for e in refused} == {
        "no_approver_grant",
        "capability_self_approval_refused",
        "capability_not_draft",  # the second approval attempt
    }


@pytest.mark.parametrize(
    "overrides",
    [
        {"concurrent_request_behaviour": "undocumented"},
        {"idempotency": "keyed", "parameter_mismatch_behaviour": "ignores_new_parameters"},
        {"approved_by": "someone"},  # approval fields are never authored
        {"operation": "purge"},  # not an approved connector operation
        {"connector_id": "unknown-connector"},
    ],
)
async def test_drafts_failing_the_approval_criteria_are_refused(
    factory: Factory, overrides: dict[str, Any]
) -> None:
    status, _ = await factory.call("dev", "POST", BASE, draft(**overrides))
    assert status == 422


async def test_self_grants_are_refused_and_approved_records_are_immutable(
    factory: Factory,
) -> None:
    status, _ = await factory.call("admin", "PUT", GRANT.format(user="admin"), {"approver": True})
    assert status == 403
    with pytest.raises(Exception, match="check"):
        await execute(
            factory,
            "tenant-a",
            "INSERT INTO capability_approvers VALUES ('tenant-a', 'usr-x', 'usr-x', 'now')",
        )
    await _approved(factory)
    with pytest.raises(Exception, match="immutable"):
        await execute(
            factory,
            "tenant-a",
            "UPDATE tool_capabilities SET digest = ? WHERE capability_id = 'cap-lookup'",
            ("sha256:" + "0" * 64,),
        )
    assert (await factory.call("dev", "POST", f"{BASE}/cap-lookup/versions/1/revoke"))[0] == 403
    path = f"{BASE}/cap-lookup/versions/1/revoke"
    assert (await factory.call("admin", "POST", path))[0] == 200
    assert (await factory.call("admin", "POST", path))[0] == 409
    with pytest.raises(Exception, match="immutable"):  # a revoked record stays revoked
        await execute(
            factory,
            "tenant-a",
            "UPDATE tool_capabilities SET status = 'approved' WHERE capability_id = 'cap-lookup'",
        )


async def test_records_are_tenant_isolated(factory: Factory) -> None:
    await _approved(factory)
    _, other = await factory.call("dev_b", "GET", BASE)
    assert other["items"] == []
    status, _ = await factory.call("admin_b", "POST", f"{BASE}/cap-lookup/versions/1/revoke")
    assert status == 409  # not found in tenant B: nothing changes in tenant A


async def test_an_approved_current_record_is_embedded_in_the_published_definition(
    factory: Factory,
) -> None:
    approved = await _approved(factory)
    instances = wizard_body()["configuration"]["tool_instances"]
    instances[0]["idempotency_capabilities"] = [{"capability_id": "cap-lookup", "version": 1}]
    status, created = await factory.call(
        "dev", "POST", "/api/v1/agents", wizard_body("Keyed", tool_instances=instances)
    )
    assert status == 201, created
    row = await asyncio.to_thread(
        factory.services.agents.version, "tenant-a", created["agent_id"], 1
    )
    tools = row["artifact"]["definition"]["capabilities"]["tools"]
    [record] = tools["idempotency_capabilities"]
    assert record["capability_id"] == "cap-lookup" and record["status"] == "approved"
    [policy] = [p for p in tools["policies"] if p["tool_name"] == "lookup"]
    op = policy["operations"][0]
    assert op["idempotency"] == "natural"
    assert op["idempotency_capability"]["digest"] == approved["digest"]


async def test_an_agent_without_capabilities_keeps_its_definition_unchanged(
    factory: Factory,
) -> None:
    status, created = await factory.call("dev", "POST", "/api/v1/agents", wizard_body("Plain"))
    assert status == 201
    row = await asyncio.to_thread(
        factory.services.agents.version, "tenant-a", created["agent_id"], 1
    )
    tools = row["artifact"]["definition"]["capabilities"]["tools"]
    assert "idempotency_capabilities" not in tools or tools["idempotency_capabilities"] == []
    assert "idempotency_capabilities" not in row["configuration"]["tool_instances"][0]


@pytest.mark.parametrize("case", ["unapproved", "revoked", "unknown"])
async def test_an_unusable_record_refuses_the_agent(factory: Factory, case: str) -> None:
    if case == "unapproved":
        assert (await factory.call("dev", "POST", BASE, draft()))[0] == 201
    elif case == "revoked":
        await _approved(factory)
        assert (await factory.call("admin", "POST", f"{BASE}/cap-lookup/versions/1/revoke"))[
            0
        ] == 200
    instances = wizard_body()["configuration"]["tool_instances"]
    instances[0]["idempotency_capabilities"] = [{"capability_id": "cap-lookup", "version": 1}]
    status, body = await factory.call(
        "dev", "POST", "/api/v1/agents", wizard_body("Refused", tool_instances=instances)
    )
    assert status == 422
    assert {e["code"] for e in body["detail"]} == {"capability_unapproved"}
