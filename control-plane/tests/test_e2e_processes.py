"""END TO END through the Factory API with REAL runtime processes (LOCAL_MOCK), on the
local engine AND on LangGraph: SINGLE_AGENT and ORCHESTRATOR_AGENT, validation tied to the
exact hash, version-aware activation (previous version keeps serving; superseded runtimes
retained), playground through Runtime HTTP and the Harness, HITL decision proxies, runs
and lineage, explicit specialist acceptance, Factory restart and runtime crash recovery.
Every runtime runs under the development egress guard; no AWS environment."""

import asyncio
import dataclasses
from collections.abc import AsyncIterator
from pathlib import Path
from typing import Any

import pytest

from panasa_factory_api.supervisor import RuntimeWork
from tests.conftest import Factory, grant_reviews, make_factory, wizard_body

TRANSFER = '#tool wire_transfer {"amount": 10}'
ACTIVATION = {"PANASA_ORCHESTRATOR_TEST_ACTIVATION": "enabled-incomplete"}


TOPOLOGY = "PANASA_FACTORY_RUNTIME_TOPOLOGY"
DELIVERY = "PANASA_FACTORY_ARTIFACT_DELIVERY"


@pytest.fixture(
    params=[
        ("local", "per-agent"),
        ("langgraph", "per-agent"),
        # D16F F2 (AR-1118-16): the same lifecycle on ONE shared runtime per tenant
        ("local", "per-tenant"),
        ("langgraph", "per-tenant"),
        # D16F-F2-R3 (AR-1120-1): the shared runtime PULLS published versions (artifact store
        # + authoritative desired versions in PostgreSQL); the Factory never pushes
        ("local", "per-tenant", "artifact-store"),
    ],
    ids=lambda p: "-".join(p),
)
async def f(request: pytest.FixtureRequest, tmp_path: Path) -> AsyncIterator[Factory]:
    engine, topology, *delivery = request.param
    extra = {DELIVERY: delivery[0]} if delivery else {}
    factory = await make_factory(
        tmp_path, PANASA_ENGINE=engine, **{TOPOLOGY: topology}, **ACTIVATION, **extra
    )
    yield factory
    await asyncio.to_thread(factory.services.supervisor.stop_all)
    egress = factory.services.settings.data_dir / "egress_attempts.log"
    assert not egress.exists() or not egress.read_text(encoding="utf-8").strip()


def _shared(f: Factory) -> bool:
    return f.services.settings.runtime_topology == "per-tenant"


def _log(f: Factory) -> str:
    logs = sorted(f.services.settings.runtimes_dir.rglob("runtime.log"))
    logs += sorted(f.services.settings.tenants_dir.rglob("runtime.log"))
    return "\n".join(p.read_text(encoding="utf-8", errors="replace")[-1500:] for p in logs)


async def _deploy(f: Factory, agent: str) -> dict[str, Any]:
    status, report = await f.call("dev", "POST", f"/api/v1/agents/{agent}/generate-iac")
    assert status == 200, report
    status, started = await f.call("dev", "POST", f"/api/v1/agents/{agent}/deploy")
    assert status == 200, started
    await f.services.deployer.wait(started["deployment_id"])
    _, record = await f.call("dev", "GET", f"/api/v1/deployments/{started['deployment_id']}")
    return dict(record)


async def _standard(f: Factory, name: str, **configuration: Any) -> str:
    status, created = await f.call(
        "dev", "POST", "/api/v1/agents", wizard_body(name, **configuration)
    )
    assert status == 201, created
    return str(created["agent_id"])


async def _update(f: Factory, agent: str, note: str, **changes: Any) -> dict[str, Any]:
    _, detail = await f.call("dev", "GET", f"/api/v1/agents/{agent}")
    body = {"configuration": {**detail["configuration"], **changes}, "change_description": note}
    status, result = await f.call("dev", "PUT", f"/api/v1/agents/{agent}", body)
    assert status == 200, result
    return dict(result)


async def _play(f: Factory, agent: str, message: str, who: str = "dev") -> dict[str, Any]:
    status, reply = await f.call(
        who, "POST", f"/api/v1/agents/{agent}/playground", {"message": message}
    )
    assert status == 200, reply
    return dict(reply)


async def test_single_agent_lifecycle_playground_hitl_and_versions(f: Factory) -> None:
    agent = await _standard(
        f,
        "Payments",
        tool_instances=[{"connector_id": "lookup"}, {"connector_id": "wire_transfer"}],
    )
    record = await _deploy(f, agent)
    assert record["status"] == "ACTIVE", (record["failure_reason"], record["failed_stage"], _log(f))
    assert {k for k, v in record["stages"].items() if v["status"] == "PASSED"} == {
        "VALIDATING",
        "GENERATING_IAC",
        "DEPLOYING",
        "HEALTH_CHECK",
    }
    _, detail = await f.call("dev", "GET", f"/api/v1/agents/{agent}")
    assert detail["agent"]["status"] == "ACTIVE" and detail["agent"]["live_version"] == 1

    answer = await _play(f, agent, "What is the status of order 42?", who="analyst")
    assert answer["run_status"] == "SUCCESS" and answer["message"]
    assert answer["metrics"]["kb_retrievals"] is None
    latency = answer["metrics"]["latency"]
    assert set(latency) == {"guardrail_ms", "retrieval_ms", "llm_ms", "total_ms", "stages_ms"}
    assert {"input_controls", "model", "output_controls"} <= set(latency["stages_ms"])
    assert all(isinstance(v, int) for k, v in latency.items() if k != "stages_ms")

    paused = await _play(f, agent, TRANSFER)
    assert paused["run_status"] == "HITL_PENDING" and "HITL Reviews" in paused["message"]
    review = paused["approval_review_id"]
    _, reviews = await f.call("auditor", "GET", "/api/v1/hitl/reviews")
    [item] = [r for r in reviews["items"] if r["review_id"] == review]
    assert item["status"] == "pending" and item["agent_name"] == "Payments"
    assert "amount" not in item["context_summary"]  # never tool arguments
    approve = f"/api/v1/hitl/reviews/{review}/approve"
    assert (await f.call("analyst", "POST", approve))[0] == 403
    assert (await f.call("dev_b", "POST", approve))[0] == 404
    # D16-C decision 3: visibility is not authority. No grant: refused.
    refused = await f.call("reviewer", "POST", approve)
    assert refused[0] == 403 and refused[1]["detail"][0]["code"] == "reviewer_not_authorised"
    # A grant for ANOTHER agent does not cover this one (cross-agent).
    other = await _standard(f, "Other agent")
    assert (await grant_reviews(f, "reviewer", [{"agent_id": other}]))[0] == 200
    refused = await f.call("reviewer", "POST", approve)
    assert refused[1]["detail"][0]["code"] == "reviewer_not_authorised"
    # The requester never decides their own run, even with a grant.
    assert (await grant_reviews(f, "dev", [{"agent_id": agent}]))[0] == 200
    refused = await f.call("dev", "POST", approve)
    assert refused[0] == 403 and refused[1]["detail"][0]["code"] == "self_approval_refused"
    # revocation is checked at DECISION time: a revoked grant no longer decides
    assert (await grant_reviews(f, "reviewer", [{"agent_id": agent, "version": 1}]))[0] == 200
    assert (await grant_reviews(f, "reviewer", []))[0] == 200
    refused = await f.call("reviewer", "POST", approve)
    assert refused[0] == 403 and refused[1]["detail"][0]["code"] == "reviewer_not_authorised"
    assert (await grant_reviews(f, "reviewer", [{"agent_id": agent, "version": 1}]))[0] == 200
    status, decided = await f.call("reviewer", "POST", approve)
    assert status == 200 and decided["status"] == "approved", decided
    assert decided["resolved_by"] == "reviewer@tenant-a.test"
    audit = [
        (e["event_type"], e["result"], e["attributes"].get("reason_code"))
        for e in await asyncio.to_thread(f.services.audit.events, "tenant-a")
    ]
    assert ("account.review_grants.changed", "success", None) in audit
    assert ("hitl.decision.refused", "denied", "reviewer_not_authorised") in audit
    assert ("hitl.decision.refused", "denied", "self_approval_refused") in audit
    assert ("hitl.decision.recorded", "success", None) in audit
    again = await f.call("reviewer", "POST", approve)
    assert again == (409, {"detail": "review_already_decided"})
    [bound] = await f.services.database.query(  # type: ignore[attr-defined]
        "SELECT run_id, version, tool_name, requested_by, reviewer_id FROM "
        "panasa.hitl_decisions WHERE review_id = $1",
        review,
    )
    assert bound == {
        "run_id": paused["run_id"],
        "version": 1,
        "tool_name": "wire_transfer",
        "requested_by": "usr-dev",
        "reviewer_id": "usr-reviewer",
    }
    # D-1: the RUNTIME recorded the verified subject of the Factory-signed assertion, and
    # the authenticated requester it compared it with (separation of duties)
    [runtime_side] = await f.services.database.query(  # type: ignore[attr-defined]
        "SELECT decided_by, requested_by FROM panasa.reviews WHERE review_id = $1", review
    )
    assert runtime_side == {"decided_by": "usr-reviewer", "requested_by": "usr-dev"}

    _, runs = await f.call("auditor", "GET", f"/api/v1/agents/{agent}/runs")
    by_id = {r["run_id"]: r for r in runs["items"]}
    assert by_id[paused["run_id"]]["status"] == "SUCCESS"  # resumed once after approval
    for run in runs["items"]:
        assert run["duration_ms"] is None or isinstance(run["duration_ms"], int)
        assert run["cost_usd"] is None and run["spans"] == [] and isinstance(run["activity"], list)
    _, summary = await f.call("dev", "GET", f"/api/v1/agents/{agent}/runs/summary")
    assert summary["total_runs"] >= 2

    await _update(f, agent, "warmer", temperature=0.6)
    record = await _deploy(f, agent)
    assert record["status"] == "ACTIVE" and record["version"] == 2
    _, versions = await f.call("dev", "GET", f"/api/v1/agents/{agent}/versions")
    assert [(v["version"], v["version_status"]) for v in versions["items"]] == [
        (2, "LIVE"),
        (1, "SUPERSEDED"),
    ]
    assert (
        await asyncio.to_thread(f.services.supervisor.handle, "tenant-a", agent, 1) is not None
    )  # retained (O9)


async def test_a_failed_deployment_keeps_the_previous_version_serving(f: Factory) -> None:
    agent = await _standard(f, "Stable")
    assert (await _deploy(f, agent))["status"] == "ACTIVE"
    await _update(f, agent, "broken rollout", temperature=0.4)
    supervisor = f.services.supervisor
    if _shared(f):  # the shared runtime serves v2, but not as the expected engine
        other = "local" if supervisor._settings.engine == "langgraph" else "langgraph"
        supervisor._settings = dataclasses.replace(supervisor._settings, engine=other)
    else:
        supervisor._settings = dataclasses.replace(  # the next runtime cannot start
            supervisor._settings, runtime_python=Path("does-not-exist")
        )
    record = await _deploy(f, agent)
    assert record["status"] == "FAILED" and record["failed_stage"] == "DEPLOYING"
    _, detail = await f.call("dev", "GET", f"/api/v1/agents/{agent}")
    assert detail["agent"]["live_version"] == 1 and detail["agent"]["status"] == "ACTIVE"
    assert (await _play(f, agent, "still there?"))["run_status"] == "SUCCESS"  # v1 serves


async def test_orchestrator_needs_explicit_acceptance_and_exact_pins(f: Factory) -> None:
    specialist = await _standard(f, "Orders")
    assert (await _deploy(f, specialist))["status"] == "ACTIVE"
    body = wizard_body("Coordinator", tool_instances=[])
    body["agent_type"] = "orchestrator"
    body["configuration"]["orchestration"] = {
        "sub_agents": [
            {
                "agent_id": specialist,
                "agent_name": "Orders",
                "capability_description": "answers order questions",
            }
        ],
        "execution_mode": "sequential",
    }
    status, created = await f.call("dev", "POST", "/api/v1/agents", body)
    assert status == 201, created
    orchestrator = created["agent_id"]
    assert {w["code"] for w in created["warnings"]} == {"specialist_does_not_accept_orchestrator"}
    status, refused = await f.call("dev", "POST", f"/api/v1/agents/{orchestrator}/generate-iac")
    assert status == 422  # activation refused until the specialist itself accepts
    assert "specialist_does_not_accept_orchestrator" in str(refused["detail"]["checks"])
    _, spec_detail = await f.call("dev", "GET", f"/api/v1/agents/{specialist}")
    assert spec_detail["configuration"].get("delegation_acceptance") is None  # never added for it

    await _update(
        f,
        specialist,
        "accept the coordinator",
        delegation_acceptance=[
            {
                "orchestrator_agent_id": orchestrator,
                "max_risk": "MEDIUM",
                "accept_delegated_subjects": True,
            }
        ],
    )
    assert (await _deploy(f, specialist))["status"] == "ACTIVE"  # specialist v2 live
    # The saved orchestrator version still pins specialist v1: validation refuses (no
    # silent switch to "latest"); a re-save pins v2 explicitly.
    assert (await f.call("dev", "POST", f"/api/v1/agents/{orchestrator}/generate-iac"))[0] == 422
    resaved = await _update(f, orchestrator, "pin the accepting specialist version")
    assert resaved["version"] == 2 and resaved["warnings"] == []
    _, pinned = await f.call("dev", "GET", f"/api/v1/agents/{orchestrator}/versions/2")
    assert pinned["specialist_pins"][0]["version"] == 2
    record = await _deploy(f, orchestrator)
    assert record["status"] == "ACTIVE", (record["failure_reason"], record["failed_stage"], _log(f))

    reply = await _play(f, orchestrator, "What is the status of order 42?")
    assert reply["run_status"] == "SUCCESS" and "mock answer" in reply["message"], reply
    _, runs = await f.call("dev", "GET", f"/api/v1/agents/{specialist}/runs")
    delegated = [r for r in runs["items"] if r["lineage"]["root_run_id"] is not None]
    assert delegated and delegated[0]["lineage"]["root_run_id"] == reply["run_id"]


def _event_count(f: Factory, agent: str, event_type: str) -> int:
    events = f.services.database.runtime_events("tenant-a", agent)  # type: ignore[attr-defined]
    return sum(1 for e in events if e["event_type"] == event_type)


def _tool_invocations(f: Factory, agent: str) -> int:
    return _event_count(f, agent, "tool.invoked")


async def test_high_risk_delegation_needs_all_four_authorities(f: Factory) -> None:
    """D13-11 end to end: parent grant (admin) + specialist acceptance (admin, the
    specialist's own new version) + the initiator's VERIFIED runtime scope (granted to one
    account by another admin) + the specialist's own HITL approval. Any role alone, and
    any missing piece, is refused."""
    specialist = await _standard(
        f,
        "Payments",
        tool_instances=[{"connector_id": "lookup"}, {"connector_id": "wire_transfer"}],
    )
    assert (await _deploy(f, specialist))["status"] == "ACTIVE"
    body = wizard_body("Coordinator", tool_instances=[])
    body["agent_type"] = "orchestrator"
    body["configuration"]["orchestration"] = {
        "sub_agents": [
            {
                "agent_id": specialist,
                "capability_description": "makes payments",
                "grant": {"max_risk": "HIGH"},
            }
        ],
        "execution_mode": "sequential",
    }
    assert (await f.call("dev", "POST", "/api/v1/agents", body))[0] == 403  # parent grant
    status, created = await f.call("admin", "POST", "/api/v1/agents", body)
    assert status == 201, created
    orchestrator = created["agent_id"]

    _, detail = await f.call("dev", "GET", f"/api/v1/agents/{specialist}")
    acceptance = {
        **detail["configuration"],
        "delegation_acceptance": [
            {
                "orchestrator_agent_id": orchestrator,
                "max_risk": "HIGH",
                "accept_delegated_subjects": True,
            }
        ],
    }
    change = {"configuration": acceptance, "change_description": "accept HIGH"}
    assert (await f.call("dev", "PUT", f"/api/v1/agents/{specialist}", change))[0] == 403
    status, accepted = await f.call("admin", "PUT", f"/api/v1/agents/{specialist}", change)
    assert status == 200 and accepted["version"] == 2  # a new immutable specialist version
    assert (await _deploy(f, specialist))["status"] == "ACTIVE"
    # The developer may re-pin explicitly: the HIGH policy itself is unchanged.
    resaved = await _update(f, orchestrator, "pin the accepting specialist version")
    assert resaved["warnings"] == []
    record = await _deploy(f, orchestrator)
    assert record["status"] == "ACTIVE", (record["failure_reason"], record["failed_stage"], _log(f))

    # Roles alone never authorise HIGH-risk execution: no reviews, no tool call.
    for who in ("dev", "admin", "analyst"):
        refused = await _play(f, orchestrator, TRANSFER, who=who)
        # The delegation itself runs, but with MEDIUM authority the HIGH operation is not
        # part of the specialist's effective operations: it is never offered or executed.
        assert refused["run_status"] == "SUCCESS", (who, refused)
        assert "(completed)" in refused["message"]  # a text answer: the tool was not offered
    assert await asyncio.to_thread(_event_count, f, specialist, "agent.delegation.received") == 3
    assert await asyncio.to_thread(_tool_invocations, f, specialist) == 0
    _, reviews = await f.call("dev", "GET", "/api/v1/hitl/reviews")
    assert reviews["items"] == []

    path = "/api/v1/admin/accounts/usr-dev/runtime-scopes"
    status, _ = await f.call("admin", "PUT", path, {"scopes": ["agent:delegate_high_risk"]})
    assert status == 200
    paused = await _play(f, orchestrator, TRANSFER, who="dev")
    assert paused["run_status"] == "HITL_PENDING", paused  # the specialist's own HITL
    assert (
        await asyncio.to_thread(_tool_invocations, f, specialist) == 0
    )  # nothing runs before approval
    _, reviews = await f.call("dev", "GET", "/api/v1/hitl/reviews")
    [review] = [r for r in reviews["items"] if r["agent_id"] == specialist]
    # authority over the ORCHESTRATOR does not extend to the specialist's own review
    assert (await grant_reviews(f, "reviewer", [{"agent_id": orchestrator}]))[0] == 200
    approve = f"/api/v1/hitl/reviews/{review['review_id']}/approve"
    assert (await f.call("reviewer", "POST", approve))[0] == 403
    assert (await grant_reviews(f, "reviewer", [{"agent_id": specialist}]))[0] == 200
    status, decided = await f.call("reviewer", "POST", approve)
    assert status == 200 and decided["status"] == "approved", decided
    _, runs = await f.call("dev", "GET", f"/api/v1/agents/{orchestrator}/runs")
    by_id = {r["run_id"]: r for r in runs["items"]}
    assert by_id[paused["run_id"]]["status"] == "SUCCESS", by_id[paused["run_id"]]
    assert (
        await asyncio.to_thread(_tool_invocations, f, specialist) == 1
    )  # exactly once, after approval

    # Revoking the scope takes effect at once.
    assert (await f.call("admin", "PUT", path, {"scopes": []}))[0] == 200
    again = await _play(f, orchestrator, TRANSFER, who="dev")
    assert again["run_status"] != "HITL_PENDING"
    assert await asyncio.to_thread(_tool_invocations, f, specialist) == 1


def _retention(items: list[dict[str, Any]], agent: str, version: int) -> dict[str, Any]:
    return next(i for i in items if (i["agent_id"], i["version"]) == (agent, version))


def _pid(f: Factory, agent: str, version: int) -> int | str:
    """What changes when an agent version's runtime is (re)started: its process per agent;
    on the shared tenant runtime (one process) its activation instance."""
    if _shared(f):
        return f.services.supervisor.instances("tenant-a")[(agent, version)]  # type: ignore[attr-defined]
    with f.services.db.connect("tenant-a") as db:
        row = db.execute(
            "SELECT pid FROM runtimes WHERE agent_id = ? AND version = ?", (agent, version)
        ).fetchone()
    return int(row[0])


async def test_superseded_runtimes_are_kept_while_referenced_then_reclaimed(f: Factory) -> None:
    """Step 4: a newer deployment never terminates a runtime; reference-aware reclaim
    stops only a superseded version with no pin, run or review, and keeps its data."""
    agent = await _standard(
        f,
        "Payments",
        tool_instances=[{"connector_id": "lookup"}, {"connector_id": "wire_transfer"}],
    )
    assert (await _deploy(f, agent))["status"] == "ACTIVE"
    paused = await _play(f, agent, TRANSFER)  # v1 now holds a pending human review
    assert paused["run_status"] == "HITL_PENDING"
    await _update(f, agent, "warmer", temperature=0.6)
    assert (await _deploy(f, agent))["status"] == "ACTIVE"  # v2 live

    assert (await f.call("dev", "GET", "/api/v1/admin/runtimes"))[0] == 403
    _, retention = await f.call("admin", "GET", "/api/v1/admin/runtimes")
    v1 = _retention(retention["items"], agent, 1)
    assert v1["retained"] and v1["reasons"] == ["pending_reviews"]
    assert _retention(retention["items"], agent, 2)["reasons"] == ["live_version"]
    _, reclaimed = await f.call("admin", "POST", "/api/v1/admin/runtimes/reclaim")
    assert reclaimed == {"reclaimed": []}  # the pending review keeps v1 serving

    review = paused["approval_review_id"]
    # a grant for v2 does not cover v1's review (cross-version)
    assert (await grant_reviews(f, "reviewer", [{"agent_id": agent, "version": 2}]))[0] == 200
    refused = await f.call("reviewer", "POST", f"/api/v1/hitl/reviews/{review}/approve")
    assert refused[0] == 403 and refused[1]["detail"][0]["code"] == "reviewer_not_authorised"
    assert (await grant_reviews(f, "reviewer", [{"agent_id": agent, "version": 1}]))[0] == 200
    status, decided = await f.call("reviewer", "POST", f"/api/v1/hitl/reviews/{review}/approve")
    assert status == 200 and decided["status"] == "approved"  # resumed on v1
    _, retention = await f.call("admin", "GET", "/api/v1/admin/runtimes")
    assert not _retention(retention["items"], agent, 1)["retained"]
    _, reclaimed = await f.call("admin", "POST", "/api/v1/admin/runtimes/reclaim")
    assert reclaimed == {"reclaimed": [{"agent_id": agent, "version": 1}]}
    assert await asyncio.to_thread(f.services.supervisor.handle, "tenant-a", agent, 1) is None
    assert (
        await asyncio.to_thread(f.services.supervisor.data_dir, "tenant-a", agent, 1)
    ).exists()  # data kept
    assert (await _play(f, agent, "What is the status of order 42?"))["run_status"] == "SUCCESS"
    events = [e["event_type"] for e in await asyncio.to_thread(f.services.audit.events, "tenant-a")]
    assert "runtime.reclaimed" in events


async def test_pinned_specialists_are_never_restarted_reclaimed_or_repinned(f: Factory) -> None:
    specialist = await _standard(f, "Orders")
    assert (await _deploy(f, specialist))["status"] == "ACTIVE"
    body = wizard_body("Coordinator", tool_instances=[])
    body["agent_type"] = "orchestrator"
    body["configuration"]["orchestration"] = {
        "sub_agents": [{"agent_id": specialist, "capability_description": "orders"}],
        "execution_mode": "sequential",
    }
    status, created = await f.call("dev", "POST", "/api/v1/agents", body)
    assert status == 201, created
    orchestrator = created["agent_id"]
    await _update(
        f,
        specialist,
        "accept the coordinator",
        delegation_acceptance=[
            {
                "orchestrator_agent_id": orchestrator,
                "max_risk": "MEDIUM",
                "accept_delegated_subjects": True,
            }
        ],
    )
    assert (await _deploy(f, specialist))["status"] == "ACTIVE"  # specialist v2
    await _update(f, orchestrator, "pin v2")
    record = await _deploy(f, orchestrator)
    assert record["status"] == "ACTIVE", (record["failure_reason"], _log(f))
    pid = await asyncio.to_thread(_pid, f, specialist, 2)

    # Deploying something else never restarts a running specialist.
    other = await _standard(f, "Billing")
    assert (await _deploy(f, other))["status"] == "ACTIVE"
    assert await asyncio.to_thread(_pid, f, specialist, 2) == pid

    # A new orchestrator version must be approved by the specialist runtime (a restart);
    # while the specialist is mid-step that restart is refused and nothing changes.
    await _update(f, orchestrator, "warmer", temperature=0.6)
    real_work = f.services.supervisor.work
    f.services.supervisor.work = lambda handle: RuntimeWork(1, 0, 0)  # type: ignore[method-assign]
    busy = await _deploy(f, orchestrator)
    f.services.supervisor.work = real_work  # type: ignore[method-assign]
    assert (busy["status"], busy["failure_reason"]) == ("FAILED", "specialist_busy")
    assert await asyncio.to_thread(_pid, f, specialist, 2) == pid  # not interrupted
    assert (await _play(f, orchestrator, "order 42?"))["run_status"] == "SUCCESS"  # old live
    assert (await _deploy(f, orchestrator))["status"] == "ACTIVE"  # idle: approved, restarted

    # A newer specialist version is deployed; the orchestrator keeps its exact pin.
    await _update(f, specialist, "cooler", temperature=0.1)
    assert (await _deploy(f, specialist))["status"] == "ACTIVE"  # specialist v3 live
    _, live = await f.call("dev", "GET", f"/api/v1/agents/{orchestrator}")
    _, version = await f.call(
        "dev", "GET", f"/api/v1/agents/{orchestrator}/versions/{live['agent']['live_version']}"
    )
    assert version["specialist_pins"][0]["version"] == 2  # never silently repinned
    _, retention = await f.call("admin", "GET", "/api/v1/admin/runtimes")
    v2 = _retention(retention["items"], specialist, 2)
    assert v2["retained"] and any(r.startswith("pinned_by:") for r in v2["reasons"])
    _, reclaimed = await f.call("admin", "POST", "/api/v1/admin/runtimes/reclaim")
    kept = {(i["agent_id"], i["version"]) for i in reclaimed["reclaimed"]}
    assert (specialist, 2) not in kept and (specialist, 1) in kept  # v1: nothing references it
    reply = await _play(f, orchestrator, "What is the status of order 42?")
    assert reply["run_status"] == "SUCCESS" and "mock answer" in reply["message"]


async def test_restart_adopts_runtimes_and_recovers_a_crashed_one(
    f: Factory, tmp_path: Path
) -> None:
    agent = await _standard(f, "Durable")
    assert (await _deploy(f, agent))["status"] == "ACTIVE"
    engine = f.services.settings.engine
    topology = {
        TOPOLOGY: f.services.settings.runtime_topology,
        DELIVERY: f.services.settings.artifact_delivery,
    }
    restarted = await make_factory(tmp_path, PANASA_ENGINE=engine, **topology, **ACTIVATION)
    outcome = await asyncio.to_thread(restarted.services.deployer.restore)
    assert outcome["restarted_runtimes"] >= 1
    assert (await _play(restarted, agent, "after a Factory restart"))["run_status"] == "SUCCESS"
    await asyncio.to_thread(f.services.supervisor.kill, agent, 1)  # the runtime process crashes
    again = await make_factory(tmp_path, PANASA_ENGINE=engine, **topology, **ACTIVATION)
    await asyncio.to_thread(again.services.deployer.restore)
    try:
        assert (await _play(again, agent, "after a runtime crash"))["run_status"] == "SUCCESS"
    finally:
        await asyncio.to_thread(again.services.supervisor.stop_all)
        await asyncio.to_thread(restarted.services.supervisor.stop_all)


async def test_h6_refuses_orchestrator_activation_without_the_test_activation(
    tmp_path: Path,
) -> None:
    f = await make_factory(tmp_path)  # no PANASA_ORCHESTRATOR_TEST_ACTIVATION
    try:
        specialist = await _standard(f, "Helper")
        assert (await _deploy(f, specialist))["status"] == "ACTIVE"
        body = wizard_body("Coordinator", tool_instances=[])
        body["agent_type"] = "orchestrator"
        body["configuration"]["orchestration"] = {"sub_agents": [{"agent_id": specialist}]}
        _, created = await f.call("dev", "POST", "/api/v1/agents", body)
        await _update(
            f,
            specialist,
            "accept",
            delegation_acceptance=[{"orchestrator_agent_id": created["agent_id"]}],
        )
        assert (await _deploy(f, specialist))["status"] == "ACTIVE"
        await _update(f, created["agent_id"], "repin")
        await f.call("dev", "POST", f"/api/v1/agents/{created['agent_id']}/generate-iac")
        status, body = await f.call("dev", "POST", f"/api/v1/agents/{created['agent_id']}/deploy")
        assert (status, body) == (409, {"detail": "orchestration_not_available"})
    finally:
        await asyncio.to_thread(f.services.supervisor.stop_all)


def _runtime_rows(f: Factory, tenant: str) -> list[tuple[str, int, int, int | None, str]]:
    with f.services.db.connect(tenant) as db:
        rows = db.execute(
            "SELECT agent_id, version, port, pid, status FROM runtimes WHERE tenant_id = ?",
            (tenant,),
        ).fetchall()
    return [(r[0], int(r[1]), int(r[2]), r[3], r[4]) for r in rows]


async def test_shared_tenant_runtime_hosts_many_agents_and_never_crosses_tenants(
    tmp_path: Path,
) -> None:
    """D16F F2 (AR-1118-16), end to end: one shared runtime PROCESS per tenant serves all of
    that tenant's agents; deploying never starts a process; another tenant has its own
    process and credential; an unprovisioned tenant refuses deployment; deactivating the
    tenant stops all of its agents and nothing else."""
    f = await make_factory(tmp_path, **{TOPOLOGY: "per-tenant"})
    supervisor = f.services.supervisor
    host_a = await asyncio.to_thread(supervisor.host, "tenant-a")  # type: ignore[attr-defined]
    host_b = await asyncio.to_thread(supervisor.host, "tenant-b")  # type: ignore[attr-defined]
    assert host_a is not None and host_b is not None
    assert (host_a.port, host_a.pid) != (host_b.port, host_b.pid)

    first = await _standard(f, "Payments")
    second = await _standard(f, "Orders")
    for agent in (first, second):
        assert (await _deploy(f, agent))["status"] == "ACTIVE", _log(f)
    assert await asyncio.to_thread(supervisor.host, "tenant-a") == host_a  # no new process
    rows = await asyncio.to_thread(_runtime_rows, f, "tenant-a")
    assert {(r[2], r[3]) for r in rows} == {(host_a.port, host_a.pid)}  # one process
    assert {r[0] for r in rows} == {first, second}
    for agent in (first, second):
        assert (await _play(f, agent, "What is the status of order 42?"))["run_status"] == "SUCCESS"

    # Tenant B's agent runs in tenant B's runtime only; tenant A never sees it.
    other = (await f.call("dev_b", "POST", "/api/v1/agents", wizard_body("Tenant B agent")))[1][
        "agent_id"
    ]
    status, _ = await f.call("dev_b", "POST", f"/api/v1/agents/{other}/generate-iac")
    assert status == 200
    status, started = await f.call("dev_b", "POST", f"/api/v1/agents/{other}/deploy")
    await f.services.deployer.wait(started["deployment_id"])
    assert [r[0] for r in await asyncio.to_thread(_runtime_rows, f, "tenant-b")] == [other]
    assert other not in {k[0] for k in await asyncio.to_thread(supervisor.instances, "tenant-a")}  # type: ignore[attr-defined]
    assert (await f.call("dev", "POST", f"/api/v1/agents/{other}/playground", {"message": "x"}))[
        0
    ] == 404
    assert (await f.call("dev_b", "POST", f"/api/v1/agents/{first}/playground", {"message": "x"}))[
        0
    ] == 404

    # Tenant deactivation: every tenant-A agent stops; tenant B keeps serving.
    await asyncio.to_thread(supervisor.deprovision_tenant, "tenant-a")  # type: ignore[attr-defined]
    assert await asyncio.to_thread(supervisor.host, "tenant-a") is None
    assert {r[4] for r in await asyncio.to_thread(_runtime_rows, f, "tenant-a")} == {"stopped"}
    status, reply = await f.call(
        "dev_b", "POST", f"/api/v1/agents/{other}/playground", {"message": "hi"}
    )
    assert status == 200 and reply["run_status"] == "SUCCESS"
    # Deploying into a tenant whose runtime is not provisioned is refused, never provisioned.
    await _update(f, first, "after deactivation", temperature=0.5)
    record = await _deploy(f, first)
    assert (record["status"], record["failure_reason"]) == (
        "FAILED",
        "tenant_runtime_not_provisioned",
    )
    assert await asyncio.to_thread(supervisor.host, "tenant-a") is None
