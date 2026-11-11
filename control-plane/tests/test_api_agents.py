"""Factory API without runtime processes: auth, roles, tenant isolation, complete
configuration readback, explicit refusals, immutable versions, validation tied to the exact
hash, rollback safety, callback forgery, deploy claim races."""

import asyncio
import json
from typing import Any

import pytest

from tests.conftest import UI_MODEL, Factory, execute, wizard_body

TRANSFER_TOOL = {"connector_id": "wire_transfer"}
LOOKUP_TOOL = {"connector_id": "lookup"}


async def _create(f: Factory, who: str = "dev", body: dict[str, Any] | None = None) -> str:
    status, created = await f.call(who, "POST", "/api/v1/agents", body or wizard_body())
    assert status == 201, created
    return str(created["agent_id"])


def _codes(body: Any) -> set[str]:
    return {e["code"] for e in body["detail"]}


# --- authentication and authorization ---------------------------------------------------


async def test_missing_or_bad_credentials_are_401_with_a_displayable_body(f: Factory) -> None:
    for token in (None,):
        status, body = await f.call(token, "GET", "/api/v1/agents")
        assert (status, body) == (401, {"detail": "Not authenticated"})
    status, _ = await f.call(None, "GET", "/api/v1/agents", headers={"Authorization": "Bearer x"})
    assert status == 401
    assert (await f.call(None, "GET", "/api/v1/platform/health"))[0] == 401  # FC-11


async def test_login_never_reveals_account_state(f: Factory) -> None:
    unknown = await f.call(
        None, "POST", "/api/v1/auth/login", {"email": "no@x.test", "password": "p"}
    )
    wrong = await f.call(
        None, "POST", "/api/v1/auth/login", {"email": "dev@tenant-a.test", "password": "bad"}
    )
    assert unknown == wrong == (401, {"detail": "Incorrect email or password"})
    f.services.accounts.deactivate("usr-analyst")
    inactive = await f.call(
        None,
        "POST",
        "/api/v1/auth/login",
        {"email": "analyst@tenant-a.test", "password": "synthetic password 123"},
    )
    assert inactive == unknown


async def test_login_is_throttled(f: Factory) -> None:
    body = {"email": "dev@tenant-a.test", "password": "wrong"}
    statuses = [(await f.call(None, "POST", "/api/v1/auth/login", body))[0] for _ in range(7)]
    assert statuses[:5] == [401] * 5 and statuses[5:] == [429, 429]


async def test_me_comes_from_the_account_and_ignores_x_tenant_id(f: Factory) -> None:
    status, me = await f.call("dev", "GET", "/api/v1/auth/me", headers={"X-Tenant-Id": "tenant-b"})
    assert status == 200 and me["tenant_id"] == "tenant-a" and me["role"] == "developer"


@pytest.mark.parametrize(
    ("who", "method", "path", "expected"),
    [
        ("analyst", "POST", "/api/v1/agents", 403),
        ("auditor", "POST", "/api/v1/agents", 403),
        ("auditor", "GET", "/api/v1/agents", 200),
        ("analyst", "GET", "/api/v1/agents", 200),
        ("dev", "GET", "/api/v1/admin/audit-log", 403),
        ("admin", "GET", "/api/v1/admin/audit-log", 200),
        ("dev", "GET", "/api/v1/admin/connector-operations", 403),
    ],
)
async def test_role_matrix(f: Factory, who: str, method: str, path: str, expected: int) -> None:
    body = wizard_body() if method == "POST" else None
    assert (await f.call(who, method, path, body))[0] == expected


async def test_auditor_cannot_execute_the_playground(f: Factory) -> None:
    agent = await _create(f)
    path = f"/api/v1/agents/{agent}/playground"
    assert (await f.call("auditor", "POST", path, {"message": "hi"}))[0] == 403
    assert (await f.call("analyst", "POST", path, {"message": "hi"}))[0] == 409  # not deployed


# --- tenant isolation ------------------------------------------------------------------


async def test_another_tenants_agent_is_indistinguishable_from_unknown(f: Factory) -> None:
    agent = await _create(f)
    for method, path in (
        ("GET", f"/api/v1/agents/{agent}"),
        ("GET", f"/api/v1/agents/{agent}/versions"),
        ("GET", f"/api/v1/agents/{agent}/runs"),
        ("POST", f"/api/v1/agents/{agent}/deploy"),
        ("POST", f"/api/v1/agents/{agent}/generate-iac"),
        ("DELETE", f"/api/v1/agents/{agent}"),
    ):
        foreign = await f.call("dev_b", method, path)
        unknown = await f.call("dev_b", method, path.replace(agent, "kyc-agent-000000000000"))
        assert foreign == unknown == (404, {"detail": "Not found"}), (method, path)
    _, listing = await f.call("dev_b", "GET", "/api/v1/agents")
    assert listing == {"items": [], "next_cursor": None}


async def test_cross_tenant_connector_reference_is_refused(f: Factory) -> None:
    await execute(  # a connector only tenant-b has
        f,
        "tenant-b",
        "INSERT INTO connector_operations VALUES ('tenant-b', 'b_only', 'invoke', 'B', 'B', "
        "'http', 'local-lookup', '{}', 'LOW', 'APPROVED', 'x', '2026-10-17T00:00:00+00:00')",
    )
    status, body = await f.call(
        "dev", "POST", "/api/v1/agents", wizard_body(tool_instances=[{"connector_id": "b_only"}])
    )
    assert status == 422 and "unknown_connector" in _codes(body)
    _, listing = await f.call("dev", "GET", "/api/v1/connectors")
    assert "b_only" not in {c["connector_id"] for c in listing["items"]}


async def test_knowledge_base_references_are_refused(f: Factory) -> None:
    status, body = await f.call("dev", "POST", "/api/v1/agents", wizard_body(kb_id="kb-of-b"))
    assert status == 422 and "unknown_knowledge_base" in _codes(body)


# --- configuration readback and explicit refusals ------------------------------------


async def test_complete_configuration_readback_for_the_ui(f: Factory) -> None:
    agent = await _create(f)
    status, detail = await f.call("dev", "GET", f"/api/v1/agents/{agent}")
    assert status == 200
    cfg = detail["configuration"]
    for key in (
        "tool_instances",
        "skills",
        "memory",
        "rate_limit_rpm",
        "output_schema",
        "hitl",
        "human_review",
        "trigger",
        "guardrails",
        "orchestration",
    ):
        assert key in cfg, key
    assert cfg["output_schema"] is None and cfg["skills"] == [] and cfg["rate_limit_rpm"] == 60
    assert cfg["guardrail_policy_id"] == "local-rules"  # stored explicitly, not implied
    assert cfg["tool_instances"][0]["timeout_ms"] == 10000
    contract = detail["capability_contract"]
    assert contract["tool_permissions"] == [
        {"tool": "lookup", "operations": [{"operation": "invoke", "risk": "LOW"}]}
    ]
    assert detail["agent"]["status"] == "DRAFT" and detail["agent"]["live_version"] is None


@pytest.mark.parametrize(
    ("configuration", "code"),
    [
        ({"not_a_field": 1}, "unsupported_field"),
        (
            {"hitl": {"enabled": True, "trigger_conditions": ["high_risk"]}},
            "hitl_setting_not_enforced",
        ),
        ({"hitl": {"enabled": False, "threshold": 0.8}}, "hitl_setting_not_enforced"),
        (
            {"hitl": {"enabled": False, "reviewer_emails": ["a@b.test"]}},
            "hitl_setting_not_enforced",
        ),
        ({"hitl": {"enabled": True}}, "hitl_enabled_without_review_trigger"),
        ({"persona_name": "Ada"}, "unsupported_configuration"),
        ({"skills": [{"skill_id": "web_search"}]}, "unsupported_configuration"),
        ({"tool_instances": [{"connector_id": "unknown"}]}, "unknown_connector"),
        ({"model_id": "gpt-unknown"}, "unknown_model"),
        ({"system_prompt": ""}, "required"),
    ],
)
async def test_unsupported_configuration_is_refused_explicitly(
    f: Factory, configuration: dict[str, Any], code: str
) -> None:
    status, body = await f.call("dev", "POST", "/api/v1/agents", wizard_body(**configuration))
    assert status == 422 and code in _codes(body), body
    assert all({"field", "message", "code"} == set(e) for e in body["detail"])


async def test_hitl_enabled_with_a_high_risk_tool_is_accepted(f: Factory) -> None:
    body = wizard_body(tool_instances=[LOOKUP_TOOL, TRANSFER_TOOL], hitl={"enabled": True})
    agent = await _create(f, body=body)
    _, detail = await f.call("dev", "GET", f"/api/v1/agents/{agent}")
    assert detail["configuration"]["hitl"]["enabled"] is True


async def test_orchestrator_without_specialists_is_refused(f: Factory) -> None:
    body = wizard_body(name="Orchestrator")
    body["agent_type"] = "orchestrator"
    status, response = await f.call("dev", "POST", "/api/v1/agents", body)
    assert status == 422 and "orchestrator_without_specialists" in _codes(response)


# --- immutable versions ---------------------------------------------------------------


async def test_versions_are_immutable_and_identical_saves_are_no_ops(f: Factory) -> None:
    agent = await _create(f)
    _, detail = await f.call("dev", "GET", f"/api/v1/agents/{agent}")
    same = {"configuration": detail["configuration"], "change_description": "no change"}
    status, unchanged = await f.call("dev", "PUT", f"/api/v1/agents/{agent}", same)
    assert status == 200 and unchanged["version"] == 1  # FC-7
    changed = {
        "configuration": {**detail["configuration"], "temperature": 0.7},
        "change_description": "warmer",
    }
    _, v2 = await f.call("dev", "PUT", f"/api/v1/agents/{agent}", changed)
    assert v2["version"] == 2
    _, v1 = await f.call("dev", "GET", f"/api/v1/agents/{agent}/versions/1")
    assert v1["configuration"]["temperature"] == 0.3  # never rewritten
    _, diff = await f.call("dev", "GET", f"/api/v1/agents/{agent}/versions/2/diff")
    assert {"field": "temperature", "from": 0.3, "to": 0.7} in diff["config_diff"]["changed"]
    status, body = await f.call(
        "dev",
        "PUT",
        f"/api/v1/agents/{agent}",
        {**changed, "agent_type": "orchestrator", "change_description": "x"},
    )
    assert status == 422 and "immutable" in _codes(body)  # FC-4


async def test_deprecated_agents_cannot_be_resurrected_or_deployed(f: Factory) -> None:
    agent = await _create(f)
    assert (await f.call("dev", "DELETE", f"/api/v1/agents/{agent}"))[0] == 200
    _, detail = await f.call("dev", "GET", f"/api/v1/agents/{agent}")
    body = {"configuration": detail["configuration"], "change_description": "x"}
    assert await f.call("dev", "PUT", f"/api/v1/agents/{agent}", body) == (
        409,
        {"detail": "agent_deprecated"},
    )
    assert (await f.call("dev", "POST", f"/api/v1/agents/{agent}/deploy"))[1] == {
        "detail": "agent_deprecated"
    }


# --- validation tied to the exact hash, deploy gates, rollback, callbacks -----------


async def test_deploy_requires_validation_of_the_exact_current_hash(f: Factory) -> None:
    agent = await _create(f)
    assert await f.call("dev", "POST", f"/api/v1/agents/{agent}/deploy") == (
        409,
        {"detail": "validation_required"},
    )
    status, report = await f.call("dev", "POST", f"/api/v1/agents/{agent}/generate-iac")
    assert status == 200 and report["validation_report"]["passed"]
    assert report["environment_note"] == "local — no infrastructure generated"
    _, detail = await f.call("dev", "GET", f"/api/v1/agents/{agent}")
    changed = {**detail["configuration"], "temperature": 0.5}
    await f.call(
        "dev",
        "PUT",
        f"/api/v1/agents/{agent}",
        {"configuration": changed, "change_description": "x"},
    )
    assert (await f.call("dev", "POST", f"/api/v1/agents/{agent}/deploy"))[1] == {
        "detail": "validation_required"  # stale validation: v2 was never validated
    }
    _, status_doc = await f.call("dev", "GET", f"/api/v1/agents/{agent}/iac/status")
    assert status_doc["status"] == "not_started" and status_doc["version"] == 2


async def test_registry_drift_after_save_fails_validation(f: Factory) -> None:
    agent = await _create(f)
    # A platform administrator raises the GLOBAL connector risk (the global catalogue is
    # read-only to every Factory role; only the schema owner changes it).
    await f.services.database.as_owner(  # type: ignore[attr-defined]
        "UPDATE panasa.connector_catalog_global SET risk = 'HIGH' WHERE connector_id = 'lookup'"
    )
    status, body = await f.call("dev", "POST", f"/api/v1/agents/{agent}/generate-iac")
    assert status == 422
    checks = {c["name"]: c["passed"] for c in body["detail"]["checks"]}
    assert checks["definition_hash"] is False


async def test_non_local_validation_modes_are_refused(f: Factory) -> None:
    agent = await _create(f)
    path = f"/api/v1/agents/{agent}/generate-iac?validation_mode=customer_vpc"
    assert await f.call("dev", "POST", path) == (403, {"detail": "Forbidden"})


async def test_rollback_creates_a_draft_and_never_deploys(f: Factory) -> None:
    agent = await _create(f)
    _, detail = await f.call("dev", "GET", f"/api/v1/agents/{agent}")
    changed = {**detail["configuration"], "temperature": 0.9}
    await f.call(
        "dev",
        "PUT",
        f"/api/v1/agents/{agent}",
        {"configuration": changed, "change_description": "x"},
    )
    status, result = await f.call(
        "dev", "POST", f"/api/v1/agents/{agent}/rollback", {"target_version": 1, "reason": "undo"}
    )
    assert status == 200 and result["version"] == 3 and result["deployment_id"] is None
    assert result["rolled_back_from_version"] == 2
    _, v3 = await f.call("dev", "GET", f"/api/v1/agents/{agent}/versions/3")
    assert v3["configuration"]["temperature"] == 0.3 and v3["validated"] is False
    assert (await f.call("dev", "GET", f"/api/v1/agents/{agent}/deployments"))[1] == {"items": []}
    status, body = await f.call(
        "dev", "POST", f"/api/v1/agents/{agent}/rollback", {"target_version": 1, "reason": "again"}
    )
    assert status == 409 and body == {"detail": "rollback_identical_to_current"}


async def test_callback_forgery_has_no_endpoint_and_foreign_deployments_are_hidden(
    f: Factory,
) -> None:
    forged = {
        "tenant_id": "tenant-a",
        "agent_id": "x",
        "version": 1,
        "deployment_id": "DEP-X",
        "status": "ACTIVE",
    }
    for path in ("/api/v1/internal/deployment-complete", "/internal/deployment-complete"):
        assert (await f.call(None, "POST", path, forged))[0] in (404, 405)
    assert (await f.call("dev", "GET", "/api/v1/deployments/DEP-X"))[0] == 404
    agent = await _create(f)
    path = f"/api/v1/agents/{agent}/deployments/DEP-X/approve"
    assert await f.call("dev", "POST", path) == (409, {"detail": "manual_approval_not_used"})


async def test_concurrent_deploy_claims_have_exactly_one_winner(tmp_path: Any) -> None:
    from tests.conftest import make_factory

    f = await make_factory(tmp_path, PANASA_RUNTIME_PYTHON="")  # runs will fail fast
    agent = await _create(f)
    await f.call("dev", "POST", f"/api/v1/agents/{agent}/generate-iac")
    results = await asyncio.gather(
        *(f.call("dev", "POST", f"/api/v1/agents/{agent}/deploy") for _ in range(6))
    )
    winners = [body for status, body in results if status == 200]
    losers = [body for status, body in results if status == 409]
    assert len(winners) == 1 and len(losers) == 5
    assert all(b == {"detail": "deployment_in_progress"} for b in losers)
    await f.services.deployer.wait(winners[0]["deployment_id"])
    _, record = await f.call("dev", "GET", f"/api/v1/deployments/{winners[0]['deployment_id']}")
    assert (
        record["status"] == "FAILED" and record["failure_reason"] == "runtime_python_not_configured"
    )
    _, detail = await f.call("dev", "GET", f"/api/v1/agents/{agent}")
    assert detail["agent"]["status"] == "FAILED" and detail["agent"]["live_version"] is None


async def test_audit_carries_no_configuration_content(f: Factory) -> None:
    secret = "Synthetic prompt text that must never be audited"
    login = {"email": "dev@tenant-a.test", "password": "synthetic password 123"}
    assert (await f.call(None, "POST", "/api/v1/auth/login", login))[0] == 200
    await _create(f, body=wizard_body(system_prompt=secret))
    raw = json.dumps(await f.services.database.audit("tenant-a"))  # type: ignore[attr-defined]
    raw += (
        f.services.settings.platform_security_log.read_text(encoding="utf-8")
        if (f.services.settings.platform_security_log.exists())
        else ""
    )
    assert secret not in raw and "password" not in raw.lower()
    _, log = await f.call("admin", "GET", "/api/v1/admin/audit-log")
    assert {"agent.created", "factory.login.succeeded"} <= {e["event_type"] for e in log["items"]}


async def test_platform_lists_for_the_edit_bootstrap(f: Factory) -> None:
    for path in (
        "/api/v1/connectors",
        "/api/v1/platform/knowledge-bases",
        "/api/v1/platform/guardrail-policies",
        "/api/v1/platform/skills",
    ):
        status, body = await f.call("auditor", "GET", path)
        assert status == 200 and isinstance(body["items"], list), path
    _, health = await f.call("dev", "GET", "/api/v1/platform/health")
    assert health["status"] == "ok" and set(health["services"]) == {
        "database",
        "cache",
        "storage",
        "model_router",
        "observability",
    }
    _, models = await f.call("dev", "GET", "/api/v1/platform/models")
    assert UI_MODEL in {m["model_id"] for m in models["models"]}
    assert (await f.call("dev", "POST", "/api/v1/platform/skills", {}))[0] == 501


async def test_internal_errors_are_json_and_never_leak(f: Factory) -> None:
    status, body = await f.call("dev", "POST", "/api/v1/agents", raw=b"{not json")
    assert status == 422 and body["detail"][0]["code"] == "invalid_json"
    _ = json  # (imports used)


@pytest.fixture
async def f(factory: Factory) -> Factory:
    return factory


async def test_f3_an_unexpected_deploy_failure_records_its_cause_class_only(
    tmp_path: Any,
) -> None:
    """F-3 (approved 2026-11-11): an unexpected exception during a deploy used to leave only
    ``internal_error``. Now the failed stage is recorded in the existing fields and the
    exception's CLASS in the audit event; its message never leaves the process."""
    from tests.conftest import make_factory

    f = await make_factory(tmp_path)
    agent = await _create(f)
    await f.call("dev", "POST", f"/api/v1/agents/{agent}/generate-iac")
    secret = "synthetic-customer-detail-that-must-not-be-recorded"

    class UnexpectedFaultError(RuntimeError):
        pass

    def broken_start(spec: Any) -> Any:
        raise UnexpectedFaultError(secret)

    f.services.deployer._supervisor.start = broken_start  # type: ignore[method-assign]
    status, started = await f.call("dev", "POST", f"/api/v1/agents/{agent}/deploy")
    assert status == 200
    await f.services.deployer.wait(started["deployment_id"])
    _, record = await f.call("dev", "GET", f"/api/v1/deployments/{started['deployment_id']}")
    assert (record["status"], record["failure_reason"], record["failed_stage"]) == (
        "FAILED",
        "internal_error",
        "DEPLOYING",
    )
    assert record["stages"]["DEPLOYING"]["status"] == "FAILED"
    assert record["stages"]["DEPLOYING"]["blocking_issue"] == "internal_error"
    assert "failure_cause" not in record  # the public deployment shape is unchanged
    events = [
        e
        for e in await asyncio.to_thread(f.services.audit.events, "tenant-a")
        if e["event_type"] == "agent.deploy.failed"
    ]
    assert (
        events[-1]["attributes"]["failure_cause"]
        == (
            "tests.test_api_agents.test_f3_an_unexpected_deploy_failure_records_its_cause_class_only."
            "<locals>.UnexpectedFaultError"
        )[:128]
    )
    assert events[-1]["attributes"]["reason_code"] == "internal_error"
    everything = json.dumps(await f.services.database.audit("tenant-a"))  # type: ignore[attr-defined]
    assert secret not in everything and secret not in json.dumps(record)
    _, detail = await f.call("dev", "GET", f"/api/v1/agents/{agent}")
    assert detail["agent"]["status"] == "FAILED"


def test_f3_cause_is_a_bounded_class_name() -> None:
    from panasa_factory_api.deployer import failure_cause_of

    assert failure_cause_of(KeyError("customer value")) == "builtins.KeyError"
    assert "customer value" not in failure_cause_of(KeyError("customer value"))
    long_name = type("X" * 300, (Exception,), {})
    assert len(failure_cause_of(long_name())) == 128
