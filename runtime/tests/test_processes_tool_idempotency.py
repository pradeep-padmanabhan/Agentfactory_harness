"""Tool idempotency (plan revision 3) in REAL runtime processes, BOTH engines, with every
durable store on PostgreSQL. The tool adapter is the local key-honouring fake: its EXTERNAL
system state lives in a file, so it survives a runtime crash exactly like a real API.

S4 (lost acknowledgement), S5-S7 (real crashes: before/after the write-ahead record, after
the external effect), the immediate reconciliation of an uncertain NONE outcome (F-1), the
sweep's record-only lookup (D4/N1) and the audited, once-only operator resolution (F-10)."""

import asyncio
import contextlib
import json
from collections.abc import Iterator
from datetime import timedelta
from pathlib import Path
from typing import Any

import pytest
from panasa_providers_local.runner import example_definition
from panasa_runtime_core.config import AgentDefinition, ToolIdempotencyCapability
from panasa_runtime_core.config import capability_digest as digest_of
from panasa_runtime_core.contracts import utc_now

from tests.cluster import TENANT
from tests.pg_support import PgCluster, PgWorld
from tests.test_processes_pg_stores import _chain_valid, _query, _reconciliations
from tests.test_processes_recovery import LEASE_WAIT, wait_for

AGENT = "agent-local"
PAY = '#tool pay {"invoice": "inv-1", "amount": 10}'


@pytest.fixture(params=["local", "langgraph"])
def cluster(request: pytest.FixtureRequest, tmp_path: Path) -> Iterator[PgCluster]:
    world = PgWorld(tmp_path / "db")
    asyncio.run(world.create())
    c = PgCluster(tmp_path / "cluster", world, engine=request.param)
    try:
        yield c
    finally:
        c.stop_all()
        asyncio.run(world.drop())
    assert not c.egress_attempts(), c.egress_attempts()


def _capability() -> dict[str, Any]:
    now = utc_now()
    evidence = {
        "evidence_id": "ev-local-1",
        "kind": "sandbox_integration_test",
        "covers": ["duplicate", "concurrent", "parameter_mismatch", "lookup"],
        "adapter_version": "1.0.0",
        "result_digest": "sha256:" + "a" * 64,
        "recorded_at": now - timedelta(days=1),
    }
    return {
        "capability_id": "cap-local-pay",
        "version": 1,
        "provider": "local-pay",
        "tool_name": "pay",
        "operation": "invoke",
        "adapter_id": "local-keyed-fake",
        "adapter_versions": ["1.0.0"],
        "idempotency": "keyed",
        "documentation_ref": "local fake external system (test only)",
        "key_transport": "argument:idempotency_key",
        "key_max_length": 255,
        "key_charset": "alnum_dash",
        "key_scope": "per tenant",
        "retention_window_s": 86_400,
        "duplicate_behaviour": "returns_original_result",
        "parameter_mismatch_behaviour": "rejects",
        "concurrent_request_behaviour": "rejects_in_progress",
        "expired_key_behaviour": "treated_as_new",
        "lookup": {
            "side_effect_free": True,
            "authoritative_for": ["executed", "not_executed"],
            "consistency": "strong",
            "max_visibility_delay_s": 0,
        },
        "evidence": [evidence],
        "authored_by": "author-1",
        "approved_by": "approver-1",
        "approved_at": now - timedelta(days=1),
        "valid_until": now + timedelta(days=30),
        "status": "approved",
    }


def pay_definition(*, keyed: bool = True) -> AgentDefinition:
    data = example_definition(TENANT, AGENT).model_dump(mode="json")
    tools = data["capabilities"]["tools"]
    tools["bindings"].append(
        {
            "tool_name": "pay",
            "executor_type": "http",
            "executor_ref": "local-pay",
            "description": "Synthetic payment",
            "timeout_ms": 1000,
            "retry_count": 3,
            "input_schema": {
                "type": "object",
                "properties": {"invoice": {"type": "string"}, "amount": {"type": "integer"}},
                "required": ["invoice", "amount"],
                "additionalProperties": False,
            },
        }
    )
    operation: dict[str, Any] = {
        "operation": "invoke",
        "registry_tool_id": "local-pay",
        "declared_risk": "LOW",
        "effective_risk": "LOW",
        "requires_human_approval": False,
    }
    if keyed:
        record = _capability()
        operation["idempotency"] = "keyed"
        operation["idempotency_capability"] = {
            "capability_id": record["capability_id"],
            "version": 1,
            "digest": digest_of(ToolIdempotencyCapability.model_validate(record)),
        }
        tools["idempotency_capabilities"] = [record]
    review = tools["policies"][0]["review"]
    tools["policies"].append(
        {"tool_name": "pay", "effect": "allow", "operations": [operation], "review": review}
    )
    return AgentDefinition.model_validate(data)


def external(cluster: PgCluster) -> dict[str, Any]:
    path = cluster.data(AGENT) / "external_system.json"
    loaded: dict[str, Any] = json.loads(path.read_text(encoding="utf-8"))
    return loaded


def start(cluster: PgCluster, script: str = "", **extra: str) -> None:
    cluster.start(
        AGENT,
        PANASA_LOCAL_EXTERNAL_SYSTEM="1",
        PANASA_LOCAL_EXTERNAL_SCRIPT=script,
        **extra,
    )


def attempts(cluster: PgCluster) -> list[dict[str, Any]]:
    return _query(
        cluster,
        "SELECT state, attempts, operation_id, idempotency, failure_class "
        "FROM panasa.tool_attempts WHERE tenant_id = $1 AND tool_name = 'pay'",
        TENANT,
    )


def test_s4_a_lost_external_ack_is_never_resent_even_with_a_key(cluster: PgCluster) -> None:
    """D16F F7.2 (F72-D3, supersedes the draft.16 S4 keyed resend): a lost acknowledgement
    leaves the outcome UNKNOWN; nothing is resent automatically, even under a keyed
    capability. One request, one effect, the attempt unknown with one keyed item."""
    cluster.deploy_standard(pay_definition())
    start(cluster, "lost_ack")
    status, body = cluster.chat(AGENT, PAY)
    assert status != 200 or body.get("status") != "completed", body
    state = external(cluster)
    keys = [k for k, _tool, _call in state["received"]]
    assert len(keys) == 1 and keys[0].startswith("ik1-")  # never resent
    assert len(state["effects"]) == 1  # applied once (by the only request)
    [row] = attempts(cluster)
    assert (row["state"], row["attempts"], row["idempotency"]) == ("unknown", 1, "keyed")
    [item] = _reconciliations(cluster, AGENT)
    assert item["kind"] == "tool_outcome_unknown_keyed"
    assert _chain_valid(cluster)


def test_f1_an_uncertain_none_outcome_stops_the_run_and_is_reconciled_at_once(
    cluster: PgCluster,
) -> None:
    cluster.deploy_standard(pay_definition(keyed=False))
    start(cluster, "lost_ack")
    status, body = cluster.chat(AGENT, PAY)
    assert status != 200 or body.get("status") != "completed", body
    assert len(external(cluster)["received"]) == 1  # never retried
    [row] = attempts(cluster)
    assert (row["state"], row["failure_class"]) == ("unknown", "unknown")
    [item] = _reconciliations(cluster, AGENT)  # opened at once, with the attempt
    assert item["kind"] == "tool_outcome_unknown" and item["operation_id"] == row["operation_id"]
    opened = [e for e in cluster.audit(AGENT) if e["action"] == "reconciliation.opened"]
    assert len(opened) == 1
    assert _chain_valid(cluster)


def test_s6_a_crash_after_the_write_ahead_record_is_reconciled_and_never_sent(
    cluster: PgCluster,
) -> None:
    cluster.deploy_standard(pay_definition())
    start(cluster, "", PANASA_FAULT_INJECTION="exit_after_begin:1")
    with contextlib.suppress(Exception):
        cluster.chat(AGENT, PAY)
    assert cluster.wait_exit(AGENT) == 86
    start(cluster)
    assert wait_for(lambda: bool(_reconciliations(cluster, AGENT)), LEASE_WAIT), cluster.log(AGENT)
    assert wait_for(lambda: _reconciliations(cluster, AGENT)[0]["lookup_status"], 30)
    [item] = _reconciliations(cluster, AGENT)
    assert item["kind"] == "tool_outcome_unknown_keyed" and item["idempotency_key"]
    assert item["lookup_status"] == "not_executed" and item["resolution"] is None  # N1
    assert external(cluster)["received"] == []  # never sent, never resent


def test_s7_a_crash_after_the_effect_is_reconciled_never_resent_and_resolved_once(
    cluster: PgCluster,
) -> None:
    cluster.deploy_standard(pay_definition())
    start(cluster, "", PANASA_FAULT_INJECTION="exit_after_tool:1")
    with contextlib.suppress(Exception):
        cluster.chat(AGENT, PAY)
    assert cluster.wait_exit(AGENT) == 86
    start(cluster)
    assert wait_for(lambda: bool(_reconciliations(cluster, AGENT)), LEASE_WAIT), cluster.log(AGENT)
    assert wait_for(lambda: _reconciliations(cluster, AGENT)[0]["lookup_status"], 30)
    [item] = _reconciliations(cluster, AGENT)
    assert item["kind"] == "tool_outcome_unknown_keyed"
    assert item["lookup_status"] == "executed" and item["resolution"] is None
    state = external(cluster)
    assert len(state["received"]) == 1 and len(state["effects"]) == 1  # never resent
    assert cluster.resolve(AGENT, item["item_id"], "executed", "operator-1")[0] == 200
    assert cluster.resolve(AGENT, item["item_id"], "executed", "operator-1")[0] == 409
    actions = [e["action"] for e in cluster.audit(AGENT)]
    assert actions.count("reconciliation.opened") == 1
    assert actions.count("reconciliation.resolved") == 1
    assert actions.count("tool.reconciliation_lookup") == 1
    assert _chain_valid(cluster)
